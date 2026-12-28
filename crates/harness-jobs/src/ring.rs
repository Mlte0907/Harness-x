//! Bounded UTF-8-safe output ring with absolute byte offsets and head eviction.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/jobs/jobs-local/src/ring.ts:1-113` (`utf8Tail`, `OutputRing`,
//!     `append`, `trim`, `readFrom`)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/traps.txt:23` (UTF-8 boundary safety: never slice mid-codepoint)
//!   - `AGENTS.md` §4 Invariant #3 (pure in-memory buffer, zero ambient I/O)

use std::collections::VecDeque;

use crate::types::{JobAppendOptions, JobChannel, JobChunk, JobOutputRead};

#[derive(Debug, Clone)]
struct RingChunk {
    at: usize,
    text: String,
    bytes: usize,
    channel: Option<JobChannel>,
    gap_before: bool,
}

/// Return the UTF-8-safe tail of `text` no longer than `max_bytes`, advancing past any leading
/// continuation bytes so the surviving text never starts inside a multi-byte code point
/// (`upstream/dsh/packages/jobs/jobs-local/src/ring.ts:27-34`).
pub fn utf8_tail(text: &str, max_bytes: usize) -> &str {
    let raw = text.as_bytes();
    if raw.len() <= max_bytes {
        return text;
    }
    let mut start = raw.len() - max_bytes;
    while start < raw.len() && (raw[start] & 0xC0) == 0x80 {
        start += 1;
    }
    &text[start..]
}

/// Bounded output ring behind one job (`ring.ts:37-113`).
///
/// Offsets stay absolute across eviction: `earliest` only ever advances.
#[derive(Debug, Default, Clone)]
pub struct OutputRing {
    chunks: VecDeque<RingChunk>,
    retained_bytes: usize,
    total: usize,
    earliest: usize,
}

impl OutputRing {
    pub fn new() -> Self {
        Self::default()
    }

    /// Sum of the retained chunks' UTF-8 byte lengths.
    pub fn retained_bytes(&self) -> usize {
        self.retained_bytes
    }

    /// Total UTF-8 bytes ever appended — the offset the next chunk starts at.
    pub fn total(&self) -> usize {
        self.total
    }

    /// Offset of the oldest retained byte (equals `total()` when nothing is retained).
    pub fn earliest(&self) -> usize {
        self.earliest
    }

    /// Append one chunk and trim the head to `cap` UTF-8 bytes (`ring.ts:55-68`).
    ///
    /// Returns `false` when `text` is empty and nothing changed.
    pub fn append(&mut self, text: &str, options: Option<JobAppendOptions>, cap: usize) -> bool {
        if text.is_empty() {
            return false;
        }
        let opts = options.unwrap_or_default();
        let bytes = text.len();
        self.chunks.push_back(RingChunk {
            at: self.total,
            text: text.to_owned(),
            bytes,
            channel: opts.channel,
            gap_before: opts.gap_before,
        });
        self.total = self.total.saturating_add(bytes);
        self.retained_bytes = self.retained_bytes.saturating_add(bytes);
        self.trim(cap);
        true
    }

    /// Drop retained head chunks until the ring fits `cap`; a single oversized chunk keeps only
    /// its UTF-8-safe tail with `gap_before = true` (`ring.ts:75-92`).
    pub fn trim(&mut self, cap: usize) {
        while self.retained_bytes > cap && self.chunks.len() > 1 {
            if let Some(dropped) = self.chunks.pop_front() {
                self.retained_bytes = self.retained_bytes.saturating_sub(dropped.bytes);
            }
        }
        if self.chunks.len() == 1 {
            if let Some(single) = self.chunks.front_mut() {
                if single.bytes > cap {
                    let tail = utf8_tail(&single.text, cap).to_owned();
                    let tail_bytes = tail.len();
                    single.at = single.at.saturating_add(single.bytes - tail_bytes);
                    single.text = tail;
                    single.bytes = tail_bytes;
                    single.gap_before = true;
                    self.retained_bytes = tail_bytes;
                }
            }
        }
        self.earliest = self.chunks.front().map_or(self.total, |c| c.at);
    }

    /// Read retained chunks overlapping `[from, total)` as fresh copies (`ring.ts:99-112`).
    pub fn read_from(&self, from: usize) -> JobOutputRead {
        let mut chunks = Vec::new();
        for chunk in &self.chunks {
            if chunk.at.saturating_add(chunk.bytes) <= from {
                continue;
            }
            chunks.push(JobChunk {
                at: chunk.at,
                text: chunk.text.clone(),
                channel: chunk.channel,
                gap_before: chunk.gap_before,
            });
        }
        JobOutputRead {
            chunks,
            next: self.total,
            lossy: from < self.earliest,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ring_evicts_head_preserves_utf8_boundaries_and_absolute_offsets() {
        let mut ring = OutputRing::new();
        assert!(!ring.append("", None, 16));
        assert_eq!(ring.total(), 0);
        assert_eq!(ring.earliest(), 0);

        // Append two chunks within cap
        assert!(ring.append("hello", Some(JobAppendOptions { channel: Some(JobChannel::Stdout), gap_before: false }), 10));
        assert!(ring.append("world", Some(JobAppendOptions { channel: Some(JobChannel::Stdout), gap_before: false }), 10));
        assert_eq!(ring.total(), 10);
        assert_eq!(ring.earliest(), 0);

        // Third chunk triggers head chunk eviction
        assert!(ring.append("1234", None, 10));
        assert_eq!(ring.total(), 14);
        assert_eq!(ring.earliest(), 5);
        assert_eq!(ring.retained_bytes(), 9);

        let r0 = ring.read_from(0);
        assert!(r0.lossy);
        assert_eq!(r0.next, 14);
        assert_eq!(r0.chunks.len(), 2);
        assert_eq!(r0.chunks[0].at, 5);
        assert_eq!(r0.chunks[0].text, "world");

        let r5 = ring.read_from(5);
        assert!(!r5.lossy);
        assert_eq!(r5.chunks.len(), 2);

        // Single oversized multi-byte UTF-8 chunk keeps valid UTF-8 tail with gap_before = true
        let mut utf8_ring = OutputRing::new();
        // "你" (3B) + "好" (3B) + "!" (1B) = 7 bytes; cap = 5 cuts mid "你" -> keeps "好!" (4B)
        utf8_ring.append("你好!", None, 5);
        assert_eq!(utf8_ring.total(), 7);
        assert_eq!(utf8_ring.retained_bytes(), 4);
        assert_eq!(utf8_ring.earliest(), 3);
        let read = utf8_ring.read_from(0);
        assert!(read.lossy);
        assert_eq!(read.chunks.len(), 1);
        assert_eq!(read.chunks[0].text, "好!");
        assert_eq!(read.chunks[0].at, 3);
        assert!(read.chunks[0].gap_before);
    }
}
