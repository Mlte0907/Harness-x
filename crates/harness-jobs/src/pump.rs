//! Pure deterministic pull-source pump copying [`JobOutputSource`] streams into an output sink.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/jobs/jobs-local/src/pump.ts:1-106` (`PumpSink`, `startPump`,
//!     array-order drain, lossy `gapBefore`, spill metadata forwarding, final drain)
//!   - `upstream/dsh/packages/jobs/jobs-local/src/index.ts:575-593` (`guardSource` containment)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/ownership.txt:42-48` & `AGENTS.md` §4 Invariant #4 (`#[must_use]`
//!     [`JobPump`] with explicit consuming `finish(self, ...)` performing final drain)
//!   - `AGENTS.md` §4 Invariant #3 (no background threads or wall-clock `setTimeout` timers;
//!     callers drive rounds deterministically)

use crate::types::{JobAppendOptions, JobOutputSource};

/// Where a [`JobPump`] delivers copied chunks, spill paths, and contained source warnings
/// (`upstream/dsh/packages/jobs/jobs-local/src/pump.ts:20-35`).
pub trait PumpSink {
    /// Append non-empty copied text to the output ring.
    fn append(&mut self, text: &str, options: Option<JobAppendOptions>);

    /// Record the spill file advertised by source `index` on its latest read (`None` withdraws it).
    fn spill(&mut self, index: usize, path: Option<String>);

    /// Record a contained warning when a pull source errors (`jobs-local/src/index.ts:588`).
    fn warn(&mut self, _message: String) {}
}

struct SourceState {
    source: Box<dyn JobOutputSource>,
    cursor: usize,
    failed: bool,
}

/// Deterministic pull-source pumper owning per-source cursors and failure containment.
///
/// Must be finalized via [`JobPump::finish`] so the final post-settlement drain runs before the
/// ring is trimmed (Invariant #4).
#[must_use = "call `.finish(sink)` to perform the final post-settlement drain"]
pub struct JobPump {
    sources: Vec<SourceState>,
}

impl std::fmt::Debug for JobPump {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("JobPump")
            .field("source_count", &self.sources.len())
            .finish()
    }
}

impl JobPump {
    /// Construct a new pump over `sources` (each starting at byte offset 0).
    pub fn new(sources: Vec<Box<dyn JobOutputSource>>) -> Self {
        let states = sources
            .into_iter()
            .map(|source| SourceState {
                source,
                cursor: 0,
                failed: false,
            })
            .collect();
        Self { sources: states }
    }

    /// Number of pull sources owned by this pump.
    pub fn source_count(&self) -> usize {
        self.sources.len()
    }

    /// Drain every source once in array order (`pump.ts:62-79`, `index.ts:575-593`).
    ///
    /// A failing source is contained on its first error, emits a warning through `sink.warn`,
    /// and reads as exhausted on all subsequent drains so the job still settles cleanly.
    pub fn drain_once<S: PumpSink + ?Sized>(&mut self, sink: &mut S) {
        for (index, state) in self.sources.iter_mut().enumerate() {
            if state.failed {
                continue;
            }
            match state.source.read(state.cursor) {
                Ok(read) => {
                    state.cursor = read.next_offset;
                    sink.spill(index, read.spill_path);
                    if read.text.is_empty() {
                        continue;
                    }
                    let channel = state.source.channel();
                    if channel.is_none() && !read.lossy {
                        sink.append(&read.text, None);
                    } else {
                        sink.append(
                            &read.text,
                            Some(JobAppendOptions {
                                channel,
                                gap_before: read.lossy,
                            }),
                        );
                    }
                }
                Err(err) => {
                    state.failed = true;
                    sink.warn(format!(
                        "jobs: output source #{index} failed; its stream stops here: {err}"
                    ));
                }
            }
        }
    }

    /// Perform one final drain and consume this pump (`pump.ts:103`, Invariant #4).
    pub fn finish<S: PumpSink + ?Sized>(mut self, sink: &mut S) {
        self.drain_once(sink);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ring::OutputRing;
    use crate::types::{JobChannel, JobSourceRead};
    use std::collections::VecDeque;

    struct ScriptedSource {
        channel: Option<JobChannel>,
        reads: VecDeque<Result<JobSourceRead, String>>,
    }

    impl JobOutputSource for ScriptedSource {
        fn channel(&self) -> Option<JobChannel> {
            self.channel
        }
        fn read(&mut self, from_byte: usize) -> Result<JobSourceRead, String> {
            self.reads.pop_front().unwrap_or(Ok(JobSourceRead {
                text: String::new(),
                next_offset: from_byte,
                lossy: false,
                spill_path: None,
            }))
        }
    }

    struct RingSink {
        ring: OutputRing,
        spills: Vec<Option<String>>,
        warnings: Vec<String>,
    }

    impl PumpSink for RingSink {
        fn append(&mut self, text: &str, options: Option<JobAppendOptions>) {
            self.ring.append(text, options, 1024);
        }
        fn spill(&mut self, index: usize, path: Option<String>) {
            if self.spills.len() <= index {
                self.spills.resize(index + 1, None);
            }
            self.spills[index] = path;
        }
        fn warn(&mut self, message: String) {
            self.warnings.push(message);
        }
    }

    #[test]
    fn pump_drains_in_order_propagates_lossy_and_contains_source_errors() {
        let s1 = ScriptedSource {
            channel: Some(JobChannel::Stdout),
            reads: VecDeque::from([
                Ok(JobSourceRead {
                    text: "line1\n".to_owned(),
                    next_offset: 6,
                    lossy: false,
                    spill_path: Some("/tmp/out.log".to_owned()),
                }),
                Ok(JobSourceRead {
                    text: "line3\n".to_owned(),
                    next_offset: 18,
                    lossy: true,
                    spill_path: None, // withdrew spill file
                }),
            ]),
        };
        let s2 = ScriptedSource {
            channel: Some(JobChannel::Stderr),
            reads: VecDeque::from([Err("broken pipe".to_owned())]),
        };
        let mut pump = JobPump::new(vec![Box::new(s1), Box::new(s2)]);
        let mut sink = RingSink {
            ring: OutputRing::new(),
            spills: Vec::new(),
            warnings: Vec::new(),
        };

        pump.drain_once(&mut sink);
        assert_eq!(sink.spills[0].as_deref(), Some("/tmp/out.log"));
        assert_eq!(sink.warnings.len(), 1);
        assert!(sink.warnings[0].contains("broken pipe"));

        // Final drain consumes pump, captures lossy chunk, clears withdrawn spill, and doesn't re-warn on failed s2
        pump.finish(&mut sink);
        assert_eq!(sink.spills[0], None);
        assert_eq!(sink.warnings.len(), 1);
        let read = sink.ring.read_from(0);
        assert_eq!(read.chunks.len(), 2);
        assert_eq!(read.chunks[0].text, "line1\n");
        assert!(!read.chunks[0].gap_before);
        assert_eq!(read.chunks[1].text, "line3\n");
        assert!(read.chunks[1].gap_before);
    }
}
