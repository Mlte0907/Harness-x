//! Pure-`std` FIPS 180-4 SHA-256 hex digest helper and bounded JSON array
//! encoders for SQLite `json_each(?)` parameters.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/session-search/session-search-sqlite/src/source-persistence.ts:627-686,711-718`
//!     (SHA-256 hex `header_hash` and `prefix_hash` recorded in `stored_sessions`)
//!   - `upstream/dsh/packages/session-search/session-search-sqlite/src/query-plan.ts:207-249`
//!     (`json_each(?)` string-list bindings)
//!   - `upstream/dsh/packages/session-search/session-search-sqlite/src/searcher.ts:194,244`
//!     (`json_each(?)` integer-list bindings for `doc_id` and `field` codes)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/traps.txt:19-28` (zero third-party crypto/serde
//!     dependencies; bounded JSON serialization via `harness_types`; checked
//!     arithmetic; zero panics)

use std::fmt::Write as _;

use harness_session_search::SessionSearchError;
use harness_types::{push_checked_json, push_escaped_json};

use crate::error::index_failed;

/// Maximum UTF-8 bytes allowed for a serialized `json_each(?)` parameter array.
pub(crate) const MAX_JSON_PARAM_BYTES: usize = 4 * 1024 * 1024;

const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

/// Streaming FIPS 180-4 SHA-256 hasher (cloneable for prefix hashing).
#[derive(Clone)]
pub(crate) struct Sha256 {
    state: [u32; 8],
    buf: [u8; 64],
    buf_len: usize,
    total_bits: u64,
}

impl Sha256 {
    pub(crate) fn new() -> Self {
        Self {
            state: [
                0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
                0x5be0cd19,
            ],
            buf: [0u8; 64],
            buf_len: 0,
            total_bits: 0,
        }
    }

    pub(crate) fn update(&mut self, mut data: &[u8]) {
        self.total_bits = self
            .total_bits
            .wrapping_add((data.len() as u64).wrapping_mul(8));
        if self.buf_len > 0 {
            let take = (64usize.saturating_sub(self.buf_len)).min(data.len());
            if let (Some(dst), Some(src)) = (
                self.buf.get_mut(self.buf_len..self.buf_len.saturating_add(take)),
                data.get(..take),
            ) {
                dst.copy_from_slice(src);
            }
            self.buf_len = self.buf_len.saturating_add(take);
            data = data.get(take..).unwrap_or(&[]);
            if self.buf_len == 64 {
                let block = self.buf;
                self.compress(&block);
                self.buf_len = 0;
            }
        }
        let mut chunks = data.chunks_exact(64);
        for chunk in &mut chunks {
            let mut block = [0u8; 64];
            block.copy_from_slice(chunk);
            self.compress(&block);
        }
        let rem = chunks.remainder();
        if !rem.is_empty() {
            if let Some(dst) = self.buf.get_mut(..rem.len()) {
                dst.copy_from_slice(rem);
            }
            self.buf_len = rem.len();
        }
    }

    pub(crate) fn update_len_prefixed(&mut self, bytes: &[u8]) {
        self.update(&(bytes.len() as u64).to_be_bytes());
        self.update(bytes);
    }

    pub(crate) fn finalize_hex(mut self) -> String {
        let bits = self.total_bits;
        if let Some(slot) = self.buf.get_mut(self.buf_len) {
            *slot = 0x80;
        }
        self.buf_len = self.buf_len.saturating_add(1);
        if self.buf_len > 56 {
            if let Some(tail) = self.buf.get_mut(self.buf_len..64) {
                tail.fill(0);
            }
            let block = self.buf;
            self.compress(&block);
            self.buf_len = 0;
        }
        if let Some(pad) = self.buf.get_mut(self.buf_len..56) {
            pad.fill(0);
        }
        if let Some(len_slot) = self.buf.get_mut(56..64) {
            len_slot.copy_from_slice(&bits.to_be_bytes());
        }
        let block = self.buf;
        self.compress(&block);

        let mut hex = String::with_capacity(64);
        for word in self.state {
            let _ = write!(&mut hex, "{word:08x}");
        }
        hex
    }

    fn compress(&mut self, block: &[u8; 64]) {
        let mut w = [0u32; 64];
        for (i, chunk) in block.chunks_exact(4).enumerate() {
            if let (Some(slot), [b0, b1, b2, b3]) = (w.get_mut(i), chunk) {
                *slot = u32::from_be_bytes([*b0, *b1, *b2, *b3]);
            }
        }
        for i in 16..64 {
            let w15 = w[i - 15];
            let w2 = w[i - 2];
            let s0 = w15.rotate_right(7) ^ w15.rotate_right(18) ^ (w15 >> 3);
            let s1 = w2.rotate_right(17) ^ w2.rotate_right(19) ^ (w2 >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = self.state;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(SHA256_K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        self.state[0] = self.state[0].wrapping_add(a);
        self.state[1] = self.state[1].wrapping_add(b);
        self.state[2] = self.state[2].wrapping_add(c);
        self.state[3] = self.state[3].wrapping_add(d);
        self.state[4] = self.state[4].wrapping_add(e);
        self.state[5] = self.state[5].wrapping_add(f);
        self.state[6] = self.state[6].wrapping_add(g);
        self.state[7] = self.state[7].wrapping_add(h);
    }
}

/// Encode a slice of string references as a bounded JSON array for SQLite `json_each(?)`.
pub(crate) fn encode_json_str_array(
    items: &[&str],
    location: &'static str,
) -> Result<String, SessionSearchError> {
    let mut out = String::with_capacity(items.len().saturating_mul(16).saturating_add(2).min(65536));
    let map_err = |_| {
        index_failed(
            "serialized JSON string filter exceeds maximum byte limit",
            format!("<= {MAX_JSON_PARAM_BYTES} bytes"),
            format!("items_len={}", items.len()),
            location,
            "narrow the search filter list so serialized parameters stay within bounds",
        )
    };
    push_checked_json(&mut out, "[", MAX_JSON_PARAM_BYTES).map_err(map_err)?;
    for (idx, item) in items.iter().enumerate() {
        if idx > 0 {
            push_checked_json(&mut out, ",", MAX_JSON_PARAM_BYTES).map_err(map_err)?;
        }
        push_escaped_json(&mut out, item, MAX_JSON_PARAM_BYTES).map_err(map_err)?;
    }
    push_checked_json(&mut out, "]", MAX_JSON_PARAM_BYTES).map_err(map_err)?;
    Ok(out)
}

/// Encode a slice of integers as a bounded JSON array for SQLite `json_each(?)`.
pub(crate) fn encode_json_i64_array(
    items: &[i64],
    location: &'static str,
) -> Result<String, SessionSearchError> {
    let mut out = String::with_capacity(items.len().saturating_mul(8).saturating_add(2).min(65536));
    let map_err = |_| {
        index_failed(
            "serialized JSON integer list exceeds maximum byte limit",
            format!("<= {MAX_JSON_PARAM_BYTES} bytes"),
            format!("items_len={}", items.len()),
            location,
            "reduce candidate batch size or filter list size",
        )
    };
    push_checked_json(&mut out, "[", MAX_JSON_PARAM_BYTES).map_err(map_err)?;
    for (idx, item) in items.iter().enumerate() {
        if idx > 0 {
            push_checked_json(&mut out, ",", MAX_JSON_PARAM_BYTES).map_err(map_err)?;
        }
        let s = item.to_string();
        push_checked_json(&mut out, &s, MAX_JSON_PARAM_BYTES).map_err(map_err)?;
    }
    push_checked_json(&mut out, "]", MAX_JSON_PARAM_BYTES).map_err(map_err)?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_hex_matches_fips_180_4_vectors() {
        assert_eq!(
            Sha256::new().finalize_hex(),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        let mut h = Sha256::new();
        h.update(b"abc");
        assert_eq!(
            h.finalize_hex(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        // Cloning preserves intermediate state for incremental prefix hashing.
        let mut prefix = Sha256::new();
        prefix.update(b"ab");
        let snap = prefix.clone().finalize_hex();
        prefix.update(b"c");
        assert_eq!(
            prefix.finalize_hex(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        let mut ab = Sha256::new();
        ab.update(b"ab");
        assert_eq!(snap, ab.finalize_hex());
    }

    #[test]
    fn json_array_encoders_escape_and_format() {
        let strs = encode_json_str_array(&["a\"b", "c\\d", "plain"], "test").unwrap();
        assert_eq!(strs, r#"["a\"b","c\\d","plain"]"#);
        let ints = encode_json_i64_array(&[1, 2, 42], "test").unwrap();
        assert_eq!(ints, "[1,2,42]");
    }
}
