//! Pure-`std` opaque cursor codec (base64url JSON) and SHA-256 helper for live
//! session fingerprinting.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/session-query/session-query-sqlite/src/index.ts:165-172`
//!     (`CursorPayload { version: 1, instance, scope, fingerprint, generation, offset }`)
//!   - `upstream/dsh/packages/session-query/session-query-sqlite/src/index.ts:973-1020`
//!     (`encodeCursor`, `decodeCursor`, `invalidCursor`, `SESSION_QUERY_STALE_CURSOR`)
//!   - `upstream/dsh/packages/session-query/session-query-sqlite/src/index.ts:878-880`
//!     (SHA-256 base64url live-session content fingerprint)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/traps.txt:19-28` (bounded JSON parse via
//!     `harness_types::parse_json_with_limits`, bounded cursor encoding via
//!     `MAX_CURSOR_BYTES`, zero `unwrap`/`expect`/`panic`, redacted errors)

use harness_session_query::{
    SessionQueryError, SessionSearchCursor, MAX_CURSOR_BYTES, MAX_SAFE_INTEGER_I64,
};
use harness_types::{
    parse_json_with_limits, push_checked_json, push_escaped_json, JsonLimits, JsonValue,
};

use crate::error::{invalid_cursor, stale_cursor};

/// Cursor scope discriminant (`index.ts:168`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum CursorScope {
    Sessions,
    Events,
}

impl CursorScope {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Sessions => "sessions",
            Self::Events => "events",
        }
    }
}

/// Cursor payload fields matching `index.ts:165-172`.
pub(crate) struct CursorPayload<'a> {
    pub(crate) instance: &'a str,
    pub(crate) scope: CursorScope,
    pub(crate) fingerprint: &'a str,
    pub(crate) generation: &'a str,
    pub(crate) offset: i64,
}

/// Encode a [`CursorPayload`] into a bounded base64url [`SessionSearchCursor`]
/// (`index.ts:973-975`).
pub(crate) fn encode_cursor(payload: &CursorPayload<'_>) -> Result<SessionSearchCursor, SessionQueryError> {
    const LOC: &str = "harness-session-query-sqlite::cursor::encode_cursor (index.ts:973-975)";
    let max_json_bytes = MAX_CURSOR_BYTES;
    let map_err = |_| invalid_cursor("cursor_payload_too_large", LOC);

    let mut json = String::new();
    push_checked_json(&mut json, "{\"version\":1,\"instance\":", max_json_bytes)
        .map_err(map_err)?;
    push_escaped_json(&mut json, payload.instance, max_json_bytes).map_err(map_err)?;
    push_checked_json(&mut json, ",\"scope\":", max_json_bytes).map_err(map_err)?;
    push_escaped_json(&mut json, payload.scope.as_str(), max_json_bytes).map_err(map_err)?;
    push_checked_json(&mut json, ",\"fingerprint\":", max_json_bytes).map_err(map_err)?;
    push_escaped_json(&mut json, payload.fingerprint, max_json_bytes).map_err(map_err)?;
    push_checked_json(&mut json, ",\"generation\":", max_json_bytes).map_err(map_err)?;
    push_escaped_json(&mut json, payload.generation, max_json_bytes).map_err(map_err)?;
    push_checked_json(&mut json, ",\"offset\":", max_json_bytes).map_err(map_err)?;
    push_checked_json(&mut json, &payload.offset.to_string(), max_json_bytes).map_err(map_err)?;
    push_checked_json(&mut json, "}", max_json_bytes).map_err(map_err)?;

    let encoded = base64url_encode(json.as_bytes());
    SessionSearchCursor::new(encoded)
}

/// Decode and validate a continuation cursor against engine instance, scope,
/// normalized request fingerprint, and corpus generation (`index.ts:977-1012`).
///
/// Order matches upstream: structural/instance/scope/fingerprint/offset checks
/// run first (`SESSION_QUERY_INVALID_CURSOR`), followed by generation check
/// (`SESSION_QUERY_STALE_CURSOR`).
pub(crate) fn decode_cursor(
    cursor: &SessionSearchCursor,
    expected_instance: &str,
    expected_scope: CursorScope,
    expected_fingerprint: &str,
    expected_generation: &str,
) -> Result<i64, SessionQueryError> {
    const LOC: &str = "harness-session-query-sqlite::cursor::decode_cursor (index.ts:977-1012)";
    let bytes = base64url_decode(cursor.as_str(), MAX_CURSOR_BYTES)
        .ok_or_else(|| invalid_cursor("malformed_base64url", LOC))?;
    let text = std::str::from_utf8(&bytes).map_err(|_| invalid_cursor("non_utf8_payload", LOC))?;

    let limits = JsonLimits {
        max_bytes: MAX_CURSOR_BYTES,
        max_depth: 8,
        max_nodes: 64,
        strict_duplicate_keys: true,
    };
    let parsed = parse_json_with_limits(text, limits)
        .map_err(|_| invalid_cursor("malformed_json", LOC))?;
    let JsonValue::Object(map) = parsed else {
        return Err(invalid_cursor("non_object_payload", LOC));
    };

    let version_ok = matches!(map.get("version"), Some(JsonValue::Int(1)));
    let instance_ok = matches!(
        map.get("instance"),
        Some(JsonValue::String(s)) if s == expected_instance
    );
    let scope_ok = matches!(
        map.get("scope"),
        Some(JsonValue::String(s)) if s == expected_scope.as_str()
    );
    let fingerprint_ok = matches!(
        map.get("fingerprint"),
        Some(JsonValue::String(s)) if s == expected_fingerprint
    );
    let offset = match map.get("offset") {
        Some(JsonValue::Int(n)) if *n >= 0 && *n <= MAX_SAFE_INTEGER_I64 => Some(*n),
        _ => None,
    };

    if !version_ok || !instance_ok || !scope_ok || !fingerprint_ok {
        return Err(invalid_cursor("request_or_instance_mismatch", LOC));
    }
    let Some(offset) = offset else {
        return Err(invalid_cursor("invalid_offset", LOC));
    };

    let generation_ok = matches!(
        map.get("generation"),
        Some(JsonValue::String(s)) if s == expected_generation
    );
    if !generation_ok {
        return Err(stale_cursor(LOC));
    }

    Ok(offset)
}

const B64URL_ENCODE: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// RFC 4648 §5 base64url encoding without `=` padding.
pub(crate) fn base64url_encode(input: &[u8]) -> String {
    let out_len = input.len().div_ceil(3).saturating_mul(4);
    let mut out = String::with_capacity(out_len);
    let mut chunks = input.chunks_exact(3);
    for chunk in &mut chunks {
        let n = ((chunk[0] as u32) << 16) | ((chunk[1] as u32) << 8) | (chunk[2] as u32);
        out.push(B64URL_ENCODE[((n >> 18) & 0x3F) as usize] as char);
        out.push(B64URL_ENCODE[((n >> 12) & 0x3F) as usize] as char);
        out.push(B64URL_ENCODE[((n >> 6) & 0x3F) as usize] as char);
        out.push(B64URL_ENCODE[(n & 0x3F) as usize] as char);
    }
    match chunks.remainder() {
        [a] => {
            let n = (u32::from(*a)) << 16;
            out.push(B64URL_ENCODE[((n >> 18) & 0x3F) as usize] as char);
            out.push(B64URL_ENCODE[((n >> 12) & 0x3F) as usize] as char);
        }
        [a, b] => {
            let n = (u32::from(*a) << 16) | (u32::from(*b) << 8);
            out.push(B64URL_ENCODE[((n >> 18) & 0x3F) as usize] as char);
            out.push(B64URL_ENCODE[((n >> 12) & 0x3F) as usize] as char);
            out.push(B64URL_ENCODE[((n >> 6) & 0x3F) as usize] as char);
        }
        _ => {}
    }
    out
}

fn b64url_val(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'-' => Some(62),
        b'_' => Some(63),
        _ => None,
    }
}

/// RFC 4648 §5 unpadded base64url decoding with bounded output length.
pub(crate) fn base64url_decode(input: &str, max_decoded_bytes: usize) -> Option<Vec<u8>> {
    let bytes = input.as_bytes();
    if bytes.is_empty() || bytes.len() % 4 == 1 {
        return None;
    }
    let full_groups = bytes.len() / 4;
    let rem = bytes.len() % 4;
    let extra = match rem {
        0 => 0,
        2 => 1,
        3 => 2,
        _ => return None,
    };
    let expected_len = full_groups.checked_mul(3)?.checked_add(extra)?;
    if expected_len > max_decoded_bytes {
        return None;
    }
    let mut out = Vec::with_capacity(expected_len);
    let mut chunks = bytes.chunks_exact(4);
    for chunk in &mut chunks {
        let a = u32::from(b64url_val(chunk[0])?);
        let b = u32::from(b64url_val(chunk[1])?);
        let c = u32::from(b64url_val(chunk[2])?);
        let d = u32::from(b64url_val(chunk[3])?);
        let n = (a << 18) | (b << 12) | (c << 6) | d;
        out.push(((n >> 16) & 0xFF) as u8);
        out.push(((n >> 8) & 0xFF) as u8);
        out.push((n & 0xFF) as u8);
    }
    match chunks.remainder() {
        [] => {}
        [c0, c1] => {
            let a = u32::from(b64url_val(*c0)?);
            let b = u32::from(b64url_val(*c1)?);
            if (b & 0x0F) != 0 {
                return None;
            }
            let n = (a << 18) | (b << 12);
            out.push(((n >> 16) & 0xFF) as u8);
        }
        [c0, c1, c2] => {
            let a = u32::from(b64url_val(*c0)?);
            let b = u32::from(b64url_val(*c1)?);
            let c = u32::from(b64url_val(*c2)?);
            if (c & 0x03) != 0 {
                return None;
            }
            let n = (a << 18) | (b << 12) | (c << 6);
            out.push(((n >> 16) & 0xFF) as u8);
            out.push(((n >> 8) & 0xFF) as u8);
        }
        _ => return None,
    }
    Some(out)
}

/// Pure-`std` streaming FIPS 180-4 SHA-256 hasher (zero external crypto crates).
pub(crate) struct Sha256 {
    state: [u32; 8],
    buf: [u8; 64],
    buf_len: usize,
    total_bits: u64,
}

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
            let take = (64 - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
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
            self.buf[..rem.len()].copy_from_slice(rem);
            self.buf_len = rem.len();
        }
    }

    pub(crate) fn update_len_prefixed(&mut self, bytes: &[u8]) {
        self.update(&(bytes.len() as u64).to_be_bytes());
        self.update(bytes);
    }

    pub(crate) fn finalize_base64url(mut self) -> String {
        let bits = self.total_bits;
        self.buf[self.buf_len] = 0x80;
        self.buf_len += 1;
        if self.buf_len > 56 {
            for b in &mut self.buf[self.buf_len..64] {
                *b = 0;
            }
            let block = self.buf;
            self.compress(&block);
            self.buf_len = 0;
        }
        for b in &mut self.buf[self.buf_len..56] {
            *b = 0;
        }
        self.buf[56..64].copy_from_slice(&bits.to_be_bytes());
        let block = self.buf;
        self.compress(&block);

        let mut digest = [0u8; 32];
        for (i, word) in self.state.iter().enumerate() {
            digest[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
        }
        base64url_encode(&digest)
    }

    fn compress(&mut self, block: &[u8; 64]) {
        let mut w = [0u32; 64];
        for (i, chunk) in block.chunks_exact(4).enumerate() {
            w[i] = u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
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

#[cfg(test)]
mod tests {
    use harness_session_query::SessionQueryErrorCode;

    use super::*;

    #[test]
    fn base64url_roundtrip_and_invalid_inputs() {
        for sample in [b"" as &[u8], b"f", b"fo", b"foo", b"foob", b"fooba", b"foobar"] {
            let enc = base64url_encode(sample);
            if sample.is_empty() {
                assert!(enc.is_empty());
            } else {
                assert_eq!(base64url_decode(&enc, 64).as_deref(), Some(sample));
            }
        }
        assert!(base64url_decode("", 64).is_none());
        assert!(base64url_decode("a", 64).is_none());
        assert!(base64url_decode("====", 64).is_none());
        assert!(base64url_decode("AB", 64).is_none()); // non-zero trailing bits
    }

    #[test]
    fn sha256_matches_fips_180_4_vectors() {
        // SHA-256("") = e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
        let empty = Sha256::new().finalize_base64url();
        let empty_bytes = base64url_decode(&empty, 64).unwrap();
        assert_eq!(
            empty_bytes,
            [
                0xe3, 0xb0, 0xc4, 0x42, 0x98, 0xfc, 0x1c, 0x14, 0x9a, 0xfb, 0xf4, 0xc8, 0x99,
                0x6f, 0xb9, 0x24, 0x27, 0xae, 0x41, 0xe4, 0x64, 0x9b, 0x93, 0x4c, 0xa4, 0x95,
                0x99, 0x1b, 0x78, 0x52, 0xb8, 0x55
            ]
        );

        // SHA-256("abc") = ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad
        let mut h = Sha256::new();
        h.update(b"abc");
        let abc = h.finalize_base64url();
        let abc_bytes = base64url_decode(&abc, 64).unwrap();
        assert_eq!(
            abc_bytes,
            [
                0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d,
                0xae, 0x22, 0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10,
                0xff, 0x61, 0xf2, 0x00, 0x15, 0xad
            ]
        );
    }

    #[test]
    fn cursor_encode_decode_checks_fingerprint_before_generation() {
        let cursor = encode_cursor(&CursorPayload {
            instance: "inst-1",
            scope: CursorScope::Sessions,
            fingerprint: "{\"scope\":\"sessions\"}",
            generation: "3",
            offset: 20,
        })
        .unwrap();

        assert_eq!(
            decode_cursor(&cursor, "inst-1", CursorScope::Sessions, "{\"scope\":\"sessions\"}", "3")
                .unwrap(),
            20
        );

        // Fingerprint mismatch -> InvalidCursor (even if generation also differs).
        let err = decode_cursor(
            &cursor,
            "inst-1",
            CursorScope::Sessions,
            "{\"scope\":\"other\"}",
            "4",
        )
        .unwrap_err();
        assert_eq!(err.code, SessionQueryErrorCode::SessionQueryInvalidCursor);

        // Scope mismatch -> InvalidCursor.
        let err = decode_cursor(
            &cursor,
            "inst-1",
            CursorScope::Events,
            "{\"scope\":\"sessions\"}",
            "3",
        )
        .unwrap_err();
        assert_eq!(err.code, SessionQueryErrorCode::SessionQueryInvalidCursor);

        // Generation mismatch -> StaleCursor.
        let err = decode_cursor(
            &cursor,
            "inst-1",
            CursorScope::Sessions,
            "{\"scope\":\"sessions\"}",
            "4",
        )
        .unwrap_err();
        assert_eq!(err.code, SessionQueryErrorCode::SessionQueryStaleCursor);
    }
}
