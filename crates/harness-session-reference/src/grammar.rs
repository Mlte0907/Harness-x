//! Canonical `dsh-session:` URI encoding/decoding and inline `@[label](uri)` mention grammar.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/context/session-reference/src/grammar.ts:1-33`
//!     (`SESSION_REFERENCE_SCHEME`, `encodeSessionReferenceUri`, `formatSessionReferenceMention`)
//!   - `upstream/dsh/packages/context/session-reference/src/uri.ts:1-77`
//!     (`decodeSessionReferenceUri`, `ParsedSessionReferenceText`, `parseSessionReferenceText`,
//!     `unescapeLabel`, `invalidUri`)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/traps.txt:19-28` (strict unpadded base64url canonicality check,
//!     checked arithmetic, DoS caps on URI/sessionId/label/text/mention counts, zero panics on
//!     malformed or non-ASCII inputs)
//!   - `AGENTS.md` §6 (manual redacted `Debug`; invalid URIs never echoed verbatim in error fields)

use std::fmt;

use harness_types::json_escape;

use crate::config::{
    MAX_LABEL_BYTES, MAX_MENTIONS_PER_TEXT, MAX_SESSION_ID_BYTES, MAX_TEXT_BYTES, MAX_URI_BYTES,
};
use crate::error::{SessionReferenceError, SessionReferenceErrorCode};
use crate::types::SessionReferenceInput;

/// URI scheme reserved for DeepSeek Harness session snapshots (`grammar.ts:11`).
pub const SESSION_REFERENCE_SCHEME: &str = "dsh-session:";

const BASE64URL_ALPHABET: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// Result of extracting canonical mentions from plain text (`uri.ts:31-36`).
#[derive(Clone, PartialEq, Eq)]
pub struct ParsedSessionReferenceText {
    /// Text with opaque tokens replaced by readable `@label` spans.
    pub text: String,
    /// Structured references in first-appearance order, before service deduplication.
    pub references: Vec<SessionReferenceInput>,
}

impl fmt::Debug for ParsedSessionReferenceText {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ParsedSessionReferenceText")
            .field("text_bytes", &self.text.len())
            .field("references_len", &self.references.len())
            .finish()
    }
}

/// Encode any UTF-8 session-id string as a canonical lossless `dsh-session:` URI
/// (`grammar.ts:18-22`).
///
/// Uses `harness_types::json_escape` (matching JS `JSON.stringify(sessionId)`) encoded as
/// unpadded RFC 4648 §5 base64url.
pub fn encode_session_reference_uri(session_id: &str) -> Result<String, SessionReferenceError> {
    let location =
        "harness-session-reference::grammar::encode_session_reference_uri (upstream: session-reference/src/grammar.ts:18-22)";
    if session_id.len() > MAX_SESSION_ID_BYTES {
        return Err(SessionReferenceError::new(
            SessionReferenceErrorCode::SessionReferenceInvalidReference,
            "session id exceeds MAX_SESSION_ID_BYTES",
            format!("<= {MAX_SESSION_ID_BYTES} bytes"),
            format!("{} bytes", session_id.len()),
            location,
            "keep session ids within MAX_SESSION_ID_BYTES",
        ));
    }
    let json = json_escape(session_id);
    let encoded = base64url_encode_unpadded(json.as_bytes());
    let total_len = SESSION_REFERENCE_SCHEME
        .len()
        .checked_add(encoded.len())
        .ok_or_else(|| {
            SessionReferenceError::new(
                SessionReferenceErrorCode::SessionReferenceInvalidReference,
                "encoded session reference URI length overflow",
                format!("<= {MAX_URI_BYTES} bytes"),
                "overflow",
                location,
                "shorten session id",
            )
        })?;
    if total_len > MAX_URI_BYTES {
        return Err(SessionReferenceError::new(
            SessionReferenceErrorCode::SessionReferenceInvalidReference,
            "encoded session reference URI exceeds MAX_URI_BYTES",
            format!("<= {MAX_URI_BYTES} bytes"),
            format!("{total_len} bytes"),
            location,
            "keep session ids within MAX_SESSION_ID_BYTES",
        ));
    }
    let mut uri = String::with_capacity(total_len);
    uri.push_str(SESSION_REFERENCE_SCHEME);
    uri.push_str(&encoded);
    Ok(uri)
}

/// Render a host-neutral Markdown mention carrying the canonical URI (`grammar.ts:29-32`).
pub fn format_session_reference_mention(
    reference: &SessionReferenceInput,
) -> Result<String, SessionReferenceError> {
    let location =
        "harness-session-reference::grammar::format_session_reference_mention (upstream: session-reference/src/grammar.ts:29-32)";
    let raw_label = reference.label.as_deref().unwrap_or(&reference.session_id);
    if raw_label.len() > MAX_LABEL_BYTES {
        return Err(SessionReferenceError::new(
            SessionReferenceErrorCode::SessionReferenceInvalidReference,
            "session reference label exceeds MAX_LABEL_BYTES",
            format!("<= {MAX_LABEL_BYTES} bytes"),
            format!("{} bytes", raw_label.len()),
            location,
            "keep mention labels within MAX_LABEL_BYTES",
        ));
    }
    let uri = encode_session_reference_uri(&reference.session_id)?;
    let mut escaped = String::with_capacity(raw_label.len());
    for ch in raw_label.chars() {
        if ch == '\\' || ch == ']' {
            escaped.push('\\');
        }
        escaped.push(ch);
    }
    Ok(format!("@[{escaped}]({uri})"))
}

/// Decode and canonicalize one `dsh-session:` URI fail-closed (`uri.ts:14-28`).
///
/// Rejects any non-`dsh-session:` scheme, empty or non-base64url payload, padded or
/// non-canonical base64url bits, invalid UTF-8, non-string JSON values, or non-canonical JSON
/// string encodings.
pub fn decode_session_reference_uri(uri: &str) -> Result<String, SessionReferenceError> {
    let location =
        "harness-session-reference::grammar::decode_session_reference_uri (upstream: session-reference/src/uri.ts:14-28)";
    if uri.len() > MAX_URI_BYTES {
        return Err(invalid_uri_error("URI exceeds MAX_URI_BYTES", location));
    }
    let Some(payload) = uri.strip_prefix(SESSION_REFERENCE_SCHEME) else {
        return Err(invalid_uri_error("missing dsh-session: scheme", location));
    };
    if payload.is_empty() || !payload.bytes().all(is_base64url_byte) {
        return Err(invalid_uri_error(
            "payload is empty or contains non-base64url bytes",
            location,
        ));
    }
    let decoded_bytes = base64url_decode_unpadded_strict(payload)
        .ok_or_else(|| invalid_uri_error("malformed or non-canonical base64url", location))?;
    let utf8 = std::str::from_utf8(&decoded_bytes)
        .map_err(|_| invalid_uri_error("decoded payload is not valid UTF-8", location))?;
    let session_id = decode_json_string_literal(utf8)
        .ok_or_else(|| invalid_uri_error("decoded payload is not a valid JSON string", location))?;
    let canonical = encode_session_reference_uri(&session_id)?;
    if canonical != uri {
        return Err(invalid_uri_error("URI is not canonical", location));
    }
    Ok(session_id)
}

/// Extract Markdown mentions (`@[label](dsh-session:…)`) and bare canonical URIs
/// (`dsh-session:[A-Za-z0-9_-]+`) from one text value (`uri.ts:46-63`).
///
/// Explicit Markdown mentions fail closed on any malformed URI. Bare text is treated as a
/// reference only when it has a non-empty base64url-shaped payload, and then fails closed if
/// that candidate is not canonical.
pub fn parse_session_reference_text(
    text: &str,
) -> Result<ParsedSessionReferenceText, SessionReferenceError> {
    let location =
        "harness-session-reference::grammar::parse_session_reference_text (upstream: session-reference/src/uri.ts:46-63)";
    if text.len() > MAX_TEXT_BYTES {
        return Err(SessionReferenceError::new(
            SessionReferenceErrorCode::SessionReferenceInvalidReference,
            "input text exceeds MAX_TEXT_BYTES",
            format!("<= {MAX_TEXT_BYTES} bytes"),
            format!("{} bytes", text.len()),
            location,
            "bound text blocks scanned for session mentions to MAX_TEXT_BYTES",
        ));
    }

    let mut rendered = String::with_capacity(text.len());
    let mut references: Vec<SessionReferenceInput> = Vec::new();
    let bytes = text.as_bytes();
    let mut i: usize = 0;
    let mut skip_markdown_until: usize = 0;

    while i < text.len() {
        let rest = &text[i..];

        // Alternative 1: `@[((?:\\.|[^\\\]])*)]\((dsh-session:[^\s)]*)\)`
        if i >= skip_markdown_until && rest.starts_with("@[") {
            match try_match_markdown_mention(rest) {
                MarkdownMatch::Matched {
                    raw_label,
                    uri,
                    end_offset,
                } => {
                    if references.len() >= MAX_MENTIONS_PER_TEXT {
                        return Err(SessionReferenceError::new(
                            SessionReferenceErrorCode::SessionReferenceInvalidReference,
                            "mention count exceeds MAX_MENTIONS_PER_TEXT",
                            format!("<= {MAX_MENTIONS_PER_TEXT} mentions"),
                            format!("> {MAX_MENTIONS_PER_TEXT} mentions"),
                            location,
                            "limit inline session mentions per text block",
                        ));
                    }
                    let session_id = decode_session_reference_uri(uri)?;
                    let label = unescape_label(raw_label);
                    rendered.push('@');
                    rendered.push_str(&label);
                    references.push(SessionReferenceInput {
                        session_id,
                        label: Some(label),
                    });
                    i = i.checked_add(end_offset).ok_or_else(|| {
                        invalid_uri_error("scanner offset overflow", location)
                    })?;
                    continue;
                }
                MarkdownMatch::NoMatchSkipTo(rel_skip) => {
                    skip_markdown_until = i.saturating_add(rel_skip);
                }
            }
        }

        // Alternative 2: bare `(dsh-session:[A-Za-z0-9_-]+)`
        if rest.starts_with(SESSION_REFERENCE_SCHEME) {
            let scheme_len = SESSION_REFERENCE_SCHEME.len();
            let mut payload_end = scheme_len;
            while let Some(&b) = rest.as_bytes().get(payload_end) {
                if is_base64url_byte(b) {
                    payload_end = payload_end.checked_add(1).ok_or_else(|| {
                        invalid_uri_error("scanner offset overflow", location)
                    })?;
                } else {
                    break;
                }
            }
            if payload_end > scheme_len {
                if references.len() >= MAX_MENTIONS_PER_TEXT {
                    return Err(SessionReferenceError::new(
                        SessionReferenceErrorCode::SessionReferenceInvalidReference,
                        "mention count exceeds MAX_MENTIONS_PER_TEXT",
                        format!("<= {MAX_MENTIONS_PER_TEXT} mentions"),
                        format!("> {MAX_MENTIONS_PER_TEXT} mentions"),
                        location,
                        "limit inline session mentions per text block",
                    ));
                }
                let uri = &rest[..payload_end];
                let session_id = decode_session_reference_uri(uri)?;
                rendered.push('@');
                rendered.push_str(&session_id);
                references.push(SessionReferenceInput {
                    session_id: session_id.clone(),
                    label: Some(session_id),
                });
                i = i.checked_add(payload_end).ok_or_else(|| {
                    invalid_uri_error("scanner offset overflow", location)
                })?;
                continue;
            }
        }

        // Copy next Unicode scalar verbatim.
        if let Some(ch) = rest.chars().next() {
            rendered.push(ch);
            let step = ch.len_utf8();
            // Defensive: bytes is valid UTF-8 so step >= 1, preventing infinite loop.
            debug_assert!(bytes.get(i).is_some());
            i = i.checked_add(step).ok_or_else(|| {
                invalid_uri_error("scanner offset overflow", location)
            })?;
        } else {
            break;
        }
    }

    Ok(ParsedSessionReferenceText {
        text: rendered,
        references,
    })
}

enum MarkdownMatch<'a> {
    Matched {
        raw_label: &'a str,
        uri: &'a str,
        end_offset: usize,
    },
    /// No Markdown mention starts at `0`, and no `@[` starting strictly before `rel_skip` can
    /// succeed either (guarantees O(N) worst-case scanning against repeated unclosed `@[` inputs).
    NoMatchSkipTo(usize),
}

/// Try to match `@[((?:\\.|[^\\\]])*)]\((dsh-session:[^\s)]*)\)` at the start of `s`.
fn try_match_markdown_mention(s: &str) -> MarkdownMatch<'_> {
    if !s.starts_with("@[") {
        return MarkdownMatch::NoMatchSkipTo(0);
    }
    let mut pos: usize = 2;
    let label_start = pos;
    let mut label_end: Option<usize> = None;

    while pos < s.len() {
        let Some(ch) = s[pos..].chars().next() else {
            break;
        };
        match ch {
            '\\' => {
                let Some(after_slash) = pos.checked_add(1) else {
                    return MarkdownMatch::NoMatchSkipTo(s.len());
                };
                let Some(escaped) = s.get(after_slash..).and_then(|t| t.chars().next()) else {
                    return MarkdownMatch::NoMatchSkipTo(s.len());
                };
                // JS regex `.` without `/s` does not match line terminators.
                if matches!(escaped, '\n' | '\r' | '\u{2028}' | '\u{2029}') {
                    return MarkdownMatch::NoMatchSkipTo(after_slash);
                }
                let Some(next) = after_slash.checked_add(escaped.len_utf8()) else {
                    return MarkdownMatch::NoMatchSkipTo(s.len());
                };
                pos = next;
            }
            ']' => {
                label_end = Some(pos);
                let Some(next) = pos.checked_add(1) else {
                    return MarkdownMatch::NoMatchSkipTo(s.len());
                };
                pos = next;
                break;
            }
            _ => {
                let Some(next) = pos.checked_add(ch.len_utf8()) else {
                    return MarkdownMatch::NoMatchSkipTo(s.len());
                };
                pos = next;
            }
        }
    }

    let Some(label_end) = label_end else {
        return MarkdownMatch::NoMatchSkipTo(s.len());
    };
    let Some(after_bracket) = s.get(pos..) else {
        return MarkdownMatch::NoMatchSkipTo(pos);
    };
    if !after_bracket.starts_with('(') {
        return MarkdownMatch::NoMatchSkipTo(pos);
    }
    let Some(uri_start) = pos.checked_add(1) else {
        return MarkdownMatch::NoMatchSkipTo(pos);
    };
    let Some(uri_rest) = s.get(uri_start..) else {
        return MarkdownMatch::NoMatchSkipTo(pos);
    };
    if !uri_rest.starts_with(SESSION_REFERENCE_SCHEME) {
        return MarkdownMatch::NoMatchSkipTo(pos);
    }

    let mut uri_pos = uri_start;
    while uri_pos < s.len() {
        let Some(ch) = s[uri_pos..].chars().next() else {
            break;
        };
        if ch == ')' {
            if let Some(end_offset) = uri_pos.checked_add(1) {
                return MarkdownMatch::Matched {
                    raw_label: &s[label_start..label_end],
                    uri: &s[uri_start..uri_pos],
                    end_offset,
                };
            }
            return MarkdownMatch::NoMatchSkipTo(pos);
        }
        if ch.is_whitespace() {
            return MarkdownMatch::NoMatchSkipTo(pos);
        }
        let Some(next) = uri_pos.checked_add(ch.len_utf8()) else {
            return MarkdownMatch::NoMatchSkipTo(pos);
        };
        uri_pos = next;
    }
    MarkdownMatch::NoMatchSkipTo(pos)
}

/// Unescape `\\(.)` sequences inside a matched Markdown label (`uri.ts:65-67`).
fn unescape_label(label: &str) -> String {
    let mut out = String::with_capacity(label.len());
    let mut chars = label.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            if let Some(next) = chars.next() {
                out.push(next);
            } else {
                out.push('\\');
            }
        } else {
            out.push(ch);
        }
    }
    out
}

fn is_base64url_byte(b: u8) -> bool {
    matches!(b, b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_')
}

fn base64url_val(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'-' => Some(62),
        b'_' => Some(63),
        _ => None,
    }
}

/// Unpadded RFC 4648 §5 base64url encoding (`grammar.ts:19-20`).
fn base64url_encode_unpadded(input: &[u8]) -> String {
    let cap = input.len().div_ceil(3).saturating_mul(4);
    let mut out = String::with_capacity(cap);
    let mut chunks = input.chunks_exact(3);
    for chunk in &mut chunks {
        let n = (u32::from(chunk[0]) << 16) | (u32::from(chunk[1]) << 8) | u32::from(chunk[2]);
        out.push(BASE64URL_ALPHABET[((n >> 18) & 0x3f) as usize] as char);
        out.push(BASE64URL_ALPHABET[((n >> 12) & 0x3f) as usize] as char);
        out.push(BASE64URL_ALPHABET[((n >> 6) & 0x3f) as usize] as char);
        out.push(BASE64URL_ALPHABET[(n & 0x3f) as usize] as char);
    }
    let rem = chunks.remainder();
    match rem.len() {
        1 => {
            let n = u32::from(rem[0]) << 16;
            out.push(BASE64URL_ALPHABET[((n >> 18) & 0x3f) as usize] as char);
            out.push(BASE64URL_ALPHABET[((n >> 12) & 0x3f) as usize] as char);
        }
        2 => {
            let n = (u32::from(rem[0]) << 16) | (u32::from(rem[1]) << 8);
            out.push(BASE64URL_ALPHABET[((n >> 18) & 0x3f) as usize] as char);
            out.push(BASE64URL_ALPHABET[((n >> 12) & 0x3f) as usize] as char);
            out.push(BASE64URL_ALPHABET[((n >> 6) & 0x3f) as usize] as char);
        }
        _ => {}
    }
    out
}

/// Strict unpadded RFC 4648 §5 base64url decoding: rejects `len % 4 == 1`, invalid bytes, and
/// non-zero trailing unused bits (`uri.ts:19-24`).
fn base64url_decode_unpadded_strict(input: &str) -> Option<Vec<u8>> {
    let bytes = input.as_bytes();
    if bytes.is_empty() || bytes.len() % 4 == 1 {
        return None;
    }
    let full_groups = bytes.len() / 4;
    let rem_len = bytes.len() % 4;
    let out_len = full_groups
        .checked_mul(3)?
        .checked_add(match rem_len {
            0 => 0,
            2 => 1,
            3 => 2,
            _ => return None,
        })?;
    let mut out = Vec::with_capacity(out_len);
    for chunk in bytes.chunks_exact(4) {
        let a = u32::from(base64url_val(chunk[0])?);
        let b = u32::from(base64url_val(chunk[1])?);
        let c = u32::from(base64url_val(chunk[2])?);
        let d = u32::from(base64url_val(chunk[3])?);
        let n = (a << 18) | (b << 12) | (c << 6) | d;
        out.push(((n >> 16) & 0xff) as u8);
        out.push(((n >> 8) & 0xff) as u8);
        out.push((n & 0xff) as u8);
    }
    let rem = &bytes[full_groups * 4..];
    match rem.len() {
        0 => {}
        2 => {
            let a = u32::from(base64url_val(rem[0])?);
            let b = u32::from(base64url_val(rem[1])?);
            if (b & 0x0f) != 0 {
                return None;
            }
            let n = (a << 18) | (b << 12);
            out.push(((n >> 16) & 0xff) as u8);
        }
        3 => {
            let a = u32::from(base64url_val(rem[0])?);
            let b = u32::from(base64url_val(rem[1])?);
            let c = u32::from(base64url_val(rem[2])?);
            if (c & 0x03) != 0 {
                return None;
            }
            let n = (a << 18) | (b << 12) | (c << 6);
            out.push(((n >> 16) & 0xff) as u8);
            out.push(((n >> 8) & 0xff) as u8);
        }
        _ => return None,
    }
    Some(out)
}

/// Decode a single RFC 8259 JSON string literal (`"..."`) with zero container recursion.
///
/// Rejects non-string JSON tokens (`{}`, `[]`, numbers, `null`, `true`, `false`), leading or
/// trailing whitespace/garbage, unescaped control bytes, and invalid escape sequences.
fn decode_json_string_literal(raw: &str) -> Option<String> {
    let bytes = raw.as_bytes();
    if bytes.len() < 2 || bytes.first() != Some(&b'"') || bytes.last() != Some(&b'"') {
        return None;
    }
    let mut out = String::with_capacity(bytes.len() - 2);
    let mut pos: usize = 1;
    let end = bytes.len() - 1;

    while pos < end {
        let b = *bytes.get(pos)?;
        match b {
            b'"' => return None, // Unescaped quote before closing delimiter.
            0x00..=0x1f => return None,
            b'\\' => {
                pos = pos.checked_add(1)?;
                let esc = *bytes.get(pos)?;
                pos = pos.checked_add(1)?;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'b' => out.push('\u{0008}'),
                    b'f' => out.push('\u{000c}'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        let unit = parse_hex4(bytes, pos)?;
                        pos = pos.checked_add(4)?;
                        if (0xd800..=0xdbff).contains(&unit) {
                            let next2_end = pos.checked_add(2)?;
                            if bytes.get(pos..next2_end) != Some(b"\\u") {
                                return None;
                            }
                            pos = next2_end;
                            let low = parse_hex4(bytes, pos)?;
                            pos = pos.checked_add(4)?;
                            if !(0xdc00..=0xdfff).contains(&low) {
                                return None;
                            }
                            let code = 0x10000u32
                                + (u32::from(unit - 0xd800) << 10)
                                + u32::from(low - 0xdc00);
                            out.push(char::from_u32(code)?);
                        } else if (0xdc00..=0xdfff).contains(&unit) {
                            return None;
                        } else {
                            out.push(char::from_u32(u32::from(unit))?);
                        }
                    }
                    _ => return None,
                }
            }
            _ => {
                let start = pos;
                while pos < end {
                    let c = *bytes.get(pos)?;
                    if c == b'"' || c == b'\\' || c < 0x20 {
                        break;
                    }
                    pos = pos.checked_add(1)?;
                }
                let slice = std::str::from_utf8(bytes.get(start..pos)?).ok()?;
                out.push_str(slice);
            }
        }
    }
    Some(out)
}

fn parse_hex4(bytes: &[u8], pos: usize) -> Option<u16> {
    let end = pos.checked_add(4)?;
    let slice = bytes.get(pos..end)?;
    let mut value = 0u16;
    for &b in slice {
        let digit = match b {
            b'0'..=b'9' => u16::from(b - b'0'),
            b'a'..=b'f' => u16::from(b - b'a' + 10),
            b'A'..=b'F' => u16::from(b - b'A' + 10),
            _ => return None,
        };
        value = (value << 4) | digit;
    }
    Some(value)
}

fn invalid_uri_error(reason: &str, location: &'static str) -> SessionReferenceError {
    SessionReferenceError::new(
        SessionReferenceErrorCode::SessionReferenceInvalidReference,
        "invalid session reference URI",
        "canonical dsh-session:<base64url(JSON.stringify(sessionId))>",
        reason,
        location,
        "encode session ids with encode_session_reference_uri",
    )
}
