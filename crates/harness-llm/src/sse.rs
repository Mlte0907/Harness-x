//! Pure-std Server-Sent Events (SSE) frame parser and DeepSeek JSON frame validator.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/llm/llm-deepseek/src/sse.ts:1-28` (`parseSse`: complete SSE frames
//!     without emitting unterminated tail, comment heartbeat counting, JSON parsing, `event` vs
//!     JSON `type` verification, in-band `error` event -> `LlmError`)
//!   - `upstream/dsh/packages/llm/llm-deepseek/src/transport.ts:59-78` (`providerError`)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/effects.txt:5-23` (pure byte/line transformation; zero network I/O,
//!     zero TLS, zero external crates — Invariant #3)
//! - **Own design (`own-design`)**:
//!   - Pure-std WHATWG SSE incremental line/byte parser (`SseParser`) + minimal RFC-8259 JSON
//!     validator replacing JS `eventsource-parser` and `JSON.parse` with zero external dependencies.

use std::collections::BTreeMap;

use crate::error::{LlmError, LlmFailureCode};

/// One complete dispatched Server-Sent Event frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SseEvent {
    /// Optional `event:` field name.
    pub event: Option<String>,
    /// Joined `data:` payload lines (separated by `\n`).
    pub data: String,
    /// Optional last-seen `id:` value.
    pub id: Option<String>,
    /// Optional parsed `retry:` milliseconds hint.
    pub retry: Option<u64>,
}

/// Incremental pure-std WHATWG SSE frame parser (zero network I/O).
///
/// Unterminated trailing bytes/lines are buffered and NOT emitted until a blank line terminates
/// the frame (matching `upstream/dsh/packages/llm/llm-deepseek/src/sse.ts:8`).
#[derive(Debug, Default)]
pub struct SseParser {
    line_buf: String,
    /// Up to 3 buffered trailing bytes from an incomplete multi-byte UTF-8 sequence split across
    /// `push_bytes` chunks (`own-design`, M1-008 A1).
    utf8_pending: [u8; 3],
    utf8_pending_len: usize,
    started: bool,
    pending_cr: bool,
    event_name: Option<String>,
    data_lines: Vec<String>,
    has_data: bool,
    last_event_id: Option<String>,
    retry: Option<u64>,
    comment_count: usize,
}

impl SseParser {
    /// Create a fresh [`SseParser`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Number of SSE comment lines (`: ...`) observed (heartbeat activity counter matching
    /// `sse.ts:13` `onComment: activity`).
    pub const fn comment_count(&self) -> usize {
        self.comment_count
    }

    /// Last valid `id:` field observed across frames.
    pub fn last_event_id(&self) -> Option<&str> {
        self.last_event_id.as_deref()
    }

    /// Returns `true` if there is an unterminated line fragment, incomplete trailing UTF-8 byte
    /// sequence, or undispatched frame buffered.
    pub fn has_pending_partial(&self) -> bool {
        self.utf8_pending_len > 0
            || !self.line_buf.is_empty()
            || self.has_data
            || self.event_name.is_some()
            || self.retry.is_some()
    }

    /// Feed raw UTF-8 bytes into the parser and return any complete frames emitted.
    ///
    /// Incomplete multi-byte UTF-8 sequences at chunk boundaries (`Utf8Error::error_len().is_none()`,
    /// at most 3 bytes) are buffered and joined with the next `push_bytes` call. Call [`Self::finish`]
    /// at end-of-stream to reject truncated trailing UTF-8 bytes.
    pub fn push_bytes(&mut self, bytes: &[u8]) -> Result<Vec<SseEvent>, LlmError> {
        if bytes.is_empty() {
            return Ok(Vec::new());
        }

        let mut events = Vec::new();
        let mut rest = bytes;

        // Complete any pending multi-byte UTF-8 sequence carried over from a prior chunk.
        if self.utf8_pending_len > 0 {
            let k = self.utf8_pending_len;
            let take = rest.len().min(4 - k);
            let mut tmp = [0u8; 4];
            tmp[..k].copy_from_slice(&self.utf8_pending[..k]);
            tmp[k..k + take].copy_from_slice(&rest[..take]);
            let total = k + take;

            match std::str::from_utf8(&tmp[..total]) {
                Ok(text) => {
                    self.utf8_pending_len = 0;
                    events.extend(self.push_str(text));
                    rest = &rest[take..];
                }
                Err(err) => {
                    let valid_up_to = err.valid_up_to();
                    if valid_up_to > 0 {
                        // Pending bytes were an incomplete leading sequence, so any valid prefix
                        // necessarily spans beyond `k`.
                        debug_assert!(valid_up_to > k);
                        let valid = std::str::from_utf8(&tmp[..valid_up_to])
                            .expect("valid_up_to guarantees valid UTF-8 prefix");
                        self.utf8_pending_len = 0;
                        events.extend(self.push_str(valid));
                        rest = &rest[valid_up_to - k..];
                    } else if err.error_len().is_none() {
                        // Still incomplete; `total` is strictly <= 3 because any 4-byte sequence
                        // either decodes or reports `error_len().is_some()`.
                        debug_assert!(total <= 3);
                        self.utf8_pending[..total].copy_from_slice(&tmp[..total]);
                        self.utf8_pending_len = total;
                        return Ok(events);
                    } else {
                        return Err(LlmError::new(
                            LlmFailureCode::MalformedResponse,
                            format!("SSE stream contains invalid UTF-8: {err}"),
                            "harness-llm::sse::SseParser::push_bytes",
                            "ensure provider response chunks are valid UTF-8 before feeding to SseParser",
                        ));
                    }
                }
            }
        }

        if rest.is_empty() {
            return Ok(events);
        }

        match std::str::from_utf8(rest) {
            Ok(text) => {
                events.extend(self.push_str(text));
                Ok(events)
            }
            Err(err) => {
                let valid_up_to = err.valid_up_to();
                if valid_up_to > 0 {
                    let valid = std::str::from_utf8(&rest[..valid_up_to])
                        .expect("valid_up_to guarantees valid UTF-8 prefix");
                    events.extend(self.push_str(valid));
                }
                if err.error_len().is_none() {
                    let tail = &rest[valid_up_to..];
                    debug_assert!(!tail.is_empty() && tail.len() <= 3);
                    self.utf8_pending[..tail.len()].copy_from_slice(tail);
                    self.utf8_pending_len = tail.len();
                    Ok(events)
                } else {
                    Err(LlmError::new(
                        LlmFailureCode::MalformedResponse,
                        format!("SSE stream contains invalid UTF-8: {err}"),
                        "harness-llm::sse::SseParser::push_bytes",
                        "ensure provider response chunks are valid UTF-8 before feeding to SseParser",
                    ))
                }
            }
        }
    }

    /// Signal end-of-stream and verify no incomplete trailing UTF-8 bytes remain buffered.
    pub fn finish(&mut self) -> Result<(), LlmError> {
        if self.utf8_pending_len > 0 {
            let dangling = self.utf8_pending_len;
            self.utf8_pending_len = 0;
            return Err(LlmError::new(
                LlmFailureCode::MalformedResponse,
                format!("SSE stream ended with {dangling} incomplete trailing UTF-8 byte(s)"),
                "harness-llm::sse::SseParser::finish",
                "ensure provider byte stream is not truncated mid-UTF-8 character",
            ));
        }
        Ok(())
    }

    /// Feed a text chunk (may split arbitrarily across lines/frames) and return complete frames.
    pub fn push_str(&mut self, chunk: &str) -> Vec<SseEvent> {
        let mut events = Vec::new();
        let mut input = chunk;
        if !self.started && !input.is_empty() {
            self.started = true;
            if let Some(stripped) = input.strip_prefix('\u{FEFF}') {
                input = stripped;
            }
        }

        for ch in input.chars() {
            if self.pending_cr {
                self.pending_cr = false;
                if ch == '\n' {
                    continue;
                }
            }
            match ch {
                '\n' => {
                    let line = std::mem::take(&mut self.line_buf);
                    if let Some(ev) = self.process_line(&line) {
                        events.push(ev);
                    }
                }
                '\r' => {
                    self.pending_cr = true;
                    let line = std::mem::take(&mut self.line_buf);
                    if let Some(ev) = self.process_line(&line) {
                        events.push(ev);
                    }
                }
                other => self.line_buf.push(other),
            }
        }
        events
    }

    /// Feed one complete line (without trailing `\r`/`\n`) and return an event when a blank line
    /// closes the current frame.
    pub fn push_line(&mut self, line: &str) -> Option<SseEvent> {
        let clean = if !self.started {
            self.started = true;
            line.strip_prefix('\u{FEFF}').unwrap_or(line)
        } else {
            line
        };
        let clean = clean.strip_suffix('\r').unwrap_or(clean);
        self.process_line(clean)
    }

    fn process_line(&mut self, line: &str) -> Option<SseEvent> {
        if line.is_empty() {
            return self.dispatch_frame();
        }
        if line.starts_with(':') {
            self.comment_count += 1;
            return None;
        }
        let (field, value) = match line.split_once(':') {
            Some((f, rest)) => (f, rest.strip_prefix(' ').unwrap_or(rest)),
            None => (line, ""),
        };
        match field {
            "event" => {
                self.event_name = Some(value.to_owned());
            }
            "data" => {
                self.has_data = true;
                self.data_lines.push(value.to_owned());
            }
            "id" => {
                if !value.contains('\0') {
                    self.last_event_id = Some(value.to_owned());
                }
            }
            "retry" => {
                if !value.is_empty() && value.bytes().all(|b| b.is_ascii_digit()) {
                    if let Ok(ms) = value.parse::<u64>() {
                        self.retry = Some(ms);
                    }
                }
            }
            _ => {
                // Unknown SSE fields are ignored per WHATWG EventSource spec.
            }
        }
        None
    }

    fn dispatch_frame(&mut self) -> Option<SseEvent> {
        let event_name = self.event_name.take();
        let retry = self.retry.take();
        if !self.has_data {
            self.data_lines.clear();
            return None;
        }
        self.has_data = false;
        let data = std::mem::take(&mut self.data_lines).join("\n");
        Some(SseEvent {
            event: event_name,
            data,
            id: self.last_event_id.clone(),
            retry,
        })
    }
}

/// Pure function parsing complete SSE frames from a sequence of lines (no network I/O).
pub fn parse_sse_lines<'a>(lines: impl IntoIterator<Item = &'a str>) -> Vec<SseEvent> {
    let mut parser = SseParser::new();
    let mut events = Vec::new();
    for line in lines {
        if let Some(ev) = parser.push_line(line) {
            events.push(ev);
        }
    }
    events
}

/// Pure function parsing complete SSE frames from UTF-8 bytes (no network I/O).
pub fn parse_sse_bytes(bytes: &[u8]) -> Result<Vec<SseEvent>, LlmError> {
    let mut parser = SseParser::new();
    let events = parser.push_bytes(bytes)?;
    parser.finish()?;
    Ok(events)
}

/// Parse complete DeepSeek Messages SSE frames with JSON object validation, `event:` vs JSON
/// `"type"` consistency check, and in-band `"type": "error"` classification.
///
/// Mirrors `parseSse()` (`upstream/dsh/packages/llm/llm-deepseek/src/sse.ts:12-27`).
pub fn parse_deepseek_sse_frames(bytes: &[u8]) -> Result<Vec<SseEvent>, LlmError> {
    let frames = parse_sse_bytes(bytes)?;
    let mut validated = Vec::with_capacity(frames.len());
    for frame in frames {
        let json = parse_json_value(&frame.data).map_err(|_| {
            LlmError::new(
                LlmFailureCode::MalformedResponse,
                "DeepSeek Messages SSE contains invalid JSON",
                "harness-llm::sse::parse_deepseek_sse_frames (upstream: packages/llm/llm-deepseek/src/sse.ts:17)",
                "inspect raw SSE frame payload for truncated or corrupted JSON",
            )
        })?;
        let JsonVal::Object(obj) = json else {
            return Err(LlmError::new(
                LlmFailureCode::MalformedResponse,
                "DeepSeek Messages SSE payload must be a JSON object",
                "harness-llm::sse::parse_deepseek_sse_frames (upstream: packages/llm/llm-deepseek/src/sse.ts:20)",
                "ensure every SSE data frame encodes a JSON object",
            ));
        };
        let Some(JsonVal::String(event_type)) = obj.get("type") else {
            return Err(LlmError::new(
                LlmFailureCode::MalformedResponse,
                "DeepSeek Messages SSE event missing string `type` field",
                "harness-llm::sse::parse_deepseek_sse_frames (upstream: packages/llm/llm-deepseek/src/sse.ts:21)",
                "ensure SSE JSON object includes a string `type` field",
            ));
        };
        if let Some(ref wire_event) = frame.event {
            if wire_event != event_type {
                return Err(LlmError::new(
                    LlmFailureCode::MalformedResponse,
                    format!(
                        "DeepSeek Messages SSE event type mismatch: frame event `{wire_event}` != json type `{event_type}`"
                    ),
                    "harness-llm::sse::parse_deepseek_sse_frames (upstream: packages/llm/llm-deepseek/src/sse.ts:22)",
                    "ensure SSE `event:` header matches JSON payload `type`",
                ));
            }
        }
        if event_type == "error" {
            let (err_type, err_code, err_msg) = match obj.get("error") {
                Some(JsonVal::Object(inner)) => (
                    json_str(inner.get("type")).unwrap_or(""),
                    json_str(inner.get("code")).unwrap_or(""),
                    json_str(inner.get("message"))
                        .unwrap_or("DeepSeek Messages request failed (stream error)"),
                ),
                _ => ("", "", "DeepSeek Messages request failed (stream error)"),
            };
            return Err(LlmError::from_provider_status(
                None, err_type, err_code, err_msg, None,
            ));
        }
        validated.push(frame);
    }
    Ok(validated)
}

fn json_str(v: Option<&JsonVal>) -> Option<&str> {
    match v {
        Some(JsonVal::String(s)) => Some(s.as_str()),
        _ => None,
    }
}

// --- Minimal pure-std RFC-8259 JSON parser for SSE frame validation (zero external deps) ---

#[derive(Debug)]
enum JsonVal {
    Null,
    Bool,
    Number,
    String(String),
    Array,
    Object(BTreeMap<String, JsonVal>),
}

struct JsonCursor<'a> {
    bytes: &'a [u8],
    pos: usize,
}

fn parse_json_value(input: &str) -> Result<JsonVal, ()> {
    let mut cur = JsonCursor {
        bytes: input.as_bytes(),
        pos: 0,
    };
    cur.skip_ws();
    let val = cur.parse_value(0)?;
    cur.skip_ws();
    if cur.pos != cur.bytes.len() {
        return Err(());
    }
    Ok(val)
}

impl<'a> JsonCursor<'a> {
    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len()
            && matches!(self.bytes[self.pos], b' ' | b'\t' | b'\r' | b'\n')
        {
            self.pos += 1;
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn parse_value(&mut self, depth: usize) -> Result<JsonVal, ()> {
        if depth > 64 {
            return Err(());
        }
        self.skip_ws();
        match self.peek().ok_or(())? {
            b'{' => self.parse_object(depth + 1),
            b'[' => self.parse_array(depth + 1),
            b'"' => self.parse_string().map(JsonVal::String),
            b't' => self.consume_literal(b"true").map(|()| JsonVal::Bool),
            b'f' => self.consume_literal(b"false").map(|()| JsonVal::Bool),
            b'n' => self.consume_literal(b"null").map(|()| JsonVal::Null),
            b'-' | b'0'..=b'9' => self.parse_number().map(|()| JsonVal::Number),
            _ => Err(()),
        }
    }

    fn consume_literal(&mut self, lit: &[u8]) -> Result<(), ()> {
        if self.bytes.len() - self.pos >= lit.len()
            && &self.bytes[self.pos..self.pos + lit.len()] == lit
        {
            self.pos += lit.len();
            Ok(())
        } else {
            Err(())
        }
    }

    fn parse_object(&mut self, depth: usize) -> Result<JsonVal, ()> {
        self.pos += 1; // '{'
        let mut map = BTreeMap::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(JsonVal::Object(map));
        }
        loop {
            self.skip_ws();
            if self.peek() != Some(b'"') {
                return Err(());
            }
            let key = self.parse_string()?;
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(());
            }
            self.pos += 1;
            let val = self.parse_value(depth)?;
            map.insert(key, val);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(JsonVal::Object(map));
                }
                _ => return Err(()),
            }
        }
    }

    fn parse_array(&mut self, depth: usize) -> Result<JsonVal, ()> {
        self.pos += 1; // '['
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(JsonVal::Array);
        }
        loop {
            let _ = self.parse_value(depth)?;
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    return Ok(JsonVal::Array);
                }
                _ => return Err(()),
            }
        }
    }

    fn parse_string(&mut self) -> Result<String, ()> {
        if self.peek() != Some(b'"') {
            return Err(());
        }
        self.pos += 1;
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            match b {
                b'"' => {
                    self.pos += 1;
                    return Ok(out);
                }
                b'\\' => {
                    self.pos += 1;
                    let esc = self.peek().ok_or(())?;
                    self.pos += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{0008}'),
                        b'f' => out.push('\u{000C}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let code = self.parse_hex4()?;
                            if (0xD800..=0xDBFF).contains(&code) {
                                if self.bytes.len() - self.pos < 2
                                    || &self.bytes[self.pos..self.pos + 2] != b"\\u"
                                {
                                    return Err(());
                                }
                                self.pos += 2;
                                let low = self.parse_hex4()?;
                                if !(0xDC00..=0xDFFF).contains(&low) {
                                    return Err(());
                                }
                                let cp = 0x10000
                                    + (((code as u32 - 0xD800) << 10) | (low as u32 - 0xDC00));
                                out.push(char::from_u32(cp).ok_or(())?);
                            } else {
                                out.push(char::from_u32(code as u32).ok_or(())?);
                            }
                        }
                        _ => return Err(()),
                    }
                }
                0x00..=0x1F => return Err(()),
                _ => {
                    let s = std::str::from_utf8(&self.bytes[self.pos..]).map_err(|_| ())?;
                    let ch = s.chars().next().ok_or(())?;
                    out.push(ch);
                    self.pos += ch.len_utf8();
                }
            }
        }
        Err(())
    }

    fn parse_hex4(&mut self) -> Result<u16, ()> {
        if self.bytes.len() - self.pos < 4 {
            return Err(());
        }
        let hex = std::str::from_utf8(&self.bytes[self.pos..self.pos + 4]).map_err(|_| ())?;
        let val = u16::from_str_radix(hex, 16).map_err(|_| ())?;
        self.pos += 4;
        Ok(val)
    }

    fn parse_number(&mut self) -> Result<(), ()> {
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        match self.peek() {
            Some(b'0') => self.pos += 1,
            Some(b'1'..=b'9') => {
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            _ => return Err(()),
        }
        if self.peek() == Some(b'.') {
            self.pos += 1;
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(());
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(());
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sse_parser_decodes_multiline_comments_crlf_and_ignores_unterminated_tail() {
        let raw = "\u{FEFF}: keep-alive\r\n\
event: message_delta\r\n\
id: 7\r\n\
retry: 1500\r\n\
data: line1\r\n\
data: line2\r\n\
\r\n\
event: trailing\n\
data: incomplete-without-blank-line";

        let mut parser = SseParser::new();
        let mut events = Vec::new();
        // Feed in small fragmented chunks to verify incremental framing.
        for chunk in raw.as_bytes().chunks(7) {
            events.extend(parser.push_str(std::str::from_utf8(chunk).unwrap()));
        }

        assert_eq!(parser.comment_count(), 1);
        assert!(parser.has_pending_partial());
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].event.as_deref(), Some("message_delta"));
        assert_eq!(events[0].data, "line1\nline2");
        assert_eq!(events[0].id.as_deref(), Some("7"));
        assert_eq!(events[0].retry, Some(1500));
    }

    #[test]
    fn deepseek_sse_validates_json_event_type_and_classifies_in_band_error() {
        let valid = b": heartbeat\n\nevent: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"text\":\"hi\"}\n\nevent: message_stop\ndata: {\"type\":\"message_stop\"}\n\n";
        let frames = parse_deepseek_sse_frames(valid).unwrap();
        assert_eq!(frames.len(), 2);
        assert_eq!(frames[0].event.as_deref(), Some("content_block_delta"));
        assert_eq!(frames[1].event.as_deref(), Some("message_stop"));

        // Mismatched event vs json type -> MalformedResponse.
        let mismatch = b"event: message_start\ndata: {\"type\":\"message_stop\"}\n\n";
        assert_eq!(
            parse_deepseek_sse_frames(mismatch).unwrap_err().code,
            LlmFailureCode::MalformedResponse
        );

        // Invalid JSON -> MalformedResponse.
        let bad_json = b"event: delta\ndata: {not-json\n\n";
        assert_eq!(
            parse_deepseek_sse_frames(bad_json).unwrap_err().code,
            LlmFailureCode::MalformedResponse
        );

        // In-band error frame -> classified LlmError (RateLimit).
        let in_band_err = b"event: error\ndata: {\"type\":\"error\",\"error\":{\"type\":\"rate_limit_error\",\"message\":\"slow down\"}}\n\n";
        assert_eq!(
            parse_deepseek_sse_frames(in_band_err).unwrap_err().code,
            LlmFailureCode::RateLimit
        );
    }

    #[test]
    fn parse_sse_lines_convenience_handles_multiple_events() {
        let events = parse_sse_lines([
            "data: first",
            "",
            "event: ping",
            "data: second",
            "",
        ]);
        assert_eq!(events.len(), 2);
        assert_eq!(events[0].data, "first");
        assert_eq!(events[1].event.as_deref(), Some("ping"));
        assert_eq!(events[1].data, "second");
    }

    #[test]
    fn a1_push_bytes_buffers_multibyte_utf8_across_arbitrary_chunks_and_checks_tail_on_finish() {
        // Contains BOM (3 bytes), 2-byte UTF-8 (é), 3-byte CJK (你好), and 4-byte emoji (🚀).
        let raw = "\u{FEFF}event: delta\ndata: café 你好 🚀\n\n";
        let bytes = raw.as_bytes();

        for chunk_size in 1..=5 {
            let mut parser = SseParser::new();
            let mut events = Vec::new();
            for chunk in bytes.chunks(chunk_size) {
                events.extend(parser.push_bytes(chunk).unwrap());
            }
            parser.finish().unwrap();
            assert!(!parser.has_pending_partial());
            assert_eq!(events.len(), 1, "chunk_size={chunk_size}");
            assert_eq!(events[0].event.as_deref(), Some("delta"));
            assert_eq!(events[0].data, "café 你好 🚀");
        }

        // Truncated multi-byte UTF-8 tail is buffered during streaming and rejected on `finish()`.
        let mut truncated = SseParser::new();
        let evs = truncated.push_bytes(b"data: ok\n\n\xF0\x9F\x98").unwrap();
        assert_eq!(evs.len(), 1);
        assert_eq!(evs[0].data, "ok");
        assert!(truncated.has_pending_partial());
        let fin_err = truncated.finish().unwrap_err();
        assert_eq!(fin_err.code, LlmFailureCode::MalformedResponse);
        assert!(fin_err.message.contains("incomplete trailing UTF-8"));

        // Genuinely invalid UTF-8 byte sequence fails immediately on `push_bytes`.
        let mut invalid = SseParser::new();
        let _ = invalid.push_bytes(b"data: \xE4").unwrap();
        let err = invalid.push_bytes(b"\x20bad\n\n").unwrap_err();
        assert_eq!(err.code, LlmFailureCode::MalformedResponse);
    }
}
