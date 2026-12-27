//! Pure-`std` RFC-8259 JSONL encoder and decoder for `SessionEvent`.
//!
//! Own design (`own-design`): Avoids external dependencies (`serde` / `serde_json`) in M0 while
//! guaranteeing lossless single-line JSONL round-trip with full escape handling (including
//! `\uXXXX` and UTF-16 surrogate pairs) and structured `HarnessError` diagnostics on corruption.

use std::collections::BTreeMap;

use harness_caps::ApprovalOutcome;
use harness_types::{ErrorCode, HarnessError, MessageId, SessionId, ToolCallId};

use crate::event::SessionEvent;

pub(crate) fn encode_event(event: &SessionEvent) -> String {
    let mut out = String::with_capacity(128);
    out.push('{');
    push_str_field(&mut out, "type", event.event_type(), true);
    push_u64_field(&mut out, "seq", event.seq(), false);
    push_u64_field(&mut out, "timestamp_ms", event.timestamp_ms(), false);

    match event {
        SessionEvent::SessionStarted { session_id, .. }
        | SessionEvent::SessionClosed { session_id, .. } => {
            push_str_field(&mut out, "session_id", session_id.as_str(), false);
        }
        SessionEvent::MessageAppended {
            message_id,
            role,
            content,
            ..
        } => {
            push_str_field(&mut out, "message_id", message_id.as_str(), false);
            push_str_field(&mut out, "role", role, false);
            push_str_field(&mut out, "content", content, false);
        }
        SessionEvent::ToolCallRecorded {
            call_id,
            tool_name,
            arguments,
            ..
        } => {
            push_str_field(&mut out, "call_id", call_id.as_str(), false);
            push_str_field(&mut out, "tool_name", tool_name, false);
            push_str_field(&mut out, "arguments", arguments, false);
        }
        SessionEvent::ApprovalRecorded {
            call_id,
            tool_name,
            outcome,
            reason,
            ..
        } => {
            push_opt_str_field(&mut out, "call_id", call_id.as_ref().map(|c| c.as_str()), false);
            push_str_field(&mut out, "tool_name", tool_name, false);
            push_str_field(&mut out, "outcome", outcome.as_str(), false);
            push_opt_str_field(&mut out, "reason", reason.as_deref(), false);
        }
        SessionEvent::SessionAborted {
            session_id, reason, ..
        } => {
            push_str_field(&mut out, "session_id", session_id.as_str(), false);
            push_str_field(&mut out, "reason", reason, false);
        }
    }

    out.push('}');
    out
}

fn push_key(out: &mut String, key: &str, first: bool) {
    if !first {
        out.push(',');
    }
    push_json_string(out, key);
    out.push(':');
}

fn push_str_field(out: &mut String, key: &str, val: &str, first: bool) {
    push_key(out, key, first);
    push_json_string(out, val);
}

fn push_opt_str_field(out: &mut String, key: &str, val: Option<&str>, first: bool) {
    push_key(out, key, first);
    match val {
        Some(s) => push_json_string(out, s),
        None => out.push_str("null"),
    }
}

fn push_u64_field(out: &mut String, key: &str, val: u64, first: bool) {
    push_key(out, key, first);
    out.push_str(&val.to_string());
}

fn push_json_string(out: &mut String, s: &str) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\x08' => out.push_str("\\b"),
            '\x0c' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                use std::fmt::Write as _;
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

#[derive(Debug, PartialEq, Eq)]
enum JsonVal {
    Str(String),
    U64(u64),
    Null,
}

struct Parser<'a> {
    input: &'a str,
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Parser<'a> {
    fn new(input: &'a str) -> Self {
        Self {
            input,
            bytes: input.as_bytes(),
            pos: 0,
        }
    }

    fn err(&self, expected: &str, found: impl Into<String>) -> HarnessError {
        HarnessError::new(
            ErrorCode::CorruptLog,
            expected,
            found,
            format!("harness-log::codec at byte {}", self.pos),
            "verify the JSONL line is a valid SessionEvent object encoded by harness-log",
        )
    }

    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len() {
            match self.bytes[self.pos] {
                b' ' | b'\t' | b'\r' | b'\n' => self.pos += 1,
                _ => break,
            }
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn expect_byte(&mut self, expected: u8) -> Result<(), HarnessError> {
        self.skip_ws();
        match self.peek() {
            Some(b) if b == expected => {
                self.pos += 1;
                Ok(())
            }
            Some(b) => Err(self.err(
                &format!("'{}'", expected as char),
                format!("'{}'", b as char),
            )),
            None => Err(self.err(&format!("'{}'", expected as char), "end of input")),
        }
    }

    fn parse_object(&mut self) -> Result<BTreeMap<String, JsonVal>, HarnessError> {
        self.expect_byte(b'{')?;
        let mut map = BTreeMap::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(map);
        }
        loop {
            self.skip_ws();
            let key = self.parse_string()?;
            self.expect_byte(b':')?;
            self.skip_ws();
            let val = self.parse_value()?;
            if map.insert(key.clone(), val).is_some() {
                return Err(self.err("unique JSON object keys", format!("duplicate key {key:?}")));
            }
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b'}') => {
                    self.pos += 1;
                    break;
                }
                Some(b) => {
                    return Err(self.err("',' or '}'", format!("'{}'", b as char)));
                }
                None => return Err(self.err("',' or '}'", "end of input")),
            }
        }
        self.skip_ws();
        if self.pos != self.bytes.len() {
            return Err(self.err("end of JSONL record", "trailing characters"));
        }
        Ok(map)
    }

    fn parse_value(&mut self) -> Result<JsonVal, HarnessError> {
        match self.peek() {
            Some(b'"') => Ok(JsonVal::Str(self.parse_string()?)),
            Some(b'0'..=b'9') => Ok(JsonVal::U64(self.parse_u64()?)),
            Some(b'n') => {
                if self.bytes[self.pos..].starts_with(b"null") {
                    self.pos += 4;
                    Ok(JsonVal::Null)
                } else {
                    Err(self.err("null", "invalid token starting with 'n'"))
                }
            }
            Some(b) => Err(self.err(
                "JSON string, unsigned integer, or null",
                format!("unexpected byte '{}'", b as char),
            )),
            None => Err(self.err("JSON value", "end of input")),
        }
    }

    fn parse_u64(&mut self) -> Result<u64, HarnessError> {
        let start = self.pos;
        if self.bytes[self.pos] == b'0' {
            self.pos += 1;
            if matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(self.err("canonical integer without leading zeros", "leading zero"));
            }
            return Ok(0);
        }
        while matches!(self.peek(), Some(b'0'..=b'9')) {
            self.pos += 1;
        }
        let slice = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| self.err("ASCII digits", "non-UTF8 bytes"))?;
        slice
            .parse::<u64>()
            .map_err(|_| self.err("u64 integer", format!("overflow or invalid integer {slice:?}")))
    }

    fn parse_string(&mut self) -> Result<String, HarnessError> {
        self.expect_byte(b'"')?;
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
                    let esc = self
                        .peek()
                        .ok_or_else(|| self.err("escape sequence", "end of input"))?;
                    self.pos += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\x08'),
                        b'f' => out.push('\x0c'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let code_unit = self.parse_hex4()?;
                            if (0xD800..=0xDBFF).contains(&code_unit) {
                                // High surrogate: must be followed by \uXXXX low surrogate.
                                if !self.bytes[self.pos..].starts_with(b"\\u") {
                                    return Err(self.err(
                                        "low surrogate \\uXXXX",
                                        "unpaired high surrogate",
                                    ));
                                }
                                self.pos += 2;
                                let low = self.parse_hex4()?;
                                if !(0xDC00..=0xDFFF).contains(&low) {
                                    return Err(self.err(
                                        "low surrogate in 0xDC00..=0xDFFF",
                                        format!("0x{low:04X}"),
                                    ));
                                }
                                let scalar = 0x10000
                                    + (((code_unit as u32 - 0xD800) << 10)
                                        | (low as u32 - 0xDC00));
                                let ch = char::from_u32(scalar)
                                    .ok_or_else(|| self.err("valid Unicode scalar", format!("U+{scalar:X}")))?;
                                out.push(ch);
                            } else if (0xDC00..=0xDFFF).contains(&code_unit) {
                                return Err(self.err("non-surrogate scalar", "unpaired low surrogate"));
                            } else {
                                let ch = char::from_u32(code_unit as u32)
                                    .ok_or_else(|| self.err("valid Unicode scalar", format!("0x{code_unit:04X}")))?;
                                out.push(ch);
                            }
                        }
                        other => {
                            return Err(self.err(
                                "valid JSON escape character",
                                format!("'\\{}'", other as char),
                            ));
                        }
                    }
                }
                c if c < 0x20 => {
                    return Err(self.err("escaped control character", format!("raw 0x{c:02X}")));
                }
                _ => {
                    // `self.input` is already validated UTF-8 and `self.pos` remains on a UTF-8
                    // character boundary after every ASCII token or `ch.len_utf8()` step, so
                    // decoding one character from `&self.input[self.pos..]` is O(1) per char.
                    let ch = self.input[self.pos..]
                        .chars()
                        .next()
                        .ok_or_else(|| self.err("UTF-8 character", "end of input"))?;
                    out.push(ch);
                    self.pos += ch.len_utf8();
                }
            }
        }
        Err(self.err("closing '\"'", "end of input"))
    }

    fn parse_hex4(&mut self) -> Result<u16, HarnessError> {
        if self.pos + 4 > self.bytes.len() {
            return Err(self.err("4 hex digits", "truncated \\u escape"));
        }
        let slice = std::str::from_utf8(&self.bytes[self.pos..self.pos + 4])
            .map_err(|_| self.err("4 hex digits", "non-UTF8 bytes"))?;
        let val = u16::from_str_radix(slice, 16)
            .map_err(|_| self.err("4 hex digits", format!("{slice:?}")))?;
        self.pos += 4;
        Ok(val)
    }
}

fn take_str(map: &mut BTreeMap<String, JsonVal>, key: &str) -> Result<String, HarnessError> {
    match map.remove(key) {
        Some(JsonVal::Str(s)) => Ok(s),
        Some(other) => Err(HarnessError::new(
            ErrorCode::CorruptLog,
            format!("string field `{key}`"),
            format!("{other:?}"),
            "harness-log::codec::decode_event",
            format!("ensure `{key}` is encoded as a JSON string"),
        )),
        None => Err(HarnessError::new(
            ErrorCode::CorruptLog,
            format!("required field `{key}`"),
            "missing field",
            "harness-log::codec::decode_event",
            format!("include required field `{key}` in SessionEvent record"),
        )),
    }
}

fn take_opt_str(
    map: &mut BTreeMap<String, JsonVal>,
    key: &str,
) -> Result<Option<String>, HarnessError> {
    match map.remove(key) {
        Some(JsonVal::Str(s)) => Ok(Some(s)),
        Some(JsonVal::Null) | None => Ok(None),
        Some(other) => Err(HarnessError::new(
            ErrorCode::CorruptLog,
            format!("string or null for optional field `{key}`"),
            format!("{other:?}"),
            "harness-log::codec::decode_event",
            format!("encode `{key}` as a JSON string or null"),
        )),
    }
}

fn take_u64(map: &mut BTreeMap<String, JsonVal>, key: &str) -> Result<u64, HarnessError> {
    match map.remove(key) {
        Some(JsonVal::U64(n)) => Ok(n),
        Some(other) => Err(HarnessError::new(
            ErrorCode::CorruptLog,
            format!("u64 field `{key}`"),
            format!("{other:?}"),
            "harness-log::codec::decode_event",
            format!("ensure `{key}` is encoded as a non-negative integer"),
        )),
        None => Err(HarnessError::new(
            ErrorCode::CorruptLog,
            format!("required field `{key}`"),
            "missing field",
            "harness-log::codec::decode_event",
            format!("include required field `{key}` in SessionEvent record"),
        )),
    }
}

pub(crate) fn decode_event(line: &str) -> Result<SessionEvent, HarnessError> {
    let mut map = Parser::new(line).parse_object()?;
    let event_type = take_str(&mut map, "type")?;
    let seq = take_u64(&mut map, "seq")?;
    let timestamp_ms = take_u64(&mut map, "timestamp_ms")?;

    let event = match event_type.as_str() {
        "session/started" => {
            let session_id = SessionId::new(take_str(&mut map, "session_id")?)?;
            SessionEvent::SessionStarted {
                seq,
                timestamp_ms,
                session_id,
            }
        }
        "message/appended" => {
            let message_id = MessageId::new(take_str(&mut map, "message_id")?)?;
            let role = take_str(&mut map, "role")?;
            let content = take_str(&mut map, "content")?;
            SessionEvent::MessageAppended {
                seq,
                timestamp_ms,
                message_id,
                role,
                content,
            }
        }
        "tool/call" => {
            let call_id = ToolCallId::new(take_str(&mut map, "call_id")?)?;
            let tool_name = take_str(&mut map, "tool_name")?;
            let arguments = take_str(&mut map, "arguments")?;
            SessionEvent::ToolCallRecorded {
                seq,
                timestamp_ms,
                call_id,
                tool_name,
                arguments,
            }
        }
        "approval/recorded" => {
            let call_id = match take_opt_str(&mut map, "call_id")? {
                Some(raw) => Some(ToolCallId::new(raw)?),
                None => None,
            };
            let tool_name = take_str(&mut map, "tool_name")?;
            let outcome: ApprovalOutcome =
                take_str(&mut map, "outcome")?.parse().map_err(|err: HarnessError| {
                    HarnessError::new(
                        ErrorCode::CorruptLog,
                        err.expected,
                        err.found,
                        "harness-log::codec::decode_event",
                        "repair or reject corrupt approval outcome in SessionEvent record",
                    )
                })?;
            let reason = take_opt_str(&mut map, "reason")?;
            SessionEvent::ApprovalRecorded {
                seq,
                timestamp_ms,
                call_id,
                tool_name,
                outcome,
                reason,
            }
        }
        "session/closed" => {
            let session_id = SessionId::new(take_str(&mut map, "session_id")?)?;
            SessionEvent::SessionClosed {
                seq,
                timestamp_ms,
                session_id,
            }
        }
        "session/aborted" => {
            let session_id = SessionId::new(take_str(&mut map, "session_id")?)?;
            let reason = take_str(&mut map, "reason")?;
            SessionEvent::SessionAborted {
                seq,
                timestamp_ms,
                session_id,
                reason,
            }
        }
        other => {
            return Err(HarnessError::new(
                ErrorCode::CorruptLog,
                "known SessionEvent type discriminator",
                format!("{other:?}"),
                "harness-log::codec::decode_event",
                "refuse unknown required event type or upgrade harness-log",
            ));
        }
    };

    if !map.is_empty() {
        let extras: Vec<String> = map.into_keys().collect();
        return Err(HarnessError::new(
            ErrorCode::CorruptLog,
            "no unexpected fields in SessionEvent record",
            format!("unexpected fields: {extras:?}"),
            "harness-log::codec::decode_event",
            "remove unknown fields or upgrade harness-log schema",
        ));
    }

    Ok(event)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_all_event_variants_including_escapes_and_unicode() {
        let events = vec![
            SessionEvent::SessionStarted {
                seq: 0,
                timestamp_ms: 1_700_000_000_000,
                session_id: SessionId::new("sess-1").unwrap(),
            },
            SessionEvent::MessageAppended {
                seq: 1,
                timestamp_ms: 1_700_000_000_010,
                message_id: MessageId::new("msg-1").unwrap(),
                role: "user".into(),
                content: "line1\n\"quoted\"\t\\slash\\ 中文 🚀 \x01".into(),
            },
            SessionEvent::ToolCallRecorded {
                seq: 2,
                timestamp_ms: 1_700_000_000_020,
                call_id: ToolCallId::new("call-1").unwrap(),
                tool_name: "read_file".into(),
                arguments: r#"{"path":"src/lib.rs"}"#.into(),
            },
            SessionEvent::ApprovalRecorded {
                seq: 3,
                timestamp_ms: 1_700_000_000_030,
                call_id: Some(ToolCallId::new("call-1").unwrap()),
                tool_name: "read_file".into(),
                outcome: ApprovalOutcome::AllowedOnce,
                reason: Some("user approved".into()),
            },
            SessionEvent::ApprovalRecorded {
                seq: 4,
                timestamp_ms: 1_700_000_000_035,
                call_id: None,
                tool_name: "bash".into(),
                outcome: ApprovalOutcome::Unavailable,
                reason: None,
            },
            SessionEvent::SessionClosed {
                seq: 5,
                timestamp_ms: 1_700_000_000_040,
                session_id: SessionId::new("sess-1").unwrap(),
            },
            SessionEvent::SessionAborted {
                seq: 6,
                timestamp_ms: 1_700_000_000_050,
                session_id: SessionId::new("sess-1").unwrap(),
                reason: "cancelled\nby user".into(),
            },
        ];

        for ev in events {
            let line = encode_event(&ev);
            assert!(!line.contains('\n'), "JSONL line must not contain raw LF");
            assert!(!line.contains('\r'), "JSONL line must not contain raw CR");
            let decoded = decode_event(&line).unwrap();
            assert_eq!(decoded, ev);
        }
    }

    #[test]
    fn decodes_surrogate_pair_escape() {
        let line = r#"{"type":"message/appended","seq":0,"timestamp_ms":1,"message_id":"m1","role":"user","content":"\uD83D\uDE80"}"#;
        let ev = decode_event(line).unwrap();
        match ev {
            SessionEvent::MessageAppended { content, .. } => assert_eq!(content, "🚀"),
            other => panic!("unexpected variant: {other:?}"),
        }
    }

    #[test]
    fn round_trips_long_chinese_jsonl_without_quadratic_slowdown() {
        let long_content = "中文日志确定性回放测试：包含引号\"与反斜杠\\以及换行\n。".repeat(2_000);
        let ev = SessionEvent::MessageAppended {
            seq: 7,
            timestamp_ms: 1_700_000_000_777,
            message_id: MessageId::new("msg-zh-long").unwrap(),
            role: "assistant".into(),
            content: long_content,
        };
        let line = encode_event(&ev);
        assert!(!line.contains('\n'));
        assert!(!line.contains('\r'));
        let decoded = decode_event(&line).unwrap();
        assert_eq!(decoded, ev);
    }

    #[test]
    fn invalid_approval_outcome_in_jsonl_maps_to_corrupt_log() {
        let line = r#"{"type":"approval/recorded","seq":0,"timestamp_ms":1,"call_id":null,"tool_name":"bash","outcome":"always","reason":null}"#;
        let err = decode_event(line).unwrap_err();
        assert_eq!(err.code, ErrorCode::CorruptLog);
    }

    #[test]
    fn rejects_corrupt_or_unknown_records() {
        for bad in [
            "",
            "not json",
            r#"{"type":"unknown/event","seq":0,"timestamp_ms":1}"#,
            r#"{"type":"session/started","seq":0,"timestamp_ms":1,"session_id":""}"#,
            r#"{"type":"session/started","seq":0,"timestamp_ms":1}"#,
            r#"{"type":"session/started","seq":0,"timestamp_ms":1,"session_id":"s1","extra":"x"}"#,
        ] {
            assert!(decode_event(bad).is_err(), "expected failure for {bad}");
        }
    }
}
