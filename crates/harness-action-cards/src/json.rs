//! Pure-`std` bounded RFC-8259 JSON value, parser, and serializer for action-card payloads.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/interaction/action-cards/src/types.ts:9` (`ActionCardFields`)
//!   - `upstream/dsh/packages/interaction/action-cards/src/projection.ts:68-71` (`parsedJson`)
//!   - `upstream/dsh/packages/interaction/action-cards/src/index.ts:182` (`JSON.stringify(updates)`)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/traps.txt:19-28` (bounded recursion depth, node/byte DoS caps,
//!     checked arithmetic, zero panics on untrusted model JSON)
//!   - `AGENTS.md` §6 (manual `Debug` redacts string values and object keys)

use std::collections::BTreeMap;
use std::fmt;

use harness_types::json_escape;

use crate::error::{ActionCardError, ActionCardErrorCode};

/// Maximum JSON container nesting depth accepted during parsing and encoding (Bar v2).
pub const MAX_JSON_DEPTH: usize = 32;

/// Maximum total JSON nodes (scalars + container entries) accepted per document (DoS cap).
pub const MAX_JSON_NODES: usize = 16_384;

/// Maximum JSON document byte length accepted by `parse_json` / `encode_json` (DoS cap).
pub const MAX_JSON_BYTES: usize = 262_144;

/// Pure-`std` JSON value with redacted `Debug`.
#[derive(Clone, PartialEq)]
pub enum JsonValue {
    /// JSON `null`.
    Null,
    /// JSON boolean.
    Bool(bool),
    /// Exact JSON signed 64-bit integer.
    Int(i64),
    /// Finite IEEE-754 floating-point number.
    Float(f64),
    /// UTF-8 JSON string (redacted in `Debug`).
    String(String),
    /// Ordered JSON array.
    Array(Vec<JsonValue>),
    /// Deterministically sorted JSON object.
    Object(BTreeMap<String, JsonValue>),
}

impl fmt::Debug for JsonValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Null => f.write_str("JsonValue::Null"),
            Self::Bool(b) => write!(f, "JsonValue::Bool({b})"),
            Self::Int(n) => write!(f, "JsonValue::Int({n})"),
            Self::Float(v) => write!(f, "JsonValue::Float({v})"),
            Self::String(s) => write!(f, "JsonValue::String(<{} bytes>)", s.len()),
            Self::Array(items) => write!(f, "JsonValue::Array(len={})", items.len()),
            Self::Object(map) => write!(f, "JsonValue::Object(len={})", map.len()),
        }
    }
}

impl JsonValue {
    /// Borrow as object map.
    pub fn as_object(&self) -> Option<&BTreeMap<String, JsonValue>> {
        match self {
            Self::Object(map) => Some(map),
            _ => None,
        }
    }

    /// Borrow as string slice.
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::String(s) => Some(s.as_str()),
            _ => None,
        }
    }
}

/// Parse an RFC-8259 JSON document with bounded depth, node count, and byte length.
pub fn parse_json(input: &str) -> Result<JsonValue, ActionCardError> {
    let location = "harness-action-cards::json::parse_json (projection.ts:68)";
    if input.len() > MAX_JSON_BYTES {
        return Err(ActionCardError::new(
            ActionCardErrorCode::LimitExceeded,
            "JSON payload exceeds MAX_JSON_BYTES.",
            format!("<= {MAX_JSON_BYTES} bytes"),
            format!("{} bytes", input.len()),
            location,
            "bound action-card JSON block size",
        ));
    }
    let mut parser = Parser {
        bytes: input.as_bytes(),
        pos: 0,
        nodes: 0,
    };
    let value = parser.parse_value(0)?;
    parser.skip_ws();
    if parser.pos != parser.bytes.len() {
        return Err(parser.syntax_err("end of JSON document", "trailing token"));
    }
    Ok(value)
}

/// Serialize a [`JsonValue`] to compact UTF-8 JSON with depth and byte caps.
pub fn encode_json(value: &JsonValue, max_bytes: usize) -> Result<String, ActionCardError> {
    let location = "harness-action-cards::json::encode_json (index.ts:182)";
    let mut out = String::new();
    write_value(value, 0, max_bytes, &mut out, location)?;
    Ok(out)
}

pub(crate) fn push_checked(
    out: &mut String,
    piece: &str,
    max_bytes: usize,
    location: &'static str,
) -> Result<(), ActionCardError> {
    let next = out.len().checked_add(piece.len()).ok_or_else(|| {
        ActionCardError::new(
            ActionCardErrorCode::LimitExceeded,
            "Encoded JSON byte length overflowed.",
            format!("<= {max_bytes} bytes"),
            "overflow",
            location,
            "reduce payload size",
        )
    })?;
    if next > max_bytes {
        return Err(ActionCardError::new(
            ActionCardErrorCode::LimitExceeded,
            "Encoded JSON exceeds maximum byte limit.",
            format!("<= {max_bytes} bytes"),
            format!(">{max_bytes} bytes"),
            location,
            "reduce payload size",
        ));
    }
    out.push_str(piece);
    Ok(())
}

pub(crate) fn write_value(
    value: &JsonValue,
    depth: usize,
    max_bytes: usize,
    out: &mut String,
    location: &'static str,
) -> Result<(), ActionCardError> {
    if depth > MAX_JSON_DEPTH {
        return Err(ActionCardError::new(
            ActionCardErrorCode::JsonDepthExceeded,
            "JSON nesting depth exceeds MAX_JSON_DEPTH.",
            format!("depth <= {MAX_JSON_DEPTH}"),
            format!("depth {depth}"),
            location,
            "reduce JSON nesting depth",
        ));
    }
    match value {
        JsonValue::Null => push_checked(out, "null", max_bytes, location),
        JsonValue::Bool(true) => push_checked(out, "true", max_bytes, location),
        JsonValue::Bool(false) => push_checked(out, "false", max_bytes, location),
        JsonValue::Int(n) => push_checked(out, &n.to_string(), max_bytes, location),
        JsonValue::Float(v) => {
            if !v.is_finite() {
                return Err(ActionCardError::new(
                    ActionCardErrorCode::InvalidJson,
                    "Cannot encode non-finite float in JSON.",
                    "finite JSON number",
                    "non-finite float",
                    location,
                    "replace NaN or Infinity with a finite number",
                ));
            }
            push_checked(out, &v.to_string(), max_bytes, location)
        }
        JsonValue::String(s) => {
            let escaped = json_escape(s);
            push_checked(out, &escaped, max_bytes, location)
        }
        JsonValue::Array(items) => {
            let next_depth = depth.checked_add(1).ok_or_else(|| {
                ActionCardError::new(
                    ActionCardErrorCode::JsonDepthExceeded,
                    "JSON depth overflow.",
                    format!("depth <= {MAX_JSON_DEPTH}"),
                    "overflow",
                    location,
                    "reduce JSON nesting depth",
                )
            })?;
            push_checked(out, "[", max_bytes, location)?;
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    push_checked(out, ",", max_bytes, location)?;
                }
                write_value(item, next_depth, max_bytes, out, location)?;
            }
            push_checked(out, "]", max_bytes, location)
        }
        JsonValue::Object(map) => {
            let next_depth = depth.checked_add(1).ok_or_else(|| {
                ActionCardError::new(
                    ActionCardErrorCode::JsonDepthExceeded,
                    "JSON depth overflow.",
                    format!("depth <= {MAX_JSON_DEPTH}"),
                    "overflow",
                    location,
                    "reduce JSON nesting depth",
                )
            })?;
            push_checked(out, "{", max_bytes, location)?;
            for (i, (k, v)) in map.iter().enumerate() {
                if i > 0 {
                    push_checked(out, ",", max_bytes, location)?;
                }
                let escaped = json_escape(k);
                push_checked(out, &escaped, max_bytes, location)?;
                push_checked(out, ":", max_bytes, location)?;
                write_value(v, next_depth, max_bytes, out, location)?;
            }
            push_checked(out, "}", max_bytes, location)
        }
    }
}

struct Parser<'a> {
    bytes: &'a [u8],
    pos: usize,
    nodes: usize,
}

impl<'a> Parser<'a> {
    fn syntax_err(&self, expected: &str, found: &str) -> ActionCardError {
        ActionCardError::new(
            ActionCardErrorCode::InvalidJson,
            format!("Invalid JSON at byte {}.", self.pos),
            expected,
            found,
            "harness-action-cards::json::parse_json (projection.ts:68)",
            "provide valid RFC-8259 JSON within structural bounds",
        )
    }

    fn depth_err(&self) -> ActionCardError {
        ActionCardError::new(
            ActionCardErrorCode::JsonDepthExceeded,
            "JSON nesting depth exceeded MAX_JSON_DEPTH.",
            format!("depth <= {MAX_JSON_DEPTH}"),
            "nesting depth exceeded",
            "harness-action-cards::json::parse_json (projection.ts:68)",
            "reduce JSON nesting depth",
        )
    }

    fn bump_node(&mut self) -> Result<(), ActionCardError> {
        self.nodes = self.nodes.checked_add(1).ok_or_else(|| {
            ActionCardError::new(
                ActionCardErrorCode::LimitExceeded,
                "JSON node count overflowed.",
                format!("<= {MAX_JSON_NODES} nodes"),
                "overflow",
                "harness-action-cards::json::parse_json (projection.ts:68)",
                "reduce JSON payload complexity",
            )
        })?;
        if self.nodes > MAX_JSON_NODES {
            return Err(ActionCardError::new(
                ActionCardErrorCode::LimitExceeded,
                "JSON node count exceeded MAX_JSON_NODES.",
                format!("<= {MAX_JSON_NODES} nodes"),
                format!("{} nodes", self.nodes),
                "harness-action-cards::json::parse_json (projection.ts:68)",
                "reduce JSON payload complexity",
            ));
        }
        Ok(())
    }

    fn skip_ws(&mut self) {
        while let Some(&b) = self.bytes.get(self.pos) {
            if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
                self.pos = self.pos.saturating_add(1);
            } else {
                break;
            }
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn parse_value(&mut self, depth: usize) -> Result<JsonValue, ActionCardError> {
        if depth > MAX_JSON_DEPTH {
            return Err(self.depth_err());
        }
        self.bump_node()?;
        self.skip_ws();
        let Some(b) = self.peek() else {
            return Err(self.syntax_err("JSON value", "unexpected end of input"));
        };
        match b {
            b'n' => self.parse_literal(b"null", JsonValue::Null),
            b't' => self.parse_literal(b"true", JsonValue::Bool(true)),
            b'f' => self.parse_literal(b"false", JsonValue::Bool(false)),
            b'"' => self.parse_string().map(JsonValue::String),
            b'[' => self.parse_array(depth),
            b'{' => self.parse_object(depth),
            b'-' | b'0'..=b'9' => self.parse_number(),
            _ => Err(self.syntax_err("JSON value", "unexpected byte")),
        }
    }

    fn parse_literal(&mut self, lit: &[u8], val: JsonValue) -> Result<JsonValue, ActionCardError> {
        let end = self
            .pos
            .checked_add(lit.len())
            .ok_or_else(|| self.syntax_err("JSON literal", "offset overflow"))?;
        if self.bytes.get(self.pos..end) == Some(lit) {
            self.pos = end;
            Ok(val)
        } else {
            Err(self.syntax_err("JSON literal", "invalid literal"))
        }
    }

    fn parse_array(&mut self, depth: usize) -> Result<JsonValue, ActionCardError> {
        let next_depth = depth.checked_add(1).ok_or_else(|| self.depth_err())?;
        if next_depth > MAX_JSON_DEPTH {
            return Err(self.depth_err());
        }
        self.pos = self.pos.saturating_add(1);
        self.skip_ws();
        let mut items = Vec::new();
        if self.peek() == Some(b']') {
            self.pos = self.pos.saturating_add(1);
            return Ok(JsonValue::Array(items));
        }
        loop {
            let item = self.parse_value(next_depth)?;
            items.push(item);
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos = self.pos.saturating_add(1);
                }
                Some(b']') => {
                    self.pos = self.pos.saturating_add(1);
                    return Ok(JsonValue::Array(items));
                }
                _ => return Err(self.syntax_err("',' or ']'", "malformed array")),
            }
        }
    }

    fn parse_object(&mut self, depth: usize) -> Result<JsonValue, ActionCardError> {
        let next_depth = depth.checked_add(1).ok_or_else(|| self.depth_err())?;
        if next_depth > MAX_JSON_DEPTH {
            return Err(self.depth_err());
        }
        self.pos = self.pos.saturating_add(1);
        self.skip_ws();
        let mut map = BTreeMap::new();
        if self.peek() == Some(b'}') {
            self.pos = self.pos.saturating_add(1);
            return Ok(JsonValue::Object(map));
        }
        loop {
            self.skip_ws();
            if self.peek() != Some(b'"') {
                return Err(self.syntax_err("object key string", "non-string key"));
            }
            let key = self.parse_string()?;
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(self.syntax_err("':' after object key", "missing colon"));
            }
            self.pos = self.pos.saturating_add(1);
            let value = self.parse_value(next_depth)?;
            map.insert(key, value);
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos = self.pos.saturating_add(1);
                }
                Some(b'}') => {
                    self.pos = self.pos.saturating_add(1);
                    return Ok(JsonValue::Object(map));
                }
                _ => return Err(self.syntax_err("',' or '}'", "malformed object")),
            }
        }
    }

    fn parse_string(&mut self) -> Result<String, ActionCardError> {
        self.pos = self.pos.saturating_add(1);
        let mut out = String::new();
        loop {
            let Some(&b) = self.bytes.get(self.pos) else {
                return Err(self.syntax_err("closing '\"'", "unterminated string"));
            };
            match b {
                b'"' => {
                    self.pos = self.pos.saturating_add(1);
                    return Ok(out);
                }
                b'\\' => {
                    self.pos = self.pos.saturating_add(1);
                    let Some(&esc) = self.bytes.get(self.pos) else {
                        return Err(self.syntax_err("escape sequence", "unterminated escape"));
                    };
                    self.pos = self.pos.saturating_add(1);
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
                            let unit = self.parse_hex4()?;
                            if (0xD800..=0xDBFF).contains(&unit) {
                                let seq_end = self
                                    .pos
                                    .checked_add(2)
                                    .ok_or_else(|| self.syntax_err("low surrogate", "overflow"))?;
                                if self.bytes.get(self.pos..seq_end) != Some(b"\\u") {
                                    return Err(self.syntax_err(
                                        "low surrogate \\uXXXX",
                                        "lone high surrogate",
                                    ));
                                }
                                self.pos = seq_end;
                                let low = self.parse_hex4()?;
                                if !(0xDC00..=0xDFFF).contains(&low) {
                                    return Err(self.syntax_err(
                                        "low surrogate 0xDC00..=0xDFFF",
                                        "invalid surrogate pair",
                                    ));
                                }
                                let code = 0x10000u32
                                    + (u32::from(unit - 0xD800) << 10)
                                    + u32::from(low - 0xDC00);
                                let ch = char::from_u32(code).ok_or_else(|| {
                                    self.syntax_err("valid Unicode scalar", "invalid code point")
                                })?;
                                out.push(ch);
                            } else if (0xDC00..=0xDFFF).contains(&unit) {
                                return Err(self.syntax_err(
                                    "valid Unicode scalar",
                                    "unexpected low surrogate",
                                ));
                            } else {
                                let ch = char::from_u32(u32::from(unit)).ok_or_else(|| {
                                    self.syntax_err("valid Unicode scalar", "invalid code point")
                                })?;
                                out.push(ch);
                            }
                        }
                        _ => return Err(self.syntax_err("valid JSON escape", "unknown escape")),
                    }
                }
                0x00..=0x1F => {
                    return Err(self.syntax_err(
                        "escaped control character",
                        "unescaped control byte in string",
                    ));
                }
                _ => {
                    let start = self.pos;
                    while let Some(&c) = self.bytes.get(self.pos) {
                        if c == b'"' || c == b'\\' || c < 0x20 {
                            break;
                        }
                        self.pos = self.pos.saturating_add(1);
                    }
                    let slice = std::str::from_utf8(&self.bytes[start..self.pos])
                        .map_err(|_| self.syntax_err("valid UTF-8", "invalid UTF-8 sequence"))?;
                    out.push_str(slice);
                }
            }
        }
    }

    fn parse_hex4(&mut self) -> Result<u16, ActionCardError> {
        let end = self
            .pos
            .checked_add(4)
            .ok_or_else(|| self.syntax_err("4 hex digits", "offset overflow"))?;
        let Some(slice) = self.bytes.get(self.pos..end) else {
            return Err(self.syntax_err("4 hex digits", "truncated \\u escape"));
        };
        let mut value = 0u16;
        for &b in slice {
            let digit = match b {
                b'0'..=b'9' => u16::from(b - b'0'),
                b'a'..=b'f' => u16::from(b - b'a' + 10),
                b'A'..=b'F' => u16::from(b - b'A' + 10),
                _ => return Err(self.syntax_err("hex digit", "invalid \\u escape digit")),
            };
            value = (value << 4) | digit;
        }
        self.pos = end;
        Ok(value)
    }

    fn parse_number(&mut self) -> Result<JsonValue, ActionCardError> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos = self.pos.saturating_add(1);
        }
        match self.peek() {
            Some(b'0') => {
                self.pos = self.pos.saturating_add(1);
                if matches!(self.peek(), Some(b'0'..=b'9')) {
                    return Err(self.syntax_err("JSON number without leading zero", "leading zero"));
                }
            }
            Some(b'1'..=b'9') => {
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos = self.pos.saturating_add(1);
                }
            }
            _ => return Err(self.syntax_err("digit", "invalid number")),
        }
        let mut is_float = false;
        if self.peek() == Some(b'.') {
            is_float = true;
            self.pos = self.pos.saturating_add(1);
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(self.syntax_err("fractional digits", "trailing decimal point"));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos = self.pos.saturating_add(1);
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            is_float = true;
            self.pos = self.pos.saturating_add(1);
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos = self.pos.saturating_add(1);
            }
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(self.syntax_err("exponent digits", "missing exponent digits"));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos = self.pos.saturating_add(1);
            }
        }
        let raw = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| self.syntax_err("ASCII number", "non-UTF-8 number"))?;
        if !is_float {
            if let Ok(n) = raw.parse::<i64>() {
                return Ok(JsonValue::Int(n));
            }
        }
        let f = raw
            .parse::<f64>()
            .map_err(|_| self.syntax_err("finite JSON number", "unparseable number"))?;
        if !f.is_finite() {
            return Err(self.syntax_err("finite JSON number", "overflowed f64"));
        }
        Ok(JsonValue::Float(f))
    }
}
