//! Pure-`std` bounded RFC-8259 JSON value, parser, and serializer for LSP framing and protocol
//! translation.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/lsp/lsp-stdio/src/framing.ts:22,82` (`JSON.stringify` / `JSON.parse`)
//!   - `upstream/dsh/packages/lsp/lsp-stdio/src/translate.ts:107-250` (untrusted JSON wire shapes)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/traps.txt:19-28` (recursion depth cap, element/byte DoS caps, checked
//!     arithmetic, zero panics on malformed/non-ASCII inputs)
//!   - `AGENTS.md` §6 (manual `Debug` redacts string values and object keys so paths, source text,
//!     and hover payloads never leak into logs)

use std::collections::BTreeMap;
use std::fmt;

use crate::error::{LspError, LspErrorCode};

/// Maximum JSON container nesting depth accepted during parsing and encoding (Bar v2 recursion cap).
pub const MAX_JSON_DEPTH: usize = 64;

/// Maximum total JSON nodes (scalars + container entries) accepted per document (DoS cap).
pub const MAX_JSON_NODES: usize = 65_536;

/// Maximum serialized/parsed JSON document size in bytes (matches `DEFAULT_MAX_MESSAGE_BYTES`).
pub const MAX_JSON_BYTES: usize = 16_000_000;

/// Pure-`std` JSON value with redacted `Debug`.
#[derive(Clone, PartialEq)]
pub enum LspJson {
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
    Array(Vec<LspJson>),
    /// Deterministically sorted JSON object.
    Object(BTreeMap<String, LspJson>),
}

impl fmt::Debug for LspJson {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Null => f.write_str("LspJson::Null"),
            Self::Bool(b) => write!(f, "LspJson::Bool({b})"),
            Self::Int(n) => write!(f, "LspJson::Int({n})"),
            Self::Float(v) => write!(f, "LspJson::Float({v})"),
            Self::String(s) => write!(f, "LspJson::String(<{} bytes>)", s.len()),
            Self::Array(items) => write!(f, "LspJson::Array(len={})", items.len()),
            Self::Object(map) => write!(f, "LspJson::Object(len={})", map.len()),
        }
    }
}

impl LspJson {
    /// Construct a JSON object from `(key, value)` pairs.
    pub fn object<I, K>(entries: I) -> Self
    where
        I: IntoIterator<Item = (K, LspJson)>,
        K: Into<String>,
    {
        Self::Object(entries.into_iter().map(|(k, v)| (k.into(), v)).collect())
    }

    /// Borrow as object map.
    pub fn as_object(&self) -> Option<&BTreeMap<String, LspJson>> {
        match self {
            Self::Object(map) => Some(map),
            _ => None,
        }
    }

    /// Borrow as array slice.
    pub fn as_array(&self) -> Option<&[LspJson]> {
        match self {
            Self::Array(items) => Some(items),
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

    /// Return boolean value.
    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(b) => Some(*b),
            _ => None,
        }
    }

    /// Return exact `i64` integer value.
    pub fn as_i64(&self) -> Option<i64> {
        match self {
            Self::Int(n) => Some(*n),
            _ => None,
        }
    }

    /// Return structural kind label without leaking payloads.
    pub const fn kind_name(&self) -> &'static str {
        match self {
            Self::Null => "null",
            Self::Bool(_) => "boolean",
            Self::Int(_) => "integer",
            Self::Float(_) => "number",
            Self::String(_) => "string",
            Self::Array(_) => "array",
            Self::Object(_) => "object",
        }
    }
}

/// Parse an RFC-8259 JSON document with bounded depth, node count, and byte length.
pub fn parse_json(input: &str) -> Result<LspJson, LspError> {
    let location = "harness-lsp::json::parse_json (upstream: lsp-stdio/src/framing.ts:82)";
    if input.len() > MAX_JSON_BYTES {
        return Err(LspError::new(
            LspErrorCode::LspMessageTooLarge,
            "JSON payload exceeds MAX_JSON_BYTES",
            format!("<= {MAX_JSON_BYTES} bytes"),
            format!("{} bytes", input.len()),
            location,
            "bound LSP JSON payloads to MAX_JSON_BYTES",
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
        return Err(parser.protocol_err("end of JSON document", "trailing token"));
    }
    Ok(value)
}

/// Serialize an [`LspJson`] value to compact UTF-8 JSON with depth and byte caps.
pub fn encode_json(value: &LspJson, max_bytes: usize) -> Result<String, LspError> {
    let location = "harness-lsp::json::encode_json (upstream: lsp-stdio/src/framing.ts:22)";
    let mut out = String::new();
    write_value(value, 0, max_bytes, &mut out, location)?;
    Ok(out)
}

fn push_checked(
    out: &mut String,
    piece: &str,
    max_bytes: usize,
    location: &'static str,
) -> Result<(), LspError> {
    let next = out.len().checked_add(piece.len()).ok_or_else(|| {
        LspError::new(
            LspErrorCode::LspMessageTooLarge,
            "encoded JSON byte count overflow",
            format!("<= {max_bytes} bytes"),
            "overflow",
            location,
            "reduce payload size",
        )
    })?;
    if next > max_bytes {
        return Err(LspError::new(
            LspErrorCode::LspMessageTooLarge,
            format!("encoded LSP JSON exceeds the {max_bytes}-byte limit"),
            format!("<= {max_bytes} bytes"),
            format!(">{max_bytes} bytes"),
            location,
            "reduce payload size or increase maxMessageBytes",
        ));
    }
    out.push_str(piece);
    Ok(())
}

fn write_value(
    value: &LspJson,
    depth: usize,
    max_bytes: usize,
    out: &mut String,
    location: &'static str,
) -> Result<(), LspError> {
    if depth > MAX_JSON_DEPTH {
        return Err(LspError::new(
            LspErrorCode::LspProtocolError,
            "JSON nesting depth exceeds MAX_JSON_DEPTH",
            format!("depth <= {MAX_JSON_DEPTH}"),
            format!("depth {depth}"),
            location,
            "reduce JSON nesting depth",
        ));
    }
    match value {
        LspJson::Null => push_checked(out, "null", max_bytes, location),
        LspJson::Bool(true) => push_checked(out, "true", max_bytes, location),
        LspJson::Bool(false) => push_checked(out, "false", max_bytes, location),
        LspJson::Int(n) => push_checked(out, &n.to_string(), max_bytes, location),
        LspJson::Float(v) => {
            if !v.is_finite() {
                return Err(LspError::new(
                    LspErrorCode::LspProtocolError,
                    "cannot encode non-finite float in LSP JSON",
                    "finite JSON number",
                    "non-finite float",
                    location,
                    "replace NaN or Infinity with a finite number",
                ));
            }
            let s = v.to_string();
            push_checked(out, &s, max_bytes, location)?;
            if !s.contains('.') && !s.contains('e') && !s.contains('E') {
                push_checked(out, ".0", max_bytes, location)?;
            }
            Ok(())
        }
        LspJson::String(s) => write_string(s, max_bytes, out, location),
        LspJson::Array(items) => {
            let next_depth = depth.checked_add(1).ok_or_else(|| {
                LspError::new(
                    LspErrorCode::LspProtocolError,
                    "JSON depth overflow",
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
        LspJson::Object(map) => {
            let next_depth = depth.checked_add(1).ok_or_else(|| {
                LspError::new(
                    LspErrorCode::LspProtocolError,
                    "JSON depth overflow",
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
                write_string(k, max_bytes, out, location)?;
                push_checked(out, ":", max_bytes, location)?;
                write_value(v, next_depth, max_bytes, out, location)?;
            }
            push_checked(out, "}", max_bytes, location)
        }
    }
}

fn write_string(
    s: &str,
    max_bytes: usize,
    out: &mut String,
    location: &'static str,
) -> Result<(), LspError> {
    push_checked(out, "\"", max_bytes, location)?;
    let mut buf = [0u8; 4];
    for ch in s.chars() {
        match ch {
            '"' => push_checked(out, "\\\"", max_bytes, location)?,
            '\\' => push_checked(out, "\\\\", max_bytes, location)?,
            '\x08' => push_checked(out, "\\b", max_bytes, location)?,
            '\x0c' => push_checked(out, "\\f", max_bytes, location)?,
            '\n' => push_checked(out, "\\n", max_bytes, location)?,
            '\r' => push_checked(out, "\\r", max_bytes, location)?,
            '\t' => push_checked(out, "\\t", max_bytes, location)?,
            c if (c as u32) < 0x20 => {
                let esc = format!("\\u{:04x}", c as u32);
                push_checked(out, &esc, max_bytes, location)?;
            }
            c => {
                let encoded = c.encode_utf8(&mut buf);
                push_checked(out, encoded, max_bytes, location)?;
            }
        }
    }
    push_checked(out, "\"", max_bytes, location)
}

struct Parser<'a> {
    bytes: &'a [u8],
    pos: usize,
    nodes: usize,
}

impl<'a> Parser<'a> {
    fn protocol_err(&self, expected: &str, found: &str) -> LspError {
        LspError::new(
            LspErrorCode::LspProtocolError,
            format!("LSP message body was not valid JSON at byte {}", self.pos),
            expected,
            found,
            "harness-lsp::json::parse_json (upstream: lsp-stdio/src/framing.ts:82)",
            "send a valid RFC-8259 JSON payload within depth and node bounds",
        )
    }

    fn bump_node(&mut self) -> Result<(), LspError> {
        self.nodes = self
            .nodes
            .checked_add(1)
            .ok_or_else(|| self.protocol_err("bounded JSON node count", "node count overflow"))?;
        if self.nodes > MAX_JSON_NODES {
            return Err(self.protocol_err(
                "<= MAX_JSON_NODES JSON nodes",
                "JSON node count exceeded limit",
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

    fn parse_value(&mut self, depth: usize) -> Result<LspJson, LspError> {
        if depth > MAX_JSON_DEPTH {
            return Err(self.protocol_err("JSON nesting <= MAX_JSON_DEPTH", "nesting depth exceeded"));
        }
        self.bump_node()?;
        self.skip_ws();
        let Some(b) = self.peek() else {
            return Err(self.protocol_err("JSON value", "unexpected end of input"));
        };
        match b {
            b'n' => self.parse_literal(b"null", LspJson::Null),
            b't' => self.parse_literal(b"true", LspJson::Bool(true)),
            b'f' => self.parse_literal(b"false", LspJson::Bool(false)),
            b'"' => self.parse_string().map(LspJson::String),
            b'[' => self.parse_array(depth),
            b'{' => self.parse_object(depth),
            b'-' | b'0'..=b'9' => self.parse_number(),
            _ => Err(self.protocol_err("JSON value", "unexpected byte")),
        }
    }

    fn parse_literal(&mut self, lit: &[u8], val: LspJson) -> Result<LspJson, LspError> {
        let end = self
            .pos
            .checked_add(lit.len())
            .ok_or_else(|| self.protocol_err("JSON literal", "offset overflow"))?;
        if self.bytes.get(self.pos..end) == Some(lit) {
            self.pos = end;
            Ok(val)
        } else {
            Err(self.protocol_err("JSON literal", "invalid literal"))
        }
    }

    fn parse_array(&mut self, depth: usize) -> Result<LspJson, LspError> {
        let next_depth = depth
            .checked_add(1)
            .ok_or_else(|| self.protocol_err("JSON nesting <= MAX_JSON_DEPTH", "depth overflow"))?;
        if next_depth > MAX_JSON_DEPTH {
            return Err(self.protocol_err("JSON nesting <= MAX_JSON_DEPTH", "nesting depth exceeded"));
        }
        self.pos = self.pos.saturating_add(1); // '['
        self.skip_ws();
        let mut items = Vec::new();
        if self.peek() == Some(b']') {
            self.pos = self.pos.saturating_add(1);
            return Ok(LspJson::Array(items));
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
                    return Ok(LspJson::Array(items));
                }
                _ => return Err(self.protocol_err("',' or ']'", "malformed array")),
            }
        }
    }

    fn parse_object(&mut self, depth: usize) -> Result<LspJson, LspError> {
        let next_depth = depth
            .checked_add(1)
            .ok_or_else(|| self.protocol_err("JSON nesting <= MAX_JSON_DEPTH", "depth overflow"))?;
        if next_depth > MAX_JSON_DEPTH {
            return Err(self.protocol_err("JSON nesting <= MAX_JSON_DEPTH", "nesting depth exceeded"));
        }
        self.pos = self.pos.saturating_add(1); // '{'
        self.skip_ws();
        let mut map = BTreeMap::new();
        if self.peek() == Some(b'}') {
            self.pos = self.pos.saturating_add(1);
            return Ok(LspJson::Object(map));
        }
        loop {
            self.skip_ws();
            if self.peek() != Some(b'"') {
                return Err(self.protocol_err("object key string", "non-string key"));
            }
            let key = self.parse_string()?;
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(self.protocol_err("':' after object key", "missing colon"));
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
                    return Ok(LspJson::Object(map));
                }
                _ => return Err(self.protocol_err("',' or '}'", "malformed object")),
            }
        }
    }

    fn parse_string(&mut self) -> Result<String, LspError> {
        self.pos = self.pos.saturating_add(1); // opening '"'
        let mut out = String::new();
        loop {
            let Some(&b) = self.bytes.get(self.pos) else {
                return Err(self.protocol_err("closing '\"'", "unterminated string"));
            };
            match b {
                b'"' => {
                    self.pos = self.pos.saturating_add(1);
                    return Ok(out);
                }
                b'\\' => {
                    self.pos = self.pos.saturating_add(1);
                    let Some(&esc) = self.bytes.get(self.pos) else {
                        return Err(self.protocol_err("escape sequence", "unterminated escape"));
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
                                if self.bytes.get(self.pos..self.pos.saturating_add(2))
                                    != Some(b"\\u")
                                {
                                    return Err(self.protocol_err(
                                        "low surrogate \\uXXXX",
                                        "lone high surrogate",
                                    ));
                                }
                                self.pos = self.pos.saturating_add(2);
                                let low = self.parse_hex4()?;
                                if !(0xDC00..=0xDFFF).contains(&low) {
                                    return Err(self.protocol_err(
                                        "low surrogate 0xDC00..=0xDFFF",
                                        "invalid surrogate pair",
                                    ));
                                }
                                let code = 0x10000u32
                                    + ((u32::from(unit - 0xD800)) << 10)
                                    + u32::from(low - 0xDC00);
                                let ch = char::from_u32(code).ok_or_else(|| {
                                    self.protocol_err("valid Unicode scalar", "invalid code point")
                                })?;
                                out.push(ch);
                            } else if (0xDC00..=0xDFFF).contains(&unit) {
                                return Err(self.protocol_err(
                                    "valid Unicode scalar",
                                    "unexpected low surrogate",
                                ));
                            } else {
                                let ch = char::from_u32(u32::from(unit)).ok_or_else(|| {
                                    self.protocol_err("valid Unicode scalar", "invalid code point")
                                })?;
                                out.push(ch);
                            }
                        }
                        _ => return Err(self.protocol_err("valid JSON escape", "unknown escape")),
                    }
                }
                0x00..=0x1F => {
                    return Err(self.protocol_err(
                        "escaped control character",
                        "unescaped control byte in string",
                    ));
                }
                _ => {
                    // Copy a contiguous run of raw UTF-8 bytes up to the next '"' / '\\' / control.
                    let start = self.pos;
                    while let Some(&c) = self.bytes.get(self.pos) {
                        if c == b'"' || c == b'\\' || c < 0x20 {
                            break;
                        }
                        self.pos = self.pos.saturating_add(1);
                    }
                    let slice = std::str::from_utf8(&self.bytes[start..self.pos])
                        .map_err(|_| self.protocol_err("valid UTF-8", "invalid UTF-8 sequence"))?;
                    out.push_str(slice);
                }
            }
        }
    }

    fn parse_hex4(&mut self) -> Result<u16, LspError> {
        let end = self
            .pos
            .checked_add(4)
            .ok_or_else(|| self.protocol_err("4 hex digits", "offset overflow"))?;
        let Some(slice) = self.bytes.get(self.pos..end) else {
            return Err(self.protocol_err("4 hex digits", "truncated \\u escape"));
        };
        let mut value = 0u16;
        for &b in slice {
            let digit = match b {
                b'0'..=b'9' => u16::from(b - b'0'),
                b'a'..=b'f' => u16::from(b - b'a' + 10),
                b'A'..=b'F' => u16::from(b - b'A' + 10),
                _ => return Err(self.protocol_err("hex digit", "invalid \\u escape digit")),
            };
            value = (value << 4) | digit;
        }
        self.pos = end;
        Ok(value)
    }

    fn parse_number(&mut self) -> Result<LspJson, LspError> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos = self.pos.saturating_add(1);
        }
        match self.peek() {
            Some(b'0') => {
                self.pos = self.pos.saturating_add(1);
                if matches!(self.peek(), Some(b'0'..=b'9')) {
                    return Err(self.protocol_err("JSON number without leading zero", "leading zero"));
                }
            }
            Some(b'1'..=b'9') => {
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos = self.pos.saturating_add(1);
                }
            }
            _ => return Err(self.protocol_err("digit", "invalid number")),
        }
        let mut is_float = false;
        if self.peek() == Some(b'.') {
            is_float = true;
            self.pos = self.pos.saturating_add(1);
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(self.protocol_err("fractional digits", "trailing decimal point"));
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
                return Err(self.protocol_err("exponent digits", "missing exponent digits"));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos = self.pos.saturating_add(1);
            }
        }
        let raw = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| self.protocol_err("ASCII number", "invalid UTF-8"))?;
        if !is_float {
            if let Ok(n) = raw.parse::<i64>() {
                return Ok(LspJson::Int(n));
            }
        }
        let f = raw
            .parse::<f64>()
            .map_err(|_| self.protocol_err("finite JSON number", "unparseable number"))?;
        if !f.is_finite() {
            return Err(self.protocol_err("finite JSON number", "non-finite number overflow"));
        }
        Ok(LspJson::Float(f))
    }
}
