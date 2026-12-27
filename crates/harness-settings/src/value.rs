//! Pure-`std` JSON-shaped setting value and RFC-8259 JSON encoder/decoder.
//!
//! Provenance:
//! - DSH: `upstream/dsh/packages/settings/settings/src/index.ts:132-164` (`cloneJsonShaped`:
//!   only plain objects, arrays, strings, finite numbers, booleans, and `null`).
//! - Own design (`own-design`): Pure-`std` `SettingValue` enum with deterministic `BTreeMap`
//!   ordering and RFC-8259 JSON round-trip (zero external dependencies).

use std::collections::BTreeMap;

use harness_types::{ErrorCode, HarnessError};

/// JSON-shaped configuration value (`null | bool | int | float | string | array | object`).
#[derive(Debug, Clone, PartialEq)]
pub enum SettingValue {
    Null,
    Bool(bool),
    Int(i64),
    Float(f64),
    String(String),
    Array(Vec<SettingValue>),
    Object(BTreeMap<String, SettingValue>),
}

impl SettingValue {
    /// Construct an empty JSON object value.
    pub fn empty_object() -> Self {
        Self::Object(BTreeMap::new())
    }

    /// Construct an object from `(key, value)` pairs.
    pub fn object<I, K>(entries: I) -> Self
    where
        I: IntoIterator<Item = (K, SettingValue)>,
        K: Into<String>,
    {
        Self::Object(entries.into_iter().map(|(k, v)| (k.into(), v)).collect())
    }

    /// Borrow as an object map if this value is [`SettingValue::Object`].
    pub fn as_object(&self) -> Option<&BTreeMap<String, SettingValue>> {
        match self {
            Self::Object(map) => Some(map),
            _ => None,
        }
    }

    /// Mutably borrow as an object map if this value is [`SettingValue::Object`].
    pub fn as_object_mut(&mut self) -> Option<&mut BTreeMap<String, SettingValue>> {
        match self {
            Self::Object(map) => Some(map),
            _ => None,
        }
    }

    /// Borrow as an array slice if this value is [`SettingValue::Array`].
    pub fn as_array(&self) -> Option<&[SettingValue]> {
        match self {
            Self::Array(items) => Some(items),
            _ => None,
        }
    }

    /// Borrow as string slice if this value is [`SettingValue::String`].
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::String(s) => Some(s.as_str()),
            _ => None,
        }
    }

    /// Return `bool` if this value is [`SettingValue::Bool`].
    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(b) => Some(*b),
            _ => None,
        }
    }

    /// Return `i64` if this value is [`SettingValue::Int`].
    pub fn as_i64(&self) -> Option<i64> {
        match self {
            Self::Int(n) => Some(*n),
            _ => None,
        }
    }

    /// Return `f64` if this value is [`SettingValue::Int`] or [`SettingValue::Float`].
    pub fn as_f64(&self) -> Option<f64> {
        match self {
            Self::Int(n) => Some(*n as f64),
            Self::Float(f) => Some(*f),
            _ => None,
        }
    }

    /// Look up a nested value by key path (`&["a", "b"]`).
    pub fn get_path(&self, path: &[&str]) -> Option<&SettingValue> {
        let mut cur = self;
        for &seg in path {
            match cur {
                Self::Object(map) => cur = map.get(seg)?,
                Self::Array(items) => {
                    let idx: usize = seg.parse().ok()?;
                    cur = items.get(idx)?;
                }
                _ => return None,
            }
        }
        Some(cur)
    }

    /// Return a structural kind label (never leaking string contents or secret values).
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

    /// Verify recursively that all floating-point values are finite (`!NaN && !Infinite`),
    /// matching DSH `cloneJsonShaped` (`upstream/dsh/packages/settings/settings/src/index.ts:140`).
    pub fn validate_json_shaped(&self) -> Result<(), HarnessError> {
        validate_json_shaped_at(self, "$")
    }

    /// Serialize to canonical JSON string (keys sorted deterministically via `BTreeMap`).
    ///
    /// Rejects non-finite floats (`NaN` / `Infinity`).
    pub fn to_json_string(&self) -> Result<String, HarnessError> {
        self.validate_json_shaped()?;
        let mut out = String::with_capacity(128);
        write_json(self, &mut out);
        Ok(out)
    }

    /// Parse a JSON string into [`SettingValue`].
    pub fn from_json_str(input: &str) -> Result<Self, HarnessError> {
        let mut parser = JsonParser::new(input);
        let value = parser.parse_value(0)?;
        parser.skip_ws();
        if parser.pos != parser.bytes.len() {
            return Err(parser.err("end of JSON document", "trailing characters"));
        }
        Ok(value)
    }
}

fn validate_json_shaped_at(value: &SettingValue, path: &str) -> Result<(), HarnessError> {
    match value {
        SettingValue::Float(f) if !f.is_finite() => Err(HarnessError::new(
            ErrorCode::InvalidInput,
            format!("finite JSON number at `{path}`"),
            format!("non-finite float at `{path}`"),
            "harness-settings::value::validate_json_shaped (upstream: packages/settings/settings/src/index.ts:140)",
            "replace NaN or Infinity with a finite numeric value",
        )),
        SettingValue::Array(items) => {
            for (i, item) in items.iter().enumerate() {
                validate_json_shaped_at(item, &format!("{path}[{i}]"))?;
            }
            Ok(())
        }
        SettingValue::Object(map) => {
            for (k, v) in map {
                validate_json_shaped_at(v, &format!("{path}.{k}"))?;
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

fn write_json(value: &SettingValue, out: &mut String) {
    match value {
        SettingValue::Null => out.push_str("null"),
        SettingValue::Bool(true) => out.push_str("true"),
        SettingValue::Bool(false) => out.push_str("false"),
        SettingValue::Int(n) => out.push_str(&n.to_string()),
        SettingValue::Float(f) => {
            let s = f.to_string();
            out.push_str(&s);
            if !s.contains('.') && !s.contains('e') && !s.contains('E') {
                out.push_str(".0");
            }
        }
        SettingValue::String(s) => write_json_string(s, out),
        SettingValue::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_json(item, out);
            }
            out.push(']');
        }
        SettingValue::Object(map) => {
            out.push('{');
            for (i, (k, v)) in map.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_json_string(k, out);
                out.push(':');
                write_json(v, out);
            }
            out.push('}');
        }
    }
}

fn write_json_string(s: &str, out: &mut String) {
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

const MAX_JSON_DEPTH: usize = 64;

struct JsonParser<'a> {
    input: &'a str,
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonParser<'a> {
    fn new(input: &'a str) -> Self {
        Self {
            input,
            bytes: input.as_bytes(),
            pos: 0,
        }
    }

    fn err(&self, expected: &str, found: impl Into<String>) -> HarnessError {
        HarnessError::new(
            ErrorCode::SerializationError,
            expected,
            found,
            format!("harness-settings::value::from_json_str at byte {}", self.pos),
            "supply valid RFC-8259 JSON",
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

    fn parse_value(&mut self, depth: usize) -> Result<SettingValue, HarnessError> {
        if depth > MAX_JSON_DEPTH {
            return Err(self.err("JSON nesting depth <= 64", "depth limit exceeded"));
        }
        self.skip_ws();
        match self.peek() {
            Some(b'n') => {
                if self.bytes[self.pos..].starts_with(b"null") {
                    self.pos += 4;
                    Ok(SettingValue::Null)
                } else {
                    Err(self.err("null", "invalid token"))
                }
            }
            Some(b't') => {
                if self.bytes[self.pos..].starts_with(b"true") {
                    self.pos += 4;
                    Ok(SettingValue::Bool(true))
                } else {
                    Err(self.err("true", "invalid token"))
                }
            }
            Some(b'f') => {
                if self.bytes[self.pos..].starts_with(b"false") {
                    self.pos += 5;
                    Ok(SettingValue::Bool(false))
                } else {
                    Err(self.err("false", "invalid token"))
                }
            }
            Some(b'"') => Ok(SettingValue::String(self.parse_string()?)),
            Some(b'[') => self.parse_array(depth + 1),
            Some(b'{') => self.parse_object(depth + 1),
            Some(b'-' | b'0'..=b'9') => self.parse_number(),
            Some(_) => Err(self.err("JSON value", "unexpected character")),
            None => Err(self.err("JSON value", "end of input")),
        }
    }

    fn parse_array(&mut self, depth: usize) -> Result<SettingValue, HarnessError> {
        self.pos += 1; // '['
        let mut items = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(SettingValue::Array(items));
        }
        loop {
            items.push(self.parse_value(depth)?);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    break;
                }
                _ => return Err(self.err("',' or ']'", "unexpected token in array")),
            }
        }
        Ok(SettingValue::Array(items))
    }

    fn parse_object(&mut self, depth: usize) -> Result<SettingValue, HarnessError> {
        self.pos += 1; // '{'
        let mut map = BTreeMap::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(SettingValue::Object(map));
        }
        loop {
            self.skip_ws();
            if self.peek() != Some(b'"') {
                return Err(self.err("JSON object key string", "non-string key"));
            }
            let key = self.parse_string()?;
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(self.err("':' after object key", "missing ':'"));
            }
            self.pos += 1;
            let value = self.parse_value(depth)?;
            map.insert(key, value);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    break;
                }
                _ => return Err(self.err("',' or '}'", "unexpected token in object")),
            }
        }
        Ok(SettingValue::Object(map))
    }

    fn parse_number(&mut self) -> Result<SettingValue, HarnessError> {
        let start = self.pos;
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
            _ => return Err(self.err("JSON number digit", "invalid number")),
        }
        let mut is_float = false;
        if self.peek() == Some(b'.') {
            is_float = true;
            self.pos += 1;
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(self.err("digit after '.'", "invalid fractional number"));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            is_float = true;
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(self.err("exponent digits", "invalid exponent"));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        let raw = &self.input[start..self.pos];
        if !is_float {
            if let Ok(i) = raw.parse::<i64>() {
                return Ok(SettingValue::Int(i));
            }
        }
        let f = raw
            .parse::<f64>()
            .map_err(|_| self.err("finite JSON number", "unparseable number"))?;
        if !f.is_finite() {
            return Err(self.err("finite JSON number", "number out of range"));
        }
        Ok(SettingValue::Float(f))
    }

    fn parse_string(&mut self) -> Result<String, HarnessError> {
        self.pos += 1; // '"'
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
                        .ok_or_else(|| self.err("escape char", "end of input"))?;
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
                                if !self.bytes[self.pos..].starts_with(b"\\u") {
                                    return Err(self.err("low surrogate", "unpaired high surrogate"));
                                }
                                self.pos += 2;
                                let low = self.parse_hex4()?;
                                if !(0xDC00..=0xDFFF).contains(&low) {
                                    return Err(self.err("low surrogate", "invalid low surrogate"));
                                }
                                let scalar = 0x10000
                                    + (((code_unit as u32 - 0xD800) << 10)
                                        | (low as u32 - 0xDC00));
                                let ch = char::from_u32(scalar)
                                    .ok_or_else(|| self.err("unicode scalar", "invalid surrogate"))?;
                                out.push(ch);
                            } else if (0xDC00..=0xDFFF).contains(&code_unit) {
                                return Err(self.err("unicode scalar", "unpaired low surrogate"));
                            } else {
                                let ch = char::from_u32(code_unit as u32)
                                    .ok_or_else(|| self.err("unicode scalar", "invalid escape"))?;
                                out.push(ch);
                            }
                        }
                        _ => return Err(self.err("valid JSON escape", "invalid escape")),
                    }
                }
                c if c < 0x20 => {
                    return Err(self.err("escaped control char", "raw control character"));
                }
                _ => {
                    let ch = self.input[self.pos..]
                        .chars()
                        .next()
                        .ok_or_else(|| self.err("UTF-8 char", "end of input"))?;
                    out.push(ch);
                    self.pos += ch.len_utf8();
                }
            }
        }
        Err(self.err("closing '\"'", "unterminated string"))
    }

    fn parse_hex4(&mut self) -> Result<u16, HarnessError> {
        let Some(raw) = self.bytes.get(self.pos..self.pos + 4) else {
            return Err(self.err("4 hex digits", "truncated \\u escape"));
        };
        let mut val: u16 = 0;
        for &b in raw {
            let digit = match b {
                b'0'..=b'9' => (b - b'0') as u16,
                b'a'..=b'f' => (b - b'a' + 10) as u16,
                b'A'..=b'F' => (b - b'A' + 10) as u16,
                _ => return Err(self.err("4 hex digits", "invalid hex escape")),
            };
            val = (val << 4) | digit;
        }
        self.pos += 4;
        Ok(val)
    }
}

impl From<&str> for SettingValue {
    fn from(s: &str) -> Self {
        Self::String(s.to_owned())
    }
}

impl From<String> for SettingValue {
    fn from(s: String) -> Self {
        Self::String(s)
    }
}

impl From<bool> for SettingValue {
    fn from(b: bool) -> Self {
        Self::Bool(b)
    }
}

impl From<i64> for SettingValue {
    fn from(n: i64) -> Self {
        Self::Int(n)
    }
}

impl From<f64> for SettingValue {
    fn from(f: f64) -> Self {
        Self::Float(f)
    }
}
