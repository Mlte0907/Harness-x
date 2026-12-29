//! Pure-`std` bounded RFC-8259 JSON escaping, value representation, parser, and serializer.
//!
//! Single source of truth sunk from `harness-action-cards`, `harness-user-questions`, and
//! `harness-lsp` (`docs/tasks/M2-batch23.yaml` M2-056 / batch22 A1).
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/interaction/action-cards/src/projection.ts:68-71` & `index.ts:182`
//!   - `upstream/dsh/packages/interaction/user-questions/src/projection.ts:135-192` & `index.ts:233-236`
//!   - `upstream/dsh/packages/lsp/lsp-stdio/src/framing.ts:22,82` & `translate.ts:107-250`
//!   - `upstream/dsh/packages/credentials/credentials-local/src/index.ts:183,269` (`uniqueKeys: true`
//!     strict duplicate-key rejection projected into single-pass JSON parsing, `M2-batch37` M2-086)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/traps.txt:19-28` (parameterized recursion depth, node/byte DoS caps,
//!     checked arithmetic, zero panics on malformed/non-ASCII inputs)
//!   - `AGENTS.md` §6 (structured five-field [`JsonError`] convertible to [`HarnessError`]; manual
//!     `Debug` on [`JsonValue`] redacts string contents and object keys)

use std::collections::BTreeMap;
use std::fmt;

use crate::error::{ErrorCode, HarnessError};

/// Default maximum JSON container nesting depth (Bar v2 recursion cap).
pub const DEFAULT_MAX_JSON_DEPTH: usize = 32;

/// Default maximum total JSON nodes (scalars + containers) accepted per document (DoS cap).
pub const DEFAULT_MAX_JSON_NODES: usize = 16_384;

/// Default maximum JSON document byte length accepted per parse/encode call (DoS cap).
pub const DEFAULT_MAX_JSON_BYTES: usize = 262_144;

/// Parameterized resource limits for bounded JSON parsing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct JsonLimits {
    /// Maximum container nesting depth.
    pub max_depth: usize,
    /// Maximum total parsed JSON value nodes.
    pub max_nodes: usize,
    /// Maximum input byte length.
    pub max_bytes: usize,
    /// When `true`, reject duplicate decoded object keys at any nesting level
    /// during the single parse pass (`JsonErrorKind::DuplicateKey`). Defaults
    /// to `false` (RFC-8259 last-key-wins).
    pub strict_duplicate_keys: bool,
}

impl JsonLimits {
    /// Construct custom parsing limits (`strict_duplicate_keys` defaults to `false`).
    pub const fn new(max_depth: usize, max_nodes: usize, max_bytes: usize) -> Self {
        Self {
            max_depth,
            max_nodes,
            max_bytes,
            strict_duplicate_keys: false,
        }
    }

    /// Enable or disable single-pass strict duplicate object key rejection.
    pub const fn with_strict_duplicate_keys(mut self, enabled: bool) -> Self {
        self.strict_duplicate_keys = enabled;
        self
    }
}

impl Default for JsonLimits {
    fn default() -> Self {
        Self {
            max_depth: DEFAULT_MAX_JSON_DEPTH,
            max_nodes: DEFAULT_MAX_JSON_NODES,
            max_bytes: DEFAULT_MAX_JSON_BYTES,
            strict_duplicate_keys: false,
        }
    }
}

/// Parameterized options for bounded compact JSON encoding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct JsonEncodeOptions {
    /// Maximum container nesting depth.
    pub max_depth: usize,
    /// Maximum output byte length.
    pub max_bytes: usize,
    /// When `true`, integral `JsonValue::Float` values append `.0` so they stay JSON floats
    /// (preserving `harness-lsp` wire compatibility).
    pub float_decimal_point: bool,
}

impl JsonEncodeOptions {
    /// Construct encoding options with explicit depth and output byte limits.
    pub const fn new(max_depth: usize, max_bytes: usize) -> Self {
        Self {
            max_depth,
            max_bytes,
            float_decimal_point: false,
        }
    }

    /// Enable or disable `.0` suffix on integral [`JsonValue::Float`] values.
    pub const fn with_float_decimal_point(mut self, enabled: bool) -> Self {
        self.float_decimal_point = enabled;
        self
    }
}

impl Default for JsonEncodeOptions {
    fn default() -> Self {
        Self::new(DEFAULT_MAX_JSON_DEPTH, DEFAULT_MAX_JSON_BYTES)
    }
}

/// Machine-routable failure class for bounded JSON parsing and encoding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JsonErrorKind {
    /// Input or encoded output exceeded `max_bytes` (or length arithmetic overflowed).
    ByteLimitExceeded {
        /// Configured byte limit.
        limit: usize,
        /// Observed byte count when representable without overflow.
        actual: Option<usize>,
    },
    /// Container nesting exceeded `max_depth` (or depth arithmetic overflowed).
    DepthLimitExceeded {
        /// Configured depth limit.
        limit: usize,
        /// Observed depth when representable without overflow.
        depth: Option<usize>,
    },
    /// Total parsed JSON value nodes exceeded `max_nodes` (or counter overflowed).
    NodeLimitExceeded {
        /// Configured node limit.
        limit: usize,
        /// Observed node count when representable without overflow.
        nodes: Option<usize>,
    },
    /// RFC-8259 syntax violation at byte offset `pos`.
    Syntax {
        /// Byte offset where parsing failed.
        pos: usize,
        /// Expected grammar construct.
        expected: &'static str,
        /// Observed invalid token/condition (never contains raw user payload).
        found: &'static str,
    },
    /// Duplicate decoded object key encountered while `strict_duplicate_keys` is enabled.
    /// Never stores or echoes key text.
    DuplicateKey {
        /// Byte offset of the duplicate key's opening `"` in the input.
        pos: usize,
        /// 1-based container nesting depth of the object holding the duplicate key.
        depth: usize,
        /// UTF-8 byte length of the decoded duplicate key (never the key text).
        key_bytes: usize,
    },
    /// Attempted to encode a `NaN` or infinite `f64`.
    NonFiniteFloat,
}

/// Structured five-field error returned by bounded JSON parsing and encoding.
#[derive(Clone, PartialEq, Eq)]
pub struct JsonError {
    /// Coarse HarnessX error code.
    pub code: ErrorCode,
    /// Fine-grained JSON failure classification for caller error-code mapping.
    pub kind: JsonErrorKind,
    /// Human-readable summary (never embeds raw JSON string payloads).
    pub message: String,
    /// Expected precondition or grammar construct.
    pub expected: String,
    /// Observed condition (redacted).
    pub found: String,
    /// Module/function provenance location.
    pub location: String,
    /// Actionable fix hint.
    pub fix_hint: &'static str,
}

impl JsonError {
    /// Construct a structured [`JsonError`].
    pub fn new(
        code: ErrorCode,
        kind: JsonErrorKind,
        message: impl Into<String>,
        expected: impl Into<String>,
        found: impl Into<String>,
        location: impl Into<String>,
        fix_hint: &'static str,
    ) -> Self {
        Self {
            code,
            kind,
            message: message.into(),
            expected: expected.into(),
            found: found.into(),
            location: location.into(),
            fix_hint,
        }
    }

    /// Convert into a workspace-standard five-field [`HarnessError`].
    pub fn into_harness_error(self) -> HarnessError {
        HarnessError::new(
            self.code,
            self.expected,
            self.found,
            self.location,
            self.fix_hint,
        )
    }
}

impl fmt::Debug for JsonError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("JsonError")
            .field("code", &self.code)
            .field("kind", &self.kind)
            .field("location", &self.location)
            .finish()
    }
}

impl fmt::Display for JsonError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "[{}] {}: expected {}, found {} at {} (hint: {})",
            self.code, self.message, self.expected, self.found, self.location, self.fix_hint
        )
    }
}

impl std::error::Error for JsonError {}

impl From<JsonError> for HarnessError {
    fn from(value: JsonError) -> Self {
        value.into_harness_error()
    }
}

/// Pure-`std` JSON value with redacted `Debug` (never prints string values or object keys).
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
    /// Construct a JSON object from `(key, value)` pairs.
    pub fn object<I, K>(entries: I) -> Self
    where
        I: IntoIterator<Item = (K, JsonValue)>,
        K: Into<String>,
    {
        Self::Object(entries.into_iter().map(|(k, v)| (k.into(), v)).collect())
    }

    /// Borrow as object map.
    pub fn as_object(&self) -> Option<&BTreeMap<String, JsonValue>> {
        match self {
            Self::Object(map) => Some(map),
            _ => None,
        }
    }

    /// Borrow as array slice.
    pub fn as_array(&self) -> Option<&[JsonValue]> {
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

/// RFC 8259 JSON string escaping (quoted), matching `JSON.stringify`.
pub fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len().saturating_add(2));
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{0008}' => out.push_str("\\b"),
            '\u{000c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Append `piece` to `out` with checked byte-limit enforcement.
pub fn push_checked_json(out: &mut String, piece: &str, max_bytes: usize) -> Result<(), JsonError> {
    let location = "harness-types::json::push_checked_json";
    let next = out.len().checked_add(piece.len()).ok_or_else(|| {
        JsonError::new(
            ErrorCode::SerializationError,
            JsonErrorKind::ByteLimitExceeded {
                limit: max_bytes,
                actual: None,
            },
            "Encoded JSON byte length overflowed.",
            format!("<= {max_bytes} bytes"),
            "overflow",
            location,
            "reduce JSON payload size",
        )
    })?;
    if next > max_bytes {
        return Err(JsonError::new(
            ErrorCode::SerializationError,
            JsonErrorKind::ByteLimitExceeded {
                limit: max_bytes,
                actual: Some(next),
            },
            format!("Encoded JSON exceeds the {max_bytes}-byte limit."),
            format!("<= {max_bytes} bytes"),
            format!("{next} bytes"),
            location,
            "reduce JSON payload size or raise max_bytes",
        ));
    }
    out.push_str(piece);
    Ok(())
}

/// Append `value` as a quoted RFC-8259 JSON string directly into `out`, failing fast at `max_bytes`.
pub fn push_escaped_json(out: &mut String, value: &str, max_bytes: usize) -> Result<(), JsonError> {
    push_checked_json(out, "\"", max_bytes)?;
    let mut buf = [0u8; 4];
    for ch in value.chars() {
        match ch {
            '"' => push_checked_json(out, "\\\"", max_bytes)?,
            '\\' => push_checked_json(out, "\\\\", max_bytes)?,
            '\u{0008}' => push_checked_json(out, "\\b", max_bytes)?,
            '\u{000c}' => push_checked_json(out, "\\f", max_bytes)?,
            '\n' => push_checked_json(out, "\\n", max_bytes)?,
            '\r' => push_checked_json(out, "\\r", max_bytes)?,
            '\t' => push_checked_json(out, "\\t", max_bytes)?,
            c if (c as u32) < 0x20 => {
                let esc = format!("\\u{:04x}", c as u32);
                push_checked_json(out, &esc, max_bytes)?;
            }
            c => {
                let encoded = c.encode_utf8(&mut buf);
                push_checked_json(out, encoded, max_bytes)?;
            }
        }
    }
    push_checked_json(out, "\"", max_bytes)
}

/// Parse an RFC-8259 JSON document with parameterized depth, node count, and byte limits.
pub fn parse_json_with_limits(input: &str, limits: JsonLimits) -> Result<JsonValue, JsonError> {
    let location = "harness-types::json::parse_json_with_limits";
    if input.len() > limits.max_bytes {
        return Err(JsonError::new(
            ErrorCode::InvalidInput,
            JsonErrorKind::ByteLimitExceeded {
                limit: limits.max_bytes,
                actual: Some(input.len()),
            },
            format!("JSON payload exceeds {}-byte limit.", limits.max_bytes),
            format!("<= {} bytes", limits.max_bytes),
            format!("{} bytes", input.len()),
            location,
            "bound JSON payload size",
        ));
    }
    let mut parser = Parser {
        bytes: input.as_bytes(),
        pos: 0,
        nodes: 0,
        limits,
    };
    let value = parser.parse_value(0)?;
    parser.skip_ws();
    if parser.pos != parser.bytes.len() {
        return Err(parser.syntax_err("end of JSON document", "trailing token"));
    }
    Ok(value)
}

/// Serialize a [`JsonValue`] to compact UTF-8 JSON with parameterized depth and byte limits.
pub fn encode_json_with_options(
    value: &JsonValue,
    options: JsonEncodeOptions,
) -> Result<String, JsonError> {
    let mut out = String::new();
    write_json_value(value, 0, options, &mut out)?;
    Ok(out)
}

/// Write a [`JsonValue`] into `out` starting at nesting `depth`, enforcing [`JsonEncodeOptions`].
pub fn write_json_value(
    value: &JsonValue,
    depth: usize,
    options: JsonEncodeOptions,
    out: &mut String,
) -> Result<(), JsonError> {
    let location = "harness-types::json::write_json_value";
    if depth > options.max_depth {
        return Err(JsonError::new(
            ErrorCode::SerializationError,
            JsonErrorKind::DepthLimitExceeded {
                limit: options.max_depth,
                depth: Some(depth),
            },
            format!(
                "JSON nesting depth exceeds maximum depth {}.",
                options.max_depth
            ),
            format!("depth <= {}", options.max_depth),
            format!("depth {depth}"),
            location,
            "reduce JSON nesting depth",
        ));
    }
    match value {
        JsonValue::Null => push_checked_json(out, "null", options.max_bytes),
        JsonValue::Bool(true) => push_checked_json(out, "true", options.max_bytes),
        JsonValue::Bool(false) => push_checked_json(out, "false", options.max_bytes),
        JsonValue::Int(n) => push_checked_json(out, &n.to_string(), options.max_bytes),
        JsonValue::Float(v) => {
            if !v.is_finite() {
                return Err(JsonError::new(
                    ErrorCode::SerializationError,
                    JsonErrorKind::NonFiniteFloat,
                    "Cannot encode non-finite float in JSON.",
                    "finite JSON number",
                    "non-finite float",
                    location,
                    "replace NaN or Infinity with a finite number",
                ));
            }
            let s = v.to_string();
            push_checked_json(out, &s, options.max_bytes)?;
            if options.float_decimal_point && !s.contains('.') && !s.contains('e') && !s.contains('E') {
                push_checked_json(out, ".0", options.max_bytes)?;
            }
            Ok(())
        }
        JsonValue::String(s) => push_escaped_json(out, s, options.max_bytes),
        JsonValue::Array(items) => {
            let next_depth = depth.checked_add(1).ok_or_else(|| {
                JsonError::new(
                    ErrorCode::SerializationError,
                    JsonErrorKind::DepthLimitExceeded {
                        limit: options.max_depth,
                        depth: None,
                    },
                    "JSON nesting depth overflow.",
                    format!("depth <= {}", options.max_depth),
                    "overflow",
                    location,
                    "reduce JSON nesting depth",
                )
            })?;
            push_checked_json(out, "[", options.max_bytes)?;
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    push_checked_json(out, ",", options.max_bytes)?;
                }
                write_json_value(item, next_depth, options, out)?;
            }
            push_checked_json(out, "]", options.max_bytes)
        }
        JsonValue::Object(map) => {
            let next_depth = depth.checked_add(1).ok_or_else(|| {
                JsonError::new(
                    ErrorCode::SerializationError,
                    JsonErrorKind::DepthLimitExceeded {
                        limit: options.max_depth,
                        depth: None,
                    },
                    "JSON nesting depth overflow.",
                    format!("depth <= {}", options.max_depth),
                    "overflow",
                    location,
                    "reduce JSON nesting depth",
                )
            })?;
            push_checked_json(out, "{", options.max_bytes)?;
            for (i, (k, v)) in map.iter().enumerate() {
                if i > 0 {
                    push_checked_json(out, ",", options.max_bytes)?;
                }
                push_escaped_json(out, k, options.max_bytes)?;
                push_checked_json(out, ":", options.max_bytes)?;
                write_json_value(v, next_depth, options, out)?;
            }
            push_checked_json(out, "}", options.max_bytes)
        }
    }
}

struct Parser<'a> {
    bytes: &'a [u8],
    pos: usize,
    nodes: usize,
    limits: JsonLimits,
}

impl<'a> Parser<'a> {
    fn syntax_err(&self, expected: &'static str, found: &'static str) -> JsonError {
        JsonError::new(
            ErrorCode::InvalidInput,
            JsonErrorKind::Syntax {
                pos: self.pos,
                expected,
                found,
            },
            format!("Invalid JSON at byte {}.", self.pos),
            expected,
            found,
            "harness-types::json::parse_json_with_limits",
            "supply valid RFC-8259 JSON within depth and node bounds",
        )
    }

    fn depth_err(&self, depth: Option<usize>) -> JsonError {
        JsonError::new(
            ErrorCode::InvalidInput,
            JsonErrorKind::DepthLimitExceeded {
                limit: self.limits.max_depth,
                depth,
            },
            format!(
                "JSON nesting depth exceeded maximum depth {}.",
                self.limits.max_depth
            ),
            format!("depth <= {}", self.limits.max_depth),
            match depth {
                Some(d) => format!("depth {d}"),
                None => "depth overflow".to_owned(),
            },
            "harness-types::json::parse_json_with_limits",
            "reduce JSON nesting depth",
        )
    }

    fn bump_node(&mut self) -> Result<(), JsonError> {
        let location = "harness-types::json::parse_json_with_limits";
        self.nodes = self.nodes.checked_add(1).ok_or_else(|| {
            JsonError::new(
                ErrorCode::InvalidInput,
                JsonErrorKind::NodeLimitExceeded {
                    limit: self.limits.max_nodes,
                    nodes: None,
                },
                "JSON node count overflowed.",
                format!("<= {} nodes", self.limits.max_nodes),
                "node overflow",
                location,
                "reduce JSON payload complexity",
            )
        })?;
        if self.nodes > self.limits.max_nodes {
            return Err(JsonError::new(
                ErrorCode::InvalidInput,
                JsonErrorKind::NodeLimitExceeded {
                    limit: self.limits.max_nodes,
                    nodes: Some(self.nodes),
                },
                format!("JSON node count exceeded limit {}.", self.limits.max_nodes),
                format!("<= {} nodes", self.limits.max_nodes),
                format!("{} nodes", self.nodes),
                location,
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

    fn parse_value(&mut self, depth: usize) -> Result<JsonValue, JsonError> {
        if depth > self.limits.max_depth {
            return Err(self.depth_err(Some(depth)));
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

    fn parse_literal(&mut self, lit: &[u8], val: JsonValue) -> Result<JsonValue, JsonError> {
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

    fn parse_array(&mut self, depth: usize) -> Result<JsonValue, JsonError> {
        let next_depth = depth
            .checked_add(1)
            .ok_or_else(|| self.depth_err(None))?;
        if next_depth > self.limits.max_depth {
            return Err(self.depth_err(Some(next_depth)));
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

    fn parse_object(&mut self, depth: usize) -> Result<JsonValue, JsonError> {
        let next_depth = depth
            .checked_add(1)
            .ok_or_else(|| self.depth_err(None))?;
        if next_depth > self.limits.max_depth {
            return Err(self.depth_err(Some(next_depth)));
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
            let key_pos = self.pos;
            let key = self.parse_string()?;
            if self.limits.strict_duplicate_keys && map.contains_key(&key) {
                let key_bytes = key.len();
                return Err(JsonError::new(
                    ErrorCode::InvalidInput,
                    JsonErrorKind::DuplicateKey {
                        pos: key_pos,
                        depth: next_depth,
                        key_bytes,
                    },
                    format!("Duplicate JSON object key at byte {key_pos}."),
                    "unique object keys at every JSON nesting level",
                    format!(
                        "duplicate key at pos={key_pos}, depth={next_depth}, key_bytes={key_bytes}"
                    ),
                    "harness-types::json::parse_json_with_limits",
                    "remove duplicate JSON object keys",
                ));
            }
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

    fn parse_string(&mut self) -> Result<String, JsonError> {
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

    fn parse_hex4(&mut self) -> Result<u16, JsonError> {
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

    fn parse_number(&mut self) -> Result<JsonValue, JsonError> {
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
            .map_err(|_| self.syntax_err("ASCII number", "invalid UTF-8"))?;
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escapes_rfc8259_and_matches_streaming_escape() {
        let sample = "a\"b\\c\nd\r\t\u{0008}\u{000c}\u{0001}e中文🚀";
        let escaped = json_escape(sample);
        assert_eq!(
            escaped,
            "\"a\\\"b\\\\c\\nd\\r\\t\\b\\f\\u0001e中文🚀\""
        );
        let mut streamed = String::new();
        push_escaped_json(&mut streamed, sample, 1024).unwrap();
        assert_eq!(streamed, escaped);
    }

    #[test]
    fn parses_and_encodes_surrogate_pairs_non_ascii_and_numbers() {
        let limits = JsonLimits::default();
        let val = parse_json_with_limits(
            r#"{"emoji":"\uD83D\uDE80","zh":"你好世界","min":-9223372036854775808,"max":9223372036854775807,"flt":1.25,"arr":[true,false,null]}"#,
            limits,
        )
        .unwrap();
        let obj = val.as_object().unwrap();
        assert_eq!(obj["emoji"].as_str(), Some("🚀"));
        assert_eq!(obj["zh"].as_str(), Some("你好世界"));
        assert_eq!(obj["min"].as_i64(), Some(i64::MIN));
        assert_eq!(obj["max"].as_i64(), Some(i64::MAX));
        assert_eq!(obj["flt"], JsonValue::Float(1.25));
        assert_eq!(obj["arr"].as_array().unwrap().len(), 3);

        let encoded = encode_json_with_options(&val, JsonEncodeOptions::default()).unwrap();
        let reparsed = parse_json_with_limits(&encoded, limits).unwrap();
        assert_eq!(reparsed, val);

        // Exponent notation parses as Float; float_decimal_point preserves Float on round-trip
        let exp_val = parse_json_with_limits("1.5e2", limits).unwrap();
        assert_eq!(exp_val, JsonValue::Float(150.0));
        let lsp_encoded = encode_json_with_options(
            &exp_val,
            JsonEncodeOptions::default().with_float_decimal_point(true),
        )
        .unwrap();
        assert_eq!(lsp_encoded, "150.0");
        assert_eq!(
            parse_json_with_limits(&lsp_encoded, limits).unwrap(),
            JsonValue::Float(150.0)
        );
        assert_eq!(
            encode_json_with_options(&exp_val, JsonEncodeOptions::default()).unwrap(),
            "150"
        );
    }

    #[test]
    fn enforces_depth_node_byte_and_zero_limits_fail_closed() {
        // Depth cap (exact boundary allowed, +1 rejected)
        let lim = JsonLimits::new(4, 100, 1024);
        assert!(parse_json_with_limits("[[[[]]]]", lim).is_ok());
        assert!(matches!(
            parse_json_with_limits("[[[[[]]]]]", lim).unwrap_err().kind,
            JsonErrorKind::DepthLimitExceeded { limit: 4, .. }
        ));

        // Very deep nesting never stack overflows
        let deep = format!("{}{}", "[".repeat(5_000), "]".repeat(5_000));
        assert!(matches!(
            parse_json_with_limits(&deep, JsonLimits::new(64, 100_000, 20_000))
                .unwrap_err()
                .kind,
            JsonErrorKind::DepthLimitExceeded { limit: 64, .. }
        ));

        // Node cap
        assert!(matches!(
            parse_json_with_limits("[1,2,3,4]", JsonLimits::new(8, 4, 1024))
                .unwrap_err()
                .kind,
            JsonErrorKind::NodeLimitExceeded { limit: 4, .. }
        ));

        // Byte cap (parse & encode)
        assert!(matches!(
            parse_json_with_limits("{\"a\":1}", JsonLimits::new(8, 100, 3))
                .unwrap_err()
                .kind,
            JsonErrorKind::ByteLimitExceeded { limit: 3, .. }
        ));
        assert!(matches!(
            encode_json_with_options(
                &JsonValue::String("abcdefgh".to_owned()),
                JsonEncodeOptions::new(8, 5),
            )
            .unwrap_err()
            .kind,
            JsonErrorKind::ByteLimitExceeded { limit: 5, .. }
        ));

        // Zero limits fail closed without panic
        assert!(parse_json_with_limits("null", JsonLimits::new(0, 0, 0)).is_err());
        assert!(parse_json_with_limits("[]", JsonLimits::new(0, 10, 10)).is_err());
        assert!(parse_json_with_limits("null", JsonLimits::new(0, 1, 10)).is_ok());
    }

    #[test]
    fn rejects_malformed_surrogates_controls_trailing_tokens_and_non_finite_floats() {
        let lim = JsonLimits::default();
        for bad in [
            "",
            "   ",
            "\"\\uD800\"",             // lone high surrogate
            "\"\\uDC00\"",             // lone low surrogate
            "\"\\uD800\\u0041\"",      // high surrogate + non-low
            "\"\\uD800\\n\"",          // high surrogate + non-\u escape
            "\"\\u12\"",               // truncated hex
            "\"\\uZZZZ\"",             // non-hex
            "\"unterminated",          // missing quote
            "\"bad\x01ctrl\"",         // unescaped control byte
            "01",                      // leading zero
            "1.",                      // trailing dot
            "1e",                      // missing exponent
            "1e9999",                  // f64 overflow
            "true false",              // trailing token
            "{1:2}",                   // non-string key
            "{\"a\" 1}",               // missing colon
            "[1,]",                    // trailing comma
        ] {
            assert!(
                parse_json_with_limits(bad, lim).is_err(),
                "expected error for malformed JSON: {bad:?}"
            );
        }

        for bad_float in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
            assert_eq!(
                encode_json_with_options(
                    &JsonValue::Float(bad_float),
                    JsonEncodeOptions::default(),
                )
                .unwrap_err()
                .kind,
                JsonErrorKind::NonFiniteFloat
            );
        }
    }

    #[test]
    fn debug_redacts_strings_keys_and_errors() {
        let val = JsonValue::object([
            ("SECRET_KEY_JSON_01", JsonValue::String("SECRET_VAL_JSON_02".to_owned())),
            ("SECRET_KEY_JSON_03", JsonValue::Array(vec![JsonValue::String("SECRET_ITEM_04".to_owned())])),
        ]);
        let err = parse_json_with_limits("{\"SECRET_BAD_05\": }", JsonLimits::default()).unwrap_err();
        let rendered = format!("{val:?} {err:?} {err}");
        for secret in [
            "SECRET_KEY_JSON_01",
            "SECRET_VAL_JSON_02",
            "SECRET_KEY_JSON_03",
            "SECRET_ITEM_04",
            "SECRET_BAD_05",
        ] {
            assert!(!rendered.contains(secret), "leaked {secret} in {rendered}");
        }
        let harness_err: HarnessError = err.into();
        assert_eq!(harness_err.code, ErrorCode::InvalidInput);
    }

    #[test]
    fn strict_duplicate_keys_defaults_permissive_and_rejects_duplicates_without_echo() {
        let default_limits = JsonLimits::default();
        assert!(!default_limits.strict_duplicate_keys);
        assert!(!JsonLimits::new(8, 64, 1024).strict_duplicate_keys);

        // Default mode allows duplicate keys and keeps last-key-wins semantics.
        let dup_default = parse_json_with_limits(r#"{"a":1,"a":2}"#, default_limits).unwrap();
        assert_eq!(dup_default.as_object().unwrap()["a"], JsonValue::Int(2));
        let esc_default =
            parse_json_with_limits(r#"{"a":1,"\u0061":3}"#, default_limits).unwrap();
        assert_eq!(esc_default.as_object().unwrap()["a"], JsonValue::Int(3));

        let strict = default_limits.with_strict_duplicate_keys(true);
        assert!(strict.strict_duplicate_keys);

        // Distinct keys (including JSON-like text in string values) succeed in strict mode.
        assert!(parse_json_with_limits(
            r#"{"a":{"b":1,"c":"{\"b\":1,\"b\":2}"},"arr":[{"x":1},{"x":2}]}"#,
            strict,
        )
        .is_ok());

        // Top-level duplicate rejected immediately BEFORE parsing duplicate's value.
        let top_err =
            parse_json_with_limits(r#"{"a":1,"a":INVALID_VALUE_NEVER_PARSED}"#, strict)
                .unwrap_err();
        assert_eq!(
            top_err.kind,
            JsonErrorKind::DuplicateKey {
                pos: 7,
                depth: 1,
                key_bytes: 1,
            }
        );

        // Nested-in-array duplicate rejected at expected depth.
        let nested_err =
            parse_json_with_limits(r#"{"items":[{"k":1,"k":2}]}"#, strict).unwrap_err();
        assert!(matches!(
            nested_err.kind,
            JsonErrorKind::DuplicateKey {
                depth: 3,
                key_bytes: 1,
                ..
            }
        ));

        // Unicode-escape-equivalent duplicate rejected.
        let esc_err = parse_json_with_limits(r#"{"a":1,"\u0061":2}"#, strict).unwrap_err();
        assert!(matches!(
            esc_err.kind,
            JsonErrorKind::DuplicateKey {
                pos: 7,
                depth: 1,
                key_bytes: 1,
            }
        ));

        // Surrogate-pair-equivalent duplicate rejected (`🚀` is 4 UTF-8 bytes).
        let surrogate_err =
            parse_json_with_limits(r#"{"\uD83D\uDE80":1,"🚀":2}"#, strict).unwrap_err();
        assert!(matches!(
            surrogate_err.kind,
            JsonErrorKind::DuplicateKey {
                depth: 1,
                key_bytes: 4,
                ..
            }
        ));

        // Sentinel key text must never appear in Debug, Display, or converted HarnessError.
        let sentinel = "SECRET_DUP_KEY_SENTINEL_998877";
        let payload = format!(r#"{{"{sentinel}":1,"{sentinel}":2}}"#);
        let sentinel_err = parse_json_with_limits(&payload, strict).unwrap_err();
        assert!(matches!(
            sentinel_err.kind,
            JsonErrorKind::DuplicateKey {
                depth: 1,
                key_bytes,
                ..
            } if key_bytes == sentinel.len()
        ));
        let harness_err: HarnessError = sentinel_err.clone().into();
        let rendered = format!("{sentinel_err:?} {sentinel_err} {harness_err:?} {harness_err}");
        assert!(
            !rendered.contains(sentinel),
            "sentinel key leaked into error output: {rendered}"
        );
    }
}
