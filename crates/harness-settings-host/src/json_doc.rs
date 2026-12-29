//! Bounded JSON-subset settings document parsing, duplicate-key rejection at any
//! nesting level, and canonical deterministic encoding.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/settings/settings/src/index.ts:132-164,240-257,375-425`
//!     (plain-object root and section requirements, JSON-shaped values, legacy
//!     `sections ?? {}` handling)
//!   - `crates/harness-types/src/json.rs` (`parse_json_with_limits`,
//!     `encode_json_with_options`; RFC-8259 last-key-wins requires an independent
//!     duplicate-key scan here)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/traps.txt:19-28` (`BTreeSet` for duplicate-key
//!     tracking to avoid unseeded hash-DoS, checked arithmetic, depth/node/byte
//!     bounds, redacted errors with zero key/value echo)

use std::collections::{BTreeMap, BTreeSet};

use harness_settings_form::{FormValue, MAX_KEY_BYTES, MAX_LEGACY_SECTIONS, MAX_NAMESPACES};
use harness_types::{
    encode_json_with_options, parse_json_with_limits, JsonEncodeOptions, JsonErrorKind,
    JsonLimits, JsonValue,
};

use crate::error::{SettingsHostError, SettingsHostErrorCode};

/// Scan an RFC-8259 JSON text and fail closed if any JSON object at any nesting
/// level contains duplicate keys (comparing decoded UTF-8 key strings, including
/// `\uXXXX` and surrogate-pair escapes).
///
/// Uses `BTreeSet` rather than an unseeded hash set to avoid hash-flooding DoS
/// and enforces `limits.max_bytes`, `limits.max_depth`, and `limits.max_nodes`.
pub(crate) fn scan_no_duplicate_keys(
    input: &str,
    limits: JsonLimits,
    location: &'static str,
) -> Result<(), SettingsHostError> {
    if input.len() > limits.max_bytes {
        return Err(SettingsHostError::new(
            SettingsHostErrorCode::LimitExceeded,
            format!("settings document <= {} bytes", limits.max_bytes),
            format!("document_bytes={}", input.len()),
            location,
            "reduce settings document size within configured byte limit",
        ));
    }

    let mut scanner = DupKeyScanner {
        bytes: input.as_bytes(),
        pos: 0,
        nodes: 0,
        limits,
        location,
    };
    scanner.scan_value(0)?;
    scanner.skip_ws();
    if scanner.pos != scanner.bytes.len() {
        let (line, col) = compute_line_col(scanner.bytes, scanner.pos);
        return Err(SettingsHostError::new(
            SettingsHostErrorCode::DocumentInvalid,
            "end of JSON document",
            format!("trailing token at line={line}, column={col}"),
            location,
            "remove trailing tokens after the root JSON object",
        ));
    }
    Ok(())
}

/// Parse a persisted settings document (JSON subset) into `namespace -> section`.
///
/// - Empty or whitespace-only text yields an empty map.
/// - Rejects duplicate keys at any nesting level.
/// - Requires a plain JSON object at the root AND a plain JSON object for every
///   namespace section.
/// - Enforces [`MAX_NAMESPACES`], non-empty namespace keys `<= MAX_KEY_BYTES`,
///   and [`FormValue::from_json`] depth/node/string/key bounds.
pub(crate) fn parse_settings_sections(
    text: &str,
    limits: JsonLimits,
    location: &'static str,
) -> Result<BTreeMap<String, FormValue>, SettingsHostError> {
    if text.trim().is_empty() {
        return Ok(BTreeMap::new());
    }

    let parsed = parse_json_with_limits(text, limits)
        .map_err(|err| map_json_parse_error(text, err.kind, location))?;
    scan_no_duplicate_keys(text, limits, location)?;

    let JsonValue::Object(root_map) = parsed else {
        return Err(SettingsHostError::new(
            SettingsHostErrorCode::DocumentInvalid,
            "plain JSON object at settings document root",
            format!("root_kind={}", parsed.kind_name()),
            location,
            "store settings as a top-level JSON object mapping namespace -> section object",
        ));
    };

    if root_map.len() > MAX_NAMESPACES {
        return Err(SettingsHostError::new(
            SettingsHostErrorCode::LimitExceeded,
            format!("namespaces <= {MAX_NAMESPACES}"),
            format!("namespaces={}", root_map.len()),
            location,
            "reduce the number of settings namespaces within MAX_NAMESPACES",
        ));
    }

    let mut sections = BTreeMap::new();
    for (ns, raw_section) in &root_map {
        if ns.is_empty() {
            return Err(SettingsHostError::new(
                SettingsHostErrorCode::DocumentInvalid,
                "non-empty namespace key",
                "ns_len=0",
                location,
                "use a non-empty namespace identifier for every settings section",
            ));
        }
        if ns.len() > MAX_KEY_BYTES {
            return Err(SettingsHostError::new(
                SettingsHostErrorCode::LimitExceeded,
                format!("namespace key <= {MAX_KEY_BYTES} bytes"),
                format!("ns_bytes={}", ns.len()),
                location,
                "shorten namespace keys within MAX_KEY_BYTES",
            ));
        }
        if !matches!(raw_section, JsonValue::Object(_)) {
            return Err(SettingsHostError::new(
                SettingsHostErrorCode::DocumentInvalid,
                "plain JSON object for each settings section",
                format!("section_kind={}", raw_section.kind_name()),
                location,
                "store each namespace section as a plain JSON object",
            ));
        }
        let section_val = FormValue::from_json(raw_section)
            .map_err(|err| SettingsHostError::from_form_err(err, location))?;
        sections.insert(ns.clone(), section_val);
    }

    Ok(sections)
}

/// Parse a legacy settings document (JSON subset) into `section -> FormValue`.
///
/// - Empty/whitespace text or JSON `null` yields an empty map (`index.ts:246-247`).
/// - Rejects duplicate keys at any nesting level and non-object roots.
/// - Preserves non-object section values so `plan_legacy_import` marks them
///   `SkipInvalid` without aborting the remaining valid sections.
pub(crate) fn parse_legacy_sections(
    text: &str,
    limits: JsonLimits,
    location: &'static str,
) -> Result<BTreeMap<String, FormValue>, SettingsHostError> {
    if text.trim().is_empty() {
        return Ok(BTreeMap::new());
    }

    let parsed = parse_json_with_limits(text, limits)
        .map_err(|err| map_json_parse_error(text, err.kind, location))?;
    scan_no_duplicate_keys(text, limits, location)?;

    let root_map = match parsed {
        JsonValue::Null => return Ok(BTreeMap::new()),
        JsonValue::Object(map) => map,
        other => {
            return Err(SettingsHostError::new(
                SettingsHostErrorCode::DocumentInvalid,
                "plain JSON object or null at legacy settings root",
                format!("root_kind={}", other.kind_name()),
                location,
                "supply a JSON object mapping legacy section names to section objects",
            ));
        }
    };

    if root_map.len() > MAX_LEGACY_SECTIONS {
        return Err(SettingsHostError::new(
            SettingsHostErrorCode::LimitExceeded,
            format!("legacy sections <= {MAX_LEGACY_SECTIONS}"),
            format!("legacy_sections={}", root_map.len()),
            location,
            "reduce the number of legacy sections within MAX_LEGACY_SECTIONS",
        ));
    }

    let mut sections = BTreeMap::new();
    for (section, val) in &root_map {
        if section.len() > MAX_KEY_BYTES {
            return Err(SettingsHostError::new(
                SettingsHostErrorCode::LimitExceeded,
                format!("legacy section key <= {MAX_KEY_BYTES} bytes"),
                format!("section_bytes={}", section.len()),
                location,
                "shorten legacy section keys within MAX_KEY_BYTES",
            ));
        }
        let form_val = FormValue::from_json(val)
            .map_err(|err| SettingsHostError::from_form_err(err, location))?;
        sections.insert(section.clone(), form_val);
    }

    Ok(sections)
}

/// Deterministically encode one section [`FormValue`] as compact JSON for
/// content-change revision comparison (`index.ts:313-317`).
pub(crate) fn encode_section_canonical(
    section: &FormValue,
    max_depth: usize,
    max_bytes: usize,
    location: &'static str,
) -> Result<String, SettingsHostError> {
    let json = section
        .to_json()
        .map_err(|err| SettingsHostError::from_form_err(err, location))?;
    encode_json_with_options(&json, JsonEncodeOptions::new(max_depth, max_bytes))
        .map_err(|err| map_json_encode_error(err.kind, location))
}

/// Deterministically encode the full `namespace -> section` document as compact
/// JSON followed by a trailing newline, enforcing `max_bytes` and `max_depth`.
pub(crate) fn encode_document_json(
    sections: &BTreeMap<String, FormValue>,
    max_depth: usize,
    max_bytes: usize,
    location: &'static str,
) -> Result<String, SettingsHostError> {
    if sections.len() > MAX_NAMESPACES {
        return Err(SettingsHostError::new(
            SettingsHostErrorCode::LimitExceeded,
            format!("namespaces <= {MAX_NAMESPACES}"),
            format!("namespaces={}", sections.len()),
            location,
            "reduce the number of settings namespaces within MAX_NAMESPACES",
        ));
    }

    let body_max = max_bytes.checked_sub(1).ok_or_else(|| {
        SettingsHostError::new(
            SettingsHostErrorCode::LimitExceeded,
            "max_document_bytes >= 1",
            "max_document_bytes=0",
            location,
            "configure a positive document byte limit",
        )
    })?;

    let mut root = BTreeMap::new();
    for (ns, section) in sections {
        if ns.is_empty() {
            return Err(SettingsHostError::new(
                SettingsHostErrorCode::InvalidWriteInput,
                "non-empty namespace key",
                "ns_len=0",
                location,
                "use a non-empty namespace identifier",
            ));
        }
        if ns.len() > MAX_KEY_BYTES {
            return Err(SettingsHostError::new(
                SettingsHostErrorCode::LimitExceeded,
                format!("namespace key <= {MAX_KEY_BYTES} bytes"),
                format!("ns_bytes={}", ns.len()),
                location,
                "shorten namespace keys within MAX_KEY_BYTES",
            ));
        }
        let json_section = section
            .to_json()
            .map_err(|err| SettingsHostError::from_form_err(err, location))?;
        root.insert(ns.clone(), json_section);
    }

    let mut rendered = encode_json_with_options(
        &JsonValue::Object(root),
        JsonEncodeOptions::new(max_depth, body_max),
    )
    .map_err(|err| map_json_encode_error(err.kind, location))?;
    rendered.push('\n');
    Ok(rendered)
}

struct DupKeyScanner<'a> {
    bytes: &'a [u8],
    pos: usize,
    nodes: usize,
    limits: JsonLimits,
    location: &'static str,
}

impl<'a> DupKeyScanner<'a> {
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn advance(&mut self) -> Result<(), SettingsHostError> {
        self.pos = self.pos.checked_add(1).ok_or_else(|| {
            self.syntax_err("valid byte offset", "offset overflow")
        })?;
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

    fn syntax_err(&self, expected: &'static str, found: &'static str) -> SettingsHostError {
        let (line, col) = compute_line_col(self.bytes, self.pos);
        SettingsHostError::new(
            SettingsHostErrorCode::DocumentInvalid,
            expected,
            format!("{found} at line={line}, column={col}"),
            self.location,
            "supply valid RFC-8259 JSON within configured depth and node limits",
        )
    }

    fn depth_err(&self, depth: Option<usize>) -> SettingsHostError {
        SettingsHostError::new(
            SettingsHostErrorCode::LimitExceeded,
            format!("JSON nesting depth <= {}", self.limits.max_depth),
            match depth {
                Some(d) => format!("depth={d}"),
                None => "depth=overflow".to_owned(),
            },
            self.location,
            "reduce JSON nesting depth in settings document",
        )
    }

    fn bump_node(&mut self) -> Result<(), SettingsHostError> {
        self.nodes = self.nodes.checked_add(1).ok_or_else(|| {
            SettingsHostError::new(
                SettingsHostErrorCode::LimitExceeded,
                format!("JSON node count <= {}", self.limits.max_nodes),
                "nodes=overflow",
                self.location,
                "reduce JSON complexity in settings document",
            )
        })?;
        if self.nodes > self.limits.max_nodes {
            return Err(SettingsHostError::new(
                SettingsHostErrorCode::LimitExceeded,
                format!("JSON node count <= {}", self.limits.max_nodes),
                format!("nodes={}", self.nodes),
                self.location,
                "reduce JSON node count in settings document",
            ));
        }
        Ok(())
    }

    fn scan_value(&mut self, depth: usize) -> Result<(), SettingsHostError> {
        if depth > self.limits.max_depth {
            return Err(self.depth_err(Some(depth)));
        }
        self.bump_node()?;
        self.skip_ws();
        let Some(b) = self.peek() else {
            return Err(self.syntax_err("JSON value", "unexpected end of input"));
        };
        match b {
            b'{' => self.scan_object(depth),
            b'[' => self.scan_array(depth),
            b'"' => self.skip_string(),
            b't' => self.expect_literal(b"true"),
            b'f' => self.expect_literal(b"false"),
            b'n' => self.expect_literal(b"null"),
            b'-' | b'0'..=b'9' => self.skip_number(),
            _ => Err(self.syntax_err("JSON value", "unexpected byte")),
        }
    }

    fn expect_literal(&mut self, lit: &[u8]) -> Result<(), SettingsHostError> {
        let end = self
            .pos
            .checked_add(lit.len())
            .ok_or_else(|| self.syntax_err("JSON literal", "offset overflow"))?;
        if self.bytes.get(self.pos..end) == Some(lit) {
            self.pos = end;
            Ok(())
        } else {
            Err(self.syntax_err("JSON literal", "invalid literal"))
        }
    }

    fn scan_array(&mut self, depth: usize) -> Result<(), SettingsHostError> {
        let next_depth = depth.checked_add(1).ok_or_else(|| self.depth_err(None))?;
        if next_depth > self.limits.max_depth {
            return Err(self.depth_err(Some(next_depth)));
        }
        self.advance()?;
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.advance()?;
            return Ok(());
        }
        loop {
            self.scan_value(next_depth)?;
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.advance()?,
                Some(b']') => {
                    self.advance()?;
                    return Ok(());
                }
                _ => return Err(self.syntax_err("',' or ']'", "malformed array")),
            }
        }
    }

    fn scan_object(&mut self, depth: usize) -> Result<(), SettingsHostError> {
        let next_depth = depth.checked_add(1).ok_or_else(|| self.depth_err(None))?;
        if next_depth > self.limits.max_depth {
            return Err(self.depth_err(Some(next_depth)));
        }
        self.advance()?;
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.advance()?;
            return Ok(());
        }
        let mut seen: BTreeSet<String> = BTreeSet::new();
        loop {
            self.skip_ws();
            if self.peek() != Some(b'"') {
                return Err(self.syntax_err("object key string", "non-string key"));
            }
            let key_pos = self.pos;
            let key = self.decode_string()?;
            if !seen.insert(key) {
                let (line, col) = compute_line_col(self.bytes, key_pos);
                return Err(SettingsHostError::new(
                    SettingsHostErrorCode::DuplicateKey,
                    "unique object keys at every JSON nesting level",
                    format!("duplicate key at depth={next_depth}, line={line}, column={col}"),
                    self.location,
                    "remove duplicate JSON object keys before loading settings",
                ));
            }
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(self.syntax_err("':' after object key", "missing colon"));
            }
            self.advance()?;
            self.scan_value(next_depth)?;
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.advance()?,
                Some(b'}') => {
                    self.advance()?;
                    return Ok(());
                }
                _ => return Err(self.syntax_err("',' or '}'", "malformed object")),
            }
        }
    }

    fn skip_string(&mut self) -> Result<(), SettingsHostError> {
        self.advance()?;
        loop {
            let Some(&b) = self.bytes.get(self.pos) else {
                return Err(self.syntax_err("closing '\"'", "unterminated string"));
            };
            match b {
                b'"' => {
                    self.advance()?;
                    return Ok(());
                }
                b'\\' => {
                    self.advance()?;
                    let Some(&esc) = self.bytes.get(self.pos) else {
                        return Err(self.syntax_err("escape sequence", "unterminated escape"));
                    };
                    self.advance()?;
                    match esc {
                        b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't' => {}
                        b'u' => {
                            let unit = self.parse_hex4()?;
                            if (0xD800..=0xDBFF).contains(&unit) {
                                let seq_end = self.pos.checked_add(2).ok_or_else(|| {
                                    self.syntax_err("low surrogate", "offset overflow")
                                })?;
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
                            } else if (0xDC00..=0xDFFF).contains(&unit) {
                                return Err(self.syntax_err(
                                    "valid Unicode scalar",
                                    "unexpected low surrogate",
                                ));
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
                    self.advance()?;
                }
            }
        }
    }

    fn decode_string(&mut self) -> Result<String, SettingsHostError> {
        self.advance()?;
        let mut out = String::new();
        loop {
            let Some(&b) = self.bytes.get(self.pos) else {
                return Err(self.syntax_err("closing '\"'", "unterminated string"));
            };
            match b {
                b'"' => {
                    self.advance()?;
                    return Ok(out);
                }
                b'\\' => {
                    self.advance()?;
                    let Some(&esc) = self.bytes.get(self.pos) else {
                        return Err(self.syntax_err("escape sequence", "unterminated escape"));
                    };
                    self.advance()?;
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
                                let seq_end = self.pos.checked_add(2).ok_or_else(|| {
                                    self.syntax_err("low surrogate", "offset overflow")
                                })?;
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

    fn parse_hex4(&mut self) -> Result<u16, SettingsHostError> {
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

    fn skip_number(&mut self) -> Result<(), SettingsHostError> {
        if self.peek() == Some(b'-') {
            self.advance()?;
        }
        match self.peek() {
            Some(b'0') => {
                self.advance()?;
                if matches!(self.peek(), Some(b'0'..=b'9')) {
                    return Err(self.syntax_err("JSON number without leading zero", "leading zero"));
                }
            }
            Some(b'1'..=b'9') => {
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.advance()?;
                }
            }
            _ => return Err(self.syntax_err("digit", "invalid number")),
        }
        if self.peek() == Some(b'.') {
            self.advance()?;
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(self.syntax_err("fractional digits", "trailing decimal point"));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.advance()?;
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.advance()?;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.advance()?;
            }
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(self.syntax_err("exponent digits", "missing exponent digits"));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.advance()?;
            }
        }
        Ok(())
    }
}

fn map_json_parse_error(
    text: &str,
    kind: JsonErrorKind,
    location: &'static str,
) -> SettingsHostError {
    match kind {
        JsonErrorKind::ByteLimitExceeded { limit, .. } => SettingsHostError::new(
            SettingsHostErrorCode::LimitExceeded,
            format!("settings document <= {limit} bytes"),
            format!("limit={limit}"),
            location,
            "reduce settings document size within configured limits",
        ),
        JsonErrorKind::DepthLimitExceeded { limit, .. } => SettingsHostError::new(
            SettingsHostErrorCode::LimitExceeded,
            format!("JSON nesting depth <= {limit}"),
            format!("depth_limit={limit}"),
            location,
            "reduce JSON nesting depth in settings document",
        ),
        JsonErrorKind::NodeLimitExceeded { limit, .. } => SettingsHostError::new(
            SettingsHostErrorCode::LimitExceeded,
            format!("JSON node count <= {limit}"),
            format!("node_limit={limit}"),
            location,
            "reduce JSON node count in settings document",
        ),
        JsonErrorKind::Syntax { pos, .. } => {
            let (line, column) = compute_line_col(text.as_bytes(), pos);
            SettingsHostError::new(
                SettingsHostErrorCode::DocumentInvalid,
                "valid JSON-subset settings document",
                format!("syntax error at line={line}, column={column}"),
                location,
                "fix JSON syntax in settings document (non-JSON YAML is not supported yet)",
            )
        }
        JsonErrorKind::NonFiniteFloat => SettingsHostError::new(
            SettingsHostErrorCode::DocumentInvalid,
            "finite JSON numbers in settings document",
            "non_finite_float",
            location,
            "replace non-finite numbers with finite JSON numbers",
        ),
    }
}

fn map_json_encode_error(kind: JsonErrorKind, location: &'static str) -> SettingsHostError {
    match kind {
        JsonErrorKind::ByteLimitExceeded { limit, .. } => SettingsHostError::new(
            SettingsHostErrorCode::LimitExceeded,
            format!("encoded settings document <= {limit} bytes"),
            format!("byte_limit={limit}"),
            location,
            "reduce settings document size within MAX_DOCUMENT_BYTES",
        ),
        JsonErrorKind::DepthLimitExceeded { limit, .. } => SettingsHostError::new(
            SettingsHostErrorCode::LimitExceeded,
            format!("JSON nesting depth <= {limit}"),
            format!("depth_limit={limit}"),
            location,
            "reduce nesting depth in settings values",
        ),
        JsonErrorKind::NodeLimitExceeded { limit, .. } => SettingsHostError::new(
            SettingsHostErrorCode::LimitExceeded,
            format!("JSON node count <= {limit}"),
            format!("node_limit={limit}"),
            location,
            "reduce node count in settings values",
        ),
        JsonErrorKind::NonFiniteFloat => SettingsHostError::new(
            SettingsHostErrorCode::InvalidWriteInput,
            "finite JSON numbers in settings values",
            "non_finite_float",
            location,
            "replace NaN or Infinity with a finite number",
        ),
        JsonErrorKind::Syntax { pos, .. } => SettingsHostError::new(
            SettingsHostErrorCode::DocumentInvalid,
            "valid JSON encoding",
            format!("encode_error_pos={pos}"),
            location,
            "verify settings values are JSON-compatible",
        ),
    }
}

fn compute_line_col(bytes: &[u8], byte_pos: usize) -> (u64, u64) {
    let clamped = byte_pos.min(bytes.len());
    let mut line: u64 = 1;
    let mut col: u64 = 1;
    for &b in &bytes[..clamped] {
        if b == b'\n' {
            line = line.saturating_add(1);
            col = 1;
        } else {
            col = col.saturating_add(1);
        }
    }
    (line, col)
}
