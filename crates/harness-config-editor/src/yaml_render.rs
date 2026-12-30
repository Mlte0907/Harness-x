//! Bounded, deterministic YAML 1.2 serializer for `harness_config::ConfigValue` patch sequences.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/boot/config-editor/src/index.ts:306-331`
//!     (block sequence output, empty list `"[]\n"`, deterministic serialization verified by
//!     re-parsing with `parseEntryYaml` / `harness_config::parse_patches_yaml`)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - Does not introduce a second YAML parser; every rendered document is re-parsed and verified
//!     for exact `ConfigValue` round-trip equality by `harness_config::parse_yaml_bounded` and
//!     `harness_config::parse_patches_yaml` before touching disk.
//!   - Enforces Bar v2 `max_depth` and `max_bytes` caps with checked arithmetic and zero
//!     production `unwrap`/`expect`/`panic`. Never echoes raw config values into errors.

use std::collections::BTreeMap;

use harness_config::{ConfigValue, YamlLimits};

use crate::error::ConfigEditorError;

/// Canonical preferred key order for patch/entry mappings so emitted `cordis.patch.yml` stays
/// readable and matches upstream conventions; all remaining keys follow deterministic `BTreeMap`
/// order.
const PREFERRED_MAP_KEYS: [&str; 8] = [
    "id", "name", "disabled", "group", "inject", "provide", "insert", "config",
];

/// Render a top-level patch sequence (`Vec<ConfigValue>`) into bounded deterministic YAML 1.2 text.
///
/// Always emits `"[]\n"` for an empty sequence and block YAML ending in `'\n'` otherwise.
pub(crate) fn render_patch_sequence_yaml(
    items: &[ConfigValue],
    limits: YamlLimits,
) -> Result<String, ConfigEditorError> {
    const LOC: &str = "harness-config-editor::yaml_render::render_patch_sequence_yaml (upstream: packages/boot/config-editor/src/index.ts:306-331)";

    let mut writer = BoundedYamlWriter::new(limits, LOC);
    if items.is_empty() {
        writer.push_str("[]\n")?;
        return Ok(writer.into_string());
    }

    writer.write_seq(items, 0, 1)?;
    Ok(writer.into_string())
}

struct BoundedYamlWriter {
    out: String,
    max_bytes: usize,
    max_depth: usize,
    location: &'static str,
}

impl BoundedYamlWriter {
    fn new(limits: YamlLimits, location: &'static str) -> Self {
        Self {
            out: String::new(),
            max_bytes: limits.max_bytes,
            max_depth: limits.max_depth,
            location,
        }
    }

    fn into_string(self) -> String {
        self.out
    }

    fn check_depth(&self, depth: usize) -> Result<(), ConfigEditorError> {
        if depth > self.max_depth {
            return Err(ConfigEditorError::limit_exceeded(
                "yaml render depth",
                depth,
                self.max_depth,
                self.location,
            ));
        }
        Ok(())
    }

    fn push_str(&mut self, s: &str) -> Result<(), ConfigEditorError> {
        let next = self
            .out
            .len()
            .checked_add(s.len())
            .ok_or_else(|| ConfigEditorError::arithmetic_overflow("yaml bytes", self.location))?;
        if next > self.max_bytes {
            return Err(ConfigEditorError::limit_exceeded(
                "yaml output bytes",
                next,
                self.max_bytes,
                self.location,
            ));
        }
        self.out.push_str(s);
        Ok(())
    }

    fn push_char(&mut self, c: char) -> Result<(), ConfigEditorError> {
        let mut buf = [0u8; 4];
        let s = c.encode_utf8(&mut buf);
        self.push_str(s)
    }

    fn push_indent(&mut self, spaces: usize) -> Result<(), ConfigEditorError> {
        let next = self
            .out
            .len()
            .checked_add(spaces)
            .ok_or_else(|| ConfigEditorError::arithmetic_overflow("yaml indent", self.location))?;
        if next > self.max_bytes {
            return Err(ConfigEditorError::limit_exceeded(
                "yaml output bytes",
                next,
                self.max_bytes,
                self.location,
            ));
        }
        for _ in 0..spaces {
            self.out.push(' ');
        }
        Ok(())
    }

    fn write_seq(
        &mut self,
        items: &[ConfigValue],
        indent: usize,
        depth: usize,
    ) -> Result<(), ConfigEditorError> {
        self.check_depth(depth)?;
        let item_indent = indent
            .checked_add(2)
            .ok_or_else(|| ConfigEditorError::arithmetic_overflow("yaml indent", self.location))?;

        for item in items {
            self.push_indent(indent)?;
            match item {
                ConfigValue::Map(map) if !map.is_empty() => {
                    self.push_str("- ")?;
                    let next_depth = depth.checked_add(1).ok_or_else(|| {
                        ConfigEditorError::arithmetic_overflow("yaml depth", self.location)
                    })?;
                    self.write_map(map, item_indent, next_depth, true)?;
                }
                ConfigValue::Seq(inner) if !inner.is_empty() => {
                    self.push_str("-\n")?;
                    let next_depth = depth.checked_add(1).ok_or_else(|| {
                        ConfigEditorError::arithmetic_overflow("yaml depth", self.location)
                    })?;
                    self.write_seq(inner, item_indent, next_depth)?;
                }
                other => {
                    self.push_str("- ")?;
                    self.write_inline_scalar_or_empty(other, depth)?;
                    self.push_str("\n")?;
                }
            }
        }
        Ok(())
    }

    fn write_map(
        &mut self,
        map: &BTreeMap<String, ConfigValue>,
        indent: usize,
        depth: usize,
        inline_first: bool,
    ) -> Result<(), ConfigEditorError> {
        self.check_depth(depth)?;
        let child_indent = indent
            .checked_add(2)
            .ok_or_else(|| ConfigEditorError::arithmetic_overflow("yaml indent", self.location))?;

        let mut ordered_keys: Vec<&str> = Vec::with_capacity(map.len());
        for preferred in PREFERRED_MAP_KEYS {
            if map.contains_key(preferred) {
                ordered_keys.push(preferred);
            }
        }
        for key in map.keys() {
            if !PREFERRED_MAP_KEYS.contains(&key.as_str()) {
                ordered_keys.push(key.as_str());
            }
        }

        for (idx, key) in ordered_keys.into_iter().enumerate() {
            let Some(value) = map.get(key) else {
                continue;
            };
            if idx > 0 || !inline_first {
                self.push_indent(indent)?;
            }
            self.write_key(key)?;
            match value {
                ConfigValue::Map(inner) if !inner.is_empty() => {
                    self.push_str(":\n")?;
                    let next_depth = depth.checked_add(1).ok_or_else(|| {
                        ConfigEditorError::arithmetic_overflow("yaml depth", self.location)
                    })?;
                    self.write_map(inner, child_indent, next_depth, false)?;
                }
                ConfigValue::Seq(inner) if !inner.is_empty() => {
                    self.push_str(":\n")?;
                    let next_depth = depth.checked_add(1).ok_or_else(|| {
                        ConfigEditorError::arithmetic_overflow("yaml depth", self.location)
                    })?;
                    self.write_seq(inner, child_indent, next_depth)?;
                }
                other => {
                    self.push_str(": ")?;
                    self.write_inline_scalar_or_empty(other, depth)?;
                    self.push_str("\n")?;
                }
            }
        }
        Ok(())
    }

    fn write_inline_scalar_or_empty(
        &mut self,
        value: &ConfigValue,
        depth: usize,
    ) -> Result<(), ConfigEditorError> {
        match value {
            ConfigValue::Null => self.push_str("null"),
            ConfigValue::Bool(true) => self.push_str("true"),
            ConfigValue::Bool(false) => self.push_str("false"),
            ConfigValue::Int(n) => self.push_str(&n.to_string()),
            ConfigValue::Real(r) => {
                if !is_valid_yaml_float_token(r) {
                    return Err(ConfigEditorError::invalid_patch(
                        "valid YAML 1.2 float scalar token",
                        "malformed ConfigValue::Real token (redacted)",
                        self.location,
                    ));
                }
                self.push_str(r)
            }
            ConfigValue::String(s) => self.write_string(s, false),
            ConfigValue::Seq(items) if items.is_empty() => {
                let next_depth = depth.checked_add(1).ok_or_else(|| {
                    ConfigEditorError::arithmetic_overflow("yaml depth", self.location)
                })?;
                self.check_depth(next_depth)?;
                self.push_str("[]")
            }
            ConfigValue::Map(map) if map.is_empty() => {
                let next_depth = depth.checked_add(1).ok_or_else(|| {
                    ConfigEditorError::arithmetic_overflow("yaml depth", self.location)
                })?;
                self.check_depth(next_depth)?;
                self.push_str("{}")
            }
            _ => Err(ConfigEditorError::invalid_patch(
                "scalar or empty collection for inline YAML emission",
                "unexpected non-empty collection",
                self.location,
            )),
        }
    }

    fn write_key(&mut self, key: &str) -> Result<(), ConfigEditorError> {
        self.write_string(key, true)
    }

    fn write_string(&mut self, s: &str, is_key: bool) -> Result<(), ConfigEditorError> {
        if is_safe_plain_yaml_string(s, is_key) {
            return self.push_str(s);
        }
        self.push_char('"')?;
        for ch in s.chars() {
            match ch {
                '"' => self.push_str("\\\"")?,
                '\\' => self.push_str("\\\\")?,
                '\0' => self.push_str("\\0")?,
                '\x07' => self.push_str("\\a")?,
                '\x08' => self.push_str("\\b")?,
                '\t' => self.push_str("\\t")?,
                '\n' => self.push_str("\\n")?,
                '\x0b' => self.push_str("\\v")?,
                '\x0c' => self.push_str("\\f")?,
                '\r' => self.push_str("\\r")?,
                '\x1b' => self.push_str("\\e")?,
                c if c < '\x20'
                    || c == '\x7f'
                    || ('\u{80}'..='\u{9f}').contains(&c)
                    || matches!(c, '\u{2028}' | '\u{2029}') =>
                {
                    let code = c as u32;
                    self.push_str(&format!("\\u{code:04X}"))?;
                }
                c => self.push_char(c)?,
            }
        }
        self.push_char('"')
    }
}

/// Conservative check for whether `s` can be emitted as an unquoted YAML 1.2 plain scalar without
/// any ambiguity with booleans, nulls, numbers, comments, mapping indicators, or reserved starts.
fn is_safe_plain_yaml_string(s: &str, is_key: bool) -> bool {
    if s.is_empty() || s.len() > 256 {
        return false;
    }
    if matches!(
        s,
        "null" | "Null" | "NULL" | "true" | "True" | "TRUE" | "false" | "False" | "FALSE"
    ) {
        return false;
    }
    let bytes = s.as_bytes();
    let Some(&first) = bytes.first() else {
        return false;
    };
    if !(first.is_ascii_alphabetic() || first == b'_') {
        return false;
    }
    if bytes.last().copied() == Some(b':') {
        return false;
    }
    bytes.iter().all(|&b| {
        b.is_ascii_alphanumeric()
            || matches!(b, b'_' | b'-' | b'.' | b'/')
            || (!is_key && b == b':')
    })
}

/// Validate that a `ConfigValue::Real` string will round-trip as `ConfigValue::Real` through
/// `harness_config::parse_yaml_bounded` without injecting whitespace, comments, or newlines.
fn is_valid_yaml_float_token(s: &str) -> bool {
    if s.is_empty() || s.len() > 128 {
        return false;
    }
    if !s
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'+' | b'-'))
    {
        return false;
    }
    if matches!(
        s,
        ".inf" | ".Inf" | ".INF" | "+.inf" | "+.Inf" | "+.INF" | "-.inf" | "-.Inf" | "-.INF"
            | ".nan" | ".NaN" | ".NAN"
    ) {
        return true;
    }
    s.bytes().any(|b| b.is_ascii_digit())
        && (s.contains('.') || s.contains('e') || s.contains('E'))
        && s.parse::<f64>().is_ok()
}
