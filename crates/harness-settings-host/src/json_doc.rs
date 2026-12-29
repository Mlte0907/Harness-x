//! Bounded JSON-subset settings document parsing with single-pass strict
//! duplicate-key rejection at any nesting level, and canonical deterministic
//! encoding.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/settings/settings/src/index.ts:132-164,240-257,375-425`
//!     (plain-object root and section requirements, JSON-shaped values, legacy
//!     `sections ?? {}` handling)
//!   - `crates/harness-types/src/json.rs` (`parse_json_with_limits` with
//!     `JsonLimits::with_strict_duplicate_keys(true)`, `encode_json_with_options`;
//!     single-pass duplicate-key rejection added in `docs/tasks/M2-batch37.yaml` M2-086)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/traps.txt:19-28` (`BTreeMap` key storage avoiding
//!     unseeded hash-DoS, checked arithmetic, depth/node/byte bounds, redacted
//!     errors with zero key/value echo)

use std::collections::BTreeMap;

use harness_settings_form::{FormValue, MAX_KEY_BYTES, MAX_LEGACY_SECTIONS, MAX_NAMESPACES};
use harness_types::{
    encode_json_with_options, parse_json_with_limits, JsonEncodeOptions, JsonErrorKind,
    JsonLimits, JsonValue,
};

use crate::error::{SettingsHostError, SettingsHostErrorCode};

/// Parse a persisted settings document (JSON subset) into `namespace -> section`.
///
/// - Empty or whitespace-only text yields an empty map.
/// - Rejects duplicate keys at any nesting level in a single pass via
///   `limits.with_strict_duplicate_keys(true)`.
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

    let parsed = parse_json_with_limits(text, limits.with_strict_duplicate_keys(true))
        .map_err(|err| map_json_parse_error(text, err.kind, location))?;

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
/// - Rejects duplicate keys at any nesting level in a single pass and rejects
///   non-object roots.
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

    let parsed = parse_json_with_limits(text, limits.with_strict_duplicate_keys(true))
        .map_err(|err| map_json_parse_error(text, err.kind, location))?;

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
        JsonErrorKind::DuplicateKey { pos, depth, .. } => {
            let (line, column) = compute_line_col(text.as_bytes(), pos);
            SettingsHostError::new(
                SettingsHostErrorCode::DuplicateKey,
                "unique object keys at every JSON nesting level",
                format!("duplicate key at depth={depth}, line={line}, column={column}"),
                location,
                "remove duplicate JSON object keys before loading settings",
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
        JsonErrorKind::Syntax { pos, .. } | JsonErrorKind::DuplicateKey { pos, .. } => {
            SettingsHostError::new(
                SettingsHostErrorCode::DocumentInvalid,
                "valid JSON encoding",
                format!("encode_error_pos={pos}"),
                location,
                "verify settings values are JSON-compatible",
            )
        }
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
