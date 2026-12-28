//! Credentials document root/entry validation, JSON round-trip & structural
//! equality checks, credential masking, and local source-layering decisions.
//!
//! # Provenance
//! - `upstream/dsh/packages/credentials/credentials-local/src/index.ts:132-266`
//!   (`DOCUMENT_VERSION`, `CredentialsDocument`, `KeyPosition`, root validation,
//!   version check, `ignoredKeys`)
//! - `upstream/dsh/packages/credentials/credentials-local/src/index.ts:303-528`
//!   (`parseRefs`, `parseRecords`, `assertStorableApiKey`, `asSection`,
//!   `parseRecord`, `assertFields`, `parseRecordEnv`, `assertJsonValue`)
//! - `upstream/dsh/packages/credentials/credentials-local/src/index.ts:606-631`
//!   (`sameJsonValue`, `maskCredential`)
//! - `upstream/dsh/packages/credentials/credentials-local/src/index.ts:675-691,724-741`
//!   (local layer ladder: `file` > `env` > `project-env` > `user-env`)

use std::collections::BTreeMap;
use std::fmt;
use std::str::FromStr;

use harness_credentials::{
    is_credential_ref_name, parse_credential_key, validate_api_key_record, validate_grant_record,
    validate_json_value_bounds, ApiKeyRecordShape, CredentialInfo, CredentialKey,
    CredentialRecordShape, CredentialRef, GrantRecordShape, DEFAULT_GRANT_JSON_LIMITS,
    MAX_CREDENTIAL_VALUE_BYTES, MAX_RECORD_ENV_ENTRIES,
};
use harness_types::{JsonLimits, JsonValue};

use crate::recovery::{CredentialsDocumentIssue, DocumentSection};
use crate::spec::DOCUMENT_VERSION;
use crate::{LocalCredentialsError, LocalCredentialsErrorCode};

/// Bar v2 byte cap on a flat credentials document passed to migration.
pub const MAX_DOCUMENT_BYTES: usize = 262_144;

/// Bar v2 cap on top-level keys in a credentials document.
pub const MAX_TOP_LEVEL_KEYS: usize = 128;

/// Bar v2 cap on entries inside the `refs` section.
pub const MAX_REFS_ENTRIES: usize = 1_024;

/// Bar v2 cap on entries inside the `records` section.
pub const MAX_RECORDS_ENTRIES: usize = 1_024;

/// Bar v2 default maximum nesting depth for [`same_json_value`].
pub const DEFAULT_SAME_JSON_MAX_DEPTH: usize = 32;

/// Source line and column (1-based) of a key in a parsed document (`index.ts:144-147`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct KeyPosition {
    /// 1-based line number.
    pub line: u64,
    /// 1-based column number.
    pub column: u64,
}

/// Optional caller-injected position lookup table for keys parsed by a host
/// YAML parser (`KeyLocator`, `index.ts:154`).
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct KeyLocations {
    entries: BTreeMap<(Vec<String>, String), KeyPosition>,
}

impl KeyLocations {
    /// Create an empty location map.
    pub fn new() -> Self {
        Self::default()
    }

    /// Record the 1-based line/column position of `key` under mapping `path`.
    pub fn insert(&mut self, path: &[&str], key: &str, position: KeyPosition) {
        let owned_path = path.iter().map(|s| (*s).to_string()).collect();
        self.entries
            .insert((owned_path, key.to_string()), position);
    }

    /// Look up the 1-based position of `key` under mapping `path`.
    pub fn locate(&self, path: &[&str], key: &str) -> Option<KeyPosition> {
        let owned_path: Vec<String> = path.iter().map(|s| (*s).to_string()).collect();
        self.entries.get(&(owned_path, key.to_string())).copied()
    }
}

/// Validated non-secret projection of one `refs` entry in a credentials document.
///
/// Stores only byte length and masked preview — never the raw secret value.
#[derive(Clone, PartialEq, Eq)]
pub struct ValidatedRefEntry {
    /// Byte length of the non-empty secret value.
    pub value_len: usize,
    /// Masked preview produced by [`mask_credential`].
    pub masked: String,
}

impl fmt::Debug for ValidatedRefEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ValidatedRefEntry")
            .field("value_len", &self.value_len)
            .field("masked_len", &self.masked.len())
            .finish()
    }
}

/// Result of validating one parsed credentials document (`index.ts:135-141`).
///
/// `Debug` redacts `ignored_keys` to count only (an unknown top-level key may
/// be a misplaced secret) and never prints raw secret values or grant payloads.
#[derive(Clone, PartialEq, Eq)]
pub struct ValidatedCredentialsDocument {
    /// Validated `refs` entries keyed by admitted [`CredentialRef`].
    pub refs: BTreeMap<CredentialRef, ValidatedRefEntry>,
    /// Validated `records` shapes keyed by admitted [`CredentialKey`].
    pub records: BTreeMap<CredentialKey, CredentialRecordShape>,
    /// Unknown top-level keys retained on disk without resolving (`index.ts:140,264`).
    pub ignored_keys: Vec<String>,
}

impl ValidatedCredentialsDocument {
    /// Construct an empty document projection (`index.ts:212`).
    pub fn empty() -> Self {
        Self {
            refs: BTreeMap::new(),
            records: BTreeMap::new(),
            ignored_keys: Vec::new(),
        }
    }
}

impl fmt::Debug for ValidatedCredentialsDocument {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ValidatedCredentialsDocument")
            .field("refs_count", &self.refs.len())
            .field("records_count", &self.records.len())
            .field("ignored_keys_count", &self.ignored_keys.len())
            .finish()
    }
}

/// Keep the provider identifier (up to and including the first `-` or `_`) and
/// five leading / four trailing Unicode scalar values only when at least eight
/// scalar values stay hidden; otherwise mask every scalar value with `•`
/// (U+2022) (`index.ts:624-631`).
///
/// Enforces [`MAX_CREDENTIAL_VALUE_BYTES`] before scanning.
pub fn mask_credential(value: &str) -> Result<String, LocalCredentialsError> {
    if value.len() > MAX_CREDENTIAL_VALUE_BYTES {
        return Err(LocalCredentialsError::new(
            LocalCredentialsErrorCode::InputTooLarge,
            format!("credential value length <= {MAX_CREDENTIAL_VALUE_BYTES} bytes"),
            format!("value_len={}", value.len()),
            "harness-credentials-local::mask_credential (index.ts:624-631)",
        ));
    }
    let chars: Vec<char> = value.chars().collect();
    let total = chars.len();
    let provider_end = chars
        .iter()
        .position(|&c| c == '-' || c == '_')
        .and_then(|idx| idx.checked_add(1))
        .unwrap_or(0);

    let hidden = total
        .checked_sub(provider_end)
        .and_then(|rem| rem.checked_sub(9));

    match hidden {
        Some(hidden_count) if hidden_count >= 8 => {
            let prefix_len = provider_end.checked_add(5).ok_or_else(|| {
                LocalCredentialsError::new(
                    LocalCredentialsErrorCode::LimitExceeded,
                    "non-overflowing prefix length",
                    "prefix_len=overflow",
                    "harness-credentials-local::mask_credential (index.ts:628-630)",
                )
            })?;
            let suffix_start = total.checked_sub(4).ok_or_else(|| {
                LocalCredentialsError::new(
                    LocalCredentialsErrorCode::LimitExceeded,
                    "non-overflowing suffix index",
                    "suffix_start=overflow",
                    "harness-credentials-local::mask_credential (index.ts:628-630)",
                )
            })?;
            let mut out = String::new();
            for &ch in &chars[..prefix_len] {
                out.push(ch);
            }
            for _ in 0..hidden_count {
                out.push('•');
            }
            for &ch in &chars[suffix_start..] {
                out.push(ch);
            }
            Ok(out)
        }
        _ => Ok("•".repeat(total)),
    }
}

/// Validate a JSON value for grant payload round-tripping (`index.ts:515-528`),
/// enforcing depth/node/byte caps and rejecting non-finite floats.
pub fn assert_json_value(
    value: &JsonValue,
    limits: JsonLimits,
) -> Result<GrantRecordShape, LocalCredentialsError> {
    validate_json_value_bounds(value, limits).map_err(|err| {
        LocalCredentialsError::new(
            LocalCredentialsErrorCode::InvalidJsonValue,
            err.expected,
            err.found,
            "harness-credentials-local::assert_json_value (index.ts:515-528)",
        )
    })
}

/// Structural equality over two JSON values with an explicit nesting depth cap
/// (`index.ts:606-616`).
///
/// Object key order is ignored. Non-finite floats (`NaN`) are never equal to
/// anything (matching JavaScript `===`). Integral `Int` and `Float` values are
/// compared numerically when exact.
pub fn same_json_value(
    left: &JsonValue,
    right: &JsonValue,
    max_depth: usize,
) -> Result<bool, LocalCredentialsError> {
    // Explicit stack eliminates Rust recursion-depth stack overflow.
    let mut stack: Vec<(&JsonValue, &JsonValue, usize)> = Vec::new();
    stack.push((left, right, 0));

    while let Some((lhs, rhs, depth)) = stack.pop() {
        if depth > max_depth {
            return Err(LocalCredentialsError::new(
                LocalCredentialsErrorCode::LimitExceeded,
                format!("JSON comparison depth <= {max_depth}"),
                format!("depth={depth}"),
                "harness-credentials-local::same_json_value (index.ts:606-616)",
            ));
        }

        match (lhs, rhs) {
            (JsonValue::Null, JsonValue::Null) => {}
            (JsonValue::Bool(a), JsonValue::Bool(b)) => {
                if a != b {
                    return Ok(false);
                }
            }
            (JsonValue::Int(a), JsonValue::Int(b)) => {
                if a != b {
                    return Ok(false);
                }
            }
            (JsonValue::Float(a), JsonValue::Float(b)) => {
                if !(a.is_finite() && b.is_finite() && a == b) {
                    return Ok(false);
                }
            }
            (JsonValue::Int(a), JsonValue::Float(b)) | (JsonValue::Float(b), JsonValue::Int(a)) => {
                // Every finite f64 with zero fractional part in [-2^63, 2^63)
                // represents an exact integer in i64::MIN..=i64::MAX without
                // cast saturation or rounding.
                const TWO_POW_63: f64 = 9_223_372_036_854_775_808.0;
                let exact = b.is_finite()
                    && b.fract() == 0.0
                    && *b >= (i64::MIN as f64)
                    && *b < TWO_POW_63
                    && (*b as i64) == *a;
                if !exact {
                    return Ok(false);
                }
            }
            (JsonValue::String(a), JsonValue::String(b)) => {
                if a != b {
                    return Ok(false);
                }
            }
            (JsonValue::Array(a), JsonValue::Array(b)) => {
                if a.len() != b.len() {
                    return Ok(false);
                }
                if !a.is_empty() {
                    let next_depth = depth.checked_add(1).ok_or_else(|| {
                        LocalCredentialsError::new(
                            LocalCredentialsErrorCode::LimitExceeded,
                            format!("JSON comparison depth <= {max_depth}"),
                            "depth=overflow",
                            "harness-credentials-local::same_json_value (index.ts:606-616)",
                        )
                    })?;
                    if next_depth > max_depth {
                        return Err(LocalCredentialsError::new(
                            LocalCredentialsErrorCode::LimitExceeded,
                            format!("JSON comparison depth <= {max_depth}"),
                            format!("depth={next_depth}"),
                            "harness-credentials-local::same_json_value (index.ts:606-616)",
                        ));
                    }
                    for (la, rb) in a.iter().zip(b.iter()) {
                        stack.push((la, rb, next_depth));
                    }
                }
            }
            (JsonValue::Object(a), JsonValue::Object(b)) => {
                if a.len() != b.len() {
                    return Ok(false);
                }
                if !a.is_empty() {
                    let next_depth = depth.checked_add(1).ok_or_else(|| {
                        LocalCredentialsError::new(
                            LocalCredentialsErrorCode::LimitExceeded,
                            format!("JSON comparison depth <= {max_depth}"),
                            "depth=overflow",
                            "harness-credentials-local::same_json_value (index.ts:606-616)",
                        )
                    })?;
                    if next_depth > max_depth {
                        return Err(LocalCredentialsError::new(
                            LocalCredentialsErrorCode::LimitExceeded,
                            format!("JSON comparison depth <= {max_depth}"),
                            format!("depth={next_depth}"),
                            "harness-credentials-local::same_json_value (index.ts:606-616)",
                        ));
                    }
                    for (k, lv) in a {
                        let Some(rv) = b.get(k) else {
                            return Ok(false);
                        };
                        stack.push((lv, rv, next_depth));
                    }
                }
            }
            _ => return Ok(false),
        }
    }

    Ok(true)
}

/// Refuse an `api-key` record the read path could not admit before persistence
/// (`index.ts:384-394`): rejects empty `key`, non-POSIX env names, empty env
/// values, or values exceeding Bar v2 caps.
pub fn assert_storable_api_key<'a, I>(
    key: &CredentialKey,
    api_key: Option<&str>,
    env: Option<I>,
) -> Result<ApiKeyRecordShape, LocalCredentialsError>
where
    I: IntoIterator<Item = (&'a str, &'a str)>,
{
    validate_api_key_record(api_key, env).map_err(|err| {
        LocalCredentialsError::new(
            LocalCredentialsErrorCode::InvalidStorableRecord,
            format!("storable api-key record for \"{key}\": {}", err.expected),
            err.found,
            "harness-credentials-local::assert_storable_api_key (index.ts:384-394)",
        )
    })
}

/// Validate a parsed credentials document root (`JsonValue`) against the
/// version-1 schema (`index.ts:174-266,303-503`).
///
/// Diagnostics repeat text from the document ONLY after it passes the grammar
/// for a `CredentialRef` or `CredentialKey`; every other fault is described by
/// position, small integer version (`0..1000`), or count.
pub fn validate_credentials_document(
    root: &JsonValue,
    locations: Option<&KeyLocations>,
) -> Result<ValidatedCredentialsDocument, LocalCredentialsError> {
    validate_credentials_document_with_limits(root, locations, DEFAULT_GRANT_JSON_LIMITS)
}

/// Same as [`validate_credentials_document`] with explicit JSON limits for
/// grant record payloads.
pub fn validate_credentials_document_with_limits(
    root: &JsonValue,
    locations: Option<&KeyLocations>,
    grant_limits: JsonLimits,
) -> Result<ValidatedCredentialsDocument, LocalCredentialsError> {
    // Null (empty/comment-only YAML) is an empty store (`index.ts:199,212`).
    if matches!(root, JsonValue::Null) {
        return Ok(ValidatedCredentialsDocument::empty());
    }
    let JsonValue::Object(fields) = root else {
        return Err(LocalCredentialsError::invalid_document(
            CredentialsDocumentIssue::Content,
            "top-level YAML mapping",
            "non-mapping root",
            "harness-credentials-local::validate_credentials_document (index.ts:207-208)",
        ));
    };
    if fields.len() > MAX_TOP_LEVEL_KEYS {
        return Err(LocalCredentialsError::invalid_document(
            CredentialsDocumentIssue::Content,
            format!("top-level key count <= {MAX_TOP_LEVEL_KEYS}"),
            format!("top_level_keys={}", fields.len()),
            "harness-credentials-local::validate_credentials_document (index.ts:210)",
        ));
    }
    // Empty mapping needs no version (`index.ts:212`).
    if fields.is_empty() {
        return Ok(ValidatedCredentialsDocument::empty());
    }

    let Some(version_val) = fields.get("version") else {
        return Err(LocalCredentialsError::invalid_document(
            CredentialsDocumentIssue::Content,
            format!("version: {DOCUMENT_VERSION} with entries nested under refs:"),
            format!("unversioned flat layout with {} entries", fields.len()),
            "harness-credentials-local::validate_credentials_document (index.ts:213-222)",
        ));
    };

    if !is_expected_version(version_val) {
        let found = match small_declared_version(version_val) {
            Some(v) => format!("version {v}"),
            None => "a version this build does not recognize".to_string(),
        };
        return Err(LocalCredentialsError::invalid_document(
            CredentialsDocumentIssue::Version,
            format!("version {DOCUMENT_VERSION}"),
            found,
            "harness-credentials-local::validate_credentials_document (index.ts:224-234)",
        ));
    }

    let refs = parse_refs_section(fields.get("refs"), locations)?;
    let records = parse_records_section(fields.get("records"), locations, grant_limits)?;
    let ignored_keys: Vec<String> = fields
        .keys()
        .filter(|k| k.as_str() != "version" && k.as_str() != "refs" && k.as_str() != "records")
        .cloned()
        .collect();

    Ok(ValidatedCredentialsDocument {
        refs,
        records,
        ignored_keys,
    })
}

fn is_expected_version(val: &JsonValue) -> bool {
    match val {
        JsonValue::Int(v) => *v == DOCUMENT_VERSION,
        JsonValue::Float(f) => f.is_finite() && *f == (DOCUMENT_VERSION as f64),
        _ => false,
    }
}

/// Only a small non-negative integer `< 1000` is shown in diagnostics
/// (`index.ts:226-228`); any other value might be a secret via YAML alias.
fn small_declared_version(val: &JsonValue) -> Option<i64> {
    match val {
        JsonValue::Int(v) if (0..1000).contains(v) => Some(*v),
        JsonValue::Float(f) if f.is_finite() && f.fract() == 0.0 && *f >= 0.0 && *f < 1000.0 => {
            Some(*f as i64)
        }
        _ => None,
    }
}

fn as_section<'a>(
    section: Option<&'a JsonValue>,
    section_name: &'static str,
) -> Result<Option<&'a BTreeMap<String, JsonValue>>, LocalCredentialsError> {
    match section {
        None | Some(JsonValue::Null) => Ok(None),
        Some(JsonValue::Object(map)) => Ok(Some(map)),
        Some(_) => Err(LocalCredentialsError::invalid_document(
            CredentialsDocumentIssue::Content,
            format!("\"{section_name}\" section must be a mapping"),
            format!("non-mapping \"{section_name}\" section"),
            "harness-credentials-local::as_section (index.ts:397-402)",
        )),
    }
}

fn parse_refs_section(
    section: Option<&JsonValue>,
    locations: Option<&KeyLocations>,
) -> Result<BTreeMap<CredentialRef, ValidatedRefEntry>, LocalCredentialsError> {
    let Some(map) = as_section(section, "refs")? else {
        return Ok(BTreeMap::new());
    };
    if map.len() > MAX_REFS_ENTRIES {
        return Err(LocalCredentialsError::invalid_document(
            CredentialsDocumentIssue::Content,
            format!("refs entry count <= {MAX_REFS_ENTRIES}"),
            format!("refs_count={}", map.len()),
            "harness-credentials-local::parse_refs_section (index.ts:346-365)",
        ));
    }

    let mut out = BTreeMap::new();
    for (raw_key, raw_value) in map {
        if !is_credential_ref_name(raw_key) {
            let pos = locations.and_then(|loc| loc.locate(&["refs"], raw_key));
            return Err(LocalCredentialsError::invalid_document(
                CredentialsDocumentIssue::Entry {
                    section: DocumentSection::Refs,
                    key: None,
                    line: pos.map(|p| p.line),
                    column: pos.map(|p| p.column),
                },
                "a credential reference (POSIX identifier)",
                format_position_only(pos),
                "harness-credentials-local::parse_refs_section (index.ts:350-354)",
            ));
        }
        let admitted_ref = harness_credentials::credential_ref(raw_key).map_err(|_| {
            LocalCredentialsError::invalid_document(
                CredentialsDocumentIssue::Entry {
                    section: DocumentSection::Refs,
                    key: None,
                    line: None,
                    column: None,
                },
                "a credential reference (POSIX identifier)",
                format!("key_len={}", raw_key.len()),
                "harness-credentials-local::parse_refs_section (index.ts:350-354)",
            )
        })?;

        let JsonValue::String(val) = raw_value else {
            return Err(LocalCredentialsError::invalid_document(
                CredentialsDocumentIssue::Entry {
                    section: DocumentSection::Refs,
                    key: Some(admitted_ref.as_str().to_string()),
                    line: None,
                    column: None,
                },
                format!("string value for \"{admitted_ref}\""),
                "non-string value",
                "harness-credentials-local::parse_refs_section (index.ts:357-359)",
            ));
        };
        if val.is_empty() {
            return Err(LocalCredentialsError::invalid_document(
                CredentialsDocumentIssue::Entry {
                    section: DocumentSection::Refs,
                    key: Some(admitted_ref.as_str().to_string()),
                    line: None,
                    column: None,
                },
                format!("non-empty value for \"{admitted_ref}\""),
                "value_len=0",
                "harness-credentials-local::parse_refs_section (index.ts:360-362)",
            ));
        }
        if val.len() > MAX_CREDENTIAL_VALUE_BYTES {
            return Err(LocalCredentialsError::invalid_document(
                CredentialsDocumentIssue::Entry {
                    section: DocumentSection::Refs,
                    key: Some(admitted_ref.as_str().to_string()),
                    line: None,
                    column: None,
                },
                format!("value for \"{admitted_ref}\" <= {MAX_CREDENTIAL_VALUE_BYTES} bytes"),
                format!("value_len={}", val.len()),
                "harness-credentials-local::parse_refs_section (index.ts:357-363)",
            ));
        }
        let masked = mask_credential(val)?;
        out.insert(
            admitted_ref,
            ValidatedRefEntry {
                value_len: val.len(),
                masked,
            },
        );
    }
    Ok(out)
}

fn parse_records_section(
    section: Option<&JsonValue>,
    locations: Option<&KeyLocations>,
    grant_limits: JsonLimits,
) -> Result<BTreeMap<CredentialKey, CredentialRecordShape>, LocalCredentialsError> {
    let Some(map) = as_section(section, "records")? else {
        return Ok(BTreeMap::new());
    };
    if map.len() > MAX_RECORDS_ENTRIES {
        return Err(LocalCredentialsError::invalid_document(
            CredentialsDocumentIssue::Content,
            format!("records entry count <= {MAX_RECORDS_ENTRIES}"),
            format!("records_count={}", map.len()),
            "harness-credentials-local::parse_records_section (index.ts:368-378)",
        ));
    }

    let mut out = BTreeMap::new();
    for (raw_key, raw_value) in map {
        let Ok(admitted_key) = parse_credential_key(raw_key) else {
            let pos = locations.and_then(|loc| loc.locate(&["records"], raw_key));
            return Err(LocalCredentialsError::invalid_document(
                CredentialsDocumentIssue::Entry {
                    section: DocumentSection::Records,
                    key: None,
                    line: pos.map(|p| p.line),
                    column: pos.map(|p| p.column),
                },
                "record key of the form \"<scope>/<id>\"",
                format_position_only(pos),
                "harness-credentials-local::parse_records_section (index.ts:371-374)",
            ));
        };
        let shape = parse_record_entry(&admitted_key, raw_value, locations, grant_limits)?;
        out.insert(admitted_key, shape);
    }
    Ok(out)
}

fn parse_record_entry(
    key: &CredentialKey,
    value: &JsonValue,
    locations: Option<&KeyLocations>,
    grant_limits: JsonLimits,
) -> Result<CredentialRecordShape, LocalCredentialsError> {
    let JsonValue::Object(fields) = value else {
        return Err(LocalCredentialsError::invalid_document(
            CredentialsDocumentIssue::Entry {
                section: DocumentSection::Records,
                key: Some(key.as_str().to_string()),
                line: None,
                column: None,
            },
            format!("record \"{key}\" must be a mapping"),
            "non-mapping record",
            "harness-credentials-local::parse_record_entry (index.ts:406-408)",
        ));
    };

    let Some(kind_val) = fields.get("kind") else {
        return Err(LocalCredentialsError::invalid_document(
            CredentialsDocumentIssue::Entry {
                section: DocumentSection::Records,
                key: Some(key.as_str().to_string()),
                line: None,
                column: None,
            },
            format!("record \"{key}\" kind (\"api-key\" or \"grant\")"),
            "missing kind",
            "harness-credentials-local::parse_record_entry (index.ts:436-438)",
        ));
    };

    let JsonValue::String(kind_str) = kind_val else {
        return Err(LocalCredentialsError::invalid_document(
            CredentialsDocumentIssue::Entry {
                section: DocumentSection::Records,
                key: Some(key.as_str().to_string()),
                line: None,
                column: None,
            },
            format!("record \"{key}\" kind \"api-key\" or \"grant\""),
            "unknown kind",
            "harness-credentials-local::parse_record_entry (index.ts:439-442)",
        ));
    };

    match kind_str.as_str() {
        "api-key" => {
            assert_allowed_fields(key, fields, &["kind", "key", "env"], locations)?;
            let api_key_opt = match fields.get("key") {
                None => None,
                Some(JsonValue::String(s)) if !s.is_empty() && s.len() <= MAX_CREDENTIAL_VALUE_BYTES => {
                    Some(s.as_str())
                }
                Some(JsonValue::String(s)) if s.len() > MAX_CREDENTIAL_VALUE_BYTES => {
                    return Err(LocalCredentialsError::invalid_document(
                        CredentialsDocumentIssue::Entry {
                            section: DocumentSection::Records,
                            key: Some(key.as_str().to_string()),
                            line: None,
                            column: None,
                        },
                        format!(
                            "record \"{key}\" key length <= {MAX_CREDENTIAL_VALUE_BYTES} bytes"
                        ),
                        format!("key_len={}", s.len()),
                        "harness-credentials-local::parse_record_entry (index.ts:413-416)",
                    ));
                }
                Some(_) => {
                    return Err(LocalCredentialsError::invalid_document(
                        CredentialsDocumentIssue::Entry {
                            section: DocumentSection::Records,
                            key: Some(key.as_str().to_string()),
                            line: None,
                            column: None,
                        },
                        format!("record \"{key}\" non-empty string key"),
                        "non-string or empty key",
                        "harness-credentials-local::parse_record_entry (index.ts:413-416)",
                    ));
                }
            };

            let env_pairs = parse_record_env(key, fields.get("env"), locations)?;
            let env_iter = env_pairs.as_ref().map(|pairs| {
                pairs
                    .iter()
                    .map(|(k, v)| (k.as_str(), v.as_str()))
            });
            let shape = validate_api_key_record(api_key_opt, env_iter).map_err(|err| {
                LocalCredentialsError::invalid_document(
                    CredentialsDocumentIssue::Entry {
                        section: DocumentSection::Records,
                        key: Some(key.as_str().to_string()),
                        line: None,
                        column: None,
                    },
                    err.expected,
                    err.found,
                    "harness-credentials-local::parse_record_entry (index.ts:417-423)",
                )
            })?;
            Ok(CredentialRecordShape::ApiKey(shape))
        }
        "grant" => {
            assert_allowed_fields(key, fields, &["kind", "payload"], locations)?;
            let Some(payload) = fields.get("payload") else {
                return Err(LocalCredentialsError::invalid_document(
                    CredentialsDocumentIssue::Entry {
                        section: DocumentSection::Records,
                        key: Some(key.as_str().to_string()),
                        line: None,
                        column: None,
                    },
                    format!("record \"{key}\" payload field"),
                    "missing payload",
                    "harness-credentials-local::parse_record_entry (index.ts:426-428)",
                ));
            };
            let shape = validate_grant_record(payload, grant_limits).map_err(|err| {
                LocalCredentialsError::invalid_document(
                    CredentialsDocumentIssue::Entry {
                        section: DocumentSection::Records,
                        key: Some(key.as_str().to_string()),
                        line: None,
                        column: None,
                    },
                    format!("record \"{key}\" valid JSON payload: {}", err.expected),
                    err.found,
                    "harness-credentials-local::parse_record_entry (index.ts:429-433)",
                )
            })?;
            Ok(CredentialRecordShape::Grant(shape))
        }
        _ => Err(LocalCredentialsError::invalid_document(
            CredentialsDocumentIssue::Entry {
                section: DocumentSection::Records,
                key: Some(key.as_str().to_string()),
                line: None,
                column: None,
            },
            format!("record \"{key}\" kind \"api-key\" or \"grant\""),
            "unknown kind",
            "harness-credentials-local::parse_record_entry (index.ts:439-442)",
        )),
    }
}

fn assert_allowed_fields(
    key: &CredentialKey,
    fields: &BTreeMap<String, JsonValue>,
    allowed: &[&str],
    locations: Option<&KeyLocations>,
) -> Result<(), LocalCredentialsError> {
    for field in fields.keys() {
        if !allowed.contains(&field.as_str()) {
            let pos = locations.and_then(|loc| loc.locate(&["records", key.as_str()], field));
            return Err(LocalCredentialsError::invalid_document(
                CredentialsDocumentIssue::Entry {
                    section: DocumentSection::Records,
                    key: Some(key.as_str().to_string()),
                    line: None,
                    column: None,
                },
                format!("allowed fields for record \"{key}\": {}", allowed.join(", ")),
                format!("unknown field ({})", format_position_only(pos)),
                "harness-credentials-local::assert_allowed_fields (index.ts:446-462)",
            ));
        }
    }
    Ok(())
}

fn parse_record_env(
    key: &CredentialKey,
    env: Option<&JsonValue>,
    locations: Option<&KeyLocations>,
) -> Result<Option<Vec<(String, String)>>, LocalCredentialsError> {
    let Some(env_val) = env else {
        return Ok(None);
    };
    let JsonValue::Object(map) = env_val else {
        return Err(LocalCredentialsError::invalid_document(
            CredentialsDocumentIssue::Entry {
                section: DocumentSection::Records,
                key: Some(key.as_str().to_string()),
                line: None,
                column: None,
            },
            format!("record \"{key}\" env mapping"),
            "non-mapping env",
            "harness-credentials-local::parse_record_env (index.ts:467-470)",
        ));
    };
    if map.len() > MAX_RECORD_ENV_ENTRIES {
        return Err(LocalCredentialsError::invalid_document(
            CredentialsDocumentIssue::Entry {
                section: DocumentSection::Records,
                key: Some(key.as_str().to_string()),
                line: None,
                column: None,
            },
            format!("record \"{key}\" env count <= {MAX_RECORD_ENV_ENTRIES}"),
            format!("env_count={}", map.len()),
            "harness-credentials-local::parse_record_env (index.ts:471-489)",
        ));
    }

    let mut pairs = Vec::with_capacity(map.len());
    for (name, val) in map {
        if !is_credential_ref_name(name) {
            let pos =
                locations.and_then(|loc| loc.locate(&["records", key.as_str(), "env"], name));
            return Err(LocalCredentialsError::invalid_document(
                CredentialsDocumentIssue::Entry {
                    section: DocumentSection::Records,
                    key: Some(key.as_str().to_string()),
                    line: None,
                    column: None,
                },
                format!("record \"{key}\" env variable name (POSIX identifier)"),
                format!("invalid env name ({})", format_position_only(pos)),
                "harness-credentials-local::parse_record_env (index.ts:473-479)",
            ));
        }
        let JsonValue::String(s) = val else {
            return Err(LocalCredentialsError::invalid_document(
                CredentialsDocumentIssue::Entry {
                    section: DocumentSection::Records,
                    key: Some(key.as_str().to_string()),
                    line: None,
                    column: None,
                },
                format!("record \"{key}\" env \"{name}\" non-empty string"),
                "non-string env value",
                "harness-credentials-local::parse_record_env (index.ts:481-486)",
            ));
        };
        if s.is_empty() {
            return Err(LocalCredentialsError::invalid_document(
                CredentialsDocumentIssue::Entry {
                    section: DocumentSection::Records,
                    key: Some(key.as_str().to_string()),
                    line: None,
                    column: None,
                },
                format!("record \"{key}\" env \"{name}\" non-empty string"),
                "env_value_len=0",
                "harness-credentials-local::parse_record_env (index.ts:481-486)",
            ));
        }
        if s.len() > MAX_CREDENTIAL_VALUE_BYTES {
            return Err(LocalCredentialsError::invalid_document(
                CredentialsDocumentIssue::Entry {
                    section: DocumentSection::Records,
                    key: Some(key.as_str().to_string()),
                    line: None,
                    column: None,
                },
                format!(
                    "record \"{key}\" env \"{name}\" length <= {MAX_CREDENTIAL_VALUE_BYTES} bytes"
                ),
                format!("env_value_len={}", s.len()),
                "harness-credentials-local::parse_record_env (index.ts:481-486)",
            ));
        }
        pairs.push((name.clone(), s.clone()));
    }
    Ok(Some(pairs))
}

fn format_position_only(pos: Option<KeyPosition>) -> String {
    match pos {
        Some(p) => format!("line={}, column={}", p.line, p.column),
        None => "position=unknown".to_string(),
    }
}

/// Local credential provider source layers in precedence order
/// (`index.ts:124,675-691,724-741`): `file` > `env` > `project-env` > `user-env`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LocalCredentialSource {
    /// Managed `.credentials.yaml` file (`'file'`).
    File,
    /// Inherited process launch environment (`'env'`).
    Env,
    /// Invoking project `.env` file (`'project-env'`).
    ProjectEnv,
    /// User harness-home `.env` file (`'user-env'`).
    UserEnv,
}

impl LocalCredentialSource {
    /// All 4 local sources in strict precedence order (`index.ts:724-741`).
    pub const ALL: [Self; 4] = [Self::File, Self::Env, Self::ProjectEnv, Self::UserEnv];

    /// Stable upstream source layer id.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::File => "file",
            Self::Env => "env",
            Self::ProjectEnv => "project-env",
            Self::UserEnv => "user-env",
        }
    }

    /// Parse one source layer id.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "file" => Some(Self::File),
            "env" => Some(Self::Env),
            "project-env" => Some(Self::ProjectEnv),
            "user-env" => Some(Self::UserEnv),
            _ => None,
        }
    }
}

impl fmt::Display for LocalCredentialSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for LocalCredentialSource {
    type Err = LocalCredentialsError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s).ok_or_else(|| {
            LocalCredentialsError::new(
                LocalCredentialsErrorCode::InvalidVocabulary,
                "one of file, env, project-env, user-env",
                format!("raw_len={}", s.len()),
                "harness-credentials-local::LocalCredentialSource::from_str (index.ts:724-741)",
            )
        })
    }
}

/// Pure layering projection mirroring `LocalCredentialProvider::describe`
/// (`index.ts:733-741`):
/// `.credentials.yaml` (`file`, with masked preview) > inherited `env` >
/// `project-env` > `user-env`, treating empty strings as absent.
pub fn describe_local_ref_layers(
    file_value: Option<&str>,
    inherited_env: Option<&str>,
    project_env: Option<&str>,
    user_env: Option<&str>,
) -> Result<CredentialInfo, LocalCredentialsError> {
    if let Some(stored) = file_value.filter(|v| !v.is_empty()) {
        let masked = mask_credential(stored)?;
        return CredentialInfo::project(
            Some(stored.len()),
            Some(LocalCredentialSource::File.as_str()),
            true,
            Some(&masked),
        )
        .map_err(|err| {
            LocalCredentialsError::new(
                LocalCredentialsErrorCode::InvalidSpec,
                err.expected,
                err.found,
                "harness-credentials-local::describe_local_ref_layers (index.ts:734-735)",
            )
        });
    }
    for (candidate, source) in [
        (inherited_env, LocalCredentialSource::Env),
        (project_env, LocalCredentialSource::ProjectEnv),
        (user_env, LocalCredentialSource::UserEnv),
    ] {
        if let Some(val) = candidate.filter(|v| !v.is_empty()) {
            return CredentialInfo::project(Some(val.len()), Some(source.as_str()), true, None)
                .map_err(|err| {
                    LocalCredentialsError::new(
                        LocalCredentialsErrorCode::InvalidSpec,
                        err.expected,
                        err.found,
                        "harness-credentials-local::describe_local_ref_layers (index.ts:736-740)",
                    )
                });
        }
    }
    Ok(CredentialInfo {
        configured: false,
        source: None,
        writable: true,
        masked: None,
    })
}
