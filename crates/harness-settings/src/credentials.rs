//! Credential references (POSIX env var names), credential keys, API-key normalization,
//! redacted secret wrapper, and fail-closed credential resolution over injected env lookup.
//!
//! Provenance:
//! - DSH: `upstream/dsh/packages/credentials/credentials/src/api-key.ts:15-41`
//!   (`LEGAL_API_KEY`, `ApiKeyRejection`, `normalizeApiKey`).
//! - DSH: `upstream/dsh/packages/credentials/credentials/src/types.ts:12-75`
//!   (`CredentialRef`, `CredentialKey`, `CredentialInfo`).
//! - DSH: `upstream/dsh/packages/credentials/credentials/src/index.ts:21-125`
//!   (`REF_PATTERN`, `KEY_SEGMENT_PATTERN`, `credentialRef`, `isCredentialRefName`,
//!   `credentialKey`, `parseCredentialKey`, `credentialKeyScope`, `credentialKeyId`).
//! - Blood: `upstream/blood-guide/effects.txt:5-23` & `AGENTS.md` §5, §6 (zero ambient
//!   `std::env::var` in library; plaintext secrets never enter logs, errors, `Debug`, or `Display`).

use std::collections::BTreeMap;
use std::fmt;

use harness_caps::FsCap;
use harness_types::{ErrorCode, HarnessError, SafePath};

/// Check whether `value` matches DSH `REF_PATTERN` (`/^[A-Za-z_][A-Za-z0-9_]*$/`,
/// `upstream/dsh/packages/credentials/credentials/src/index.ts:21,47`).
pub fn is_credential_ref_name(value: &str) -> bool {
    let bytes = value.as_bytes();
    if bytes.is_empty() {
        return false;
    }
    let first_ok = bytes[0].is_ascii_alphabetic() || bytes[0] == b'_';
    first_ok
        && bytes[1..]
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'_')
}

/// Check whether `value` matches DSH `KEY_SEGMENT_PATTERN` (`/^[a-z][a-z0-9-]*$/`,
/// `upstream/dsh/packages/credentials/credentials/src/index.ts:24,59`).
pub fn is_credential_key_segment(value: &str) -> bool {
    let bytes = value.as_bytes();
    if bytes.is_empty() {
        return false;
    }
    bytes[0].is_ascii_lowercase()
        && bytes[1..]
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
}

/// Nominal reference to one credential: a POSIX environment variable name such as
/// `DEEPSEEK_API_KEY` (`upstream/dsh/packages/credentials/credentials/src/types.ts:13`).
///
/// Stores ONLY the variable name reference, never a secret value.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CredentialRef(String);

impl CredentialRef {
    /// Validate and brand a POSIX environment variable name as a [`CredentialRef`]
    /// (`upstream/dsh/packages/credentials/credentials/src/index.ts:31-36`).
    pub fn new(raw: impl AsRef<str>) -> Result<Self, HarnessError> {
        let name = raw.as_ref();
        if !is_credential_ref_name(name) {
            return Err(HarnessError::new(
                ErrorCode::InvalidInput,
                "POSIX environment variable name matching ^[A-Za-z_][A-Za-z0-9_]*$",
                "invalid credential reference name (rejected without echoing secret-like values)",
                "harness-settings::credentials::CredentialRef::new (upstream: packages/credentials/credentials/src/index.ts:31)",
                "pass an environment variable name such as `DEEPSEEK_API_KEY`, never a raw secret value",
            ));
        }
        Ok(Self(name.to_owned()))
    }

    /// Borrow the validated environment variable name.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for CredentialRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Nominal address of one stored credential record: `<scope>/<id>`
/// (`upstream/dsh/packages/credentials/credentials/src/types.ts:28`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CredentialKey(String);

impl CredentialKey {
    /// Construct and validate a `<scope>/<id>` [`CredentialKey`]
    /// (`upstream/dsh/packages/credentials/credentials/src/index.ts:70-77`).
    pub fn new(scope: impl AsRef<str>, id: impl AsRef<str>) -> Result<Self, HarnessError> {
        let s = scope.as_ref();
        let i = id.as_ref();
        if !is_credential_key_segment(s) {
            return Err(HarnessError::new(
                ErrorCode::InvalidInput,
                "lowercase hyphenated scope segment matching ^[a-z][a-z0-9-]*$",
                "invalid credential key scope (rejected without echoing input)",
                "harness-settings::credentials::CredentialKey::new (upstream: packages/credentials/credentials/src/index.ts:70)",
                "use a lowercase plugin scope name such as `llm-deepseek`",
            ));
        }
        if !is_credential_key_segment(i) {
            return Err(HarnessError::new(
                ErrorCode::InvalidInput,
                "lowercase hyphenated id segment matching ^[a-z][a-z0-9-]*$",
                "invalid credential key id (rejected without echoing input)",
                "harness-settings::credentials::CredentialKey::new (upstream: packages/credentials/credentials/src/index.ts:70)",
                "use a lowercase route identifier such as `primary`",
            ));
        }
        Ok(Self(format!("{s}/{i}")))
    }

    /// Parse a joined `<scope>/<id>` string into a validated [`CredentialKey`]
    /// (`upstream/dsh/packages/credentials/credentials/src/index.ts:86-93`).
    pub fn parse(raw: impl AsRef<str>) -> Result<Self, HarnessError> {
        let s = raw.as_ref();
        let mut parts = s.split('/');
        let (Some(scope), Some(id), None) = (parts.next(), parts.next(), parts.next()) else {
            return Err(HarnessError::new(
                ErrorCode::InvalidInput,
                "credential key in `<scope>/<id>` form",
                "malformed credential key (rejected without echoing input)",
                "harness-settings::credentials::CredentialKey::parse (upstream: packages/credentials/credentials/src/index.ts:86)",
                "format credential keys as `<scope>/<id>` with two lowercase hyphenated segments",
            ));
        };
        Self::new(scope, id)
    }

    /// Owning plugin scope segment before `'/'` (`index.ts:102-106`).
    pub fn scope(&self) -> &str {
        &self.0[..self.0.find('/').expect("validated CredentialKey contains '/'")]
    }

    /// Addressing unit segment after `'/'` (`index.ts:113-115`).
    pub fn id(&self) -> &str {
        &self.0[self.0.find('/').expect("validated CredentialKey contains '/'") + 1..]
    }

    /// Full `<scope>/<id>` string.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for CredentialKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Why a supplied API key cannot be used
/// (`upstream/dsh/packages/credentials/credentials/src/api-key.ts:18`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApiKeyRejection {
    /// Empty or whitespace-only value.
    Empty,
    /// Contains control chars, spaces, or non-ASCII characters outside `0x21..=0x7E`.
    IllegalCharacters,
}

impl ApiKeyRejection {
    /// Wire reason string matching DSH `ApiKeyRejection`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Empty => "empty",
            Self::IllegalCharacters => "illegalCharacters",
        }
    }
}

/// Resolved secret wrapper whose `Debug` and `Display` ALWAYS render `"[REDACTED]"` so plaintext
/// credentials can never leak into logs or error messages (`own-design`, `AGENTS.md` §5).
#[derive(Clone, PartialEq, Eq)]
pub struct SecretValue(String);

impl SecretValue {
    /// Construct a redacted secret wrapper from a validated non-empty secret string.
    pub fn new(secret: String) -> Self {
        Self(secret)
    }

    /// Explicitly expose the secret bytes at the final transport header boundary only.
    pub fn expose_secret(&self) -> &str {
        &self.0
    }

    /// Length of the underlying secret in bytes (safe metadata, never the secret itself).
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Whether the secret is empty.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Produce a non-reversible masked preview safe for UI/status views (never full value).
    pub fn masked_preview(&self) -> String {
        let mut chars = self.0.chars();
        let mut count = 0usize;
        let mut prev: Option<char> = None;
        let mut last: Option<char> = None;
        for ch in &mut chars {
            count += 1;
            prev = last;
            last = Some(ch);
        }
        if count <= 8 {
            "[REDACTED]".to_owned()
        } else {
            match (prev, last) {
                (Some(c1), Some(c2)) => format!("****{c1}{c2}"),
                _ => "[REDACTED]".to_owned(),
            }
        }
    }
}

impl fmt::Debug for SecretValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretValue([REDACTED])")
    }
}

impl fmt::Display for SecretValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

/// Trim and validate one supplied API key against printable ASCII without space (`0x21..=0x7E`).
///
/// Direct port of `normalizeApiKey` (`upstream/dsh/packages/credentials/credentials/src/api-key.ts:36-41`).
pub fn normalize_api_key(raw: &str) -> Result<SecretValue, ApiKeyRejection> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(ApiKeyRejection::Empty);
    }
    if !trimmed.bytes().all(|b| (0x21..=0x7E).contains(&b)) {
        return Err(ApiKeyRejection::IllegalCharacters);
    }
    Ok(SecretValue::new(trimmed.to_owned()))
}

/// Safe metadata describing a credential reference without exposing its value
/// (`upstream/dsh/packages/credentials/credentials/src/types.ts:66-75`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CredentialInfo {
    pub configured: bool,
    pub source: Option<String>,
    pub writable: bool,
    pub masked: Option<String>,
}

/// Resolved credential value + supplying source layer
/// (`upstream/dsh/packages/credentials/credentials/src/index.ts:118-123`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedSecret {
    pub value: SecretValue,
    pub source: String,
}

/// Injected environment variable lookup trait (Invariant #3: zero ambient `std::env::var` in core).
pub trait EnvLookup: Send + Sync {
    /// Look up one environment variable by name, returning `(raw_value, source_layer)`.
    fn get_env(&self, name: &str) -> Option<(String, String)>;
}

/// Deterministic in-memory [`EnvLookup`] backed by a `BTreeMap`.
#[derive(Clone, Default)]
pub struct MemoryEnvLookup {
    source: String,
    vars: BTreeMap<String, String>,
}

impl fmt::Debug for MemoryEnvLookup {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let keys: Vec<&str> = self.vars.keys().map(String::as_str).collect();
        f.debug_struct("MemoryEnvLookup")
            .field("source", &self.source)
            .field("count", &self.vars.len())
            .field("keys", &keys)
            .finish()
    }
}

impl MemoryEnvLookup {
    /// Create an empty in-memory environment lookup with source label (e.g. `"env"`).
    pub fn new(source: impl Into<String>) -> Self {
        Self {
            source: source.into(),
            vars: BTreeMap::new(),
        }
    }

    /// Insert one `(name, value)` variable.
    pub fn with_var(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.vars.insert(name.into(), value.into());
        self
    }
}

impl EnvLookup for MemoryEnvLookup {
    fn get_env(&self, name: &str) -> Option<(String, String)> {
        self.vars
            .get(name)
            .map(|v| (v.clone(), self.source.clone()))
    }
}

/// Layered `.env` lookup loaded through an injected [`FsCap`] (zero direct `std::fs`).
#[derive(Clone)]
pub struct EnvFileLookup {
    layers: Vec<(String, BTreeMap<String, String>)>,
}

impl fmt::Debug for EnvFileLookup {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let layers: Vec<(&str, usize, Vec<&str>)> = self
            .layers
            .iter()
            .map(|(label, map)| {
                (
                    label.as_str(),
                    map.len(),
                    map.keys().map(String::as_str).collect(),
                )
            })
            .collect();
        f.debug_struct("EnvFileLookup")
            .field("layers", &layers)
            .finish()
    }
}

impl EnvFileLookup {
    /// Load ordered `.env` files (earlier entries have higher precedence) via `FsCap`.
    /// Missing files are skipped cleanly.
    pub fn load_from_fs<F: FsCap>(
        fs: &F,
        sources: &[(&str, SafePath)],
    ) -> Result<Self, HarnessError> {
        let mut layers = Vec::with_capacity(sources.len());
        for (label, path) in sources {
            if fs.exists(path)? {
                let raw = fs.read_to_string(path)?;
                let parsed = parse_dotenv(&raw);
                layers.push(((*label).to_owned(), parsed));
            }
        }
        Ok(Self { layers })
    }
}

impl EnvLookup for EnvFileLookup {
    fn get_env(&self, name: &str) -> Option<(String, String)> {
        for (label, map) in &self.layers {
            if let Some(val) = map.get(name) {
                if !val.is_empty() {
                    return Some((val.clone(), label.clone()));
                }
            }
        }
        None
    }
}

fn parse_dotenv(content: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for raw_line in content.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let line = line.strip_prefix("export ").map(str::trim).unwrap_or(line);
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let key = k.trim();
        if !is_credential_ref_name(key) {
            continue;
        }
        let val = v.trim();
        let unquoted = if (val.starts_with('"') && val.ends_with('"') && val.len() >= 2)
            || (val.starts_with('\'') && val.ends_with('\'') && val.len() >= 2)
        {
            &val[1..val.len() - 1]
        } else {
            val
        };
        map.insert(key.to_owned(), unquoted.to_owned());
    }
    map
}

/// Fail-closed resolver translating a [`CredentialRef`] (env var name) through an injected
/// [`EnvLookup`] into a validated [`ResolvedSecret`].
///
/// Guarantees:
/// - Missing or empty env vars fail closed with `ErrorCode::NotFound`.
/// - Malformed values fail closed with `ErrorCode::InvalidInput`.
/// - Plaintext values NEVER appear in errors, logs, `Debug`, or `Display`.
pub struct CredentialResolver<E: EnvLookup> {
    lookup: E,
}

impl<E: EnvLookup> CredentialResolver<E> {
    /// Create a resolver backed by `lookup`.
    pub fn new(lookup: E) -> Self {
        Self { lookup }
    }

    /// Resolve `cred_ref` fail-closed and validate via [`normalize_api_key`].
    pub fn resolve(&self, cred_ref: &CredentialRef) -> Result<ResolvedSecret, HarnessError> {
        let Some((raw, source)) = self.lookup.get_env(cred_ref.as_str()) else {
            return Err(HarnessError::new(
                ErrorCode::NotFound,
                format!("non-empty credential bound to env ref `{cred_ref}`"),
                format!("credential reference `{cred_ref}` is not set"),
                "harness-settings::credentials::CredentialResolver::resolve (upstream: packages/credentials/credentials/src/index.ts:171)",
                format!("set environment variable `{cred_ref}` or configure a credential source"),
            ));
        };
        if raw.trim().is_empty() {
            // DSH seam rule (`index.ts:199`): empty stored value is absent everywhere.
            return Err(HarnessError::new(
                ErrorCode::NotFound,
                format!("non-empty credential bound to env ref `{cred_ref}`"),
                format!("credential reference `{cred_ref}` resolved to an empty value (source: {source})"),
                "harness-settings::credentials::CredentialResolver::resolve (upstream: packages/credentials/credentials/src/index.ts:199)",
                format!("populate `{cred_ref}` with a valid non-empty credential"),
            ));
        }
        let secret = normalize_api_key(&raw).map_err(|reason| {
            HarnessError::new(
                ErrorCode::InvalidInput,
                format!("valid printable-ASCII credential for env ref `{cred_ref}`"),
                format!(
                    "credential reference `{cred_ref}` failed validation: {} (value redacted, source: {source})",
                    reason.as_str()
                ),
                "harness-settings::credentials::CredentialResolver::resolve (upstream: packages/credentials/credentials/src/api-key.ts:36)",
                format!("fix `{cred_ref}` to contain only printable ASCII characters without spaces"),
            )
        })?;
        Ok(ResolvedSecret {
            value: secret,
            source,
        })
    }

    /// Describe `cred_ref` safely without returning plaintext (`types.ts:66-75`).
    pub fn describe(&self, cred_ref: &CredentialRef) -> CredentialInfo {
        match self.lookup.get_env(cred_ref.as_str()) {
            Some((raw, source)) if !raw.trim().is_empty() => {
                let masked = normalize_api_key(&raw)
                    .ok()
                    .map(|s| s.masked_preview());
                CredentialInfo {
                    configured: true,
                    source: Some(source),
                    writable: false,
                    masked,
                }
            }
            _ => CredentialInfo {
                configured: false,
                source: None,
                writable: false,
                masked: None,
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::layers::{LayeredSettings, SettingsLayer, SettingsPathOp, ERR_SETTINGS_CONFLICT};
    use crate::redact::redact_secrets;
    use crate::schema::SettingSchema;
    use crate::value::SettingValue;
    use harness_caps::{FsCap, SimHost};

    #[test]
    fn layered_settings_merge_precedence_default_user_workspace_and_arrays_replace() {
        let schema = SettingSchema::object([
            (
                "model",
                SettingSchema::object([
                    ("provider", SettingSchema::String),
                    ("name", SettingSchema::String),
                    ("retries", SettingSchema::Number),
                ]),
            ),
            ("tags", SettingSchema::array(SettingSchema::String)),
            ("api_secret", SettingSchema::Secret),
        ]);

        let default_layer = SettingValue::object([
            (
                "model",
                SettingValue::object([
                    ("provider", SettingValue::from("deepseek")),
                    ("name", SettingValue::from("deepseek-chat")),
                    ("retries", SettingValue::from(2i64)),
                ]),
            ),
            (
                "tags",
                SettingValue::Array(vec![SettingValue::from("base"), SettingValue::from("std")]),
            ),
        ]);

        let mut settings = LayeredSettings::new(schema, default_layer).unwrap();
        settings
            .set_layer(
                SettingsLayer::User,
                SettingValue::object([
                    (
                        "model",
                        SettingValue::object([("name", SettingValue::from("deepseek-reasoner"))]),
                    ),
                    ("tags", SettingValue::Array(vec![SettingValue::from("user-only")])),
                    ("api_secret", SettingValue::from("placeholder-secret-material")),
                ]),
            )
            .unwrap();
        settings
            .set_layer(
                SettingsLayer::Workspace,
                SettingValue::object([(
                    "model",
                    SettingValue::object([("retries", SettingValue::from(5i64))]),
                )]),
            )
            .unwrap();

        let resolved = settings.resolve().unwrap();
        // Default < User < Workspace
        assert_eq!(
            resolved.get_path(&["model", "provider"]),
            Some(&SettingValue::from("deepseek"))
        );
        assert_eq!(
            resolved.get_path(&["model", "name"]),
            Some(&SettingValue::from("deepseek-reasoner"))
        );
        assert_eq!(
            resolved.get_path(&["model", "retries"]),
            Some(&SettingValue::from(5i64))
        );
        // Arrays replace wholesale per DSH `mergeLayers` (`index.ts:173`).
        assert_eq!(
            resolved.get_path(&["tags"]),
            Some(&SettingValue::Array(vec![SettingValue::from("user-only")]))
        );

        // Redacted view removes `api_secret` and records its position as `set: true`.
        let redacted = settings.resolve_redacted().unwrap();
        let redacted_val = redacted.value.as_ref().unwrap();
        assert_eq!(redacted_val.get_path(&["api_secret"]), None);
        assert!(!redacted_val
            .to_json_string()
            .unwrap()
            .contains("placeholder-secret-material"));
        assert_eq!(redacted.secrets.len(), 1);
        assert_eq!(redacted.secrets[0].path, vec!["api_secret"]);
        assert!(redacted.secrets[0].set);
    }

    #[test]
    fn redact_secrets_matches_dsh_object_dict_array_and_union_semantics() {
        let schema = SettingSchema::object([
            ("unset_token", SettingSchema::Secret),
            (
                "providers",
                SettingSchema::dict(SettingSchema::object([
                    ("endpoint", SettingSchema::String),
                    ("token", SettingSchema::Secret),
                ])),
            ),
            (
                "items",
                SettingSchema::array(SettingSchema::object([
                    ("label", SettingSchema::String),
                    ("pass", SettingSchema::Secret),
                ])),
            ),
            (
                "either",
                SettingSchema::union([
                    SettingSchema::object([("a", SettingSchema::String)]),
                    SettingSchema::object([("a", SettingSchema::Secret)]),
                ]),
            ),
        ]);

        let raw = SettingValue::object([
            (
                "providers",
                SettingValue::object([(
                    "p1",
                    SettingValue::object([
                        ("endpoint", SettingValue::from("https://example.invalid")),
                        ("token", SettingValue::from("tok-val-1")),
                    ]),
                )]),
            ),
            (
                "items",
                SettingValue::Array(vec![SettingValue::object([
                    ("label", SettingValue::from("x")),
                    ("pass", SettingValue::from("pw-val-1")),
                ])]),
            ),
            (
                "either",
                SettingValue::object([("a", SettingValue::from("union-secret-1"))]),
            ),
        ]);

        let redacted = redact_secrets(&schema, Some(&raw));
        let json = redacted.value.as_ref().unwrap().to_json_string().unwrap();
        assert!(!json.contains("tok-val-1"));
        assert!(!json.contains("pw-val-1"));
        assert!(!json.contains("union-secret-1"));
        assert!(json.contains("https://example.invalid"));

        // Unset object secret slot is still enumerated with `set: false`.
        let unset = redacted
            .secrets
            .iter()
            .find(|s| s.path == vec!["unset_token"])
            .unwrap();
        assert!(!unset.set);

        let dict_sec = redacted
            .secrets
            .iter()
            .find(|s| s.path == vec!["providers", "p1", "token"])
            .unwrap();
        assert!(dict_sec.set);

        let arr_sec = redacted
            .secrets
            .iter()
            .find(|s| s.path == vec!["items", "0", "pass"])
            .unwrap();
        assert!(arr_sec.set);

        let union_sec = redacted
            .secrets
            .iter()
            .find(|s| s.path == vec!["either", "a"])
            .unwrap();
        assert!(union_sec.set);
    }

    #[test]
    fn settings_validation_rejects_type_mismatch_non_finite_and_revision_conflict() {
        let schema = SettingSchema::object([
            ("retries", SettingSchema::Number),
            ("secret", SettingSchema::Secret),
        ]);
        let mut settings = LayeredSettings::new(schema, SettingValue::empty_object()).unwrap();

        // Wrong type rejected.
        let err = settings
            .set_layer(
                SettingsLayer::User,
                SettingValue::object([("retries", SettingValue::from("not-a-number"))]),
            )
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::InvalidInput);

        // Non-finite float rejected.
        let nan_err = settings
            .set_layer(
                SettingsLayer::User,
                SettingValue::object([("retries", SettingValue::Float(f64::NAN))]),
            )
            .unwrap_err();
        assert_eq!(nan_err.code, ErrorCode::InvalidInput);

        // Path op + optimistic concurrency conflict.
        let rev1 = settings
            .apply_path_op(
                SettingsLayer::Workspace,
                SettingsPathOp::Set {
                    path: vec!["retries".into()],
                    value: SettingValue::from(3i64),
                },
                Some(0),
            )
            .unwrap();
        assert_eq!(rev1, 1);

        let conflict = settings
            .apply_path_op(
                SettingsLayer::Workspace,
                SettingsPathOp::Unset {
                    path: vec!["retries".into()],
                },
                Some(0), // stale!
            )
            .unwrap_err();
        assert_eq!(conflict.code, ErrorCode::InvalidState);
        assert!(conflict.found.contains(ERR_SETTINGS_CONFLICT));
    }

    #[test]
    fn settings_load_and_save_via_injected_fs_cap_only() {
        let sim = SimHost::new(100);
        let user_path = SafePath::new("config/user.json").unwrap();
        let ws_path = SafePath::new("config/workspace.json").unwrap();
        sim.write_string(&user_path, r#"{"mode":"user-mode","retries":4}"#)
            .unwrap();
        sim.write_string(&ws_path, r#"{"mode":"ws-mode"}"#).unwrap();

        let schema = SettingSchema::object([
            ("mode", SettingSchema::String),
            ("retries", SettingSchema::Number),
        ]);
        let loaded = LayeredSettings::load_from_fs(
            &sim,
            schema,
            SettingValue::object([("mode", SettingValue::from("default")), ("retries", SettingValue::from(1i64))]),
            Some(&user_path),
            Some(&ws_path),
        )
        .unwrap();

        let resolved = loaded.resolve().unwrap();
        assert_eq!(
            resolved.get_path(&["mode"]),
            Some(&SettingValue::from("ws-mode"))
        );
        assert_eq!(
            resolved.get_path(&["retries"]),
            Some(&SettingValue::from(4i64))
        );

        let out_path = SafePath::new("config/saved.json").unwrap();
        loaded
            .save_layer_to_fs(&sim, SettingsLayer::Workspace, &out_path)
            .unwrap();
        assert_eq!(sim.read_to_string(&out_path).unwrap(), r#"{"mode":"ws-mode"}"#);
    }

    #[test]
    fn credential_ref_validation_and_fail_closed_resolution_never_leak_plaintext() {
        // Valid env ref name.
        let env_ref = CredentialRef::new("CUSTOM_PROVIDER_TOKEN").unwrap();
        assert_eq!(env_ref.as_str(), "CUSTOM_PROVIDER_TOKEN");

        // Reject raw secret-like or invalid env names without echoing input.
        for bad in ["", "123_BAD", "has space", "a/b", "raw-value-with-dash"] {
            let err = CredentialRef::new(bad).unwrap_err();
            assert_eq!(err.code, ErrorCode::InvalidInput);
            assert!(!err.to_string().contains("raw-value-with-dash"));
        }

        // CredentialKey `<scope>/<id>` validation.
        let key = CredentialKey::new("llm-deepseek", "primary").unwrap();
        assert_eq!(key.scope(), "llm-deepseek");
        assert_eq!(key.id(), "primary");
        assert_eq!(CredentialKey::parse("llm-deepseek/primary").unwrap(), key);
        assert!(CredentialKey::parse("UPPER/id").is_err());
        assert!(CredentialKey::parse("no-slash").is_err());

        // Missing env var fails closed with NotFound.
        let resolver = CredentialResolver::new(MemoryEnvLookup::new("env"));
        let missing_err = resolver.resolve(&env_ref).unwrap_err();
        assert_eq!(missing_err.code, ErrorCode::NotFound);
        assert!(missing_err.found.contains("CUSTOM_PROVIDER_TOKEN"));
        assert!(!resolver.describe(&env_ref).configured);

        // Empty / whitespace-only env var fails closed with NotFound.
        let empty_resolver =
            CredentialResolver::new(MemoryEnvLookup::new("env").with_var("CUSTOM_PROVIDER_TOKEN", "   "));
        assert_eq!(
            empty_resolver.resolve(&env_ref).unwrap_err().code,
            ErrorCode::NotFound
        );

        // Illegal characters (e.g. embedded space or non-ASCII) fail closed WITHOUT leaking value!
        let bad_val = "bad value with space\u{00e9}";
        let bad_resolver = CredentialResolver::new(
            MemoryEnvLookup::new("env").with_var("CUSTOM_PROVIDER_TOKEN", bad_val),
        );
        let bad_err = bad_resolver.resolve(&env_ref).unwrap_err();
        assert_eq!(bad_err.code, ErrorCode::InvalidInput);
        assert!(bad_err.found.contains("illegalCharacters"));
        assert!(!bad_err.to_string().contains(bad_val));

        // Valid resolution trims whitespace and redacts Debug/Display.
        let synth_val = "  dummy_test_value_not_real_01  ";
        let ok_resolver = CredentialResolver::new(
            MemoryEnvLookup::new("env").with_var("CUSTOM_PROVIDER_TOKEN", synth_val),
        );
        let resolved = ok_resolver.resolve(&env_ref).unwrap();
        assert_eq!(resolved.source, "env");
        assert_eq!(resolved.value.expose_secret(), "dummy_test_value_not_real_01");
        assert!(!format!("{:?}", resolved).contains("dummy_test_value_not_real_01"));
        assert!(!format!("{}", resolved.value).contains("dummy_test_value_not_real_01"));
        assert_eq!(format!("{}", resolved.value), "[REDACTED]");

        let info = ok_resolver.describe(&env_ref);
        assert!(info.configured);
        assert_eq!(info.source.as_deref(), Some("env"));
        assert!(!info.masked.as_deref().unwrap().contains("dummy_test_value"));
    }

    #[test]
    fn env_file_lookup_loads_layered_dotenv_via_fscap() {
        let sim = SimHost::new(0);
        let project_env = SafePath::new("project.env").unwrap();
        let user_env = SafePath::new("user.env").unwrap();
        sim.write_string(&project_env, "# comment\nTEST_REF=\"from_project_01\"\n")
            .unwrap();
        sim.write_string(
            &user_env,
            "export TEST_REF='from_user_02'\nFALLBACK_REF=from_user_only_03\n",
        )
        .unwrap();

        let lookup = EnvFileLookup::load_from_fs(
            &sim,
            &[("project-env", project_env), ("user-env", user_env)],
        )
        .unwrap();
        let resolver = CredentialResolver::new(lookup);

        let r1 = resolver
            .resolve(&CredentialRef::new("TEST_REF").unwrap())
            .unwrap();
        assert_eq!(r1.source, "project-env");
        assert_eq!(r1.value.expose_secret(), "from_project_01");

        let r2 = resolver
            .resolve(&CredentialRef::new("FALLBACK_REF").unwrap())
            .unwrap();
        assert_eq!(r2.source, "user-env");
        assert_eq!(r2.value.expose_secret(), "from_user_only_03");
    }

    #[test]
    fn b1_env_lookup_debug_redacts_secret_values() {
        let mem_secret = "canary_mem_plaintext_secret_9911";
        let mem = MemoryEnvLookup::new("env").with_var("API_TOKEN_REF", mem_secret);
        let mem_dbg = format!("{mem:?}");
        assert!(mem_dbg.contains("env"));
        assert!(mem_dbg.contains("API_TOKEN_REF"));
        assert!(!mem_dbg.contains(mem_secret));

        let sim = SimHost::new(0);
        let env_path = SafePath::new("project.env").unwrap();
        let file_secret = "canary_file_plaintext_secret_8822";
        sim.write_string(&env_path, &format!("FILE_TOKEN_REF=\"{file_secret}\"\n"))
            .unwrap();
        let env_file = EnvFileLookup::load_from_fs(&sim, &[("project-env", env_path)]).unwrap();
        let file_dbg = format!("{env_file:?}");
        assert!(file_dbg.contains("project-env"));
        assert!(file_dbg.contains("FILE_TOKEN_REF"));
        assert!(!file_dbg.contains(file_secret));
    }

    #[test]
    fn b1_credential_key_errors_never_echo_raw_input() {
        let assert_no_echo = |err: &HarnessError, canary: &str| {
            assert_eq!(err.code, ErrorCode::InvalidInput);
            assert!(!err.expected.contains(canary));
            assert!(!err.found.contains(canary));
            assert!(!err.location.contains(canary));
            assert!(!err.fix_hint.contains(canary));
            assert!(!err.to_string().contains(canary));
            assert!(!format!("{err:?}").contains(canary));
        };

        let scope_canary = "SECRET_SCOPE_CANARY_111";
        assert_no_echo(
            &CredentialKey::new(scope_canary, "primary").unwrap_err(),
            scope_canary,
        );

        let id_canary = "SECRET_ID_CANARY_222";
        assert_no_echo(
            &CredentialKey::new("llm-deepseek", id_canary).unwrap_err(),
            id_canary,
        );

        for raw_canary in [
            "RAW_SECRET_NO_SLASH_333",
            "a/b/RAW_SECRET_EXTRA_SLASH_444",
            "UPPER_CANARY_555/primary",
            "llm-deepseek/UPPER_CANARY_666",
        ] {
            let err = CredentialKey::parse(raw_canary).unwrap_err();
            assert_no_echo(&err, raw_canary);
            for part in raw_canary.split('/') {
                if part.contains("CANARY") {
                    assert_no_echo(&err, part);
                }
            }
        }
    }

    #[test]
    fn b2_secret_value_masked_preview_handles_multibyte_utf8_without_panic() {
        let s_cjk = SecretValue::new("secretkey中文".to_owned());
        let p_cjk = s_cjk.masked_preview();
        assert_eq!(p_cjk, "****中文");
        assert!(!p_cjk.contains("secretkey"));

        let s_emoji = SecretValue::new("12345678🚀".to_owned());
        assert_eq!(s_emoji.masked_preview(), "****8🚀");

        // 8 chars total even though >8 UTF-8 bytes -> fully redacted, no panic.
        let s_short_utf8 = SecretValue::new("123456中文".to_owned());
        assert_eq!(s_short_utf8.masked_preview(), "[REDACTED]");

        let s_ascii = SecretValue::new("abcdefghi".to_owned());
        assert_eq!(s_ascii.masked_preview(), "****hi");
    }

    #[test]
    fn b2_json_parse_hex4_rejects_non_ascii_and_malformed_unicode_escapes_without_panic() {
        for bad in [
            r#"{"k":"\u中a"}"#,
            r#"{"k":"\u00中"}"#,
            r#"{"k":"\u🚀"}"#,
            r#"{"k":"\u+123"}"#,
            r#"{"k":"\uD83D\u中a"}"#,
            r#"{"k":"\uD83D\u+E80"}"#,
        ] {
            let err = SettingValue::from_json_str(bad).unwrap_err();
            assert_eq!(err.code, ErrorCode::SerializationError);
        }

        let ok = SettingValue::from_json_str(r#"{"k":"\u0041\uD83D\uDE80"}"#).unwrap();
        assert_eq!(ok.get_path(&["k"]), Some(&SettingValue::from("A🚀")));
    }

    #[test]
    fn b5_edit_node_unset_missing_path_and_non_object_parent_are_noop() {
        let schema = SettingSchema::object([
            ("mode", SettingSchema::String),
            ("tags", SettingSchema::array(SettingSchema::String)),
            (
                "model",
                SettingSchema::object([
                    ("name", SettingSchema::String),
                    ("retries", SettingSchema::Number),
                ]),
            ),
            (
                "nested",
                SettingSchema::object([(
                    "missing",
                    SettingSchema::object([("leaf", SettingSchema::String)]),
                )]),
            ),
        ]);

        let mut settings = LayeredSettings::new(schema, SettingValue::empty_object()).unwrap();

        // 1. Unset missing nested path on empty layer must be a no-op (no empty object created).
        settings
            .apply_path_op(
                SettingsLayer::User,
                SettingsPathOp::Unset {
                    path: vec!["nested".into(), "missing".into(), "leaf".into()],
                },
                None,
            )
            .unwrap();
        assert_eq!(settings.layer(SettingsLayer::User), &SettingValue::empty_object());

        // Populate scalar, array, and nested object.
        settings
            .set_layer(
                SettingsLayer::User,
                SettingValue::object([
                    ("mode", SettingValue::from("fast")),
                    (
                        "tags",
                        SettingValue::Array(vec![SettingValue::from("a"), SettingValue::from("b")]),
                    ),
                    (
                        "model",
                        SettingValue::object([
                            ("name", SettingValue::from("deepseek-chat")),
                            ("retries", SettingValue::from(3i64)),
                        ]),
                    ),
                ]),
            )
            .unwrap();

        // 2. Unset under scalar parent must be a no-op (must not overwrite scalar with `{}`).
        settings
            .apply_path_op(
                SettingsLayer::User,
                SettingsPathOp::Unset {
                    path: vec!["mode".into(), "sub".into()],
                },
                None,
            )
            .unwrap();
        assert_eq!(
            settings.layer(SettingsLayer::User).get_path(&["mode"]),
            Some(&SettingValue::from("fast"))
        );

        // 3. Unset under array parent must be a no-op (must not overwrite array with `{}`).
        settings
            .apply_path_op(
                SettingsLayer::User,
                SettingsPathOp::Unset {
                    path: vec!["tags".into(), "sub".into()],
                },
                None,
            )
            .unwrap();
        assert_eq!(
            settings.layer(SettingsLayer::User).get_path(&["tags"]),
            Some(&SettingValue::Array(vec![
                SettingValue::from("a"),
                SettingValue::from("b"),
            ]))
        );

        // 4. Normal Unset of an existing nested key still removes it without disturbing siblings.
        settings
            .apply_path_op(
                SettingsLayer::User,
                SettingsPathOp::Unset {
                    path: vec!["model".into(), "retries".into()],
                },
                None,
            )
            .unwrap();
        assert_eq!(
            settings.layer(SettingsLayer::User).get_path(&["model", "retries"]),
            None
        );
        assert_eq!(
            settings.layer(SettingsLayer::User).get_path(&["model", "name"]),
            Some(&SettingValue::from("deepseek-chat"))
        );
    }
}
