//! Credential record vocabularies, shape validation, projection views, and
//! reference-resolution pure decisions.
//!
//! # Provenance
//! - `upstream/dsh/packages/credentials/credentials/src/types.ts:34-75`
//!   (`ApiKeyRecord`, `GrantRecord`, `CredentialRecord`, `CredentialInfo`)
//! - `upstream/dsh/packages/credentials/credentials/src/index.ts:120-217`
//!   (`ResolvedCredential`, `CredentialRecordInfo`, `CredentialRecordEntry`,
//!   `resolveCredentialRef`, `credentialRefConfigured`, seam empty=absent rule)

use std::collections::BTreeMap;
use std::fmt;
use std::str::FromStr;

use harness_types::{JsonLimits, JsonValue};

use crate::identifiers::{CredentialKey, CredentialRef};
use crate::{CredentialsError, CredentialsErrorCode};

/// Bar v2 byte cap on a single credential value or record env value.
pub const MAX_CREDENTIAL_VALUE_BYTES: usize = 16_384;

/// Bar v2 cap on environment entries in one [`ApiKeyRecordShape`].
pub const MAX_RECORD_ENV_ENTRIES: usize = 128;

/// Bar v2 byte cap on a source layer identifier (e.g. `"file"`, `"env"`, `"project-env"`, `"user-env"`).
pub const MAX_SOURCE_NAME_BYTES: usize = 128;

/// Bar v2 byte cap on a masked preview string in [`CredentialInfo`].
pub const MAX_MASKED_PREVIEW_BYTES: usize = 65_536;

/// Bar v2 default JSON limits for grant payload shape validation.
pub const DEFAULT_GRANT_JSON_LIMITS: JsonLimits = JsonLimits::new(32, 4_096, 65_536);

/// Discriminant of a durable credential record (`credentials/src/types.ts:39,54,60`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CredentialRecordKind {
    /// `'api-key'`
    ApiKey,
    /// `'grant'`
    Grant,
}

impl CredentialRecordKind {
    /// Both record kinds in upstream order (`types.ts:60`).
    pub const ALL: [Self; 2] = [Self::ApiKey, Self::Grant];

    /// Stable wire string (`types.ts:39,54`).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ApiKey => "api-key",
            Self::Grant => "grant",
        }
    }

    /// Parse one wire record kind string.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "api-key" => Some(Self::ApiKey),
            "grant" => Some(Self::Grant),
            _ => None,
        }
    }
}

impl fmt::Display for CredentialRecordKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for CredentialRecordKind {
    type Err = CredentialsError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s).ok_or_else(|| {
            CredentialsError::new(
                CredentialsErrorCode::InvalidVocabulary,
                "one of api-key, grant",
                format!("raw_len={}", s.len()),
                "harness-credentials::CredentialRecordKind::from_str (types.ts:60)",
            )
        })
    }
}

/// Validated non-secret shape of an `ApiKeyRecord` (`credentials/src/types.ts:38-44`).
///
/// Retains only admitted env variable names and byte lengths — never secret values.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApiKeyRecordShape {
    /// Byte length of the non-empty secret key when present.
    pub key_len: Option<usize>,
    /// Admitted POSIX environment variable names mapped to their non-empty value byte lengths.
    pub env_value_lens: Option<BTreeMap<CredentialRef, usize>>,
}

impl ApiKeyRecordShape {
    /// Whether this record carries neither a key nor environment values, stating
    /// that its owner confirmed ambient authentication (`types.ts:34-37`).
    pub fn is_ambient_confirmed(&self) -> bool {
        self.key_len.is_none()
            && self
                .env_value_lens
                .as_ref()
                .map_or(true, BTreeMap::is_empty)
    }
}

/// Validate an `ApiKeyRecord` shape without retaining any secret value
/// (`credentials/src/types.ts:38-44`).
///
/// - When `key` is `Some`, it must be non-empty and `<= MAX_CREDENTIAL_VALUE_BYTES`.
/// - When `env` is `Some`, entry count must be `<= MAX_RECORD_ENV_ENTRIES`, each
///   name must be a valid [`CredentialRef`], and each value must be non-empty
///   and `<= MAX_CREDENTIAL_VALUE_BYTES`.
/// - Both `key` and `env` may be absent (`is_ambient_confirmed() == true`).
pub fn validate_api_key_record<'a, I>(
    key: Option<&str>,
    env: Option<I>,
) -> Result<ApiKeyRecordShape, CredentialsError>
where
    I: IntoIterator<Item = (&'a str, &'a str)>,
{
    let key_len = match key {
        None => None,
        Some(raw) => {
            if raw.is_empty() {
                return Err(CredentialsError::new(
                    CredentialsErrorCode::EmptyCredentialValue,
                    "non-empty api-key record key (or omit field)",
                    "key_len=0",
                    "harness-credentials::validate_api_key_record (types.ts:41)",
                ));
            }
            if raw.len() > MAX_CREDENTIAL_VALUE_BYTES {
                return Err(CredentialsError::new(
                    CredentialsErrorCode::InputTooLarge,
                    format!("api-key record key length <= {MAX_CREDENTIAL_VALUE_BYTES} bytes"),
                    format!("key_len={}", raw.len()),
                    "harness-credentials::validate_api_key_record (types.ts:41)",
                ));
            }
            Some(raw.len())
        }
    };

    let env_value_lens = match env {
        None => None,
        Some(entries) => {
            let mut map = BTreeMap::new();
            let mut seen_count: usize = 0;
            for (name, val) in entries {
                seen_count = seen_count.checked_add(1).ok_or_else(|| {
                    CredentialsError::new(
                        CredentialsErrorCode::LimitExceeded,
                        format!("env entry count <= {MAX_RECORD_ENV_ENTRIES}"),
                        "env_count=overflow",
                        "harness-credentials::validate_api_key_record (types.ts:43)",
                    )
                })?;
                if seen_count > MAX_RECORD_ENV_ENTRIES {
                    return Err(CredentialsError::new(
                        CredentialsErrorCode::LimitExceeded,
                        format!("env entry count <= {MAX_RECORD_ENV_ENTRIES}"),
                        format!("env_count={seen_count}"),
                        "harness-credentials::validate_api_key_record (types.ts:43)",
                    ));
                }
                let env_ref = CredentialRef::parse(name).map_err(|_| {
                    CredentialsError::new(
                        CredentialsErrorCode::InvalidCredentialRef,
                        "POSIX identifier env name matching ^[A-Za-z_][A-Za-z0-9_]*$",
                        format!("env_name_len={}", name.len()),
                        "harness-credentials::validate_api_key_record (types.ts:43)",
                    )
                })?;
                if val.is_empty() {
                    return Err(CredentialsError::new(
                        CredentialsErrorCode::EmptyCredentialValue,
                        format!("non-empty value for env \"{env_ref}\""),
                        "value_len=0",
                        "harness-credentials::validate_api_key_record (types.ts:43)",
                    ));
                }
                if val.len() > MAX_CREDENTIAL_VALUE_BYTES {
                    return Err(CredentialsError::new(
                        CredentialsErrorCode::InputTooLarge,
                        format!(
                            "value for env \"{env_ref}\" <= {MAX_CREDENTIAL_VALUE_BYTES} bytes"
                        ),
                        format!("value_len={}", val.len()),
                        "harness-credentials::validate_api_key_record (types.ts:43)",
                    ));
                }
                map.insert(env_ref, val.len());
            }
            Some(map)
        }
    };

    Ok(ApiKeyRecordShape {
        key_len,
        env_value_lens,
    })
}

/// Validated non-secret shape summary of a `GrantRecord` payload
/// (`credentials/src/types.ts:52-57`).
///
/// Retains only structural metrics (node count, nesting depth, string bytes);
/// never retains or echoes the payload contents.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct GrantRecordShape {
    /// Total JSON value nodes visited.
    pub node_count: usize,
    /// Maximum container nesting depth observed.
    pub max_depth: usize,
    /// Sum of UTF-8 byte lengths across string values and object keys.
    pub total_string_bytes: usize,
}

/// Validate a JSON value's round-trip suitability and DoS bounds
/// (`credentials/src/types.ts:52-57`, `credentials-local/src/index.ts:515-528`).
///
/// Rejects non-finite floats (`NaN`, `±Inf`) and enforces `limits.max_depth`,
/// `limits.max_nodes`, and `limits.max_bytes` with checked arithmetic.
pub fn validate_json_value_bounds(
    value: &JsonValue,
    limits: JsonLimits,
) -> Result<GrantRecordShape, CredentialsError> {
    let mut nodes: usize = 0;
    let mut max_depth_seen: usize = 0;
    let mut total_string_bytes: usize = 0;

    // Iterative explicit stack avoids any Rust call-stack overflow even if
    // callers configure large limits.
    let mut stack: Vec<(&JsonValue, usize)> = Vec::new();
    stack.push((value, 0));

    while let Some((current, depth)) = stack.pop() {
        if depth > limits.max_depth {
            return Err(CredentialsError::new(
                CredentialsErrorCode::LimitExceeded,
                format!("JSON nesting depth <= {}", limits.max_depth),
                format!("depth={depth}"),
                "harness-credentials::validate_json_value_bounds (types.ts:55)",
            ));
        }
        if depth > max_depth_seen {
            max_depth_seen = depth;
        }
        nodes = nodes.checked_add(1).ok_or_else(|| {
            CredentialsError::new(
                CredentialsErrorCode::LimitExceeded,
                format!("JSON node count <= {}", limits.max_nodes),
                "nodes=overflow",
                "harness-credentials::validate_json_value_bounds (types.ts:55)",
            )
        })?;
        if nodes > limits.max_nodes {
            return Err(CredentialsError::new(
                CredentialsErrorCode::LimitExceeded,
                format!("JSON node count <= {}", limits.max_nodes),
                format!("nodes={nodes}"),
                "harness-credentials::validate_json_value_bounds (types.ts:55)",
            ));
        }

        match current {
            JsonValue::Null | JsonValue::Bool(_) | JsonValue::Int(_) => {}
            JsonValue::Float(f) => {
                if !f.is_finite() {
                    return Err(CredentialsError::new(
                        CredentialsErrorCode::InvalidGrantPayload,
                        "finite JSON number",
                        "non_finite_float",
                        "harness-credentials::validate_json_value_bounds (types.ts:55)",
                    ));
                }
            }
            JsonValue::String(s) => {
                total_string_bytes =
                    total_string_bytes.checked_add(s.len()).ok_or_else(|| {
                        CredentialsError::new(
                            CredentialsErrorCode::InputTooLarge,
                            format!("JSON string bytes <= {}", limits.max_bytes),
                            "string_bytes=overflow",
                            "harness-credentials::validate_json_value_bounds (types.ts:55)",
                        )
                    })?;
                if total_string_bytes > limits.max_bytes {
                    return Err(CredentialsError::new(
                        CredentialsErrorCode::InputTooLarge,
                        format!("JSON string bytes <= {}", limits.max_bytes),
                        format!("string_bytes={total_string_bytes}"),
                        "harness-credentials::validate_json_value_bounds (types.ts:55)",
                    ));
                }
            }
            JsonValue::Array(items) => {
                let next_depth = depth.checked_add(1).ok_or_else(|| {
                    CredentialsError::new(
                        CredentialsErrorCode::LimitExceeded,
                        format!("JSON nesting depth <= {}", limits.max_depth),
                        "depth=overflow",
                        "harness-credentials::validate_json_value_bounds (types.ts:55)",
                    )
                })?;
                if !items.is_empty() && next_depth > limits.max_depth {
                    return Err(CredentialsError::new(
                        CredentialsErrorCode::LimitExceeded,
                        format!("JSON nesting depth <= {}", limits.max_depth),
                        format!("depth={next_depth}"),
                        "harness-credentials::validate_json_value_bounds (types.ts:55)",
                    ));
                }
                for item in items.iter().rev() {
                    stack.push((item, next_depth));
                }
            }
            JsonValue::Object(map) => {
                let next_depth = depth.checked_add(1).ok_or_else(|| {
                    CredentialsError::new(
                        CredentialsErrorCode::LimitExceeded,
                        format!("JSON nesting depth <= {}", limits.max_depth),
                        "depth=overflow",
                        "harness-credentials::validate_json_value_bounds (types.ts:55)",
                    )
                })?;
                if !map.is_empty() && next_depth > limits.max_depth {
                    return Err(CredentialsError::new(
                        CredentialsErrorCode::LimitExceeded,
                        format!("JSON nesting depth <= {}", limits.max_depth),
                        format!("depth={next_depth}"),
                        "harness-credentials::validate_json_value_bounds (types.ts:55)",
                    ));
                }
                for (k, v) in map.iter().rev() {
                    total_string_bytes =
                        total_string_bytes.checked_add(k.len()).ok_or_else(|| {
                            CredentialsError::new(
                                CredentialsErrorCode::InputTooLarge,
                                format!("JSON string bytes <= {}", limits.max_bytes),
                                "string_bytes=overflow",
                                "harness-credentials::validate_json_value_bounds (types.ts:55)",
                            )
                        })?;
                    if total_string_bytes > limits.max_bytes {
                        return Err(CredentialsError::new(
                            CredentialsErrorCode::InputTooLarge,
                            format!("JSON string bytes <= {}", limits.max_bytes),
                            format!("string_bytes={total_string_bytes}"),
                            "harness-credentials::validate_json_value_bounds (types.ts:55)",
                        ));
                    }
                    stack.push((v, next_depth));
                }
            }
        }
    }

    Ok(GrantRecordShape {
        node_count: nodes,
        max_depth: max_depth_seen,
        total_string_bytes,
    })
}

/// Validate a `GrantRecord` payload shape without retaining or echoing its
/// contents (`credentials/src/types.ts:52-57`).
pub fn validate_grant_record(
    payload: &JsonValue,
    limits: JsonLimits,
) -> Result<GrantRecordShape, CredentialsError> {
    validate_json_value_bounds(payload, limits)
}

/// Tagged non-secret record shape (`credentials/src/types.ts:60`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CredentialRecordShape {
    /// Validated `api-key` record shape.
    ApiKey(ApiKeyRecordShape),
    /// Validated `grant` record shape.
    Grant(GrantRecordShape),
}

impl CredentialRecordShape {
    /// Discriminant kind of this record (`types.ts:60`).
    pub const fn kind(&self) -> CredentialRecordKind {
        match self {
            Self::ApiKey(_) => CredentialRecordKind::ApiKey,
            Self::Grant(_) => CredentialRecordKind::Grant,
        }
    }
}

/// Configuration facts and optional provider-masked preview for one reference
/// (`credentials/src/types.ts:66-75`).
///
/// `Debug` redacts `masked` to byte length only.
#[derive(Clone, PartialEq, Eq)]
pub struct CredentialInfo {
    /// Whether resolving the reference would currently return a non-empty value.
    pub configured: bool,
    /// Source layer currently supplying the value; absent while unconfigured.
    pub source: Option<String>,
    /// Whether the active provider can write this reference.
    pub writable: bool,
    /// Provider-generated masked preview of a stored value; never the full value.
    pub masked: Option<String>,
}

impl CredentialInfo {
    /// Project a reference view enforcing the seam rule: empty/absent values are
    /// always unconfigured (`credentials/src/types.ts:66-75`, `index.ts:209-212`).
    pub fn project(
        value_len: Option<usize>,
        source: Option<&str>,
        writable: bool,
        masked: Option<&str>,
    ) -> Result<Self, CredentialsError> {
        let has_value = value_len.is_some_and(|n| n > 0);
        if !has_value {
            return Ok(Self {
                configured: false,
                source: None,
                writable,
                masked: None,
            });
        }
        let validated_source = match source {
            None => None,
            Some(s) => Some(validate_source_name(s)?),
        };
        let validated_masked = match masked {
            None => None,
            Some(m) => Some(validate_masked_preview(m)?),
        };
        Ok(Self {
            configured: true,
            source: validated_source,
            writable,
            masked: validated_masked,
        })
    }

    /// Validate an already-constructed `CredentialInfo` projection
    /// (`credentials/src/types.ts:66-75`).
    pub fn validate(
        configured: bool,
        source: Option<&str>,
        writable: bool,
        masked: Option<&str>,
    ) -> Result<Self, CredentialsError> {
        if !configured {
            if source.is_some() || masked.is_some() {
                return Err(CredentialsError::new(
                    CredentialsErrorCode::InvalidProjection,
                    "source and masked absent when configured=false",
                    format!(
                        "source_present={}, masked_present={}",
                        source.is_some(),
                        masked.is_some()
                    ),
                    "harness-credentials::CredentialInfo::validate (types.ts:66-75)",
                ));
            }
            return Ok(Self {
                configured: false,
                source: None,
                writable,
                masked: None,
            });
        }
        let validated_source = match source {
            None => None,
            Some(s) => Some(validate_source_name(s)?),
        };
        let validated_masked = match masked {
            None => None,
            Some(m) => Some(validate_masked_preview(m)?),
        };
        Ok(Self {
            configured: true,
            source: validated_source,
            writable,
            masked: validated_masked,
        })
    }
}

impl fmt::Debug for CredentialInfo {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CredentialInfo")
            .field("configured", &self.configured)
            .field("source", &self.source)
            .field("writable", &self.writable)
            .field("masked_len", &self.masked.as_ref().map(String::len))
            .finish()
    }
}

fn validate_source_name(source: &str) -> Result<String, CredentialsError> {
    if source.is_empty() || source.len() > MAX_SOURCE_NAME_BYTES {
        return Err(CredentialsError::new(
            CredentialsErrorCode::InvalidProjection,
            format!("non-empty source name <= {MAX_SOURCE_NAME_BYTES} bytes"),
            format!("source_len={}", source.len()),
            "harness-credentials::validate_source_name (types.ts:70)",
        ));
    }
    if source
        .bytes()
        .any(|b| b == 0 || b < 0x20 || b == 0x7F)
    {
        return Err(CredentialsError::new(
            CredentialsErrorCode::InvalidProjection,
            "source name free of control characters",
            format!("source_len={}", source.len()),
            "harness-credentials::validate_source_name (types.ts:70)",
        ));
    }
    Ok(source.to_string())
}

fn validate_masked_preview(masked: &str) -> Result<String, CredentialsError> {
    if masked.is_empty() || masked.len() > MAX_MASKED_PREVIEW_BYTES {
        return Err(CredentialsError::new(
            CredentialsErrorCode::InvalidProjection,
            format!("non-empty masked preview <= {MAX_MASKED_PREVIEW_BYTES} bytes"),
            format!("masked_len={}", masked.len()),
            "harness-credentials::validate_masked_preview (types.ts:74)",
        ));
    }
    if masked.bytes().any(|b| b == 0) {
        return Err(CredentialsError::new(
            CredentialsErrorCode::InvalidProjection,
            "masked preview without NUL bytes",
            format!("masked_len={}", masked.len()),
            "harness-credentials::validate_masked_preview (types.ts:74)",
        ));
    }
    Ok(masked.to_string())
}

/// Presence and writability facts for one stored record (`credentials/src/index.ts:129-141`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct CredentialRecordInfo {
    /// Whether a record is stored (presence alone answers this, even for empty `api-key` records).
    pub configured: bool,
    /// Discriminant of the stored record; absent while none is stored.
    pub kind: Option<CredentialRecordKind>,
    /// Whether `modifyRecord` would currently succeed.
    pub writable: bool,
}

impl CredentialRecordInfo {
    /// Project a record info from optional stored record kind (`index.ts:129-141`).
    pub const fn project(kind: Option<CredentialRecordKind>, writable: bool) -> Self {
        match kind {
            Some(k) => Self {
                configured: true,
                kind: Some(k),
                writable,
            },
            None => Self {
                configured: false,
                kind: None,
                writable,
            },
        }
    }

    /// Validate a `(configured, kind, writable)` tuple for invariant consistency.
    pub fn validate(
        configured: bool,
        kind: Option<CredentialRecordKind>,
        writable: bool,
    ) -> Result<Self, CredentialsError> {
        if configured != kind.is_some() {
            return Err(CredentialsError::new(
                CredentialsErrorCode::InvalidProjection,
                "kind present if and only if configured=true",
                format!("configured={configured}, kind_present={}", kind.is_some()),
                "harness-credentials::CredentialRecordInfo::validate (index.ts:129-141)",
            ));
        }
        Ok(Self {
            configured,
            kind,
            writable,
        })
    }
}

/// One stored record's address and tag, for enumeration — never its value
/// (`credentials/src/index.ts:144-149`).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct CredentialRecordEntry {
    /// The record's address.
    pub key: CredentialKey,
    /// Discriminant of the stored record.
    pub kind: CredentialRecordKind,
}

/// Non-secret projection of a resolved credential (`credentials/src/index.ts:121-126`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedCredentialShape {
    /// Byte length of the non-empty resolved secret value.
    pub value_len: usize,
    /// Supplying source layer id.
    pub source: String,
}

impl ResolvedCredentialShape {
    /// Validate a resolved credential pair; empty values are absent (`None`),
    /// enforcing the seam-wide rule (`index.ts:209-212`).
    pub fn from_raw(value: &str, source: &str) -> Result<Option<Self>, CredentialsError> {
        if value.is_empty() {
            return Ok(None);
        }
        if value.len() > MAX_CREDENTIAL_VALUE_BYTES {
            return Err(CredentialsError::new(
                CredentialsErrorCode::InputTooLarge,
                format!("credential value length <= {MAX_CREDENTIAL_VALUE_BYTES} bytes"),
                format!("value_len={}", value.len()),
                "harness-credentials::ResolvedCredentialShape::from_raw (index.ts:121-126)",
            ));
        }
        let source = validate_source_name(source)?;
        Ok(Some(Self {
            value_len: value.len(),
            source,
        }))
    }
}

/// Which authority answered a reference lookup (`credentials/src/index.ts:179-197`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ResolveAuthority {
    /// A mounted `CredentialProvider` service answered authoritatively.
    Service,
    /// No credentials service was mounted; injected ambient launch environment answered.
    Ambient,
}

/// Caller-injected credentials service state for [`resolve_credential_ref_decision`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServiceLookup<'a> {
    /// No credentials service is mounted in the context.
    Unmounted,
    /// A credentials service is mounted and returned `Some((value, source))` or `None`.
    Mounted(Option<(&'a str, &'a str)>),
}

/// Pure outcome of resolving one [`CredentialRef`] (`credentials/src/index.ts:179-184`).
///
/// Retains only authority, source layer, and byte length — never the secret value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResolveRefDecision {
    /// Unconfigured / absent (either authoritative service returned absent/empty,
    /// or unmounted ambient value was absent/empty).
    Absent {
        /// Which authority determined absence.
        authority: ResolveAuthority,
    },
    /// Configured with a non-empty value.
    Present {
        /// Which authority supplied the value.
        authority: ResolveAuthority,
        /// Source layer identifier (`source` from service, or `"ambient"` when unmounted).
        source: String,
        /// Byte length of the non-empty secret value.
        value_len: usize,
    },
}

/// Pure decision mirroring `resolveCredentialRef(ctx, ref)`
/// (`credentials/src/index.ts:179-184`):
/// - When a service is mounted, it is authoritative — even when it holds no
///   value (or an empty value, which reads as absent); `ambient` is never consulted.
/// - Only when no service is mounted is the caller-injected `ambient` value
///   consulted, and an empty ambient string is absent.
/// - Never reads process environment directly (Invariant #3).
pub fn resolve_credential_ref_decision(
    _ref_name: &CredentialRef,
    service: ServiceLookup<'_>,
    ambient: Option<&str>,
) -> Result<ResolveRefDecision, CredentialsError> {
    match service {
        ServiceLookup::Mounted(None) => Ok(ResolveRefDecision::Absent {
            authority: ResolveAuthority::Service,
        }),
        ServiceLookup::Mounted(Some((value, source))) => {
            match ResolvedCredentialShape::from_raw(value, source)? {
                None => Ok(ResolveRefDecision::Absent {
                    authority: ResolveAuthority::Service,
                }),
                Some(shape) => Ok(ResolveRefDecision::Present {
                    authority: ResolveAuthority::Service,
                    source: shape.source,
                    value_len: shape.value_len,
                }),
            }
        }
        ServiceLookup::Unmounted => match ambient {
            None | Some("") => Ok(ResolveRefDecision::Absent {
                authority: ResolveAuthority::Ambient,
            }),
            Some(value) => {
                if value.len() > MAX_CREDENTIAL_VALUE_BYTES {
                    return Err(CredentialsError::new(
                        CredentialsErrorCode::InputTooLarge,
                        format!("ambient credential length <= {MAX_CREDENTIAL_VALUE_BYTES} bytes"),
                        format!("value_len={}", value.len()),
                        "harness-credentials::resolve_credential_ref_decision (index.ts:182-183)",
                    ));
                }
                Ok(ResolveRefDecision::Present {
                    authority: ResolveAuthority::Ambient,
                    source: "ambient".to_string(),
                    value_len: value.len(),
                })
            }
        },
    }
}

/// Pure decision mirroring `credentialRefConfigured(ctx, ref)`
/// (`credentials/src/index.ts:193-197`):
/// - When `service_configured` is `Some(flag)`, the mounted service is authoritative.
/// - When `service_configured` is `None`, the injected `ambient` value is
///   configured iff present and non-empty.
pub fn credential_ref_configured_decision(
    _ref_name: &CredentialRef,
    service_configured: Option<bool>,
    ambient: Option<&str>,
) -> bool {
    match service_configured {
        Some(configured) => configured,
        None => ambient.is_some_and(|v| !v.is_empty()),
    }
}
