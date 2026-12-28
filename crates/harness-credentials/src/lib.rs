//! `harness-credentials` — Pure-`std` credential reference/key grammar, API-key
//! shape validation, credential record vocabularies & projections, reference
//! resolution decisions, and interactive authorization pure state machine.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/credentials/credentials/src/types.ts:14-102`
//!     (`CredentialRef`, `CredentialKey`, `ApiKeyRecord`, `GrantRecord`,
//!     `CredentialRecord`, `CredentialInfo`, `credentials/reference-updated`,
//!     `credentials/record-updated`)
//!   - `upstream/dsh/packages/credentials/credentials/src/api-key.ts:1-42`
//!     (`LEGAL_API_KEY`, `ApiKeyRejection`, `ApiKeyCheck`, `normalizeApiKey`)
//!   - `upstream/dsh/packages/credentials/credentials/src/index.ts:21-217`
//!     (`REF_PATTERN`, `KEY_SEGMENT_PATTERN`, `credentialRef`, `isCredentialRefName`,
//!     `isCredentialKeySegment`, `credentialKey`, `parseCredentialKey`,
//!     `credentialKeyScope`, `credentialKeyId`, `ResolvedCredential`,
//!     `CredentialRecordInfo`, `CredentialRecordEntry`, `resolveCredentialRef`,
//!     `credentialRefConfigured`, seam empty-is-absent rule)
//!   - `upstream/dsh/packages/credentials/authorization/src/types.ts:10-91`
//!     (`AuthorizationMethod`, `AuthorizationNotice`, `AuthorizationPromptOption`,
//!     `AuthorizationPrompt`, `AuthorizationStatus`, `AuthorizationSettlement`,
//!     `AuthorizationOutcome`, `AuthorizationEntry`)
//!   - `upstream/dsh/packages/credentials/authorization/src/index.ts:37-68,169-378`
//!     (`authorization/settled`, `AuthorizationError` codes,
//!     `AuthorizationDeclinedError`, `AuthorizationService` registry/begin/cancel/
//!     commit-admission/settle semantics)
//!   - `upstream/dsh/packages/identity/anonymous-user-id/src/index.ts:1-89`
//!     (verified already landed in `crates/harness-anonymous-user-id`, M2-batch27;
//!     no remaining unported pure logic in `packages/identity`)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/packages.txt:27-30` & `AGENTS.md` §4 Invariant #2
//!     (`declared_caps() -> vec![]`)
//!   - `upstream/blood-guide/effects.txt:5-23` & Invariant #3 (pure `std`, zero
//!     direct FS/Net/Process/Env/Clock IO; service/ambient values and JSON shapes
//!     are caller-injected)
//!   - `upstream/blood-guide/style.txt:36-46` (closed enums with `as_str`/`FromStr`
//!     roundtrip; invalid states unrepresentable)
//!   - `upstream/blood-guide/traps.txt:19-28` (Bar v2 byte/count/depth limits,
//!     checked arithmetic, zero panics on public APIs, structured five-field
//!     [`CredentialsError`] convertible to [`HarnessError`] per `AGENTS.md` §6)
//!   - Redaction discipline: raw API keys, secret record values, grant payloads,
//!     un-admitted candidate names, and secret prompt answers never enter `Debug`
//!     or error diagnostics (only lengths, counts, and admitted names).
//! - **Known differences** (`docs/tasks/M2-batch32.yaml`):
//!   - Cordis `CredentialProvider` / `AuthorizationService` live service classes,
//!     `launchEnvironmentOf` lookup, and async flow execution/event fan-out are
//!     deferred to the host wiring batch.
//!   - [`normalize_api_key`], [`validate_api_key_record`], [`validate_grant_record`],
//!     [`resolve_credential_ref_decision`], and [`validate_prompt_answer`] (for
//!     `secret` prompts) return shape/length metadata only without retaining raw
//!     secret strings or grant payloads.
//!   - [`normalize_api_key`] uses Rust `str::trim()`, which matches ECMAScript
//!     `String.prototype.trim()` on ASCII and standard Unicode whitespace, differing
//!     only on `\u{FEFF}` (BOM).

#![forbid(unsafe_code)]

use std::fmt;

use harness_caps::Cap;
use harness_types::{ErrorCode, HarnessError};

pub mod api_key;
pub mod authorization;
pub mod identifiers;
pub mod records;

pub use api_key::{
    normalize_api_key, ApiKeyCheck, ApiKeyRejection, ApiKeyShape, MAX_API_KEY_BYTES,
};
pub use authorization::{
    validate_prompt_answer, AuthorizationAttemptToken, AuthorizationEntry, AuthorizationErrorCode,
    AuthorizationFlowSpec, AuthorizationMethod, AuthorizationNotice, AuthorizationOutcome,
    AuthorizationPrompt, AuthorizationPromptAnswer, AuthorizationPromptKind,
    AuthorizationPromptOption, AuthorizationRegistry, AuthorizationSettlement, AuthorizationStatus,
    BeginDecision, FlowRunResult, SettleDecision, MAX_AUTHORIZATION_FLOWS, MAX_AUTH_CODE_BYTES,
    MAX_AUTH_ID_BYTES, MAX_AUTH_LABEL_BYTES, MAX_AUTH_TEXT_BYTES, MAX_AUTH_URL_BYTES,
    MAX_METHODS_PER_FLOW, MAX_PROMPT_ANSWER_BYTES, MAX_PROMPT_OPTIONS,
};
pub use identifiers::{
    credential_key, credential_key_id, credential_key_scope, credential_ref,
    is_credential_key_segment, is_credential_ref_name, parse_credential_key, CredentialKey,
    CredentialRef, MAX_CREDENTIAL_KEY_BYTES, MAX_CREDENTIAL_KEY_SEGMENT_BYTES,
    MAX_CREDENTIAL_REF_BYTES,
};
pub use records::{
    credential_ref_configured_decision, resolve_credential_ref_decision, validate_api_key_record,
    validate_grant_record, validate_json_value_bounds, ApiKeyRecordShape, CredentialInfo,
    CredentialRecordEntry, CredentialRecordInfo, CredentialRecordKind, CredentialRecordShape,
    GrantRecordShape, ResolveAuthority, ResolveRefDecision, ResolvedCredentialShape, ServiceLookup,
    DEFAULT_GRANT_JSON_LIMITS, MAX_CREDENTIAL_VALUE_BYTES, MAX_MASKED_PREVIEW_BYTES,
    MAX_RECORD_ENV_ENTRIES, MAX_SOURCE_NAME_BYTES,
};

/// Cordis event emitted on committed reference changes (`credentials/src/types.ts:88`).
pub const EVENT_REFERENCE_UPDATED: &str = "credentials/reference-updated";

/// Cordis event emitted on committed record changes (`credentials/src/types.ts:100`).
pub const EVENT_RECORD_UPDATED: &str = "credentials/record-updated";

/// Cordis event emitted when an authorization attempt finishes (`authorization/src/index.ts:37`).
pub const EVENT_AUTHORIZATION_SETTLED: &str = "authorization/settled";

/// Zero host capabilities: pure logic declares none (Invariant #2).
pub fn declared_caps() -> Vec<Cap> {
    Vec::new()
}

/// Closed machine-routable error code enum for `harness-credentials`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CredentialsErrorCode {
    /// Candidate string violated `REF_PATTERN` (`credentials/src/index.ts:21`).
    InvalidCredentialRef,
    /// Candidate string violated `KEY_SEGMENT_PATTERN` (`credentials/src/index.ts:24`).
    InvalidCredentialKeySegment,
    /// Candidate `<scope>/<id>` key did not split into exactly two valid segments.
    InvalidCredentialKey,
    /// Wire vocabulary string was not recognized.
    InvalidVocabulary,
    /// A required credential or env value was empty.
    EmptyCredentialValue,
    /// Grant payload contained a non-finite number or invalid JSON value.
    InvalidGrantPayload,
    /// Projection invariants (e.g. `configured=false` with `source`/`masked` set) failed.
    InvalidProjection,
    /// Authorization method/notice/prompt/option/flow shape failed validation.
    InvalidAuthorizationShape,
    /// Authorization registry/lifecycle rule rejected the operation with an upstream code.
    Authorization(AuthorizationErrorCode),
    /// Input exceeded a Bar v2 byte cap.
    InputTooLarge,
    /// Collection count, nesting depth, or sequence counter exceeded a Bar v2 cap.
    LimitExceeded,
}

impl CredentialsErrorCode {
    /// Stable uppercase machine-routable code string.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InvalidCredentialRef => "INVALID_CREDENTIAL_REF",
            Self::InvalidCredentialKeySegment => "INVALID_CREDENTIAL_KEY_SEGMENT",
            Self::InvalidCredentialKey => "INVALID_CREDENTIAL_KEY",
            Self::InvalidVocabulary => "INVALID_VOCABULARY",
            Self::EmptyCredentialValue => "EMPTY_CREDENTIAL_VALUE",
            Self::InvalidGrantPayload => "INVALID_GRANT_PAYLOAD",
            Self::InvalidProjection => "INVALID_PROJECTION",
            Self::InvalidAuthorizationShape => "INVALID_AUTHORIZATION_SHAPE",
            Self::Authorization(code) => code.as_str(),
            Self::InputTooLarge => "INPUT_TOO_LARGE",
            Self::LimitExceeded => "LIMIT_EXCEEDED",
        }
    }

    const fn harness_error_code(self) -> ErrorCode {
        match self {
            Self::InvalidCredentialRef
            | Self::InvalidCredentialKeySegment
            | Self::InvalidCredentialKey => ErrorCode::InvalidId,
            Self::Authorization(
                AuthorizationErrorCode::DuplicateFlow
                | AuthorizationErrorCode::AlreadyInFlight
                | AuthorizationErrorCode::Cancelled
                | AuthorizationErrorCode::NotCommitted,
            ) => ErrorCode::InvalidState,
            Self::Authorization(AuthorizationErrorCode::NoFlow) => ErrorCode::NotFound,
            Self::InvalidVocabulary
            | Self::EmptyCredentialValue
            | Self::InvalidGrantPayload
            | Self::InvalidProjection
            | Self::InvalidAuthorizationShape
            | Self::Authorization(
                AuthorizationErrorCode::Declined | AuthorizationErrorCode::UnknownMethod,
            )
            | Self::InputTooLarge
            | Self::LimitExceeded => ErrorCode::InvalidInput,
        }
    }

    const fn fix_hint(self) -> &'static str {
        match self {
            Self::InvalidCredentialRef => {
                "use a POSIX identifier matching ^[A-Za-z_][A-Za-z0-9_]*$"
            }
            Self::InvalidCredentialKeySegment => {
                "use a lowercase hyphenated identifier matching ^[a-z][a-z0-9-]*$"
            }
            Self::InvalidCredentialKey => "use <scope>/<id> with two valid segments",
            Self::InvalidVocabulary => "supply a documented upstream wire vocabulary string",
            Self::EmptyCredentialValue => {
                "supply a non-empty value, or omit/unset the field instead"
            }
            Self::InvalidGrantPayload => {
                "supply a finite JSON-roundtrippable value within depth/node/byte limits"
            }
            Self::InvalidProjection => {
                "keep configured/source/kind/masked invariants aligned with the credential seam"
            }
            Self::InvalidAuthorizationShape => {
                "supply non-empty bounded authorization shapes without NUL bytes"
            }
            Self::Authorization(AuthorizationErrorCode::Declined) => {
                "treat user prompt decline as a cancelled outcome"
            }
            Self::Authorization(AuthorizationErrorCode::DuplicateFlow) => {
                "unregister the existing flow before registering another for the same key"
            }
            Self::Authorization(AuthorizationErrorCode::NoFlow) => {
                "register an authorization flow for the target CredentialKey first"
            }
            Self::Authorization(AuthorizationErrorCode::UnknownMethod) => {
                "pick one of the method ids declared by the registered flow"
            }
            Self::Authorization(AuthorizationErrorCode::AlreadyInFlight) => {
                "wait for or cancel the in-flight attempt for this key before beginning another"
            }
            Self::Authorization(AuthorizationErrorCode::Cancelled) => {
                "do not commit or settle an aborted or superseded authorization attempt"
            }
            Self::Authorization(AuthorizationErrorCode::NotCommitted) => {
                "commit and retain the credential record during the active attempt before resolving"
            }
            Self::InputTooLarge => "bound input byte length within the documented Bar v2 cap",
            Self::LimitExceeded => "stay within the documented Bar v2 count/depth/sequence cap",
        }
    }
}

impl fmt::Display for CredentialsErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Structured five-field error (`AGENTS.md` §6) returned by `harness-credentials`.
///
/// Never embeds raw credential values, secret answers, grant payloads, or
/// un-admitted candidate strings.
#[derive(Clone, PartialEq, Eq)]
pub struct CredentialsError {
    /// Machine-routable failure class.
    pub code: CredentialsErrorCode,
    /// Expected precondition or grammar.
    pub expected: String,
    /// Observed redacted failure summary (lengths, counts, or admitted names only).
    pub found: String,
    /// Module/function and DSH source provenance location.
    pub location: &'static str,
    /// Actionable fix hint.
    pub fix_hint: &'static str,
}

impl CredentialsError {
    pub(crate) fn new(
        code: CredentialsErrorCode,
        expected: impl Into<String>,
        found: impl Into<String>,
        location: &'static str,
    ) -> Self {
        Self {
            code,
            expected: expected.into(),
            found: found.into(),
            location,
            fix_hint: code.fix_hint(),
        }
    }

    pub(crate) fn authorization(
        auth_code: AuthorizationErrorCode,
        expected: impl Into<String>,
        found: impl Into<String>,
        location: &'static str,
    ) -> Self {
        Self::new(
            CredentialsErrorCode::Authorization(auth_code),
            expected,
            found,
            location,
        )
    }

    /// Upstream authorization error code when this error belongs to the authorization taxonomy.
    pub const fn authorization_code(&self) -> Option<AuthorizationErrorCode> {
        match self.code {
            CredentialsErrorCode::Authorization(c) => Some(c),
            _ => None,
        }
    }

    /// Convert into a workspace-standard five-field [`HarnessError`].
    pub fn into_harness_error(self) -> HarnessError {
        HarnessError::new(
            self.code.harness_error_code(),
            self.expected,
            self.found,
            self.location,
            self.fix_hint,
        )
    }
}

impl fmt::Debug for CredentialsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CredentialsError")
            .field("code", &self.code)
            .field("expected", &self.expected)
            .field("found", &self.found)
            .field("location", &self.location)
            .finish()
    }
}

impl fmt::Display for CredentialsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "[{}] at {}: expected {}, found {} (hint: {})",
            self.code, self.location, self.expected, self.found, self.fix_hint
        )
    }
}

impl std::error::Error for CredentialsError {}

impl From<CredentialsError> for HarnessError {
    fn from(value: CredentialsError) -> Self {
        value.into_harness_error()
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::str::FromStr;

    use harness_types::{JsonLimits, JsonValue};

    use super::*;

    #[test]
    fn declared_caps_is_empty_and_event_names_match_upstream() {
        assert!(declared_caps().is_empty());
        assert_eq!(EVENT_REFERENCE_UPDATED, "credentials/reference-updated");
        assert_eq!(EVENT_RECORD_UPDATED, "credentials/record-updated");
        assert_eq!(EVENT_AUTHORIZATION_SETTLED, "authorization/settled");
    }

    #[test]
    fn credential_ref_grammar_bounds_and_redaction() {
        for valid in ["DEEPSEEK_API_KEY", "_private", "lower_case9", "A", "_"] {
            assert!(is_credential_ref_name(valid));
            let r = credential_ref(valid).unwrap();
            assert_eq!(r.as_str(), valid);
            assert_eq!(r.to_string(), valid);
            assert_eq!(CredentialRef::from_str(valid).unwrap(), r);
            assert_eq!(r.into_inner(), valid);
        }

        let secret_like = "sk-live-SUPER-SECRET-TOKEN";
        for invalid in [
            "",
            "9LEADING",
            "WITH-DASH",
            "WITH SPACE",
            "ns:key",
            "a/b",
            "你好",
            "KEY\0NUL",
            secret_like,
        ] {
            assert!(!is_credential_ref_name(invalid));
            let err = credential_ref(invalid).unwrap_err();
            assert_eq!(err.code, CredentialsErrorCode::InvalidCredentialRef);
            assert!(!err.to_string().contains(secret_like));
            assert!(!format!("{err:?}").contains(secret_like));
            assert_eq!(err.into_harness_error().code, ErrorCode::InvalidId);
        }

        let overlong = "A".repeat(MAX_CREDENTIAL_REF_BYTES + 1);
        assert!(!is_credential_ref_name(&overlong));
        let err = credential_ref(&overlong).unwrap_err();
        assert_eq!(err.code, CredentialsErrorCode::InputTooLarge);
        assert!(!format!("{err:?}").contains(&overlong));
    }

    #[test]
    fn credential_key_grammar_parts_and_disjointness_from_ref() {
        for valid in ["llm-pi-ai", "openai-codex", "a", "z9", "a-0-b"] {
            assert!(is_credential_key_segment(valid));
        }
        for invalid in ["", "My_Proxy", "z.ai", "UPPER", "9leading", "-dash", "a/b", "你好"] {
            assert!(!is_credential_key_segment(invalid));
        }

        let key = credential_key("llm-pi-ai", "openai-codex").unwrap();
        assert_eq!(key.as_str(), "llm-pi-ai/openai-codex");
        assert_eq!(credential_key_scope(&key), "llm-pi-ai");
        assert_eq!(credential_key_id(&key), "openai-codex");
        assert_eq!(parse_credential_key("llm-pi-ai/openai-codex").unwrap(), key);
        assert_eq!(CredentialKey::from_str("llm-pi-ai/openai-codex").unwrap(), key);

        // Disjointness invariant: a valid CredentialKey contains '/' so it is
        // never a valid CredentialRef, and a valid CredentialRef has no '/' so
        // it is never a valid CredentialKey.
        assert!(!is_credential_ref_name(key.as_str()));
        assert!(credential_ref(key.as_str()).is_err());
        let valid_ref = credential_ref("lowercase_ref").unwrap();
        assert!(parse_credential_key(valid_ref.as_str()).is_err());

        // Must be exactly two segments; errors never echo candidate secret.
        let secret = "sk-live-DO-NOT-ECHO";
        for bad in ["", "single", "a/b/c", "/b", "a/", "A/b", "a/B", secret] {
            let err = parse_credential_key(bad).unwrap_err();
            assert!(!err.to_string().contains(secret));
            assert!(!format!("{err:?}").contains(secret));
        }

        let long_seg = "a".repeat(MAX_CREDENTIAL_KEY_SEGMENT_BYTES + 1);
        assert_eq!(
            credential_key(&long_seg, "b").unwrap_err().code,
            CredentialsErrorCode::InputTooLarge
        );
        let long_joined = format!("{}/{}", "a".repeat(MAX_CREDENTIAL_KEY_SEGMENT_BYTES), long_seg);
        assert_eq!(
            parse_credential_key(&long_joined).unwrap_err().code,
            CredentialsErrorCode::InputTooLarge
        );
    }

    #[test]
    fn normalize_api_key_matches_upstream_and_never_stores_secret() {
        // Vocabulary roundtrip
        for v in ApiKeyRejection::ALL {
            assert_eq!(ApiKeyRejection::parse(v.as_str()), Some(v));
            assert_eq!(ApiKeyRejection::from_str(v.as_str()).unwrap(), v);
            assert_eq!(v.to_string(), v.as_str());
        }
        assert!(ApiKeyRejection::from_str("unknown").is_err());

        let secret = "sk-0123456789abcdef";
        let ok = normalize_api_key(secret).unwrap();
        assert_eq!(
            ok,
            ApiKeyCheck::Valid(ApiKeyShape {
                trimmed_len: secret.len(),
                was_trimmed: false,
            })
        );
        assert!(ok.is_ok());
        assert_eq!(ok.rejection(), None);
        assert!(!format!("{ok:?}").contains(secret));

        let trimmed = normalize_api_key("  sk-abc\t\n").unwrap();
        assert_eq!(
            trimmed.shape(),
            Some(ApiKeyShape {
                trimmed_len: 6,
                was_trimmed: true,
            })
        );

        // Printable ASCII boundary characters '!' (0x21) and '~' (0x7E)
        assert_eq!(
            normalize_api_key("!~").unwrap(),
            ApiKeyCheck::Valid(ApiKeyShape {
                trimmed_len: 2,
                was_trimmed: false,
            })
        );

        for empty_case in ["", "   ", "\t", "\r\n "] {
            assert_eq!(
                normalize_api_key(empty_case).unwrap(),
                ApiKeyCheck::Rejected(ApiKeyRejection::Empty)
            );
        }

        for illegal in [
            "sk-\u{1F600}abc",
            "sk-你好",
            "sk-abc，",
            "sk-abc def",
            "sk-abc\x01",
            "sk-café",
            "sk-del\x7F",
        ] {
            assert_eq!(
                normalize_api_key(illegal).unwrap(),
                ApiKeyCheck::Rejected(ApiKeyRejection::IllegalCharacters)
            );
        }

        let huge = "a".repeat(MAX_API_KEY_BYTES + 1);
        let err = normalize_api_key(&huge).unwrap_err();
        assert_eq!(err.code, CredentialsErrorCode::InputTooLarge);
        assert!(!format!("{err:?}").contains(&huge));
    }

    #[test]
    fn record_kinds_and_api_key_record_shapes() {
        for kind in CredentialRecordKind::ALL {
            assert_eq!(CredentialRecordKind::parse(kind.as_str()), Some(kind));
            assert_eq!(CredentialRecordKind::from_str(kind.as_str()).unwrap(), kind);
            assert_eq!(kind.to_string(), kind.as_str());
        }
        assert!(CredentialRecordKind::from_str("token").is_err());

        // Ambient confirmed: neither key nor env
        let ambient = validate_api_key_record::<[(&str, &str); 0]>(None, None).unwrap();
        assert!(ambient.is_ambient_confirmed());
        assert_eq!(
            CredentialRecordShape::ApiKey(ambient.clone()).kind(),
            CredentialRecordKind::ApiKey
        );

        // Key + env, secret values never appear in Debug
        let secret_key = "sk-secret-value-xyz";
        let secret_env = "aws-secret-profile-xyz";
        let both = validate_api_key_record(
            Some(secret_key),
            Some([("AWS_PROFILE", secret_env), ("AWS_REGION", "us-east-1")]),
        )
        .unwrap();
        assert!(!both.is_ambient_confirmed());
        assert_eq!(both.key_len, Some(secret_key.len()));
        assert_eq!(
            both.env_value_lens
                .as_ref()
                .unwrap()
                .get(&credential_ref("AWS_PROFILE").unwrap()),
            Some(&secret_env.len())
        );
        let dbg = format!("{both:?}");
        assert!(!dbg.contains(secret_key));
        assert!(!dbg.contains(secret_env));

        // Reject empty key, invalid env name, empty env value, too many entries
        assert_eq!(
            validate_api_key_record::<[(&str, &str); 0]>(Some(""), None)
                .unwrap_err()
                .code,
            CredentialsErrorCode::EmptyCredentialValue
        );
        let bad_env_err =
            validate_api_key_record(None, Some([("not-a-ref", "val")])).unwrap_err();
        assert_eq!(bad_env_err.code, CredentialsErrorCode::InvalidCredentialRef);
        assert!(!format!("{bad_env_err:?}").contains("not-a-ref"));
        assert_eq!(
            validate_api_key_record(None, Some([("AWS_PROFILE", "")]))
                .unwrap_err()
                .code,
            CredentialsErrorCode::EmptyCredentialValue
        );

        let too_many: Vec<(String, String)> = (0..=MAX_RECORD_ENV_ENTRIES)
            .map(|i| (format!("ENV_{i}"), "v".to_string()))
            .collect();
        let refs: Vec<(&str, &str)> = too_many
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        assert_eq!(
            validate_api_key_record(None, Some(refs)).unwrap_err().code,
            CredentialsErrorCode::LimitExceeded
        );
    }

    #[test]
    fn grant_record_payload_validation_bounds_and_redaction() {
        let secret = "grant-refresh-token-DO-NOT-LEAK";
        let mut obj = BTreeMap::new();
        obj.insert("token".to_string(), JsonValue::String(secret.to_string()));
        obj.insert("expires".to_string(), JsonValue::Int(1_786_000_000_000));
        obj.insert("scopes".to_string(), JsonValue::Array(vec![JsonValue::String("read".to_string())]));
        let payload = JsonValue::Object(obj);

        let shape = validate_grant_record(&payload, DEFAULT_GRANT_JSON_LIMITS).unwrap();
        assert_eq!(shape.node_count, 5);
        assert_eq!(shape.max_depth, 2);
        assert!(!format!("{shape:?}").contains(secret));
        assert_eq!(
            CredentialRecordShape::Grant(shape).kind(),
            CredentialRecordKind::Grant
        );

        // Non-finite floats rejected
        for bad_num in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
            let err =
                validate_grant_record(&JsonValue::Float(bad_num), DEFAULT_GRANT_JSON_LIMITS)
                    .unwrap_err();
            assert_eq!(err.code, CredentialsErrorCode::InvalidGrantPayload);
        }

        // Depth limit enforced
        let mut deep = JsonValue::Int(1);
        for _ in 0..5 {
            deep = JsonValue::Array(vec![deep]);
        }
        assert!(validate_grant_record(&deep, JsonLimits::new(5, 100, 1024)).is_ok());
        assert_eq!(
            validate_grant_record(&deep, JsonLimits::new(4, 100, 1024))
                .unwrap_err()
                .code,
            CredentialsErrorCode::LimitExceeded
        );

        // Node limit enforced
        let many = JsonValue::Array(vec![JsonValue::Null; 10]);
        assert_eq!(
            validate_grant_record(&many, JsonLimits::new(4, 5, 1024))
                .unwrap_err()
                .code,
            CredentialsErrorCode::LimitExceeded
        );

        // Byte limit enforced without echoing string
        let big = JsonValue::String(secret.repeat(4));
        let err = validate_grant_record(&big, JsonLimits::new(4, 10, 16)).unwrap_err();
        assert_eq!(err.code, CredentialsErrorCode::InputTooLarge);
        assert!(!format!("{err:?}").contains(secret));
    }

    #[test]
    fn projections_and_resolve_decisions_match_seam_rules() {
        // Empty value projects as unconfigured even if source/masked were passed
        let empty = CredentialInfo::project(Some(0), Some("file"), true, Some("••••")).unwrap();
        assert_eq!(
            empty,
            CredentialInfo {
                configured: false,
                source: None,
                writable: true,
                masked: None,
            }
        );

        let info =
            CredentialInfo::project(Some(20), Some("file"), true, Some("sk-ab••••••••wxyz"))
                .unwrap();
        assert!(info.configured);
        assert_eq!(info.source.as_deref(), Some("file"));
        assert!(!format!("{info:?}").contains("sk-ab"));

        // Invalid projection: configured=false with source present
        assert_eq!(
            CredentialInfo::validate(false, Some("file"), true, None)
                .unwrap_err()
                .code,
            CredentialsErrorCode::InvalidProjection
        );

        // Record info projection
        assert_eq!(
            CredentialRecordInfo::project(None, true),
            CredentialRecordInfo {
                configured: false,
                kind: None,
                writable: true,
            }
        );
        assert_eq!(
            CredentialRecordInfo::project(Some(CredentialRecordKind::ApiKey), true),
            CredentialRecordInfo {
                configured: true,
                kind: Some(CredentialRecordKind::ApiKey),
                writable: true,
            }
        );
        assert_eq!(
            CredentialRecordInfo::validate(true, None, true)
                .unwrap_err()
                .code,
            CredentialsErrorCode::InvalidProjection
        );

        // Resolve decisions: service authoritative even when absent or empty
        let r = credential_ref("TEST_PROVIDER_KEY").unwrap();
        assert_eq!(
            resolve_credential_ref_decision(&r, ServiceLookup::Mounted(None), Some("ambient-key"))
                .unwrap(),
            ResolveRefDecision::Absent {
                authority: ResolveAuthority::Service
            }
        );
        assert_eq!(
            resolve_credential_ref_decision(
                &r,
                ServiceLookup::Mounted(Some(("", "file"))),
                Some("ambient-key"),
            )
            .unwrap(),
            ResolveRefDecision::Absent {
                authority: ResolveAuthority::Service
            }
        );
        assert_eq!(
            resolve_credential_ref_decision(
                &r,
                ServiceLookup::Mounted(Some((" stored-key ", "memory"))),
                Some("ambient-key"),
            )
            .unwrap(),
            ResolveRefDecision::Present {
                authority: ResolveAuthority::Service,
                source: "memory".to_string(),
                value_len: 12,
            }
        );

        // Unmounted falls back to injected ambient; empty ambient is absent
        assert_eq!(
            resolve_credential_ref_decision(&r, ServiceLookup::Unmounted, None).unwrap(),
            ResolveRefDecision::Absent {
                authority: ResolveAuthority::Ambient
            }
        );
        assert_eq!(
            resolve_credential_ref_decision(&r, ServiceLookup::Unmounted, Some("")).unwrap(),
            ResolveRefDecision::Absent {
                authority: ResolveAuthority::Ambient
            }
        );
        assert_eq!(
            resolve_credential_ref_decision(&r, ServiceLookup::Unmounted, Some("ambient-key"))
                .unwrap(),
            ResolveRefDecision::Present {
                authority: ResolveAuthority::Ambient,
                source: "ambient".to_string(),
                value_len: 11,
            }
        );

        assert!(!credential_ref_configured_decision(&r, Some(false), Some("ambient-key")));
        assert!(credential_ref_configured_decision(&r, Some(true), None));
        assert!(!credential_ref_configured_decision(&r, None, None));
        assert!(!credential_ref_configured_decision(&r, None, Some("")));
        assert!(credential_ref_configured_decision(&r, None, Some("ambient-key")));
    }

    #[test]
    fn authorization_vocabularies_and_shape_redaction() {
        for v in AuthorizationPromptKind::ALL {
            assert_eq!(AuthorizationPromptKind::from_str(v.as_str()).unwrap(), v);
        }
        for v in AuthorizationStatus::ALL {
            assert_eq!(AuthorizationStatus::from_str(v.as_str()).unwrap(), v);
            let s: AuthorizationSettlement = v.into();
            assert_eq!(s.as_str(), v.as_str());
        }
        for v in AuthorizationSettlement::ALL {
            assert_eq!(AuthorizationSettlement::from_str(v.as_str()).unwrap(), v);
        }
        for v in AuthorizationErrorCode::ALL {
            assert_eq!(AuthorizationErrorCode::from_str(v.as_str()).unwrap(), v);
            assert_eq!(v.to_string(), v.as_str());
        }
        assert!(AuthorizationErrorCode::from_str("BOGUS").is_err());

        // Notice redacts code in Debug
        let notice = AuthorizationNotice::new(
            "Continue in browser",
            Some("https://auth.example/start"),
            Some("ABCD-1234"),
        )
        .unwrap();
        assert!(!format!("{notice:?}").contains("ABCD-1234"));
        assert!(AuthorizationNotice::new("", None, None).is_err());

        // Secret prompt answer NEVER leaks into Debug
        let secret_prompt = AuthorizationPrompt::secret("Enter API key", Some("sk-...")).unwrap();
        assert_eq!(secret_prompt.kind(), AuthorizationPromptKind::Secret);
        let secret_val = "sk-top-secret-answer-9999";
        let ans = validate_prompt_answer(&secret_prompt, secret_val).unwrap();
        assert_eq!(
            ans,
            AuthorizationPromptAnswer::Secret {
                value_len: secret_val.len()
            }
        );
        assert!(!format!("{ans:?}").contains(secret_val));

        // Select prompt validation
        let opt = AuthorizationPromptOption::new("oauth", "Sign in", Some("Browser")).unwrap();
        let select_prompt = AuthorizationPrompt::select("Choose method", vec![opt]).unwrap();
        assert_eq!(select_prompt.kind(), AuthorizationPromptKind::Select);
        assert_eq!(
            validate_prompt_answer(&select_prompt, "oauth").unwrap(),
            AuthorizationPromptAnswer::SelectOptionId("oauth".to_string())
        );
        let bad_sel = validate_prompt_answer(&select_prompt, "nonexistent").unwrap_err();
        assert!(!format!("{bad_sel:?}").contains("nonexistent"));
        assert!(AuthorizationPrompt::select("Empty", vec![]).is_err());
    }

    #[test]
    fn authorization_registry_lifecycle_begin_commit_and_settle() {
        let key = credential_key("llm-pi-ai", "openai-codex").unwrap();
        let other = credential_key("llm-pi-ai", "anthropic").unwrap();
        let mut reg = AuthorizationRegistry::new();

        // NO_FLOW before registration
        assert_eq!(
            reg.begin(&key, None, false).unwrap_err().authorization_code(),
            Some(AuthorizationErrorCode::NoFlow)
        );

        let methods = vec![
            AuthorizationMethod::new("oauth", "Sign in with ChatGPT").unwrap(),
            AuthorizationMethod::new("api-key", "Paste a key").unwrap(),
        ];
        let spec = AuthorizationFlowSpec::new(key.clone(), "ChatGPT (Codex)", methods).unwrap();
        reg.register_flow(spec.clone()).unwrap();

        // DUPLICATE_FLOW rejected
        assert_eq!(
            reg.register_flow(spec).unwrap_err().authorization_code(),
            Some(AuthorizationErrorCode::DuplicateFlow)
        );

        assert_eq!(reg.list().len(), 1);
        assert!(!reg.describe(&key).unwrap().in_flight);
        assert!(reg.describe(&other).is_none());

        // UNKNOWN_METHOD still reported even when signal_aborted=true (`index.ts:245-260`)
        assert_eq!(
            reg.begin(&key, Some("device"), true)
                .unwrap_err()
                .authorization_code(),
            Some(AuthorizationErrorCode::UnknownMethod)
        );

        // Already aborted returns CancelledBeforeStart without claiming slot
        assert_eq!(
            reg.begin(&key, None, true).unwrap(),
            BeginDecision::CancelledBeforeStart(AuthorizationOutcome {
                status: AuthorizationStatus::Cancelled,
            })
        );
        assert!(!reg.describe(&key).unwrap().in_flight);

        // Normal start uses first method by default and blocks concurrent begin
        let BeginDecision::Started(tok1) = reg.begin(&key, None, false).unwrap() else {
            panic!("expected Started");
        };
        assert_eq!(tok1.method, "oauth");
        assert!(reg.describe(&key).unwrap().in_flight);
        assert_eq!(
            reg.begin(&key, Some("api-key"), false)
                .unwrap_err()
                .authorization_code(),
            Some(AuthorizationErrorCode::AlreadyInFlight)
        );

        // Commit admission + observation + settle => Authorized
        reg.admit_commit(&tok1).unwrap();
        // Cancel after commit admitted is ignored (`authorization.spec.ts:469-496`)
        assert!(!reg.cancel(&key));
        reg.observe_record_updated(&key);
        assert_eq!(
            reg.settle(&tok1, FlowRunResult::Resolved, true).unwrap(),
            SettleDecision::Outcome {
                outcome: AuthorizationOutcome {
                    status: AuthorizationStatus::Authorized
                },
                settlement: AuthorizationSettlement::Authorized,
            }
        );
        assert!(!reg.describe(&key).unwrap().in_flight);

        // Stale token commit rejected with CANCELLED
        assert_eq!(
            reg.admit_commit(&tok1).unwrap_err().authorization_code(),
            Some(AuthorizationErrorCode::Cancelled)
        );

        // Resolved without commit observed => CallerError(Failed, NOT_COMMITTED)
        let BeginDecision::Started(tok2) = reg.begin(&key, Some("api-key"), false).unwrap() else {
            panic!("expected Started");
        };
        assert_eq!(tok2.method, "api-key");
        assert_eq!(
            reg.settle(&tok2, FlowRunResult::Resolved, true).unwrap(),
            SettleDecision::CallerError {
                settlement: AuthorizationSettlement::Failed,
                seam_error: Some(AuthorizationErrorCode::NotCommitted),
            }
        );

        // Resolved after deleting record => CallerError(Failed, NOT_COMMITTED)
        let BeginDecision::Started(tok3) = reg.begin(&key, None, false).unwrap() else {
            panic!("expected Started");
        };
        reg.observe_record_updated(&key);
        assert_eq!(
            reg.settle(&tok3, FlowRunResult::Resolved, false).unwrap(),
            SettleDecision::CallerError {
                settlement: AuthorizationSettlement::Failed,
                seam_error: Some(AuthorizationErrorCode::NotCommitted),
            }
        );

        // Prompt declined + rejected => Cancelled (not Failed)
        let BeginDecision::Started(tok4) = reg.begin(&key, None, false).unwrap() else {
            panic!("expected Started");
        };
        reg.observe_prompt_declined(&tok4);
        assert_eq!(
            reg.settle(&tok4, FlowRunResult::Rejected, false).unwrap(),
            SettleDecision::Outcome {
                outcome: AuthorizationOutcome {
                    status: AuthorizationStatus::Cancelled
                },
                settlement: AuthorizationSettlement::Cancelled,
            }
        );

        // Flow failure without decline or abort => CallerError(Failed, None)
        let BeginDecision::Started(tok5) = reg.begin(&key, None, false).unwrap() else {
            panic!("expected Started");
        };
        assert_eq!(
            reg.settle(&tok5, FlowRunResult::Rejected, false).unwrap(),
            SettleDecision::CallerError {
                settlement: AuthorizationSettlement::Failed,
                seam_error: None,
            }
        );

        // Local cancellation blocks subsequent commit and settles Cancelled
        let BeginDecision::Started(tok6) = reg.begin(&key, None, false).unwrap() else {
            panic!("expected Started");
        };
        assert!(reg.cancel(&key));
        assert!(reg.is_attempt_aborted(&key, tok6.attempt_id));
        assert_eq!(
            reg.admit_commit(&tok6).unwrap_err().authorization_code(),
            Some(AuthorizationErrorCode::Cancelled)
        );
        assert_eq!(
            reg.settle(&tok6, FlowRunResult::Withdrawn, false).unwrap(),
            SettleDecision::Outcome {
                outcome: AuthorizationOutcome {
                    status: AuthorizationStatus::Cancelled
                },
                settlement: AuthorizationSettlement::Cancelled,
            }
        );

        // Unregistering while in-flight cancels the active attempt
        let BeginDecision::Started(tok7) = reg.begin(&key, None, false).unwrap() else {
            panic!("expected Started");
        };
        assert!(reg.unregister_flow(&key));
        assert!(reg.is_attempt_aborted(&key, tok7.attempt_id));
        assert!(reg.list().is_empty());
        assert_eq!(
            reg.settle(&tok7, FlowRunResult::Rejected, false).unwrap(),
            SettleDecision::Outcome {
                outcome: AuthorizationOutcome {
                    status: AuthorizationStatus::Cancelled
                },
                settlement: AuthorizationSettlement::Cancelled,
            }
        );
    }

    #[test]
    fn authorization_registry_enforces_flow_limit() {
        let mut reg = AuthorizationRegistry::new();
        for i in 0..MAX_AUTHORIZATION_FLOWS {
            let k = credential_key("scope", &format!("id-{i}")).unwrap();
            let spec = AuthorizationFlowSpec::new(
                k,
                "Label",
                vec![AuthorizationMethod::new("m", "M").unwrap()],
            )
            .unwrap();
            reg.register_flow(spec).unwrap();
        }
        let extra = credential_key("scope", "overflow").unwrap();
        let spec = AuthorizationFlowSpec::new(
            extra,
            "Label",
            vec![AuthorizationMethod::new("m", "M").unwrap()],
        )
        .unwrap();
        assert_eq!(
            reg.register_flow(spec).unwrap_err().code,
            CredentialsErrorCode::LimitExceeded
        );
    }

    #[test]
    fn authorization_stale_token_rejected_during_next_attempt_and_unicode_shapes() {
        let key = credential_key("llm-pi-ai", "openai-codex").unwrap();
        let mut reg = AuthorizationRegistry::new();
        let spec = AuthorizationFlowSpec::new(
            key.clone(),
            "深度求索 OAuth 登录",
            vec![AuthorizationMethod::new("browser", "浏览器登录").unwrap()],
        )
        .unwrap();
        reg.register_flow(spec).unwrap();

        let BeginDecision::Started(tok1) = reg.begin(&key, None, false).unwrap() else {
            panic!("expected Started");
        };
        reg.admit_commit(&tok1).unwrap();
        reg.observe_record_updated(&key);
        assert_eq!(
            reg.settle(&tok1, FlowRunResult::Resolved, true).unwrap(),
            SettleDecision::Outcome {
                outcome: AuthorizationOutcome {
                    status: AuthorizationStatus::Authorized
                },
                settlement: AuthorizationSettlement::Authorized,
            }
        );

        // Start a second attempt while holding the settled first token
        let BeginDecision::Started(tok2) = reg.begin(&key, None, false).unwrap() else {
            panic!("expected Started");
        };
        assert_ne!(tok1.attempt_id, tok2.attempt_id);
        // Stale token from attempt 1 cannot commit or settle attempt 2 (`authorization.spec.ts:498-533`)
        assert_eq!(
            reg.admit_commit(&tok1).unwrap_err().authorization_code(),
            Some(AuthorizationErrorCode::Cancelled)
        );
        assert_eq!(
            reg.settle(&tok1, FlowRunResult::Resolved, true)
                .unwrap_err()
                .authorization_code(),
            Some(AuthorizationErrorCode::Cancelled)
        );
        // Caller withdrawal on active token cancels attempt 2
        assert!(reg.withdraw_attempt(&tok2));
        assert!(reg.is_attempt_aborted(&key, tok2.attempt_id));
        assert_eq!(
            reg.settle(&tok2, FlowRunResult::Withdrawn, false).unwrap(),
            SettleDecision::Outcome {
                outcome: AuthorizationOutcome {
                    status: AuthorizationStatus::Cancelled
                },
                settlement: AuthorizationSettlement::Cancelled,
            }
        );

        // Non-ASCII notice/prompt/answer bounds and NUL rejection
        let notice = AuthorizationNotice::new("请在浏览器中完成授权", None, Some("码-1234")).unwrap();
        assert!(!format!("{notice:?}").contains("码-1234"));
        assert!(AuthorizationMethod::new("a\0b", "ok").is_err());
        let text_prompt = AuthorizationPrompt::text("输入代码", Some("例如 1234")).unwrap();
        let huge_ans = "x".repeat(MAX_PROMPT_ANSWER_BYTES + 1);
        assert_eq!(
            validate_prompt_answer(&text_prompt, &huge_ans)
                .unwrap_err()
                .code,
            CredentialsErrorCode::InputTooLarge
        );
    }
}
