//! `harness-credentials-local` — Pure-`std` local credentials provider spec
//! resolution, POSIX owner-only permission-bit decisions, version-1 document
//! root & `refs`/`records` validation, JSON round-trip & structural equality
//! checks, credential masking, pre-release flat-layout migration rendering,
//! and cross-process document-recovery failure projection.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/credentials/credentials-local/src/index.ts:36-110`
//!     (`CREDENTIALS_FILENAME`, `Config`, `ResolvedSpec`, `resolveSpec`,
//!     `GROUP_OTHER_BITS`, `DOCUMENT_LOCK_WAIT_MS`, `assertOwnerOnly`)
//!   - `upstream/dsh/packages/credentials/credentials-local/src/index.ts:132-266`
//!     (`DOCUMENT_VERSION`, `CredentialsDocument`, `KeyPosition`,
//!     `parseCredentialsDocument` root/version/`ignoredKeys` decisions)
//!   - `upstream/dsh/packages/credentials/credentials-local/src/index.ts:268-301`
//!     (`renderFlatLayoutMigration`)
//!   - `upstream/dsh/packages/credentials/credentials-local/src/index.ts:303-528`
//!     (`parseRefs`, `parseRecords`, `assertStorableApiKey`, `asSection`,
//!     `parseRecord`, `assertFields`, `parseRecordEnv`, `assertJsonValue`)
//!   - `upstream/dsh/packages/credentials/credentials-local/src/index.ts:606-631`
//!     (`sameJsonValue`, `maskCredential`)
//!   - `upstream/dsh/packages/credentials/credentials-local/src/index.ts:675-691,703,724-741`
//!     (local layer ladder `file` > `env` > `project-env` > `user-env`, watcher `pollInterval`)
//!   - `upstream/dsh/packages/credentials/credentials-local/src/document-recovery.ts:24-228`
//!     (`CREDENTIALS_DOCUMENT_ERROR_CODES`, `CredentialsDocumentErrorCode`,
//!     `CredentialsDocumentIssue`, `CredentialsDocumentFailure`,
//!     `RECOVERY_ADVICE`, `MAX_FAILURE_KEY_CHARS`, `MAX_FAILURE_PATH_CHARS`,
//!     `ENTRY_NAME_PATTERNS`, `parseCredentialsDocumentFailure`,
//!     backup filename format `<path>.bak-<timestamp>[-<ordinal>]`)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/packages.txt:27-30` & `AGENTS.md` §4 Invariant #2
//!     (`declared_caps() -> vec![]`)
//!   - `upstream/blood-guide/effects.txt:5-23` & Invariant #3 (pure `std`, zero
//!     direct FS/Net/Process/Env/Clock IO; parsed `JsonValue` shapes, file modes,
//!     platform kind, and home paths are caller-injected)
//!   - `upstream/blood-guide/style.txt:36-46` (closed enums with `as_str`/`FromStr`
//!     roundtrip; invalid document states fail closed)
//!   - `upstream/blood-guide/traps.txt:19-28` (Bar v2 byte/count/depth limits,
//!     checked arithmetic, iterative JSON walks, zero panics on public APIs,
//!     structured five-field [`LocalCredentialsError`] convertible to
//!     [`HarnessError`] per `AGENTS.md` §6)
//!   - Redaction discipline: raw secret values, grant payloads, un-admitted
//!     document keys/fields/env names, file paths in permission/debug output,
//!     and migrated document text never enter `Debug` or error diagnostics.
//! - **Known differences** (`docs/tasks/M2-batch32.yaml`):
//!   - Filesystem I/O (`stat`/`readFile`/`writeFileAtomic`/`mkdir`/`rename`),
//!     `chokidar` watcher, writer file lock, `canonicalizeWatchPath`, `DSH_HOME`
//!     env resolution, and YAML parsing/comment-preserving AST rendering are
//!     deferred to the host wiring batch.
//!   - [`validate_credentials_document`] and [`render_flat_layout_migration`]
//!     consume caller-injected [`harness_types::JsonValue`] trees (plus optional
//!     [`KeyLocations`] for line/column diagnostics) instead of depending on a
//!     YAML crate.
//!   - [`ValidatedCredentialsDocument`] retains only admitted reference/record
//!     keys, value byte lengths, masked previews, and record shape summaries —
//!     never raw secret strings or grant payloads.

#![forbid(unsafe_code)]

use std::fmt;

use harness_caps::Cap;
use harness_types::{ErrorCode, HarnessError};

pub mod document;
pub mod migration;
pub mod recovery;
pub mod spec;

pub use document::{
    assert_json_value, assert_storable_api_key, describe_local_ref_layers, mask_credential,
    same_json_value, validate_credentials_document, validate_credentials_document_with_limits,
    KeyLocations, KeyPosition, LocalCredentialSource, ValidatedCredentialsDocument,
    ValidatedRefEntry, DEFAULT_SAME_JSON_MAX_DEPTH, MAX_DOCUMENT_BYTES, MAX_RECORDS_ENTRIES,
    MAX_REFS_ENTRIES, MAX_TOP_LEVEL_KEYS,
};
pub use migration::{render_flat_layout_migration, MigratedDocument};
pub use recovery::{
    format_backup_path_candidate, parse_credentials_document_failure,
    CredentialsDocumentErrorCode, CredentialsDocumentFailure, CredentialsDocumentIssue,
    CredentialsDocumentIssueKind, DocumentSection, CREDENTIALS_DOCUMENT_ERROR_CODES,
    MAX_FAILURE_KEY_CHARS, MAX_FAILURE_PATH_CHARS, MAX_SAFE_POSITION, RECOVERY_ADVICE,
};
pub use spec::{
    check_owner_only, resolve_spec, LocalCredentialsConfig, PlatformKind, ResolvedSpec,
    CREDENTIALS_FILENAME, DEFAULT_DEBOUNCE_MS, DEFAULT_WATCH, DOCUMENT_LOCK_WAIT_MS,
    DOCUMENT_VERSION, GROUP_OTHER_BITS, MAX_DEBOUNCE_MS, MAX_SPEC_PATH_BYTES,
};

/// Zero host capabilities: pure logic declares none (Invariant #2).
pub fn declared_caps() -> Vec<Cap> {
    Vec::new()
}

/// Closed machine-routable error code enum for `harness-credentials-local`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LocalCredentialsErrorCode {
    /// Document failed version/layout/entry validation (`CREDENTIALS_DOCUMENT_INVALID`).
    DocumentInvalid,
    /// Document recovery reset failed (`CREDENTIALS_DOCUMENT_RESET_FAILED`).
    DocumentResetFailed,
    /// POSIX file mode has group or other permission bits set (`mode & 0o077 != 0`).
    InsecureFilePermissions,
    /// Invalid plugin config or path specification.
    InvalidSpec,
    /// Record write rejected by `assert_storable_api_key`.
    InvalidStorableRecord,
    /// Grant payload failed JSON round-trip validation.
    InvalidJsonValue,
    /// Unrecognized wire vocabulary token.
    InvalidVocabulary,
    /// Input exceeded a Bar v2 byte cap.
    InputTooLarge,
    /// Count or nesting depth exceeded a Bar v2 cap.
    LimitExceeded,
}

impl LocalCredentialsErrorCode {
    /// Stable uppercase machine-routable code string.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DocumentInvalid => "CREDENTIALS_DOCUMENT_INVALID",
            Self::DocumentResetFailed => "CREDENTIALS_DOCUMENT_RESET_FAILED",
            Self::InsecureFilePermissions => "INSECURE_FILE_PERMISSIONS",
            Self::InvalidSpec => "INVALID_SPEC",
            Self::InvalidStorableRecord => "INVALID_STORABLE_RECORD",
            Self::InvalidJsonValue => "INVALID_JSON_VALUE",
            Self::InvalidVocabulary => "INVALID_VOCABULARY",
            Self::InputTooLarge => "INPUT_TOO_LARGE",
            Self::LimitExceeded => "LIMIT_EXCEEDED",
        }
    }

    const fn harness_error_code(self) -> ErrorCode {
        match self {
            Self::DocumentResetFailed => ErrorCode::IoError,
            Self::InsecureFilePermissions => ErrorCode::CapabilityDenied,
            Self::InvalidSpec => ErrorCode::InvalidPath,
            Self::DocumentInvalid
            | Self::InvalidStorableRecord
            | Self::InvalidJsonValue
            | Self::InvalidVocabulary
            | Self::InputTooLarge
            | Self::LimitExceeded => ErrorCode::InvalidInput,
        }
    }

    const fn fix_hint(self) -> &'static str {
        match self {
            Self::DocumentInvalid => RECOVERY_ADVICE,
            Self::DocumentResetFailed => {
                "ensure the parent directory is writable and rename the credentials file aside manually"
            }
            Self::InsecureFilePermissions => {
                "restrict file permissions to owner-only (chmod 600) before starting again"
            }
            Self::InvalidSpec => {
                "supply a valid bounded non-empty path or harness home without NUL bytes"
            }
            Self::InvalidStorableRecord => {
                "omit empty key fields and use POSIX env names with non-empty values"
            }
            Self::InvalidJsonValue => {
                "supply a finite JSON-roundtrippable value within depth/node/byte limits"
            }
            Self::InvalidVocabulary => "supply a documented upstream wire vocabulary string",
            Self::InputTooLarge => "bound input byte length within the documented Bar v2 cap",
            Self::LimitExceeded => "stay within the documented Bar v2 count/depth cap",
        }
    }
}

impl fmt::Display for LocalCredentialsErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Structured five-field error (`AGENTS.md` §6) returned by
/// `harness-credentials-local`, with optional [`CredentialsDocumentIssue`]
/// when `code == LocalCredentialsErrorCode::DocumentInvalid`.
///
/// Never embeds raw secret values, un-admitted keys/fields, raw paths, or
/// document source lines.
#[derive(Clone, PartialEq, Eq)]
pub struct LocalCredentialsError {
    /// Machine-routable failure class.
    pub code: LocalCredentialsErrorCode,
    /// Structured document issue when `code == DocumentInvalid`.
    pub issue: Option<CredentialsDocumentIssue>,
    /// Expected precondition or schema construct.
    pub expected: String,
    /// Observed redacted failure summary (lengths, counts, octal mode, positions, or admitted names).
    pub found: String,
    /// Module/function and DSH source provenance location.
    pub location: &'static str,
    /// Actionable fix hint (ends with [`RECOVERY_ADVICE`] for invalid documents).
    pub fix_hint: &'static str,
}

impl LocalCredentialsError {
    pub(crate) fn new(
        code: LocalCredentialsErrorCode,
        expected: impl Into<String>,
        found: impl Into<String>,
        location: &'static str,
    ) -> Self {
        Self {
            code,
            issue: None,
            expected: expected.into(),
            found: found.into(),
            location,
            fix_hint: code.fix_hint(),
        }
    }

    pub(crate) fn invalid_document(
        issue: CredentialsDocumentIssue,
        expected: impl Into<String>,
        found: impl Into<String>,
        location: &'static str,
    ) -> Self {
        Self {
            code: LocalCredentialsErrorCode::DocumentInvalid,
            issue: Some(issue),
            expected: expected.into(),
            found: found.into(),
            location,
            fix_hint: RECOVERY_ADVICE,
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

impl fmt::Debug for LocalCredentialsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LocalCredentialsError")
            .field("code", &self.code)
            .field("issue", &self.issue)
            .field("expected", &self.expected)
            .field("found", &self.found)
            .field("location", &self.location)
            .finish()
    }
}

impl fmt::Display for LocalCredentialsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "[{}] at {}: expected {}, found {} (hint: {})",
            self.code, self.location, self.expected, self.found, self.fix_hint
        )
    }
}

impl std::error::Error for LocalCredentialsError {}

impl From<LocalCredentialsError> for HarnessError {
    fn from(value: LocalCredentialsError) -> Self {
        value.into_harness_error()
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::str::FromStr;

    use harness_credentials::{credential_key, credential_ref, CredentialRecordKind};
    use harness_types::{JsonLimits, JsonValue};

    use super::*;

    fn obj(pairs: Vec<(&str, JsonValue)>) -> JsonValue {
        let mut map = BTreeMap::new();
        for (k, v) in pairs {
            map.insert(k.to_string(), v);
        }
        JsonValue::Object(map)
    }

    #[test]
    fn constants_and_declared_caps_match_upstream() {
        assert!(declared_caps().is_empty());
        assert_eq!(CREDENTIALS_FILENAME, ".credentials.yaml");
        assert_eq!(DOCUMENT_VERSION, 1);
        assert_eq!(GROUP_OTHER_BITS, 0o077);
        assert_eq!(DOCUMENT_LOCK_WAIT_MS, 30_000);
        assert!(DEFAULT_WATCH);
        assert_eq!(DEFAULT_DEBOUNCE_MS, 100);
        assert_eq!(MAX_FAILURE_KEY_CHARS, 128);
        assert_eq!(MAX_FAILURE_PATH_CHARS, 4_096);
        assert_eq!(
            CREDENTIALS_DOCUMENT_ERROR_CODES,
            [
                "CREDENTIALS_DOCUMENT_INVALID",
                "CREDENTIALS_DOCUMENT_RESET_FAILED"
            ]
        );
    }

    #[test]
    fn resolve_spec_precedence_defaults_and_redaction() {
        let cfg = LocalCredentialsConfig {
            dsh_home: Some("/custom/home/".to_string()),
            ..Default::default()
        };
        let spec = resolve_spec(&cfg, Some("/ignored/default")).unwrap();
        assert_eq!(spec.filename, "/custom/home/.credentials.yaml");
        assert!(spec.watch);
        assert_eq!(spec.debounce_ms, 100);
        assert_eq!(spec.poll_interval_ms(), 10);
        // Debug redacts filename
        assert!(!format!("{spec:?}").contains("/custom/home"));

        let explicit = LocalCredentialsConfig {
            path: Some("/etc/dsh/../dsh/creds.yaml".to_string()),
            dsh_home: Some("/ignored".to_string()),
            watch: Some(false),
            debounce_ms: Some(5),
        };
        let spec2 = resolve_spec(&explicit, None).unwrap();
        assert_eq!(spec2.filename, "/etc/dsh/creds.yaml");
        assert!(!spec2.watch);
        assert_eq!(spec2.debounce_ms, 5);
        assert_eq!(spec2.poll_interval_ms(), 5);

        let zero_debounce = LocalCredentialsConfig {
            path: Some("/x/.credentials.yaml".to_string()),
            debounce_ms: Some(0),
            ..Default::default()
        };
        assert_eq!(resolve_spec(&zero_debounce, None).unwrap().poll_interval_ms(), 1);

        // Falls back to injected default home
        let fallback = resolve_spec(&LocalCredentialsConfig::default(), Some("/home/u/.dsh")).unwrap();
        assert_eq!(fallback.filename, "/home/u/.dsh/.credentials.yaml");

        // Rejects missing path+home, NUL byte, overlong path, excessive debounce
        assert!(resolve_spec(&LocalCredentialsConfig::default(), None).is_err());
        assert!(resolve_spec(
            &LocalCredentialsConfig {
                path: Some("/dir/.credentials\0.yaml".to_string()),
                ..Default::default()
            },
            None,
        )
        .is_err());
        assert_eq!(
            resolve_spec(
                &LocalCredentialsConfig {
                    path: Some(format!("/{}", "a".repeat(MAX_SPEC_PATH_BYTES + 1))),
                    ..Default::default()
                },
                None,
            )
            .unwrap_err()
            .code,
            LocalCredentialsErrorCode::InputTooLarge
        );
        assert_eq!(
            resolve_spec(
                &LocalCredentialsConfig {
                    path: Some("/a".to_string()),
                    debounce_ms: Some(MAX_DEBOUNCE_MS + 1),
                    ..Default::default()
                },
                None,
            )
            .unwrap_err()
            .code,
            LocalCredentialsErrorCode::LimitExceeded
        );
    }

    #[test]
    fn owner_only_permissions_posix_and_win32_no_path_leak() {
        assert_eq!(PlatformKind::from_str("posix").unwrap(), PlatformKind::Posix);
        assert_eq!(PlatformKind::from_str("win32").unwrap(), PlatformKind::Win32);
        assert_eq!(
            PlatformKind::from_process_platform("linux").unwrap(),
            PlatformKind::Posix
        );
        assert_eq!(
            PlatformKind::from_process_platform("win32").unwrap(),
            PlatformKind::Win32
        );

        // Owner-only POSIX modes pass (including regular-file mode bits like 0o100600)
        for ok_mode in [0o600, 0o400, 0o700, 0o000, 0o100600] {
            assert!(check_owner_only(ok_mode, PlatformKind::Posix).is_ok());
        }

        // Group/other bits rejected on POSIX with octal mode only (no path)
        for (bad_mode, expected_octal) in [(0o644, "644"), (0o640, "640"), (0o604, "604"), (0o100666, "666")] {
            let err = check_owner_only(bad_mode, PlatformKind::Posix).unwrap_err();
            assert_eq!(err.code, LocalCredentialsErrorCode::InsecureFilePermissions);
            assert!(err.found.contains(expected_octal));
            assert!(!err.to_string().contains('/'));
            assert_eq!(err.into_harness_error().code, ErrorCode::CapabilityDenied);
        }

        // Win32 skips POSIX mode-bit check
        assert!(check_owner_only(0o644, PlatformKind::Win32).is_ok());
        assert!(check_owner_only(0o777, PlatformKind::Win32).is_ok());
    }

    #[test]
    fn mask_credential_matches_all_14_upstream_vectors() {
        let cases = [
            ("plain", "•".repeat(5)),
            ("abcdefghijklmnop", "•".repeat(16)),
            ("abcdefghijklmnopq", format!("abcde{}nopq", "•".repeat(8))),
            ("sk-abcdefghijklmn", "•".repeat(17)),
            ("sk-abcdefghijklmnop", "•".repeat(19)),
            ("sk-abcdefghijklmnopq", format!("sk-abcde{}nopq", "•".repeat(8))),
            (
                "vendor_abcdefghijklmnopq",
                format!("vendor_abcde{}nopq", "•".repeat(8)),
            ),
            (
                "sk-proj-abcdefghijklmnopq",
                format!("sk-proj-{}nopq", "•".repeat(13)),
            ),
            (
                "abc-def_abcdefghijklmnopq",
                format!("abc-def_a{}nopq", "•".repeat(12)),
            ),
            ("abcdefghijklmnop-", "•".repeat(17)),
            (&"😀".repeat(16), "•".repeat(16)),
            (
                &"😀".repeat(17),
                format!("{}{}{}", "😀".repeat(5), "•".repeat(8), "😀".repeat(4)),
            ),
            (
                &format!("sk-{}", "😀".repeat(17)),
                format!("sk-{}{}{}", "😀".repeat(5), "•".repeat(8), "😀".repeat(4)),
            ),
            (
                "😀_abcdefghijklmno😀😀",
                format!("😀_abcde{}no😀😀", "•".repeat(8)),
            ),
        ];

        for (raw, expected) in cases {
            let got = mask_credential(raw).unwrap();
            assert_eq!(got, expected, "mask mismatch for {raw:?}");
            assert_eq!(got.chars().count(), raw.chars().count());
            assert!(!got.contains(raw));
        }

        // Empty does not panic; oversized fails closed
        assert_eq!(mask_credential("").unwrap(), "");
        let huge = "a".repeat(harness_credentials::MAX_CREDENTIAL_VALUE_BYTES + 1);
        assert_eq!(
            mask_credential(&huge).unwrap_err().code,
            LocalCredentialsErrorCode::InputTooLarge
        );
    }

    #[test]
    fn document_validation_covers_empty_version_refs_records_ignored_and_redaction() {
        // Null and empty mapping => empty store, no version required
        assert_eq!(
            validate_credentials_document(&JsonValue::Null, None).unwrap(),
            ValidatedCredentialsDocument::empty()
        );
        assert_eq!(
            validate_credentials_document(&obj(vec![]), None).unwrap(),
            ValidatedCredentialsDocument::empty()
        );

        // Non-mapping root => Content
        let seq_err =
            validate_credentials_document(&JsonValue::Array(vec![JsonValue::String("A".into())]), None)
                .unwrap_err();
        assert_eq!(seq_err.issue, Some(CredentialsDocumentIssue::Content));

        // Unversioned flat layout => Content, never leaks key name
        let secret_key = "sk-live-FLAT-KEY-LEAK";
        let flat_err = validate_credentials_document(
            &obj(vec![(secret_key, JsonValue::String("x".into()))]),
            None,
        )
        .unwrap_err();
        assert_eq!(flat_err.issue, Some(CredentialsDocumentIssue::Content));
        assert!(!format!("{flat_err:?}").contains(secret_key));

        // Version checks: small integer 0..1000 shown; >=1000, negative, float, string hidden
        for (v, should_show) in [
            (JsonValue::Int(2), Some("version 2")),
            (JsonValue::Int(999), Some("version 999")),
            (JsonValue::Int(1000), None),
            (JsonValue::Int(-1), None),
            (JsonValue::Float(1.5), None),
            (JsonValue::String("sk-secret-alias".into()), None),
        ] {
            let err = validate_credentials_document(&obj(vec![("version", v)]), None).unwrap_err();
            assert_eq!(err.issue, Some(CredentialsDocumentIssue::Version));
            match should_show {
                Some(text) => assert!(err.found.contains(text)),
                None => {
                    assert!(err.found.contains("does not recognize"));
                    assert!(!err.to_string().contains("sk-secret-alias"));
                }
            }
        }

        // Full valid document with refs, all record shapes, and unknown top-level key
        let secret_ref_val = "sk-live-TOP-SECRET-1234567890";
        let secret_grant = "grant-token-DO-NOT-PRINT";
        let doc = obj(vec![
            ("version", JsonValue::Int(1)),
            (
                "refs",
                obj(vec![("DEEPSEEK_API_KEY", JsonValue::String(secret_ref_val.into()))]),
            ),
            (
                "records",
                obj(vec![
                    (
                        "llm-pi-ai/openai-codex",
                        obj(vec![
                            ("kind", JsonValue::String("grant".into())),
                            (
                                "payload",
                                obj(vec![("access", JsonValue::String(secret_grant.into()))]),
                            ),
                        ]),
                    ),
                    (
                        "llm-pi-ai/amazon-bedrock",
                        obj(vec![
                            ("kind", JsonValue::String("api-key".into())),
                            (
                                "env",
                                obj(vec![("AWS_PROFILE", JsonValue::String("prod".into()))]),
                            ),
                        ]),
                    ),
                    (
                        "llm-pi-ai/ambient",
                        obj(vec![("kind", JsonValue::String("api-key".into()))]),
                    ),
                ]),
            ),
            ("foreignToolKey", JsonValue::String("untouched".into())),
        ]);

        let validated = validate_credentials_document(&doc, None).unwrap();
        assert_eq!(validated.refs.len(), 1);
        assert_eq!(
            validated.refs[&credential_ref("DEEPSEEK_API_KEY").unwrap()].value_len,
            secret_ref_val.len()
        );
        assert_eq!(validated.records.len(), 3);
        assert_eq!(
            validated.records[&credential_key("llm-pi-ai", "openai-codex").unwrap()].kind(),
            CredentialRecordKind::Grant
        );
        assert_eq!(validated.ignored_keys, vec!["foreignToolKey".to_string()]);
        // Debug redacts ignored keys, secrets, and grant payloads
        let dbg = format!("{validated:?}");
        assert!(!dbg.contains(secret_ref_val));
        assert!(!dbg.contains(secret_grant));
        assert!(!dbg.contains("foreignToolKey"));
    }

    #[test]
    fn document_entry_rejections_locate_unadmitted_names_without_echoing_secrets() {
        let secret = "sk-probe-SECRET-0123456789";
        let mut locs = KeyLocations::new();
        locs.insert(&["refs"], secret, KeyPosition { line: 3, column: 3 });
        locs.insert(&["records"], secret, KeyPosition { line: 5, column: 3 });
        locs.insert(
            &["records", "a/b"],
            secret,
            KeyPosition { line: 8, column: 5 },
        );
        locs.insert(
            &["records", "a/b", "env"],
            secret,
            KeyPosition { line: 9, column: 7 },
        );

        // Unadmitted ref name -> key=None, line/column populated, secret absent
        let bad_ref = obj(vec![
            ("version", JsonValue::Int(1)),
            ("refs", obj(vec![(secret, JsonValue::String("val".into()))])),
        ]);
        let err = validate_credentials_document(&bad_ref, Some(&locs)).unwrap_err();
        assert_eq!(
            err.issue,
            Some(CredentialsDocumentIssue::Entry {
                section: DocumentSection::Refs,
                key: None,
                line: Some(3),
                column: Some(3),
            })
        );
        assert!(!err.to_string().contains(secret));
        assert!(!format!("{err:?}").contains(secret));

        // Unadmitted record key -> key=None, line/column populated, secret absent
        let bad_rec_key = obj(vec![
            ("version", JsonValue::Int(1)),
            (
                "records",
                obj(vec![(
                    secret,
                    obj(vec![
                        ("kind", JsonValue::String("grant".into())),
                        ("payload", JsonValue::Int(1)),
                    ]),
                )]),
            ),
        ]);
        let err = validate_credentials_document(&bad_rec_key, Some(&locs)).unwrap_err();
        assert_eq!(
            err.issue,
            Some(CredentialsDocumentIssue::Entry {
                section: DocumentSection::Records,
                key: None,
                line: Some(5),
                column: Some(3),
            })
        );
        assert!(!err.to_string().contains(secret));

        // Unknown record field -> admitted key shown, secret field name NOT echoed
        let bad_field = obj(vec![
            ("version", JsonValue::Int(1)),
            (
                "records",
                obj(vec![(
                    "a/b",
                    obj(vec![
                        ("kind", JsonValue::String("grant".into())),
                        ("payload", JsonValue::Int(1)),
                        (secret, JsonValue::Int(2)),
                    ]),
                )]),
            ),
        ]);
        let err = validate_credentials_document(&bad_field, Some(&locs)).unwrap_err();
        assert_eq!(
            err.issue,
            Some(CredentialsDocumentIssue::Entry {
                section: DocumentSection::Records,
                key: Some("a/b".into()),
                line: None,
                column: None,
            })
        );
        assert!(err.found.contains("line=8, column=5"));
        assert!(!err.to_string().contains(secret));

        // Bad env name inside api-key record -> secret env name NOT echoed
        let bad_env = obj(vec![
            ("version", JsonValue::Int(1)),
            (
                "records",
                obj(vec![(
                    "a/b",
                    obj(vec![
                        ("kind", JsonValue::String("api-key".into())),
                        ("env", obj(vec![(secret, JsonValue::String("x".into()))])),
                    ]),
                )]),
            ),
        ]);
        let err = validate_credentials_document(&bad_env, Some(&locs)).unwrap_err();
        assert_eq!(
            err.issue,
            Some(CredentialsDocumentIssue::Entry {
                section: DocumentSection::Records,
                key: Some("a/b".into()),
                line: None,
                column: None,
            })
        );
        assert!(err.found.contains("line=9, column=7"));
        assert!(!err.to_string().contains(secret));

        // Non-finite grant payload rejected
        let inf_grant = obj(vec![
            ("version", JsonValue::Int(1)),
            (
                "records",
                obj(vec![(
                    "a/b",
                    obj(vec![
                        ("kind", JsonValue::String("grant".into())),
                        ("payload", obj(vec![("ratio", JsonValue::Float(f64::INFINITY))])),
                    ]),
                )]),
            ),
        ]);
        let err = validate_credentials_document(&inf_grant, None).unwrap_err();
        assert_eq!(
            err.issue,
            Some(CredentialsDocumentIssue::Entry {
                section: DocumentSection::Records,
                key: Some("a/b".into()),
                line: None,
                column: None,
            })
        );

        // assert_storable_api_key rejects empty key or bad env name
        let ck = credential_key("llm-pi-ai", "codex").unwrap();
        assert!(assert_storable_api_key::<[(&str, &str); 0]>(&ck, Some(""), None).is_err());
        assert!(assert_storable_api_key(&ck, None, Some([("bad-env", "x")])).is_err());
        assert!(assert_storable_api_key(&ck, Some("sk-ok"), Some([("AWS_PROFILE", "prod")])).is_ok());
    }

    #[test]
    fn flat_layout_migration_matches_upstream_byte_for_byte_and_redacts_debug() {
        let flat = [
            "# keys stored before the versioned layout",
            "DSH_CRED_TEST: stored",
            "",
            "# annotates the quoted entry",
            "DSH_CRED_OTHER: 'quoted value'",
            "DSH_CRED_BLOCK: |",
            "  first line",
            "  second line",
            "records: tricky",
        ]
        .join("\n")
            + "\n";

        let expected = [
            "version: 1",
            "refs:",
            "  # keys stored before the versioned layout",
            "  DSH_CRED_TEST: stored",
            "",
            "  # annotates the quoted entry",
            "  DSH_CRED_OTHER: 'quoted value'",
            "  DSH_CRED_BLOCK: |",
            "    first line",
            "    second line",
            "  records: tricky",
        ]
        .join("\n")
            + "\n";

        let parsed = obj(vec![
            ("DSH_CRED_TEST", JsonValue::String("stored".into())),
            ("DSH_CRED_OTHER", JsonValue::String("quoted value".into())),
            (
                "DSH_CRED_BLOCK",
                JsonValue::String("first line\nsecond line\n".into()),
            ),
            ("records", JsonValue::String("tricky".into())),
        ]);

        let migrated = render_flat_layout_migration(&flat, &parsed)
            .unwrap()
            .unwrap();
        assert_eq!(migrated.as_str(), expected);
        assert!(!format!("{migrated:?}").contains("stored"));
        assert!(!format!("{migrated:?}").contains("tricky"));

        // Lacks trailing newline => appended (`migration.spec.ts:137`)
        let bare = render_flat_layout_migration(
            "DSH_CRED_TEST: bare",
            &obj(vec![("DSH_CRED_TEST", JsonValue::String("bare".into()))]),
        )
        .unwrap()
        .unwrap();
        assert_eq!(bare.as_str(), "version: 1\nrefs:\n  DSH_CRED_TEST: bare\n");

        // Declines: empty, version key present, directives/markers, bad ref key, non-string/empty val
        assert!(render_flat_layout_migration("{}\n", &obj(vec![]))
            .unwrap()
            .is_none());
        assert!(render_flat_layout_migration(
            "version: 1\nrefs: {}\n",
            &obj(vec![("version", JsonValue::String("1".into()))]),
        )
        .unwrap()
        .is_none());
        for directive in ["%YAML 1.2\nA: x\n", "---\nA: x\n", "A: x\n...\n"] {
            assert!(render_flat_layout_migration(
                directive,
                &obj(vec![("A", JsonValue::String("x".into()))]),
            )
            .unwrap()
            .is_none());
        }
        assert!(render_flat_layout_migration(
            "1bad: x\n",
            &obj(vec![("1bad", JsonValue::String("x".into()))]),
        )
        .unwrap()
        .is_none());
        assert!(render_flat_layout_migration(
            "A: \"\"\n",
            &obj(vec![("A", JsonValue::String("".into()))]),
        )
        .unwrap()
        .is_none());

        // Oversized input rejected with InputTooLarge
        let huge = "A: x\n".repeat(MAX_DOCUMENT_BYTES / 4);
        assert_eq!(
            render_flat_layout_migration(&huge, &obj(vec![("A", JsonValue::String("x".into()))]))
                .unwrap_err()
                .code,
            LocalCredentialsErrorCode::InputTooLarge
        );
    }

    #[test]
    fn same_json_value_and_assert_json_value_depth_bounds() {
        let a = obj(vec![
            ("x", JsonValue::Int(1)),
            ("y", JsonValue::Array(vec![JsonValue::Bool(true), JsonValue::Null])),
        ]);
        let b = obj(vec![
            ("y", JsonValue::Array(vec![JsonValue::Bool(true), JsonValue::Null])),
            ("x", JsonValue::Float(1.0)),
        ]);
        assert!(same_json_value(&a, &b, DEFAULT_SAME_JSON_MAX_DEPTH).unwrap());
        assert!(!same_json_value(&JsonValue::Float(f64::NAN), &JsonValue::Float(f64::NAN), 4).unwrap());
        assert!(!same_json_value(&JsonValue::Array(vec![]), &obj(vec![]), 4).unwrap());

        let mut deep = JsonValue::Int(1);
        for _ in 0..6 {
            deep = JsonValue::Array(vec![deep]);
        }
        assert!(same_json_value(&deep, &deep, 6).unwrap());
        assert_eq!(
            same_json_value(&deep, &deep, 5).unwrap_err().code,
            LocalCredentialsErrorCode::LimitExceeded
        );
        assert!(assert_json_value(&deep, JsonLimits::new(6, 32, 1024)).is_ok());
        assert_eq!(
            assert_json_value(&deep, JsonLimits::new(5, 32, 1024))
                .unwrap_err()
                .code,
            LocalCredentialsErrorCode::InvalidJsonValue
        );
        assert_eq!(
            assert_json_value(&JsonValue::Float(f64::INFINITY), JsonLimits::default())
                .unwrap_err()
                .code,
            LocalCredentialsErrorCode::InvalidJsonValue
        );
    }

    #[test]
    fn document_recovery_vocabularies_and_failure_projection() {
        for c in CredentialsDocumentErrorCode::ALL {
            assert_eq!(CredentialsDocumentErrorCode::from_str(c.as_str()).unwrap(), c);
            assert_eq!(c.to_string(), c.as_str());
        }
        for k in CredentialsDocumentIssueKind::ALL {
            assert_eq!(CredentialsDocumentIssueKind::from_str(k.as_str()).unwrap(), k);
        }
        for s in DocumentSection::ALL {
            assert_eq!(DocumentSection::from_str(s.as_str()).unwrap(), s);
        }

        // Valid syntax with extra fields stripped & Debug redacting path
        let raw = obj(vec![
            ("path", JsonValue::String("/secret/home/.credentials.yaml".into())),
            ("extra", JsonValue::Int(1)),
            (
                "issue",
                obj(vec![
                    ("kind", JsonValue::String("syntax".into())),
                    ("line", JsonValue::Int(5)),
                    ("column", JsonValue::Int(1)),
                    ("source", JsonValue::String("secret-line".into())),
                ]),
            ),
        ]);
        let parsed = parse_credentials_document_failure(&raw).unwrap();
        assert_eq!(parsed.path, "/secret/home/.credentials.yaml");
        assert_eq!(
            parsed.issue,
            CredentialsDocumentIssue::Syntax {
                line: Some(5),
                column: Some(1),
            }
        );
        assert_eq!(parsed.issue.kind(), CredentialsDocumentIssueKind::Syntax);
        assert!(!format!("{parsed:?}").contains("/secret/home"));

        // Entry key grammar filtering + MAX_FAILURE_KEY_CHARS omission without dropping failure
        let long_key = "K".repeat(MAX_FAILURE_KEY_CHARS + 1);
        for (section, key, kept) in [
            ("refs", "DEEPSEEK_API_KEY", true),
            ("refs", "_x9", true),
            ("refs", "1key", false),
            ("refs", "sk-live-abc", false),
            ("refs", long_key.as_str(), false),
            ("records", "llm-pi-ai/codex", true),
            ("records", "codex", false),
            ("records", "a/b/c", false),
            ("records", "A/b", false),
        ] {
            let candidate = obj(vec![
                ("path", JsonValue::String("/x".into())),
                (
                    "issue",
                    obj(vec![
                        ("kind", JsonValue::String("entry".into())),
                        ("section", JsonValue::String(section.into())),
                        ("key", JsonValue::String(key.into())),
                        ("line", JsonValue::Int(4)),
                        ("column", JsonValue::Int(3)),
                    ]),
                ),
            ]);
            let f = parse_credentials_document_failure(&candidate).unwrap();
            let expected_key = if kept { Some(key.to_string()) } else { None };
            assert_eq!(
                f.issue,
                CredentialsDocumentIssue::Entry {
                    section: DocumentSection::parse(section).unwrap(),
                    key: expected_key,
                    line: Some(4),
                    column: Some(3),
                }
            );
        }

        // Invalid failures rejected
        let overlong_path = "a".repeat(MAX_FAILURE_PATH_CHARS + 1);
        for bad in [
            JsonValue::String("failure".into()),
            obj(vec![("issue", obj(vec![("kind", JsonValue::String("content".into()))]))]),
            obj(vec![("path", JsonValue::String("".into())), ("issue", obj(vec![("kind", JsonValue::String("content".into()))]))]),
            obj(vec![("path", JsonValue::String(overlong_path)), ("issue", obj(vec![("kind", JsonValue::String("content".into()))]))]),
            obj(vec![("path", JsonValue::String("/x".into())), ("issue", obj(vec![("kind", JsonValue::String("other".into()))]))]),
            obj(vec![("path", JsonValue::String("/x".into())), ("issue", obj(vec![("kind", JsonValue::String("syntax".into())), ("line", JsonValue::Float(1.5))]))]),
            obj(vec![("path", JsonValue::String("/x".into())), ("issue", obj(vec![("kind", JsonValue::String("entry".into())), ("section", JsonValue::String("env".into()))]))]),
            obj(vec![("path", JsonValue::String("/x".into())), ("issue", obj(vec![("kind", JsonValue::String("entry".into())), ("section", JsonValue::String("refs".into())), ("line", JsonValue::Int(0))]))]),
        ] {
            assert!(parse_credentials_document_failure(&bad).is_none());
        }

        // Backup filename formatting
        assert_eq!(
            format_backup_path_candidate("/home/.dsh/.credentials.yaml", 42, 0).unwrap(),
            "/home/.dsh/.credentials.yaml.bak-42"
        );
        assert_eq!(
            format_backup_path_candidate("/home/.dsh/.credentials.yaml", 42, 1).unwrap(),
            "/home/.dsh/.credentials.yaml.bak-42-1"
        );
    }

    #[test]
    fn local_source_layering_matches_precedence_ladder() {
        for src in LocalCredentialSource::ALL {
            assert_eq!(LocalCredentialSource::from_str(src.as_str()).unwrap(), src);
        }

        // file beats env/project-env/user-env and includes masked preview
        let from_file = describe_local_ref_layers(
            Some("plain"),
            Some("from-env"),
            Some("from-project"),
            Some("from-user"),
        )
        .unwrap();
        assert_eq!(from_file.source.as_deref(), Some("file"));
        assert_eq!(from_file.masked.as_deref(), Some("•••••"));
        assert!(from_file.configured && from_file.writable);

        // empty file falls through to env
        let from_env = describe_local_ref_layers(
            Some(""),
            Some("from-env"),
            Some("from-project"),
            Some("from-user"),
        )
        .unwrap();
        assert_eq!(from_env.source.as_deref(), Some("env"));
        assert_eq!(from_env.masked, None);

        // project-env beats user-env
        let from_proj =
            describe_local_ref_layers(None, Some(""), Some("from-project"), Some("from-user"))
                .unwrap();
        assert_eq!(from_proj.source.as_deref(), Some("project-env"));

        // user-env fallback
        let from_user = describe_local_ref_layers(None, None, None, Some("from-user")).unwrap();
        assert_eq!(from_user.source.as_deref(), Some("user-env"));

        // all absent/empty => unconfigured & writable
        let none = describe_local_ref_layers(None, Some(""), None, Some("")).unwrap();
        assert!(!none.configured && none.writable && none.source.is_none() && none.masked.is_none());
    }

    #[test]
    fn boundary_tests_int_float_equality_sections_and_failure_limits() {
        // Exact i64 vs f64 boundary: 2^63 must NOT equal i64::MAX
        let two_pow_63: f64 = 9_223_372_036_854_775_808.0;
        assert!(!same_json_value(&JsonValue::Int(i64::MAX), &JsonValue::Float(two_pow_63), 4).unwrap());
        assert!(same_json_value(&JsonValue::Int(i64::MIN), &JsonValue::Float(i64::MIN as f64), 4).unwrap());
        assert!(!same_json_value(&JsonValue::Int((1i64 << 53) + 1), &JsonValue::Float((1i64 << 53) as f64), 4).unwrap());
        assert!(same_json_value(&JsonValue::Int(0), &JsonValue::Float(-0.0), 4).unwrap());

        // Null sections are empty; non-mapping sections fail with Content
        let null_sections = obj(vec![
            ("version", JsonValue::Int(1)),
            ("refs", JsonValue::Null),
            ("records", JsonValue::Null),
        ]);
        assert_eq!(
            validate_credentials_document(&null_sections, None).unwrap(),
            ValidatedCredentialsDocument::empty()
        );
        let bad_refs_section = obj(vec![
            ("version", JsonValue::Int(1)),
            ("refs", JsonValue::String("nope".into())),
        ]);
        assert_eq!(
            validate_credentials_document(&bad_refs_section, None)
                .unwrap_err()
                .issue,
            Some(CredentialsDocumentIssue::Content)
        );

        // Grant with payload: null is valid; missing payload is rejected; unknown/missing kind rejected
        let null_payload_doc = obj(vec![
            ("version", JsonValue::Int(1)),
            (
                "records",
                obj(vec![(
                    "a/b",
                    obj(vec![
                        ("kind", JsonValue::String("grant".into())),
                        ("payload", JsonValue::Null),
                    ]),
                )]),
            ),
        ]);
        assert_eq!(
            validate_credentials_document(&null_payload_doc, None)
                .unwrap()
                .records
                .len(),
            1
        );

        for bad_rec in [
            JsonValue::Int(42),
            obj(vec![]),
            obj(vec![("kind", JsonValue::String("token".into()))]),
            obj(vec![("kind", JsonValue::String("grant".into()))]),
            obj(vec![
                ("kind", JsonValue::String("api-key".into())),
                ("key", JsonValue::String("".into())),
            ]),
            obj(vec![
                ("kind", JsonValue::String("api-key".into())),
                ("env", JsonValue::String("nope".into())),
            ]),
        ] {
            let doc = obj(vec![
                ("version", JsonValue::Int(1)),
                ("records", obj(vec![("a/b", bad_rec)])),
            ]);
            let err = validate_credentials_document(&doc, None).unwrap_err();
            assert_eq!(
                err.issue,
                Some(CredentialsDocumentIssue::Entry {
                    section: DocumentSection::Records,
                    key: Some("a/b".into()),
                    line: None,
                    column: None,
                })
            );
        }

        // Exact failure projection boundaries: key len 128 kept vs 129 omitted;
        // path len 4096 kept vs 4097 rejected; position MAX_SAFE_POSITION kept vs +1 rejected
        let exact_key = "K".repeat(MAX_FAILURE_KEY_CHARS);
        let exact_path = "a".repeat(MAX_FAILURE_PATH_CHARS);
        let ok_boundary = obj(vec![
            ("path", JsonValue::String(exact_path.clone())),
            (
                "issue",
                obj(vec![
                    ("kind", JsonValue::String("entry".into())),
                    ("section", JsonValue::String("refs".into())),
                    ("key", JsonValue::String(exact_key.clone())),
                    ("line", JsonValue::Int(MAX_SAFE_POSITION)),
                ]),
            ),
        ]);
        let parsed = parse_credentials_document_failure(&ok_boundary).unwrap();
        assert_eq!(parsed.path.len(), MAX_FAILURE_PATH_CHARS);
        assert_eq!(
            parsed.issue,
            CredentialsDocumentIssue::Entry {
                section: DocumentSection::Refs,
                key: Some(exact_key),
                line: Some(MAX_SAFE_POSITION as u64),
                column: None,
            }
        );

        let unsafe_pos = obj(vec![
            ("path", JsonValue::String("/x".into())),
            (
                "issue",
                obj(vec![
                    ("kind", JsonValue::String("syntax".into())),
                    ("line", JsonValue::Int(MAX_SAFE_POSITION + 1)),
                ]),
            ),
        ]);
        assert!(parse_credentials_document_failure(&unsafe_pos).is_none());
    }
}
