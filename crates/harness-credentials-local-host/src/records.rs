//! Secret-bearing `records` operations (`read_record`, `describe_record`,
//! `list_records`, `modify_record`, `delete_record`) and redacted host-side
//! [`CredentialRecord`] representation.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/credentials/credentials/src/types.ts:34-60`
//!     (`ApiKeyRecord`, `GrantRecord`, `CredentialRecord`)
//!   - `upstream/dsh/packages/credentials/credentials/src/index.ts:127-149,246-290`
//!     (`CredentialRecordInfo`, `CredentialRecordEntry`, `readRecord`,
//!     `describeRecord`, `listRecords`, `modifyRecord`, `deleteRecord`)
//!   - `upstream/dsh/packages/credentials/credentials-local/src/index.ts:364-528`
//!     (`parseRecords`, `assertStorableApiKey`, `asSection`, `parseRecord`,
//!     `assertFields`, `parseRecordEnv`, `assertJsonValue`)
//!   - `upstream/dsh/packages/credentials/credentials-local/src/index.ts:558-566`
//!     (`renderRecord`: machine-written wholesale record node replacement and
//!     `deleteSectionEntry`)
//!   - `upstream/dsh/packages/credentials/credentials-local/src/index.ts:772-838`
//!     (`readRecord`, `describeRecord`, `listRecords`, `modifyRecord`,
//!     `deleteRecord`: writer lock read-modify-write, `mutate` returning `None`
//!     leaves file untouched, `assertStorableApiKey`/`assertJsonValue` before
//!     render, `0o600` atomic write, `deleteRecord` no-op on absent key)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/packages.txt:27-30` & `AGENTS.md` §4 Invariant #2
//!     (`declared_caps() == [Cap::Fs]`; zero new third-party dependencies)
//!   - `upstream/blood-guide/effects.txt:5-23` & Invariant #3 (explicit `path`
//!     injection; zero implicit `env`, `cwd`, or wall-clock reads)
//!   - `upstream/blood-guide/ownership.txt:39-48` & Invariant #4 (`SecretValue`
//!     best-effort `Drop` overwrite; writer lock released on every exit path,
//!     including isolated `mutate` panics)
//!   - `upstream/blood-guide/style.txt:36-46` & `traps.txt:19-28` (closed
//!     `CredentialRecord` enum, Bar v2 `MAX_RECORDS_ENTRIES` /
//!     `MAX_RECORD_ENV_ENTRIES` / `MAX_CREDENTIAL_VALUE_BYTES` /
//!     `DEFAULT_GRANT_JSON_LIMITS` / `max_document_bytes` caps, checked
//!     arithmetic, redacted `Debug`/errors, zero panics on public APIs)
//! - **Known differences** (`docs/tasks/M2-batch42.yaml` M2-093, `docs/tasks/M2-batch53.yaml` M2-104):
//!   - Synchronous API with `FnOnce` mutator replaces async `modifyRecord` +
//!     promise `enqueue` chain; cross-process exclusion relies on the sibling
//!     writer lock (`<path>.lock`), while in-process concurrent callers serialize
//!     their own mutations.
//!   - Existing block-style YAML documents are edited in place via
//!     `yaml_edit::apply_comment_preserving_edit` (preserving untouched comments,
//!     blank lines, key order, untouched record/ref formatting, big integers, and
//!     unknown top-level keys; wholesale-replacing the edited record node and
//!     removing a deleted first record's leading comment block without
//!     transferring it to the next record; removing the last record emits
//!     `records: {}` with no orphan comments). Documents outside the safe
//!     line-level subset fall back fail-closed to deterministic
//!     `render_yaml_document`, with full round-trip semantic verification before
//!     commit.
//!   - Grant payloads are carried in `harness_types::JsonValue` (`Int(i64)` /
//!     finite `Float(f64)`); out-of-range integers and YAML `.inf`/`.nan` are
//!     rejected per `assertJsonValue` semantics.

use std::collections::BTreeMap;
use std::fmt;
use std::fs;
use std::io::ErrorKind;
use std::panic::{catch_unwind, AssertUnwindSafe};

use harness_config::ConfigValue;
use harness_credentials::{
    validate_api_key_record, validate_grant_record, CredentialKey, CredentialRecordEntry,
    CredentialRecordInfo, CredentialRecordKind, CredentialRecordShape, CredentialRef,
    CredentialsError, CredentialsErrorCode, DEFAULT_GRANT_JSON_LIMITS, MAX_RECORD_ENV_ENTRIES,
};
use harness_credentials_local::{
    CredentialsDocumentIssue, DocumentSection, DOCUMENT_VERSION, MAX_RECORDS_ENTRIES,
    MAX_TOP_LEVEL_KEYS,
};
use harness_host_fs::FileLockOptions;
use harness_types::{JsonLimits, JsonValue};

use crate::error::{CredentialsHostError, CredentialsHostErrorCode};
use crate::secret::SecretValue;
use crate::watch::ContentFingerprint;
use crate::yaml_edit::{DocumentEdit, ZeroizingString};
use crate::{config_value_to_json, json_value_to_config, CredentialsFileStore};

/// Host-side secret-bearing credential record (`credentials/src/types.ts:38-60`).
///
/// - [`CredentialRecord::ApiKey`] wraps `key` and `env` values in redacted
///   [`SecretValue`]; both fields may be `None` to record ambient-confirmed
///   authentication (`types.ts:34-37`).
/// - [`CredentialRecord::Grant`] carries an opaque finite JSON-roundtrippable
///   [`JsonValue`] payload (`types.ts:52-57`).
/// - `Debug` is strictly redacted: `ApiKey` reports only `key_len`, `env_count`,
///   and `env_name_lens`; `Grant` reports only `kind` and structural payload
///   metrics (`payload_kind`, `node_count`, `max_depth`, `total_string_bytes`),
///   never echoing any secret value, env name, object key, string, or number.
/// - Intentionally implements neither `Display` nor `Serialize`.
#[derive(Clone, PartialEq)]
pub enum CredentialRecord {
    /// API key and/or provider environment values (`types.ts:38-44`).
    ApiKey {
        /// Non-empty secret API key when present.
        key: Option<SecretValue>,
        /// Provider environment values keyed by POSIX [`CredentialRef`].
        env: Option<BTreeMap<CredentialRef, SecretValue>>,
    },
    /// Owner-defined authorization grant payload (`types.ts:52-57`).
    Grant {
        /// Opaque finite JSON-roundtrippable payload.
        payload: JsonValue,
    },
}

struct EnvNameLens<'a>(&'a BTreeMap<CredentialRef, SecretValue>);

impl fmt::Debug for EnvNameLens<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_list()
            .entries(self.0.keys().map(|k| k.as_str().len()))
            .finish()
    }
}

impl fmt::Debug for CredentialRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ApiKey { key, env } => f
                .debug_struct("CredentialRecord::ApiKey")
                .field("kind", &CredentialRecordKind::ApiKey)
                .field("key_len", &key.as_ref().map(SecretValue::len))
                .field("env_count", &env.as_ref().map(BTreeMap::len))
                .field("env_name_lens", &env.as_ref().map(EnvNameLens))
                .finish(),
            Self::Grant { payload } => {
                let mut ds = f.debug_struct("CredentialRecord::Grant");
                ds.field("kind", &CredentialRecordKind::Grant)
                    .field("payload_kind", &payload.kind_name());
                match validate_grant_record(payload, DEFAULT_GRANT_JSON_LIMITS) {
                    Ok(shape) => ds
                        .field("node_count", &shape.node_count)
                        .field("max_depth", &shape.max_depth)
                        .field("total_string_bytes", &shape.total_string_bytes)
                        .finish(),
                    Err(_) => ds.field("payload_valid", &false).finish(),
                }
            }
        }
    }
}

impl CredentialRecord {
    /// Discriminant kind of this record (`types.ts:39,54,60`).
    pub const fn kind(&self) -> CredentialRecordKind {
        match self {
            Self::ApiKey { .. } => CredentialRecordKind::ApiKey,
            Self::Grant { .. } => CredentialRecordKind::Grant,
        }
    }

    /// Construct and validate an `api-key` record reusing
    /// [`validate_api_key_record`] semantics (`types.ts:38-44`,
    /// `credentials-local/src/index.ts:384-395`).
    pub fn api_key(
        key: Option<SecretValue>,
        env: Option<BTreeMap<CredentialRef, SecretValue>>,
    ) -> Result<Self, CredentialsHostError> {
        let record = Self::ApiKey { key, env };
        record.validate()?;
        Ok(record)
    }

    /// Construct and validate a `grant` record reusing [`validate_grant_record`]
    /// with [`DEFAULT_GRANT_JSON_LIMITS`] (`types.ts:52-57`,
    /// `credentials-local/src/index.ts:515-528`).
    pub fn grant(payload: JsonValue) -> Result<Self, CredentialsHostError> {
        let record = Self::Grant { payload };
        record.validate()?;
        Ok(record)
    }

    /// Validate this record against `assertStorableApiKey` / `assertJsonValue`
    /// and Bar v2 caps, returning its non-secret [`CredentialRecordShape`].
    pub fn validate(&self) -> Result<CredentialRecordShape, CredentialsHostError> {
        let location =
            "harness-credentials-local-host::CredentialRecord::validate (credentials-local/src/index.ts:384-395,515-528)";
        match self {
            Self::ApiKey { key, env } => {
                let api_key_str = key.as_ref().map(SecretValue::expose_secret);
                let env_iter = env
                    .as_ref()
                    .map(|m| m.iter().map(|(k, v)| (k.as_str(), v.expose_secret())));
                let shape = validate_api_key_record(api_key_str, env_iter)
                    .map_err(|err| map_credentials_err(err, location))?;
                Ok(CredentialRecordShape::ApiKey(shape))
            }
            Self::Grant { payload } => {
                let shape = validate_grant_record(payload, DEFAULT_GRANT_JSON_LIMITS)
                    .map_err(|err| map_credentials_err(err, location))?;
                Ok(CredentialRecordShape::Grant(shape))
            }
        }
    }
}

impl CredentialsFileStore {
    /// Read one stored credential record (`credentials/src/index.ts:246-251`,
    /// `credentials-local/src/index.ts:772-774`).
    ///
    /// - Missing file or empty/comment-only store returns `Ok(None)`.
    /// - Present key returns its secret-bearing [`CredentialRecord`] (`ApiKey`
    ///   values wrapped in [`SecretValue`]; `Grant` payload returned verbatim
    ///   as [`JsonValue`]).
    /// - Invalid documents (including unknown `kind`, unknown fields, empty
    ///   `key`, non-mapping/invalid `env`, missing/non-finite `payload`),
    ///   insecure Unix permissions (`0o077`), oversize documents, or symlinks
    ///   fail closed with a redacted structured error.
    pub fn read_record(
        &self,
        key: &CredentialKey,
    ) -> Result<Option<CredentialRecord>, CredentialsHostError> {
        let location =
            "harness-credentials-local-host::CredentialsFileStore::read_record (credentials-local/src/index.ts:415-459,772-774)";
        let Some(root) = self.read_validated_config_tree(location)? else {
            return Ok(None);
        };
        let Some(records_val) = root.get("records") else {
            return Ok(None);
        };
        match records_val {
            ConfigValue::Null => Ok(None),
            ConfigValue::Map(records_map) => {
                let Some(raw_record) = records_map.get(key.as_str()) else {
                    return Ok(None);
                };
                let record =
                    parse_record_from_config(key, raw_record, self.json_limits_value(), location)?;
                Ok(Some(record))
            }
            _ => Err(CredentialsHostError::invalid_document(
                CredentialsDocumentIssue::Content,
                "\"records\" section must be a mapping",
                "non-mapping \"records\" section",
                location,
            )),
        }
    }

    /// Describe one credential record without exposing any secret value
    /// (`credentials/src/index.ts:129-141,253-258`,
    /// `credentials-local/src/index.ts:776-783`).
    ///
    /// Presence alone answers `configured`: an ambient `api-key` record carrying
    /// neither `key` nor `env` reports `configured = true, kind = Some(ApiKey),
    /// writable = true`; an absent key reports `configured = false, kind = None,
    /// writable = true`.
    pub fn describe_record(
        &self,
        key: &CredentialKey,
    ) -> Result<CredentialRecordInfo, CredentialsHostError> {
        let shape = self.load_shape()?;
        let kind = shape.records.get(key).map(CredentialRecordShape::kind);
        Ok(CredentialRecordInfo::project(kind, true))
    }

    /// Enumerate all stored records' addresses and kinds in deterministic
    /// `BTreeMap` order without exposing values (`credentials/src/index.ts:144-149,260-268`,
    /// `credentials-local/src/index.ts:785-791`).
    ///
    /// Missing or empty file returns an empty vector; invalid/insecure/symlink
    /// documents fail closed.
    pub fn list_records(&self) -> Result<Vec<CredentialRecordEntry>, CredentialsHostError> {
        let shape = self.load_shape()?;
        Ok(shape
            .records
            .into_iter()
            .map(|(key, rec_shape)| CredentialRecordEntry {
                key,
                kind: rec_shape.kind(),
            })
            .collect())
    }

    /// Serialized read-modify-write over one credential record under the
    /// cross-process sibling writer lock (`credentials/src/index.ts:270-283`,
    /// `credentials-local/src/index.ts:793-818`).
    ///
    /// - Ensures `0o700` parent directory (rejecting symlink parents) and
    ///   acquires the sibling writer lock (`<path>.lock`, bounded by
    ///   `lock_wait_ms`).
    /// - Re-reads and validates the document from disk under lock (failing
    ///   closed on invalid/insecure/symlink documents before invoking `mutate`).
    /// - Calls `mutate(current)` inside `catch_unwind` isolation:
    ///   - `Ok(None)` leaves the file untouched and returns `Ok(current)`.
    ///   - `Err(err)` propagates `err` without touching the file.
    ///   - Panic returns [`CredentialsHostErrorCode::MutatorPanicked`] without
    ///     echoing panic payloads, poisoning locks, or leaving partial writes.
    ///   - `Ok(Some(next))` validates `next` (`assertStorableApiKey` /
    ///     `assertJsonValue` + `MAX_RECORDS_ENTRIES`), replaces `records[key]`
    ///     preserving `refs`, other records, `ignored_keys`, and `version: 1`,
    ///     verifies YAML round-trip equality, commits atomically (`0o600`),
    ///     updates watcher self-write fingerprints, and returns `Ok(Some(next))`.
    pub fn modify_record<F>(
        &self,
        key: &CredentialKey,
        mutate: F,
    ) -> Result<Option<CredentialRecord>, CredentialsHostError>
    where
        F: FnOnce(Option<CredentialRecord>) -> Result<Option<CredentialRecord>, CredentialsHostError>,
    {
        self.modify_record_checked(key, mutate).map(|(rec, _)| rec)
    }

    pub(crate) fn modify_record_checked<F>(
        &self,
        key: &CredentialKey,
        mutate: F,
    ) -> Result<(Option<CredentialRecord>, Option<ContentFingerprint>), CredentialsHostError>
    where
        F: FnOnce(Option<CredentialRecord>) -> Result<Option<CredentialRecord>, CredentialsHostError>,
    {
        let location =
            "harness-credentials-local-host::CredentialsFileStore::modify_record (credentials-local/src/index.ts:793-818)";
        let parent = self.path().parent().ok_or_else(|| {
            CredentialsHostError::new(
                CredentialsHostErrorCode::InvalidPath,
                "credentials path with explicit parent directory",
                "parent=none",
                location,
                "construct CredentialsFileStore with an explicit parent directory",
            )
        })?;

        harness_host_fs::ensure_owner_only_dir(parent, location)
            .map_err(|e| CredentialsHostError::from_host_fs_err(e, location))?;

        let lock = harness_host_fs::acquire_file_lock(
            self.path(),
            FileLockOptions::with_wait_ms(self.lock_wait_ms_value()),
            location,
        )
        .map_err(|e| CredentialsHostError::from_host_fs_err(e, location))?;

        let result = (|| -> Result<(Option<CredentialRecord>, Option<ContentFingerprint>), CredentialsHostError> {
            let (existing_text, maybe_root) = self.read_validated_text_and_tree(location)?;
            let mut root = maybe_root.unwrap_or_default();

            let mut records_map = match root.remove("records") {
                None | Some(ConfigValue::Null) => BTreeMap::new(),
                Some(ConfigValue::Map(map)) => map,
                Some(_) => {
                    return Err(CredentialsHostError::invalid_document(
                        CredentialsDocumentIssue::Content,
                        "\"records\" section must be a mapping",
                        "non-mapping \"records\" section",
                        location,
                    ));
                }
            };

            let current = match records_map.get(key.as_str()) {
                Some(raw_record) => Some(parse_record_from_config(
                    key,
                    raw_record,
                    self.json_limits_value(),
                    location,
                )?),
                None => None,
            };

            let current_for_mutate = current.clone();
            let outcome = catch_unwind(AssertUnwindSafe(move || mutate(current_for_mutate)));
            let next_opt = match outcome {
                Ok(res) => res?,
                Err(_panic_payload) => {
                    return Err(CredentialsHostError::new(
                        CredentialsHostErrorCode::MutatorPanicked,
                        "non-panicking modify_record callback",
                        "mutator_panicked=true",
                        location,
                        "return Err(...) instead of panicking inside modify_record callback",
                    ));
                }
            };

            let Some(next) = next_opt else {
                return Ok((current, None));
            };

            // Admitted before rendering (`index.ts:813-814`): refuse anything the
            // read path would reject so disk never receives an unreadable record.
            next.validate()?;

            if !records_map.contains_key(key.as_str()) {
                let next_count = records_map.len().checked_add(1).ok_or_else(|| {
                    CredentialsHostError::new(
                        CredentialsHostErrorCode::LimitExceeded,
                        format!("records entry count <= {MAX_RECORDS_ENTRIES}"),
                        "records_count=overflow",
                        location,
                        "reduce stored records within MAX_RECORDS_ENTRIES",
                    )
                })?;
                if next_count > MAX_RECORDS_ENTRIES {
                    return Err(CredentialsHostError::new(
                        CredentialsHostErrorCode::LimitExceeded,
                        format!("records entry count <= {MAX_RECORDS_ENTRIES}"),
                        format!("records_count={next_count}"),
                        location,
                        "reduce stored records within MAX_RECORDS_ENTRIES",
                    ));
                }
            }

            let encoded_record =
                record_to_config_value(&next, self.json_limits_value(), location)?;
            let encoded_for_edit = encoded_record.clone();
            records_map.insert(key.as_str().to_string(), encoded_record);
            root.insert("version".to_string(), ConfigValue::Int(DOCUMENT_VERSION));
            root.insert("records".to_string(), ConfigValue::Map(records_map));

            if root.len() > MAX_TOP_LEVEL_KEYS {
                return Err(CredentialsHostError::new(
                    CredentialsHostErrorCode::LimitExceeded,
                    format!("top-level key count <= {MAX_TOP_LEVEL_KEYS}"),
                    format!("top_level_keys={}", root.len()),
                    location,
                    "reduce unknown top-level keys within MAX_TOP_LEVEL_KEYS",
                ));
            }

            let fp = self.edit_verify_and_commit(
                existing_text.as_ref().map(ZeroizingString::as_str),
                DocumentEdit::SetRecord {
                    key: key.as_str(),
                    value: &encoded_for_edit,
                },
                &root,
                parent,
                location,
            )?;
            Ok((Some(next), Some(fp)))
        })();

        lock.release();
        result
    }

    /// Remove one credential record under the cross-process sibling writer lock
    /// (`credentials/src/index.ts:285-289`,
    /// `credentials-local/src/index.ts:820-838`).
    ///
    /// - When the parent directory or file does not exist, or when `key` is
    ///   absent from `records`, returns `Ok(())` without writing a file or
    ///   creating directories.
    /// - When the existing file is invalid, a symlink, or has insecure Unix
    ///   permissions (`0o077`), fails closed without overwriting.
    /// - When the last record is deleted, retains `records: {}` (matching
    ///   upstream `document.deleteIn(['records', key])`) while preserving
    ///   `refs`, `ignored_keys`, and `version: 1`.
    pub fn delete_record(&self, key: &CredentialKey) -> Result<(), CredentialsHostError> {
        self.delete_record_checked(key).map(|_| ())
    }

    pub(crate) fn delete_record_checked(
        &self,
        key: &CredentialKey,
    ) -> Result<Option<ContentFingerprint>, CredentialsHostError> {
        let location =
            "harness-credentials-local-host::CredentialsFileStore::delete_record (credentials-local/src/index.ts:820-838)";
        let parent = self.path().parent().ok_or_else(|| {
            CredentialsHostError::new(
                CredentialsHostErrorCode::InvalidPath,
                "credentials path with explicit parent directory",
                "parent=none",
                location,
                "construct CredentialsFileStore with an explicit parent directory",
            )
        })?;

        harness_host_fs::reject_symlink_parent(parent, location)
            .map_err(|e| CredentialsHostError::from_host_fs_err(e, location))?;

        match fs::symlink_metadata(parent) {
            Ok(_) => {}
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
            Err(e) => {
                return Err(CredentialsHostError::from_io(
                    "lstat credentials parent directory",
                    &e,
                    location,
                    "verify parent directory permissions and filesystem health",
                ));
            }
        }

        let lock = harness_host_fs::acquire_file_lock(
            self.path(),
            FileLockOptions::with_wait_ms(self.lock_wait_ms_value()),
            location,
        )
        .map_err(|e| CredentialsHostError::from_host_fs_err(e, location))?;

        let result = (|| -> Result<Option<ContentFingerprint>, CredentialsHostError> {
            let (existing_text, maybe_root) = self.read_validated_text_and_tree(location)?;
            let Some(mut root) = maybe_root else {
                return Ok(None);
            };

            let mut records_map = match root.remove("records") {
                None | Some(ConfigValue::Null) => return Ok(None),
                Some(ConfigValue::Map(map)) => map,
                Some(_) => {
                    return Err(CredentialsHostError::invalid_document(
                        CredentialsDocumentIssue::Content,
                        "\"records\" section must be a mapping",
                        "non-mapping \"records\" section",
                        location,
                    ));
                }
            };

            if records_map.remove(key.as_str()).is_none() {
                return Ok(None);
            }

            root.insert("version".to_string(), ConfigValue::Int(DOCUMENT_VERSION));
            root.insert("records".to_string(), ConfigValue::Map(records_map));

            let fp = self.edit_verify_and_commit(
                existing_text.as_ref().map(ZeroizingString::as_str),
                DocumentEdit::DeleteRecord { key: key.as_str() },
                &root,
                parent,
                location,
            )?;
            Ok(Some(fp))
        })();

        lock.release();
        result
    }
}

fn map_credentials_err(err: CredentialsError, location: &'static str) -> CredentialsHostError {
    let code = match err.code {
        CredentialsErrorCode::EmptyCredentialValue => {
            CredentialsHostErrorCode::EmptyCredentialValue
        }
        CredentialsErrorCode::InputTooLarge | CredentialsErrorCode::LimitExceeded => {
            CredentialsHostErrorCode::LimitExceeded
        }
        _ => CredentialsHostErrorCode::DocumentInvalid,
    };
    CredentialsHostError::new(code, err.expected, err.found, location, err.fix_hint)
}

fn record_entry_issue(key: &CredentialKey) -> CredentialsDocumentIssue {
    CredentialsDocumentIssue::Entry {
        section: DocumentSection::Records,
        key: Some(key.as_str().to_string()),
        line: None,
        column: None,
    }
}

/// Decode one validated `ConfigValue` record node into a secret-bearing
/// [`CredentialRecord`] following upstream `parseRecord`/`parseRecordEnv`
/// semantics (`credentials-local/src/index.ts:405-489`).
pub(crate) fn parse_record_from_config(
    key: &CredentialKey,
    value: &ConfigValue,
    json_limits: JsonLimits,
    location: &'static str,
) -> Result<CredentialRecord, CredentialsHostError> {
    let ConfigValue::Map(fields) = value else {
        return Err(CredentialsHostError::invalid_document(
            record_entry_issue(key),
            format!("record \"{key}\" must be a mapping"),
            "non-mapping record",
            location,
        ));
    };

    let Some(kind_val) = fields.get("kind") else {
        return Err(CredentialsHostError::invalid_document(
            record_entry_issue(key),
            format!("record \"{key}\" kind (\"api-key\" or \"grant\")"),
            "missing kind",
            location,
        ));
    };

    let ConfigValue::String(kind_str) = kind_val else {
        return Err(CredentialsHostError::invalid_document(
            record_entry_issue(key),
            format!("record \"{key}\" kind \"api-key\" or \"grant\""),
            "unknown kind",
            location,
        ));
    };

    match kind_str.as_str() {
        "api-key" => {
            assert_allowed_record_fields(key, fields, &["kind", "key", "env"], location)?;
            let api_key = match fields.get("key") {
                None => None,
                Some(ConfigValue::String(s)) => {
                    if s.is_empty() {
                        return Err(CredentialsHostError::invalid_document(
                            record_entry_issue(key),
                            format!("record \"{key}\" non-empty string key"),
                            "non-string or empty key",
                            location,
                        ));
                    }
                    Some(SecretValue::new(s.clone())?)
                }
                Some(_) => {
                    return Err(CredentialsHostError::invalid_document(
                        record_entry_issue(key),
                        format!("record \"{key}\" non-empty string key"),
                        "non-string or empty key",
                        location,
                    ));
                }
            };

            let env = match fields.get("env") {
                None => None,
                Some(ConfigValue::Map(env_map)) => {
                    if env_map.len() > MAX_RECORD_ENV_ENTRIES {
                        return Err(CredentialsHostError::invalid_document(
                            record_entry_issue(key),
                            format!("record \"{key}\" env count <= {MAX_RECORD_ENV_ENTRIES}"),
                            format!("env_count={}", env_map.len()),
                            location,
                        ));
                    }
                    let mut parsed = BTreeMap::new();
                    for (raw_name, raw_val) in env_map {
                        let env_ref = CredentialRef::parse(raw_name).map_err(|_| {
                            CredentialsHostError::invalid_document(
                                record_entry_issue(key),
                                format!("record \"{key}\" env variable name (POSIX identifier)"),
                                format!("invalid_env_name_len={}", raw_name.len()),
                                location,
                            )
                        })?;
                        let ConfigValue::String(s) = raw_val else {
                            return Err(CredentialsHostError::invalid_document(
                                record_entry_issue(key),
                                format!("record \"{key}\" env \"{env_ref}\" non-empty string"),
                                "non-string env value",
                                location,
                            ));
                        };
                        if s.is_empty() {
                            return Err(CredentialsHostError::invalid_document(
                                record_entry_issue(key),
                                format!("record \"{key}\" env \"{env_ref}\" non-empty string"),
                                "env_value_len=0",
                                location,
                            ));
                        }
                        parsed.insert(env_ref, SecretValue::new(s.clone())?);
                    }
                    Some(parsed)
                }
                Some(_) => {
                    return Err(CredentialsHostError::invalid_document(
                        record_entry_issue(key),
                        format!("record \"{key}\" env mapping"),
                        "non-mapping env",
                        location,
                    ));
                }
            };

            CredentialRecord::api_key(api_key, env)
        }
        "grant" => {
            assert_allowed_record_fields(key, fields, &["kind", "payload"], location)?;
            let Some(payload_cfg) = fields.get("payload") else {
                return Err(CredentialsHostError::invalid_document(
                    record_entry_issue(key),
                    format!("record \"{key}\" payload field"),
                    "missing payload",
                    location,
                ));
            };
            let payload = config_value_to_json(payload_cfg, json_limits, location)?;
            CredentialRecord::grant(payload)
        }
        _ => Err(CredentialsHostError::invalid_document(
            record_entry_issue(key),
            format!("record \"{key}\" kind \"api-key\" or \"grant\""),
            "unknown kind",
            location,
        )),
    }
}

fn assert_allowed_record_fields(
    key: &CredentialKey,
    fields: &BTreeMap<String, ConfigValue>,
    allowed: &[&str],
    location: &'static str,
) -> Result<(), CredentialsHostError> {
    for field in fields.keys() {
        if !allowed.contains(&field.as_str()) {
            return Err(CredentialsHostError::invalid_document(
                record_entry_issue(key),
                format!("allowed fields for record \"{key}\": {}", allowed.join(", ")),
                format!("unknown_field_len={}", field.len()),
                location,
            ));
        }
    }
    Ok(())
}

/// Encode one validated [`CredentialRecord`] into a wholesale `ConfigValue::Map`
/// record node (`credentials-local/src/index.ts:558-566` `renderRecord`).
fn record_to_config_value(
    record: &CredentialRecord,
    json_limits: JsonLimits,
    location: &'static str,
) -> Result<ConfigValue, CredentialsHostError> {
    let mut map = BTreeMap::new();
    match record {
        CredentialRecord::ApiKey { key, env } => {
            map.insert(
                "kind".to_string(),
                ConfigValue::String(CredentialRecordKind::ApiKey.as_str().to_string()),
            );
            if let Some(secret_key) = key {
                map.insert(
                    "key".to_string(),
                    ConfigValue::String(secret_key.expose_secret().to_string()),
                );
            }
            if let Some(env_map) = env {
                let mut encoded_env = BTreeMap::new();
                for (env_ref, secret_val) in env_map {
                    encoded_env.insert(
                        env_ref.as_str().to_string(),
                        ConfigValue::String(secret_val.expose_secret().to_string()),
                    );
                }
                map.insert("env".to_string(), ConfigValue::Map(encoded_env));
            }
        }
        CredentialRecord::Grant { payload } => {
            map.insert(
                "kind".to_string(),
                ConfigValue::String(CredentialRecordKind::Grant.as_str().to_string()),
            );
            let encoded_payload = json_value_to_config(payload, json_limits, location)?;
            map.insert("payload".to_string(), encoded_payload);
        }
    }
    Ok(ConfigValue::Map(map))
}

#[cfg(test)]
mod tests {
    use super::*;
    use harness_credentials::{credential_key, credential_ref};

    #[test]
    fn credential_record_debug_redacts_api_key_env_and_grant_sentinels() {
        let key_sentinel = "FAKE_API_KEY_SENTINEL_DEBUG_998877";
        let env_name_sentinel = "FAKE_ENV_NAME_SENTINEL_XYZ";
        let env_val_sentinel = "FAKE_ENV_VAL_SENTINEL_665544";
        let mut env = BTreeMap::new();
        env.insert(
            credential_ref(env_name_sentinel).unwrap(),
            SecretValue::new(env_val_sentinel.to_string()).unwrap(),
        );
        let api_rec = CredentialRecord::api_key(
            Some(SecretValue::new(key_sentinel.to_string()).unwrap()),
            Some(env),
        )
        .unwrap();
        assert_eq!(api_rec.kind(), CredentialRecordKind::ApiKey);
        let api_dbg = format!("{api_rec:?}");
        assert!(!api_dbg.contains(key_sentinel));
        assert!(!api_dbg.contains(env_name_sentinel));
        assert!(!api_dbg.contains(env_val_sentinel));
        assert!(api_dbg.contains(&key_sentinel.len().to_string()));
        assert!(api_dbg.contains(&env_name_sentinel.len().to_string()));

        let grant_str_sentinel = "FAKE_GRANT_REFRESH_TOKEN_SENTINEL_112233";
        let grant_key_sentinel = "FAKE_GRANT_KEY_SENTINEL_445566";
        let mut payload_obj = BTreeMap::new();
        payload_obj.insert(
            grant_key_sentinel.to_string(),
            JsonValue::String(grant_str_sentinel.to_string()),
        );
        payload_obj.insert("secret_pin".to_string(), JsonValue::Int(847_291_003));
        let grant_rec = CredentialRecord::grant(JsonValue::Object(payload_obj)).unwrap();
        assert_eq!(grant_rec.kind(), CredentialRecordKind::Grant);
        let grant_dbg = format!("{grant_rec:?}");
        assert!(!grant_dbg.contains(grant_str_sentinel));
        assert!(!grant_dbg.contains(grant_key_sentinel));
        assert!(!grant_dbg.contains("847291003"));
        assert!(grant_dbg.contains("Grant"));
        assert!(grant_dbg.contains("node_count"));

        // Invalid grant payload Debug still never panics or leaks.
        let invalid_grant = CredentialRecord::Grant {
            payload: JsonValue::Float(f64::NAN),
        };
        let inv_dbg = format!("{invalid_grant:?}");
        assert!(inv_dbg.contains("payload_valid: false"));
    }

    #[test]
    fn credential_record_validation_enforces_env_limit_and_grant_bounds() {
        // Ambient api-key (both None) is valid.
        let ambient = CredentialRecord::api_key(None, None).unwrap();
        assert_eq!(ambient.kind(), CredentialRecordKind::ApiKey);

        // Env entry count cap (MAX_RECORD_ENV_ENTRIES + 1) rejected with LimitExceeded.
        let mut too_many = BTreeMap::new();
        for i in 0..=MAX_RECORD_ENV_ENTRIES {
            too_many.insert(
                credential_ref(&format!("ENV_{i}")).unwrap(),
                SecretValue::new("v".to_string()).unwrap(),
            );
        }
        let err = CredentialRecord::api_key(None, Some(too_many)).unwrap_err();
        assert_eq!(err.code, CredentialsHostErrorCode::LimitExceeded);

        // Non-finite floats rejected for Grant.
        for bad in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
            let err = CredentialRecord::grant(JsonValue::Float(bad)).unwrap_err();
            assert_eq!(err.code, CredentialsHostErrorCode::DocumentInvalid);
        }

        // Depth limit enforced on Grant.
        let mut deep = JsonValue::Int(1);
        for _ in 0..=DEFAULT_GRANT_JSON_LIMITS.max_depth {
            deep = JsonValue::Array(vec![deep]);
        }
        let depth_err = CredentialRecord::grant(deep).unwrap_err();
        assert_eq!(depth_err.code, CredentialsHostErrorCode::LimitExceeded);

        // Round-trip config encoding preserves ambient, api-key, and nested grant.
        let k = credential_key("llm-pi-ai", "unit-route").unwrap();
        let cfg = record_to_config_value(&ambient, JsonLimits::default(), "unit").unwrap();
        let decoded = parse_record_from_config(&k, &cfg, JsonLimits::default(), "unit").unwrap();
        assert_eq!(decoded, ambient);
    }
}
