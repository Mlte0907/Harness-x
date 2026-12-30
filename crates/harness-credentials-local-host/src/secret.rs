//! Secret-bearing `refs` operations (`resolve_ref`, `describe_ref`, `set_ref`,
//! `unset_ref`), redacted [`SecretValue`] wrapper, and bounded YAML subset
//! rendering with round-trip verification.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/credentials/credentials-local/src/index.ts:346-365`
//!     (`parseRefs`: POSIX reference names over non-empty string values; value
//!     never quoted in diagnostics)
//!   - `upstream/dsh/packages/credentials/credentials-local/src/index.ts:532-558`
//!     (`mutableDocument`, `renderRef`, `deleteSectionEntry`: version-1 stamp,
//!     single-reference set/delete preserving `records` and unknown top-level
//!     keys)
//!   - `upstream/dsh/packages/credentials/credentials-local/src/index.ts:624-631`
//!     (`maskCredential` reused via `harness_credentials_local::mask_credential`)
//!   - `upstream/dsh/packages/credentials/credentials-local/src/index.ts:671-687,739-770`
//!     (`inherited`, `dotenvFallback`, `resolve` `file > env > project-env > user-env`
//!     precedence, `describe` file-masked / fallback-unmasked / unconfigured
//!     `writable: true`, `set` rejecting empty value with "use unset", `unset`
//!     delegating to write)
//!   - `upstream/dsh/packages/credentials/credentials-local/src/index.ts:860-895`
//!     (`write`: ensure `0o700` parent, cross-process `withFileLock`, re-read
//!     from disk under lock failing closed on invalid/insecure document, no-op
//!     when unsetting an absent key, atomic write `0o600`, watcher self-write
//!     suppression)
//!   - `upstream/dsh/packages/credentials/credentials/src/index.ts:120-127,209-212`
//!     (`ResolvedCredential`, seam empty-is-absent rule)
//!   - `upstream/dsh/packages/credentials/credentials/src/types.ts:66-75`
//!     (`CredentialInfo`)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/packages.txt:27-30` & `AGENTS.md` §4 Invariant #2
//!     (`declared_caps() == [Cap::Fs]`; zero new third-party dependencies)
//!   - `upstream/blood-guide/effects.txt:5-23` & Invariant #3 (explicit
//!     `env_fallback: &BTreeMap<String, String>` injection; zero implicit `env`,
//!     `cwd`, or wall-clock reads)
//!   - `upstream/blood-guide/ownership.txt:39-48` & Invariant #4 (`Drop`
//!     best-effort buffer overwrite on [`SecretValue`]; writer lock released on
//!     every exit path)
//!   - `upstream/blood-guide/style.txt:36-46` & `traps.txt:19-28` (closed error
//!     codes, Bar v2 `MAX_CREDENTIAL_VALUE_BYTES` / `MAX_REFS_ENTRIES` /
//!     `MAX_TOP_LEVEL_KEYS` / `max_document_bytes` caps, checked arithmetic,
//!     redacted `Debug`/errors, zero panics on public APIs)
//! - **Known differences** (`docs/tasks/M2-batch41.yaml` M2-092, `docs/tasks/M2-batch50.yaml` M2-101, `docs/tasks/M2-batch53.yaml` M2-104):
//!   - Synchronous API with explicit `env_fallback` table or optional
//!     [`harness_launch_environment::LaunchEnvironmentSnapshot`] injection
//!     replaces async `LocalCredentialProvider` + ambient `process.env` reads.
//!     Empty values in any fallback layer (`process`, `project-env`, `user-env`)
//!     are treated uniformly as unconfigured and fall through to the next lower
//!     layer (matching `describe_local_ref_layers`; upstream `dotenvFallback`
//!     calls `getFrom(ref, ['project-env', 'user-env'])` so an explicit empty
//!     `project-env` entry stops before `user-env`).
//!   - Existing block-style YAML documents are edited in place via
//!     `yaml_edit::apply_comment_preserving_edit` (preserving untouched comments,
//!     blank lines, key order, value spellings, big integer literals, sibling
//!     `|-`/`|`/`>-`/`>` block scalars, and unknown top-level keys byte-for-byte;
//!     newly written/updated ref values are emitted as YAML 1.2 double-quoted
//!     scalars; removing the last ref emits `refs: {}` without orphan comments).
//!     Fresh documents and documents using constructs outside the safe line-level
//!     subset (root/target-section flow mappings, multi-line flow, anchors/
//!     aliases, tags, explicit keys, directives/markers, multi-line quoted/plain
//!     scalars, `|+`/`>+`/indent-digit block scalars, tabs, bare `\r`) fall back
//!     fail-closed to deterministic `render_yaml_document` (`version`, `refs`,
//!     `records`, then `BTreeMap`-sorted unknown keys) with full round-trip
//!     semantic verification.
//!   - [`SecretValue`]'s `Drop` overwrite is best-effort in safe Rust
//!     (`#![forbid(unsafe_code)]`) and is not a cryptographic zeroization
//!     guarantee.

use std::collections::BTreeMap;
use std::fmt;
use std::fs;
use std::io::ErrorKind;

use harness_config::ConfigValue;
use harness_credentials::{CredentialInfo, CredentialRef, MAX_CREDENTIAL_VALUE_BYTES};
use harness_credentials_local::{
    describe_local_ref_layers, validate_credentials_document, CredentialsDocumentIssue,
    LocalCredentialSource, DOCUMENT_VERSION, MAX_REFS_ENTRIES, MAX_TOP_LEVEL_KEYS,
};
use harness_host_fs::FileLockOptions;
use harness_launch_environment::{LaunchEnvironmentSnapshot, LaunchEnvironmentSource};

use crate::error::{CredentialsHostError, CredentialsHostErrorCode};
use crate::watch::ContentFingerprint;
use crate::yaml_edit::{
    apply_comment_preserving_edit, CommentPreservingOutcome, DocumentEdit, ZeroizingString,
};
use crate::{
    parse_bytes_to_config_and_json, parse_text_to_config_and_json, probe_raw_bytes,
    CredentialsFileStore,
};

/// Redacted non-empty secret value wrapper (`credentials-local/src/index.ts:760-765`).
///
/// - Rejects empty strings (`EmptyCredentialValue`) and values exceeding
///   [`MAX_CREDENTIAL_VALUE_BYTES`] (`LimitExceeded`) at construction time.
/// - `Debug` prints only `byte_len`, never the secret contents.
/// - Intentionally implements neither `Display` nor `Serialize`.
/// - Borrow the raw secret explicitly via [`Self::expose_secret`].
/// - `Drop` overwrites the owned byte buffer with zeros (best-effort in safe
///   Rust; see crate `known_differences`).
#[derive(PartialEq, Eq)]
pub struct SecretValue {
    inner: String,
}

impl SecretValue {
    /// Validate and wrap a non-empty secret string (`index.ts:760-765`).
    pub fn new(value: String) -> Result<Self, CredentialsHostError> {
        let location =
            "harness-credentials-local-host::SecretValue::new (credentials-local/src/index.ts:760-765)";
        if value.is_empty() {
            return Err(CredentialsHostError::new(
                CredentialsHostErrorCode::EmptyCredentialValue,
                "non-empty credential secret value",
                "value_bytes=0",
                location,
                "supply a non-empty secret value; use unset_ref to remove a stored reference",
            ));
        }
        if value.len() > MAX_CREDENTIAL_VALUE_BYTES {
            let value_len = value.len();
            overwrite_string_best_effort(value);
            return Err(CredentialsHostError::new(
                CredentialsHostErrorCode::LimitExceeded,
                format!("credential value <= {MAX_CREDENTIAL_VALUE_BYTES} bytes"),
                format!("value_bytes={value_len}"),
                location,
                "keep credential secret value within MAX_CREDENTIAL_VALUE_BYTES",
            ));
        }
        Ok(Self { inner: value })
    }

    /// Explicitly borrow the underlying secret string slice.
    pub fn expose_secret(&self) -> &str {
        &self.inner
    }

    /// UTF-8 byte length of the secret value.
    pub fn len(&self) -> usize {
        self.inner.len()
    }

    /// Whether the secret value is empty (always `false` by construction invariant).
    pub fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }
}

impl TryFrom<String> for SecretValue {
    type Error = CredentialsHostError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

impl Clone for SecretValue {
    fn clone(&self) -> Self {
        Self {
            inner: self.inner.clone(),
        }
    }
}

impl fmt::Debug for SecretValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecretValue")
            .field("byte_len", &self.inner.len())
            .finish()
    }
}

impl Drop for SecretValue {
    fn drop(&mut self) {
        let taken = std::mem::take(&mut self.inner);
        overwrite_string_best_effort(taken);
    }
}

/// One resolved credential secret and the source layer that supplied it
/// (`credentials/src/index.ts:120-127`, `credentials-local/src/index.ts:739-747`).
///
/// `Debug` redacts `value` to byte length only; intentionally has no `Display`.
#[derive(Clone, PartialEq, Eq)]
pub struct ResolvedSecret {
    /// The non-empty secret value.
    pub value: SecretValue,
    /// Source layer supplying the value (`LocalCredentialSource::{File, Env, ProjectEnv, UserEnv}`).
    pub source: LocalCredentialSource,
}

impl fmt::Debug for ResolvedSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ResolvedSecret")
            .field("value", &self.value)
            .field("source", &self.source)
            .finish()
    }
}

impl CredentialsFileStore {
    /// Resolve one credential reference (`index.ts:739-747`):
    /// managed file `refs` (`LocalCredentialSource::File`) outranks the
    /// caller-injected `env_fallback` table (`LocalCredentialSource::Env`).
    ///
    /// - Missing or empty/comment-only file is treated as an empty store and
    ///   falls back to `env_fallback` (or `Ok(None)`).
    /// - Empty values in `env_fallback` are treated as absent (seam rule).
    /// - Invalid documents, symlinks, oversize files, or Unix group/other
    ///   permission bits (`mode & 0o077 != 0`) fail closed with a structured
    ///   error containing no secret text.
    pub fn resolve_ref(
        &self,
        reference: &CredentialRef,
        env_fallback: &BTreeMap<String, String>,
    ) -> Result<Option<ResolvedSecret>, CredentialsHostError> {
        let location =
            "harness-credentials-local-host::CredentialsFileStore::resolve_ref (credentials-local/src/index.ts:739-747)";
        let maybe_doc = self.read_validated_config_tree(location)?;
        if let Some(root_map) = maybe_doc {
            if let Some(ConfigValue::Map(refs)) = root_map.get("refs") {
                if let Some(ConfigValue::String(secret_str)) = refs.get(reference.as_str()) {
                    let secret = SecretValue::new(secret_str.clone())?;
                    return Ok(Some(ResolvedSecret {
                        value: secret,
                        source: LocalCredentialSource::File,
                    }));
                }
            }
        }

        if let Some(env_val) = env_fallback.get(reference.as_str()) {
            if !env_val.is_empty() {
                let secret = SecretValue::new(env_val.clone())?;
                return Ok(Some(ResolvedSecret {
                    value: secret,
                    source: LocalCredentialSource::Env,
                }));
            }
        }

        Ok(None)
    }

    /// Describe one credential reference without exposing its full value
    /// (`index.ts:749-758`):
    ///
    /// - File hit: `configured=true`, `source=Some("file")`, `writable=true`,
    ///   `masked=Some(mask_credential(value))`.
    /// - Injected `env_fallback` hit (non-empty): `configured=true`,
    ///   `source=Some("env")`, `writable=true`, `masked=None`.
    /// - Neither configured: `configured=false`, `source=None`, `writable=true`,
    ///   `masked=None`.
    /// - Invalid or insecure existing file fails closed.
    pub fn describe_ref(
        &self,
        reference: &CredentialRef,
        env_fallback: &BTreeMap<String, String>,
    ) -> Result<CredentialInfo, CredentialsHostError> {
        let location =
            "harness-credentials-local-host::CredentialsFileStore::describe_ref (credentials-local/src/index.ts:749-758)";
        let shape = self.load_shape()?;
        if let Some(entry) = shape.refs.get(reference) {
            return CredentialInfo::project(
                Some(entry.value_len),
                Some(LocalCredentialSource::File.as_str()),
                true,
                Some(&entry.masked),
            )
            .map_err(|err| {
                CredentialsHostError::new(
                    CredentialsHostErrorCode::DocumentInvalid,
                    err.expected,
                    err.found,
                    location,
                    err.fix_hint,
                )
            });
        }

        let inherited = env_fallback.get(reference.as_str()).map(String::as_str);
        if let Some(val) = inherited {
            if val.len() > MAX_CREDENTIAL_VALUE_BYTES {
                return Err(CredentialsHostError::new(
                    CredentialsHostErrorCode::LimitExceeded,
                    format!("credential value <= {MAX_CREDENTIAL_VALUE_BYTES} bytes"),
                    format!("value_bytes={}", val.len()),
                    location,
                    "keep credential secret value within MAX_CREDENTIAL_VALUE_BYTES",
                ));
            }
        }

        describe_local_ref_layers(None, inherited, None, None)
            .map_err(|err| CredentialsHostError::from_local_err(err, location))
    }

    /// Resolve one credential reference against the managed file and an
    /// explicitly injected [`LaunchEnvironmentSnapshot`]
    /// (`credentials-local/src/index.ts:671-687,739-747`):
    ///
    /// Strict four-tier precedence:
    /// `file` > `env` (`process`) > `project-env` > `user-env`.
    /// Empty values in any fallback layer are treated as unconfigured and fall
    /// through to the next lower layer. Invalid or insecure existing files fail
    /// closed with a redacted error.
    pub fn resolve_ref_with_launch_env(
        &self,
        reference: &CredentialRef,
        launch_env: &LaunchEnvironmentSnapshot,
    ) -> Result<Option<ResolvedSecret>, CredentialsHostError> {
        let location =
            "harness-credentials-local-host::CredentialsFileStore::resolve_ref_with_launch_env (credentials-local/src/index.ts:671-687,739-747)";
        let maybe_doc = self.read_validated_config_tree(location)?;
        if let Some(root_map) = maybe_doc {
            if let Some(ConfigValue::Map(refs)) = root_map.get("refs") {
                if let Some(ConfigValue::String(secret_str)) = refs.get(reference.as_str()) {
                    let secret = SecretValue::new(secret_str.clone())?;
                    return Ok(Some(ResolvedSecret {
                        value: secret,
                        source: LocalCredentialSource::File,
                    }));
                }
            }
        }

        for (layer_source, cred_source) in [
            (LaunchEnvironmentSource::Process, LocalCredentialSource::Env),
            (
                LaunchEnvironmentSource::ProjectEnv,
                LocalCredentialSource::ProjectEnv,
            ),
            (
                LaunchEnvironmentSource::UserEnv,
                LocalCredentialSource::UserEnv,
            ),
        ] {
            if let Some(entry) = launch_env.get_from(reference.as_str(), &[layer_source]) {
                if !entry.value.is_empty() {
                    let secret = SecretValue::new(entry.value)?;
                    return Ok(Some(ResolvedSecret {
                        value: secret,
                        source: cred_source,
                    }));
                }
            }
        }

        Ok(None)
    }

    /// Describe one credential reference against the managed file and an
    /// explicitly injected [`LaunchEnvironmentSnapshot`] without exposing its
    /// full value (`credentials-local/src/index.ts:671-687,749-758`):
    ///
    /// - File hit: `configured=true`, `source=Some("file")`, `writable=true`,
    ///   `masked=Some(mask_credential(value))`.
    /// - Launch environment hit (first non-empty across `process` -> `"env"`,
    ///   `project-env`, `user-env`): `configured=true`, `source=Some(...)`,
    ///   `writable=true`, `masked=None`.
    /// - All absent or empty: `configured=false`, `source=None`,
    ///   `writable=true`, `masked=None`.
    /// - Invalid or insecure existing file fails closed.
    pub fn describe_ref_with_launch_env(
        &self,
        reference: &CredentialRef,
        launch_env: &LaunchEnvironmentSnapshot,
    ) -> Result<CredentialInfo, CredentialsHostError> {
        let location =
            "harness-credentials-local-host::CredentialsFileStore::describe_ref_with_launch_env (credentials-local/src/index.ts:671-687,749-758)";
        let shape = self.load_shape()?;
        if let Some(entry) = shape.refs.get(reference) {
            return CredentialInfo::project(
                Some(entry.value_len),
                Some(LocalCredentialSource::File.as_str()),
                true,
                Some(&entry.masked),
            )
            .map_err(|err| {
                CredentialsHostError::new(
                    CredentialsHostErrorCode::DocumentInvalid,
                    err.expected,
                    err.found,
                    location,
                    err.fix_hint,
                )
            });
        }

        let inherited = launch_env.get_from(reference.as_str(), &[LaunchEnvironmentSource::Process]);
        let project_env =
            launch_env.get_from(reference.as_str(), &[LaunchEnvironmentSource::ProjectEnv]);
        let user_env = launch_env.get_from(reference.as_str(), &[LaunchEnvironmentSource::UserEnv]);

        let inherited_val = inherited
            .as_ref()
            .map(|e| e.value.as_str())
            .filter(|v| !v.is_empty());
        let project_val = project_env
            .as_ref()
            .map(|e| e.value.as_str())
            .filter(|v| !v.is_empty());
        let user_val = user_env
            .as_ref()
            .map(|e| e.value.as_str())
            .filter(|v| !v.is_empty());

        if let Some(winning) = inherited_val.or(project_val).or(user_val) {
            if winning.len() > MAX_CREDENTIAL_VALUE_BYTES {
                return Err(CredentialsHostError::new(
                    CredentialsHostErrorCode::LimitExceeded,
                    format!("credential value <= {MAX_CREDENTIAL_VALUE_BYTES} bytes"),
                    format!("value_bytes={}", winning.len()),
                    location,
                    "keep credential secret value within MAX_CREDENTIAL_VALUE_BYTES",
                ));
            }
        }

        describe_local_ref_layers(None, inherited_val, project_val, user_val)
            .map_err(|err| CredentialsHostError::from_local_err(err, location))
    }

    /// Store or update one reference secret in the managed credentials document
    /// under the cross-process writer lock (`index.ts:760-765,860-895`).
    ///
    /// - Ensures `0o700` parent directory (rejecting symlink parents).
    /// - Acquires sibling writer lock (`<path>.lock`, bounded by `lock_wait_ms`).
    /// - Reads and validates any existing file fail-closed (refuses to overwrite
    ///   symlinks, insecure `0o077` files, or invalid documents).
    /// - Preserves existing `records`, `ignored_keys`, and `version: 1`.
    /// - Renders a bounded YAML subset with double-quoted secret scalars,
    ///   re-parses and validates round-trip semantic equality before commit,
    ///   writes atomically (`0o600`), and updates watcher self-write fingerprints.
    pub fn set_ref(
        &self,
        reference: &CredentialRef,
        value: SecretValue,
    ) -> Result<(), CredentialsHostError> {
        self.set_ref_checked(reference, value).map(|_| ())
    }

    pub(crate) fn set_ref_checked(
        &self,
        reference: &CredentialRef,
        value: SecretValue,
    ) -> Result<ContentFingerprint, CredentialsHostError> {
        let location =
            "harness-credentials-local-host::CredentialsFileStore::set_ref (credentials-local/src/index.ts:760-765,860-895)";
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

        let result = (|| -> Result<ContentFingerprint, CredentialsHostError> {
            let (existing_text, maybe_root) = self.read_validated_text_and_tree(location)?;
            let mut root = maybe_root.unwrap_or_default();

            let mut refs_map = match root.remove("refs") {
                None | Some(ConfigValue::Null) => BTreeMap::new(),
                Some(ConfigValue::Map(map)) => map,
                Some(_) => {
                    return Err(CredentialsHostError::invalid_document(
                        CredentialsDocumentIssue::Content,
                        "\"refs\" section must be a mapping",
                        "non-mapping \"refs\" section",
                        location,
                    ));
                }
            };

            if !refs_map.contains_key(reference.as_str()) {
                let next_count = refs_map.len().checked_add(1).ok_or_else(|| {
                    CredentialsHostError::new(
                        CredentialsHostErrorCode::LimitExceeded,
                        format!("refs entry count <= {MAX_REFS_ENTRIES}"),
                        "refs_count=overflow",
                        location,
                        "reduce stored refs within MAX_REFS_ENTRIES",
                    )
                })?;
                if next_count > MAX_REFS_ENTRIES {
                    return Err(CredentialsHostError::new(
                        CredentialsHostErrorCode::LimitExceeded,
                        format!("refs entry count <= {MAX_REFS_ENTRIES}"),
                        format!("refs_count={next_count}"),
                        location,
                        "reduce stored refs within MAX_REFS_ENTRIES",
                    ));
                }
            }

            refs_map.insert(
                reference.as_str().to_string(),
                ConfigValue::String(value.expose_secret().to_string()),
            );
            root.insert("version".to_string(), ConfigValue::Int(DOCUMENT_VERSION));
            root.insert("refs".to_string(), ConfigValue::Map(refs_map));

            if root.len() > MAX_TOP_LEVEL_KEYS {
                return Err(CredentialsHostError::new(
                    CredentialsHostErrorCode::LimitExceeded,
                    format!("top-level key count <= {MAX_TOP_LEVEL_KEYS}"),
                    format!("top_level_keys={}", root.len()),
                    location,
                    "reduce unknown top-level keys within MAX_TOP_LEVEL_KEYS",
                ));
            }

            self.edit_verify_and_commit(
                existing_text.as_ref().map(ZeroizingString::as_str),
                DocumentEdit::SetRef {
                    key: reference.as_str(),
                    value: value.expose_secret(),
                },
                &root,
                parent,
                location,
            )
        })();
        lock.release();
        drop(value);
        result
    }

    /// Remove one reference secret from the managed credentials document under
    /// the cross-process writer lock (`index.ts:767-769,860-895`).
    ///
    /// - When the parent directory or file does not exist, or when `reference`
    ///   is absent from `refs`, returns `Ok(())` without writing or creating a
    ///   file (`index.ts:882`).
    /// - When the existing file is invalid, a symlink, or has insecure Unix
    ///   permissions (`0o077`), fails closed.
    /// - When the last ref is removed, retains `refs: {}` (matching upstream
    ///   `document.deleteIn(['refs', ref])`) while preserving `records`,
    ///   `ignored_keys`, and `version: 1`.
    pub fn unset_ref(&self, reference: &CredentialRef) -> Result<(), CredentialsHostError> {
        self.unset_ref_checked(reference).map(|_| ())
    }

    pub(crate) fn unset_ref_checked(
        &self,
        reference: &CredentialRef,
    ) -> Result<Option<ContentFingerprint>, CredentialsHostError> {
        let location =
            "harness-credentials-local-host::CredentialsFileStore::unset_ref (credentials-local/src/index.ts:767-769,860-895)";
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

            let mut refs_map = match root.remove("refs") {
                None | Some(ConfigValue::Null) => return Ok(None),
                Some(ConfigValue::Map(map)) => map,
                Some(_) => {
                    return Err(CredentialsHostError::invalid_document(
                        CredentialsDocumentIssue::Content,
                        "\"refs\" section must be a mapping",
                        "non-mapping \"refs\" section",
                        location,
                    ));
                }
            };

            if refs_map.remove(reference.as_str()).is_none() {
                return Ok(None);
            }

            root.insert("version".to_string(), ConfigValue::Int(DOCUMENT_VERSION));
            root.insert("refs".to_string(), ConfigValue::Map(refs_map));

            let fp = self.edit_verify_and_commit(
                existing_text.as_ref().map(ZeroizingString::as_str),
                DocumentEdit::DeleteRef {
                    key: reference.as_str(),
                },
                &root,
                parent,
                location,
            )?;
            Ok(Some(fp))
        })();
        lock.release();
        result
    }

    pub(crate) fn read_validated_config_tree(
        &self,
        location: &'static str,
    ) -> Result<Option<BTreeMap<String, ConfigValue>>, CredentialsHostError> {
        let Some((bytes, _fp)) =
            probe_raw_bytes(self.path(), self.max_document_bytes_value(), location)?
        else {
            return Ok(None);
        };
        let Some((config_val, json_val)) = parse_bytes_to_config_and_json(
            bytes,
            self.max_document_bytes_value(),
            self.json_limits_value(),
            location,
        )?
        else {
            return Ok(None);
        };
        validate_credentials_document(&json_val, None)
            .map_err(|err| CredentialsHostError::from_local_err(err, location))?;

        match config_val {
            ConfigValue::Null => Ok(None),
            ConfigValue::Map(map) if map.is_empty() => Ok(None),
            ConfigValue::Map(map) => Ok(Some(map)),
            _ => Err(CredentialsHostError::invalid_document(
                CredentialsDocumentIssue::Content,
                "top-level YAML mapping",
                "non-mapping root",
                location,
            )),
        }
    }

    pub(crate) fn read_validated_text_and_tree(
        &self,
        location: &'static str,
    ) -> Result<(Option<ZeroizingString>, Option<BTreeMap<String, ConfigValue>>), CredentialsHostError>
    {
        let Some((bytes, _fp)) =
            probe_raw_bytes(self.path(), self.max_document_bytes_value(), location)?
        else {
            return Ok((None, None));
        };
        let text = match String::from_utf8(bytes) {
            Ok(s) => ZeroizingString::new(s),
            Err(e) => {
                let valid_up_to = e.utf8_error().valid_up_to();
                overwrite_bytes_best_effort(e.into_bytes());
                return Err(CredentialsHostError::invalid_document(
                    CredentialsDocumentIssue::Syntax {
                        line: None,
                        column: None,
                    },
                    "valid UTF-8 credentials document",
                    format!("invalid_utf8_at={valid_up_to}"),
                    location,
                ));
            }
        };
        let Some((config_val, json_val)) = parse_text_to_config_and_json(
            text.as_str(),
            self.max_document_bytes_value(),
            self.json_limits_value(),
            location,
        )?
        else {
            return Ok((Some(text), None));
        };
        validate_credentials_document(&json_val, None)
            .map_err(|err| CredentialsHostError::from_local_err(err, location))?;

        match config_val {
            ConfigValue::Null => Ok((Some(text), None)),
            ConfigValue::Map(map) if map.is_empty() => Ok((Some(text), None)),
            ConfigValue::Map(map) => Ok((Some(text), Some(map))),
            _ => Err(CredentialsHostError::invalid_document(
                CredentialsDocumentIssue::Content,
                "top-level YAML mapping",
                "non-mapping root",
                location,
            )),
        }
    }

    pub(crate) fn edit_verify_and_commit(
        &self,
        existing_text: Option<&str>,
        edit: DocumentEdit<'_>,
        expected_root: &BTreeMap<String, ConfigValue>,
        parent: &std::path::Path,
        location: &'static str,
    ) -> Result<ContentFingerprint, CredentialsHostError> {
        let max_bytes = self.max_document_bytes_value();
        let limits = self.json_limits_value();

        let rendered = match existing_text {
            Some(raw_text) => {
                match apply_comment_preserving_edit(
                    raw_text,
                    edit,
                    limits.max_depth,
                    max_bytes,
                    location,
                )? {
                    CommentPreservingOutcome::Edited(edited) => edited,
                    CommentPreservingOutcome::Fallback(_reason) => {
                        render_yaml_document(expected_root, limits.max_depth, max_bytes, location)?
                    }
                }
            }
            None => render_yaml_document(expected_root, limits.max_depth, max_bytes, location)?,
        };

        self.verify_and_commit_rendered(rendered, expected_root, parent, location)
    }

    fn verify_and_commit_rendered(
        &self,
        rendered: String,
        root: &BTreeMap<String, ConfigValue>,
        parent: &std::path::Path,
        location: &'static str,
    ) -> Result<ContentFingerprint, CredentialsHostError> {
        let max_bytes = self.max_document_bytes_value();
        let limits = self.json_limits_value();

        // Round-trip verify before touching disk: re-parse through the read
        // path, validate against version-1 schema, and require exact tree
        // semantic equality.
        let verify_result = (|| -> Result<(), CredentialsHostError> {
            let Some((reparsed_config, reparsed_json)) =
                parse_text_to_config_and_json(&rendered, max_bytes, limits, location)?
            else {
                return Err(CredentialsHostError::invalid_document(
                    CredentialsDocumentIssue::Content,
                    "non-empty round-tripped credentials document",
                    "roundtrip_parsed=empty",
                    location,
                ));
            };
            validate_credentials_document(&reparsed_json, None)
                .map_err(|err| CredentialsHostError::from_local_err(err, location))?;
            if reparsed_config != ConfigValue::Map(root.clone()) {
                return Err(CredentialsHostError::invalid_document(
                    CredentialsDocumentIssue::Content,
                    "round-trip semantic equality of rendered credentials document",
                    "roundtrip_mismatch=true",
                    location,
                ));
            }
            Ok(())
        })();

        if let Err(err) = verify_result {
            overwrite_string_best_effort(rendered);
            return Err(err);
        }

        let rendered_fp = ContentFingerprint::of(rendered.as_bytes());
        self.notify_watchers_begin_self_write(rendered_fp);

        let write_res = harness_host_fs::write_owner_only_atomic(
            self.path(),
            parent,
            rendered.as_bytes(),
            location,
        );
        overwrite_string_best_effort(rendered);

        match write_res {
            Ok(()) => {
                self.notify_watchers_commit_self_write(rendered_fp);
                Ok(rendered_fp)
            }
            Err(e) => {
                self.notify_watchers_abort_self_write();
                Err(CredentialsHostError::from_host_fs_err(e, location))
            }
        }
    }
}

/// Best-effort overwrite of an owned `String`'s heap buffer without `unsafe`.
pub(crate) fn overwrite_string_best_effort(s: String) {
    overwrite_bytes_best_effort(s.into_bytes());
}

/// Best-effort overwrite of an owned byte buffer without `unsafe`.
pub(crate) fn overwrite_bytes_best_effort(mut bytes: Vec<u8>) {
    bytes.fill(0);
    std::hint::black_box(&bytes);
}

/// Render a validated version-1 credentials root mapping into a bounded YAML
/// 1.2 subset document (`version` -> `refs` -> `records` -> remaining keys).
///
/// Every string scalar is emitted as a double-quoted YAML 1.2 string with
/// quotes, backslashes, newlines, and control characters escaped.
pub(crate) fn render_yaml_document(
    root: &BTreeMap<String, ConfigValue>,
    max_depth: usize,
    max_bytes: usize,
    location: &'static str,
) -> Result<String, CredentialsHostError> {
    if max_depth == 0 {
        return Err(CredentialsHostError::new(
            CredentialsHostErrorCode::LimitExceeded,
            "YAML max_depth >= 1",
            "max_depth=0",
            location,
            "configure a positive max_depth",
        ));
    }
    let mut out = String::new();

    for priority_key in ["version", "refs", "records"] {
        if let Some(val) = root.get(priority_key) {
            render_map_entry(
                priority_key,
                val,
                0,
                1,
                max_depth,
                max_bytes,
                &mut out,
                location,
            )?;
        }
    }

    for (key, val) in root {
        if matches!(key.as_str(), "version" | "refs" | "records") {
            continue;
        }
        render_map_entry(key, val, 0, 1, max_depth, max_bytes, &mut out, location)?;
    }

    Ok(out)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn render_map_entry(
    key: &str,
    value: &ConfigValue,
    indent: usize,
    depth: usize,
    max_depth: usize,
    max_bytes: usize,
    out: &mut String,
    location: &'static str,
) -> Result<(), CredentialsHostError> {
    if depth > max_depth {
        return Err(CredentialsHostError::new(
            CredentialsHostErrorCode::LimitExceeded,
            format!("YAML nesting depth <= {max_depth}"),
            format!("depth={depth}"),
            location,
            "reduce nesting depth in credentials document",
        ));
    }

    push_indent(out, indent, max_bytes, location)?;
    render_yaml_key(key, max_bytes, out, location)?;

    match value {
        ConfigValue::Null
        | ConfigValue::Bool(_)
        | ConfigValue::Int(_)
        | ConfigValue::Real(_)
        | ConfigValue::String(_) => {
            push_checked(out, ": ", max_bytes, location)?;
            render_inline_scalar(value, max_bytes, out, location)?;
            push_checked(out, "\n", max_bytes, location)
        }
        ConfigValue::Seq(items) if items.is_empty() => {
            push_checked(out, ": []\n", max_bytes, location)
        }
        ConfigValue::Map(map) if map.is_empty() => {
            push_checked(out, ": {}\n", max_bytes, location)
        }
        ConfigValue::Map(map) => {
            let next_depth = checked_next_depth(depth, max_depth, location)?;
            let next_indent = checked_next_indent(indent, max_bytes, location)?;
            push_checked(out, ":\n", max_bytes, location)?;
            for (k, v) in map {
                render_map_entry(
                    k,
                    v,
                    next_indent,
                    next_depth,
                    max_depth,
                    max_bytes,
                    out,
                    location,
                )?;
            }
            Ok(())
        }
        ConfigValue::Seq(items) => {
            let next_depth = checked_next_depth(depth, max_depth, location)?;
            let next_indent = checked_next_indent(indent, max_bytes, location)?;
            push_checked(out, ":\n", max_bytes, location)?;
            render_seq_items(
                items,
                next_indent,
                next_depth,
                max_depth,
                max_bytes,
                out,
                location,
            )
        }
    }
}

fn render_seq_items(
    items: &[ConfigValue],
    indent: usize,
    depth: usize,
    max_depth: usize,
    max_bytes: usize,
    out: &mut String,
    location: &'static str,
) -> Result<(), CredentialsHostError> {
    if depth > max_depth {
        return Err(CredentialsHostError::new(
            CredentialsHostErrorCode::LimitExceeded,
            format!("YAML nesting depth <= {max_depth}"),
            format!("depth={depth}"),
            location,
            "reduce nesting depth in credentials document",
        ));
    }

    for item in items {
        push_indent(out, indent, max_bytes, location)?;
        match item {
            ConfigValue::Null
            | ConfigValue::Bool(_)
            | ConfigValue::Int(_)
            | ConfigValue::Real(_)
            | ConfigValue::String(_) => {
                push_checked(out, "- ", max_bytes, location)?;
                render_inline_scalar(item, max_bytes, out, location)?;
                push_checked(out, "\n", max_bytes, location)?;
            }
            ConfigValue::Seq(sub) if sub.is_empty() => {
                push_checked(out, "- []\n", max_bytes, location)?;
            }
            ConfigValue::Map(map) if map.is_empty() => {
                push_checked(out, "- {}\n", max_bytes, location)?;
            }
            ConfigValue::Map(map) => {
                let next_depth = checked_next_depth(depth, max_depth, location)?;
                let next_indent = checked_next_indent(indent, max_bytes, location)?;
                push_checked(out, "-\n", max_bytes, location)?;
                for (k, v) in map {
                    render_map_entry(
                        k,
                        v,
                        next_indent,
                        next_depth,
                        max_depth,
                        max_bytes,
                        out,
                        location,
                    )?;
                }
            }
            ConfigValue::Seq(sub) => {
                let next_depth = checked_next_depth(depth, max_depth, location)?;
                let next_indent = checked_next_indent(indent, max_bytes, location)?;
                push_checked(out, "-\n", max_bytes, location)?;
                render_seq_items(
                    sub,
                    next_indent,
                    next_depth,
                    max_depth,
                    max_bytes,
                    out,
                    location,
                )?;
            }
        }
    }
    Ok(())
}

fn render_inline_scalar(
    value: &ConfigValue,
    max_bytes: usize,
    out: &mut String,
    location: &'static str,
) -> Result<(), CredentialsHostError> {
    match value {
        ConfigValue::Null => push_checked(out, "null", max_bytes, location),
        ConfigValue::Bool(true) => push_checked(out, "true", max_bytes, location),
        ConfigValue::Bool(false) => push_checked(out, "false", max_bytes, location),
        ConfigValue::Int(n) => {
            let s = n.to_string();
            push_checked(out, &s, max_bytes, location)
        }
        ConfigValue::Real(raw) => {
            if !is_safe_yaml_real_token(raw) {
                return Err(CredentialsHostError::invalid_document(
                    CredentialsDocumentIssue::Content,
                    "valid YAML 1.2 float token",
                    "invalid_real_scalar",
                    location,
                ));
            }
            push_checked(out, raw, max_bytes, location)
        }
        ConfigValue::String(s) => render_yaml_double_quoted_str(s, max_bytes, out, location),
        ConfigValue::Seq(_) | ConfigValue::Map(_) => Err(CredentialsHostError::invalid_document(
            CredentialsDocumentIssue::Content,
            "scalar YAML value",
            "unexpected_container",
            location,
        )),
    }
}

fn is_safe_yaml_real_token(raw: &str) -> bool {
    if matches!(
        raw,
        ".inf"
            | ".Inf"
            | ".INF"
            | "+.inf"
            | "+.Inf"
            | "+.INF"
            | "-.inf"
            | "-.Inf"
            | "-.INF"
            | ".nan"
            | ".NaN"
            | ".NAN"
    ) {
        return true;
    }
    !raw.is_empty()
        && raw.bytes().all(|b| {
            b.is_ascii_digit() || matches!(b, b'.' | b'e' | b'E' | b'+' | b'-')
        })
        && raw.bytes().any(|b| b.is_ascii_digit())
        && (raw.contains('.') || raw.contains('e') || raw.contains('E'))
        && raw.parse::<f64>().is_ok()
}

fn is_safe_plain_yaml_key(key: &str) -> bool {
    let bytes = key.as_bytes();
    let Some(&first) = bytes.first() else {
        return false;
    };
    if !(first.is_ascii_alphabetic() || first == b'_') {
        return false;
    }
    if !bytes
        .iter()
        .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'/'))
    {
        return false;
    }
    !matches!(
        key,
        "null"
            | "Null"
            | "NULL"
            | "true"
            | "True"
            | "TRUE"
            | "false"
            | "False"
            | "FALSE"
            | "y"
            | "Y"
            | "yes"
            | "Yes"
            | "YES"
            | "n"
            | "N"
            | "no"
            | "No"
            | "NO"
            | "on"
            | "On"
            | "ON"
            | "off"
            | "Off"
            | "OFF"
    )
}

pub(crate) fn render_yaml_key(
    key: &str,
    max_bytes: usize,
    out: &mut String,
    location: &'static str,
) -> Result<(), CredentialsHostError> {
    if is_safe_plain_yaml_key(key) {
        push_checked(out, key, max_bytes, location)
    } else {
        render_yaml_double_quoted_str(key, max_bytes, out, location)
    }
}

/// Emit a YAML 1.2 double-quoted scalar escaping `"`, `\`, control characters,
/// newlines, and Unicode line separators so arbitrary secret values survive
/// round-trip parsing verbatim.
pub(crate) fn render_yaml_double_quoted_str(
    s: &str,
    max_bytes: usize,
    out: &mut String,
    location: &'static str,
) -> Result<(), CredentialsHostError> {
    push_checked(out, "\"", max_bytes, location)?;
    let mut utf8_buf = [0u8; 4];
    for ch in s.chars() {
        match ch {
            '"' => push_checked(out, "\\\"", max_bytes, location)?,
            '\\' => push_checked(out, "\\\\", max_bytes, location)?,
            '\x08' => push_checked(out, "\\b", max_bytes, location)?,
            '\x0c' => push_checked(out, "\\f", max_bytes, location)?,
            '\n' => push_checked(out, "\\n", max_bytes, location)?,
            '\r' => push_checked(out, "\\r", max_bytes, location)?,
            '\t' => push_checked(out, "\\t", max_bytes, location)?,
            c if (c as u32) < 0x20
                || c == '\x7f'
                || ((c as u32) >= 0x80 && (c as u32) <= 0x9f)
                || c == '\u{2028}'
                || c == '\u{2029}' =>
            {
                let escaped = format!("\\u{:04X}", c as u32);
                push_checked(out, &escaped, max_bytes, location)?;
            }
            c => {
                let encoded = c.encode_utf8(&mut utf8_buf);
                push_checked(out, encoded, max_bytes, location)?;
            }
        }
    }
    push_checked(out, "\"", max_bytes, location)
}

fn checked_next_depth(
    depth: usize,
    max_depth: usize,
    location: &'static str,
) -> Result<usize, CredentialsHostError> {
    let next = depth.checked_add(1).ok_or_else(|| {
        CredentialsHostError::new(
            CredentialsHostErrorCode::LimitExceeded,
            format!("YAML nesting depth <= {max_depth}"),
            "depth=overflow",
            location,
            "reduce nesting depth in credentials document",
        )
    })?;
    if next > max_depth {
        return Err(CredentialsHostError::new(
            CredentialsHostErrorCode::LimitExceeded,
            format!("YAML nesting depth <= {max_depth}"),
            format!("depth={next}"),
            location,
            "reduce nesting depth in credentials document",
        ));
    }
    Ok(next)
}

fn checked_next_indent(
    indent: usize,
    max_bytes: usize,
    location: &'static str,
) -> Result<usize, CredentialsHostError> {
    let next = indent.checked_add(2).ok_or_else(|| {
        CredentialsHostError::new(
            CredentialsHostErrorCode::LimitExceeded,
            format!("rendered YAML <= {max_bytes} bytes"),
            "indent=overflow",
            location,
            "reduce nesting depth in credentials document",
        )
    })?;
    if next > max_bytes {
        return Err(CredentialsHostError::new(
            CredentialsHostErrorCode::LimitExceeded,
            format!("rendered YAML <= {max_bytes} bytes"),
            format!("indent_bytes={next}"),
            location,
            "reduce nesting depth or raise max_document_bytes",
        ));
    }
    Ok(next)
}

fn push_indent(
    out: &mut String,
    spaces: usize,
    max_bytes: usize,
    location: &'static str,
) -> Result<(), CredentialsHostError> {
    if spaces == 0 {
        return Ok(());
    }
    let next_len = out.len().checked_add(spaces).ok_or_else(|| {
        CredentialsHostError::new(
            CredentialsHostErrorCode::LimitExceeded,
            format!("rendered credentials document <= {max_bytes} bytes"),
            "rendered_bytes=overflow",
            location,
            "reduce credentials document size within max_document_bytes",
        )
    })?;
    if next_len > max_bytes {
        return Err(CredentialsHostError::new(
            CredentialsHostErrorCode::LimitExceeded,
            format!("rendered credentials document <= {max_bytes} bytes"),
            format!("rendered_bytes>{max_bytes}"),
            location,
            "reduce credentials document size within max_document_bytes",
        ));
    }
    out.reserve(spaces);
    for _ in 0..spaces {
        out.push(' ');
    }
    Ok(())
}

pub(crate) fn push_checked(
    out: &mut String,
    piece: &str,
    max_bytes: usize,
    location: &'static str,
) -> Result<(), CredentialsHostError> {
    let next_len = out.len().checked_add(piece.len()).ok_or_else(|| {
        CredentialsHostError::new(
            CredentialsHostErrorCode::LimitExceeded,
            format!("rendered credentials document <= {max_bytes} bytes"),
            "rendered_bytes=overflow",
            location,
            "reduce credentials document size within max_document_bytes",
        )
    })?;
    if next_len > max_bytes {
        return Err(CredentialsHostError::new(
            CredentialsHostErrorCode::LimitExceeded,
            format!("rendered credentials document <= {max_bytes} bytes"),
            format!("rendered_bytes>{max_bytes}"),
            location,
            "reduce credentials document size within max_document_bytes",
        ));
    }
    out.push_str(piece);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use harness_config::{parse_yaml_bounded, YamlLimits};

    #[test]
    fn secret_value_validation_clone_and_redacted_debug() {
        let empty_err = SecretValue::new(String::new()).unwrap_err();
        assert_eq!(empty_err.code, CredentialsHostErrorCode::EmptyCredentialValue);

        let fake_overlong = "X".repeat(MAX_CREDENTIAL_VALUE_BYTES + 1);
        let over_err = SecretValue::new(fake_overlong.clone()).unwrap_err();
        assert_eq!(over_err.code, CredentialsHostErrorCode::LimitExceeded);
        assert!(!format!("{over_err:?}").contains(&fake_overlong[..32]));
        assert!(!over_err.to_string().contains(&fake_overlong[..32]));

        let fake = "FAKE_DUMMY_SECRET_UNIT_TEST_987654";
        let sv = SecretValue::try_from(fake.to_string()).unwrap();
        assert_eq!(sv.len(), fake.len());
        assert!(!sv.is_empty());
        assert_eq!(sv.expose_secret(), fake);
        let cloned = sv.clone();
        assert_eq!(cloned.expose_secret(), fake);

        let dbg = format!("{sv:?}");
        assert!(!dbg.contains(fake));
        assert!(dbg.contains(&fake.len().to_string()));

        let resolved = ResolvedSecret {
            value: sv,
            source: LocalCredentialSource::File,
        };
        let r_dbg = format!("{resolved:?}");
        assert!(!r_dbg.contains(fake));
        assert!(r_dbg.contains("File"));
    }

    #[test]
    fn yaml_renderer_roundtrips_special_chars_keywords_and_nested_structures() {
        let mut refs = BTreeMap::new();
        let tricky_values = [
            ("PLAIN_REF", "FAKE_SIMPLE_TOKEN_0001"),
            ("QUOTES_REF", "FAKE_\"double\"_'single'_\\slash\\"),
            ("MULTILINE_REF", "FAKE_line1\nline2\r\n\tindented"),
            (
                "CTRL_REF",
                "FAKE_ctrl_\0_\x01_\x07_\x08_\x0b_\x0c_\x1b_\x1f_\x7f_\u{0085}_\u{2028}_\u{2029}_end",
            ),
            ("YAML_TRAPS_REF", "true"),
            ("ALIAS_TRAP_REF", "*anchor &def --- ... : # [ ] { }"),
            ("UNICODE_REF", "FAKE_你好世界_🔑_café"),
            ("null", "FAKE_KEYWORD_KEY_NULL_VAL"),
            ("True", "FAKE_KEYWORD_KEY_TRUE_VAL"),
        ];
        for (k, v) in tricky_values {
            refs.insert(k.to_string(), ConfigValue::String(v.to_string()));
        }

        let mut nested_item = BTreeMap::new();
        nested_item.insert("k".to_string(), ConfigValue::String("v".to_string()));
        nested_item.insert("num".to_string(), ConfigValue::Int(-42));
        nested_item.insert("ratio".to_string(), ConfigValue::Real("1.5".to_string()));
        nested_item.insert("flag".to_string(), ConfigValue::Bool(false));
        nested_item.insert("empty".to_string(), ConfigValue::Null);

        let mut payload = BTreeMap::new();
        payload.insert(
            "matrix".to_string(),
            ConfigValue::Seq(vec![
                ConfigValue::Seq(vec![ConfigValue::Int(1), ConfigValue::Int(2)]),
                ConfigValue::Seq(vec![]),
                ConfigValue::Map(BTreeMap::new()),
                ConfigValue::Map(nested_item),
            ]),
        );

        let mut grant_rec = BTreeMap::new();
        grant_rec.insert("kind".to_string(), ConfigValue::String("grant".to_string()));
        grant_rec.insert("payload".to_string(), ConfigValue::Map(payload));

        let mut records = BTreeMap::new();
        records.insert(
            "llm-pi-ai/oauth".to_string(),
            ConfigValue::Map(grant_rec),
        );

        let mut root = BTreeMap::new();
        root.insert("version".to_string(), ConfigValue::Int(DOCUMENT_VERSION));
        root.insert("refs".to_string(), ConfigValue::Map(refs));
        root.insert("records".to_string(), ConfigValue::Map(records));
        root.insert(
            "foreign:with spaces".to_string(),
            ConfigValue::String("ignored-val".to_string()),
        );

        let rendered = render_yaml_document(&root, 32, 65_536, "unit-test").unwrap();
        let parsed = parse_yaml_bounded("unit-test", &rendered, YamlLimits::default()).unwrap();
        assert_eq!(parsed, ConfigValue::Map(root));
    }

    #[test]
    fn yaml_renderer_enforces_byte_limit_without_echoing_secret() {
        let fake = "FAKE_OVER_BYTE_LIMIT_SECRET_XYZ123456789";
        let mut refs = BTreeMap::new();
        refs.insert("BIG_REF".to_string(), ConfigValue::String(fake.to_string()));
        let mut root = BTreeMap::new();
        root.insert("version".to_string(), ConfigValue::Int(DOCUMENT_VERSION));
        root.insert("refs".to_string(), ConfigValue::Map(refs));

        let err = render_yaml_document(&root, 16, 24, "unit-test").unwrap_err();
        assert_eq!(err.code, CredentialsHostErrorCode::LimitExceeded);
        assert!(!format!("{err:?}").contains(fake));
        assert!(!err.to_string().contains(fake));
    }
}
