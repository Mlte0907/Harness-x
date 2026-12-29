//! `harness-credentials-local-host` — Host-filesystem shape-only local
//! credentials document store (`.credentials.yaml`) for HarnessX:
//! [`CredentialsFileStore`], [`CredentialsShape`], `load_shape`, `write_shape`,
//! `reset_aside`, and consuming `close(self)`.
//!
//! This crate intentionally accepts and persists ONLY non-secret ambient
//! `api-key` record shapes (`CredentialKey` sets). It never accepts secret
//! values as inputs, never stores raw document text in structs, never echoes
//! secrets or full paths into `Debug` or errors, and refuses to overwrite any
//! existing document that contains `refs`, non-ambient records, or unknown
//! top-level keys.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/credentials/credentials-local/src/index.ts:36-109`
//!     (`CREDENTIALS_FILENAME`, `GROUP_OTHER_BITS`, `assertOwnerOnly` POSIX mode
//!     `0o077` check)
//!   - `upstream/dsh/packages/credentials/credentials-local/src/index.ts:115-266,901-917`
//!     (`describeYamlError` secret-safe diagnostics, `DOCUMENT_VERSION`,
//!     `parseCredentialsDocument` `uniqueKeys: true` / alias resolution /
//!     version checks, `loadInitial` ENOENT = empty store, document validation
//!     reused via `harness_credentials_local::validate_credentials_document`)
//!   - `upstream/dsh/packages/credentials/credentials-local/src/index.ts:818,839,882,939`
//!     (atomic write `mode: 0o600`, `dirMode: 0o700`)
//!   - `upstream/dsh/packages/credentials/credentials-local/src/document-recovery.ts:216-237`
//!     (`resetCredentialsDocument`: rename to `<path>.bak-<stamp_ms>[-<ordinal>]`,
//!     content and permission bits unchanged, missing = `None`)
//!   - `upstream/dsh/packages/util/atomic-write/src/index.ts:47-84` &
//!     `upstream/dsh/packages/storage/storage-json/src/atomic.ts:18-51`
//!     (`writeFileAtomic` with `O_EXCL` `0o600` sibling tmp + `dirMode: 0o700` +
//!     rename + POSIX parent fsync, shared via `harness-host-fs` in
//!     `docs/tasks/M2-batch37.yaml` M2-086)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/packages.txt:27-30` & `AGENTS.md` §4 Invariant #2
//!     (`declared_caps() -> vec![Cap::Fs]`; pure logic crate
//!     `harness-credentials-local` remains untouched with `caps = []`)
//!   - `upstream/blood-guide/effects.txt:5-23` & Invariant #3 (explicit `path` /
//!     `home` and `stamp_ms` injection; zero `env`, `cwd`, or wall-clock reads)
//!   - `upstream/blood-guide/ownership.txt:39-48` & Invariant #4 (`#[must_use]`
//!     consuming `close(self)` on [`CredentialsFileStore`] and linear-style
//!     `TmpFileGuard` cleanup)
//!   - `upstream/blood-guide/style.txt:36-46` & `traps.txt:19-28` (closed error
//!     enum, Bar v2 stat-before-read + `take(max+1)` size cap, checked
//!     arithmetic, redacted `Debug`/errors, zero panics on public APIs)
//! - **Known differences** (`docs/tasks/M2-batch35.yaml`, `docs/tasks/M2-batch37.yaml`):
//!   - Shape-only subset: secret value read/write (`refs`, `grant` payloads,
//!     key/env values), full comment-preserving YAML AST renderer, `chokidar`
//!     watcher, `withFileLock` cross-process locking, and `launch-environment`
//!     resolution are deferred to later host batches.
//!   - `load_shape` parses strict JSON first (`strict_duplicate_keys = true`)
//!     and falls back to bounded YAML 1.2 subset parsing via
//!     `harness_config::parse_yaml_bounded` (block mappings, plain/single/double
//!     quoted scalars, comments, empty/comment-only documents, bounded
//!     anchor/alias expansion with unresolved aliases rejected, duplicate
//!     mapping keys rejected in both JSON and YAML). All `yaml_safe` diagnostic
//!     text is discarded and mapped to code-only diagnostics so secret values,
//!     keys, and alias names never leak. `write_shape` still persists canonical
//!     JSON-subset output (valid YAML 1.2) and refuses to overwrite any YAML or
//!     JSON document containing `refs`, non-ambient records, or unknown keys.
//!   - `load_shape` uses `harness_host_fs::reject_symlink_parent` for the parent
//!     check and keeps direct `lstat` -> `check_owner_only` -> `open` -> `fstat`
//!     -> `check_owner_only` -> `take(max+1)` locally so Unix `0o077` mode
//!     enforcement stays ordered between stat and read.
//!   - [`CredentialsFileStore::reset_aside`] takes caller-injected `stamp_ms: u64`
//!     instead of reading `Date.now()` and omits cross-process file locking
//!     (deferred), keeping `declared_caps() == [Cap::Fs]`.
//!   - Symlink hardening (batch34 Advisory A2 + batch35 Advisory A1): both
//!     symlink targets and immediate parent-directory symlinks are rejected
//!     fail-closed on `load_shape`, `write_shape`, and `reset_aside` without
//!     following or writing through (`O_NOFOLLOW`/`openat` deferred to host-lock
//!     batch).
//!   - Windows `fsync_directory` is a no-op (aligned with `atomic.ts:42-50`), and
//!     rename failure runs `TmpFileGuard` cleanup via `harness-host-fs`; real
//!     Windows host verification is tracked in cross-platform CI/host batches.

#![forbid(unsafe_code)]

pub mod atomic;
pub mod error;

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::fmt;
use std::fs::{self, File};
use std::io::{ErrorKind, Read};
use std::path::{Path, PathBuf};

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

use harness_caps::Cap;
use harness_config::{parse_yaml_bounded, ConfigValue, YamlLimits};
use harness_credentials::{CredentialKey, CredentialRecordShape};
pub use harness_credentials_local::{
    CredentialsDocumentIssue, ValidatedCredentialsDocument, CREDENTIALS_FILENAME, DOCUMENT_VERSION,
    MAX_DOCUMENT_BYTES, MAX_RECORDS_ENTRIES, MAX_SPEC_PATH_BYTES,
};
#[cfg(unix)]
use harness_credentials_local::{check_owner_only, PlatformKind};
use harness_credentials_local::{format_backup_path_candidate, validate_credentials_document};
pub use harness_host_fs::MAX_TMP_CREATE_ATTEMPTS;
use harness_types::{
    parse_json_with_limits, push_checked_json, push_escaped_json, JsonErrorKind, JsonLimits,
    JsonValue,
};

pub use error::{CredentialsHostError, CredentialsHostErrorCode};

/// Constant source label passed to `harness_config::parse_yaml_bounded` (never the file path).
const YAML_SOURCE_LABEL: &str = "credentials";

/// Bar v2 cap on YAML alias expansions in a credentials document.
const DEFAULT_YAML_MAX_ALIASES: usize = 64;

/// Bar v2 upper bound on ordinal collision probes (`<path>.bak-<stamp_ms>-<ordinal>`)
/// during [`CredentialsFileStore::reset_aside`].
pub const MAX_RESET_COLLISION_ATTEMPTS: u32 = 1_024;

/// Host capabilities required by this I/O-boundary crate (Invariant #2).
pub fn declared_caps() -> Vec<Cap> {
    vec![Cap::Fs]
}

/// Non-secret ambient-confirmed credential record shape accepted by
/// [`CredentialsFileStore::write_shape`].
///
/// By construction, this type holds ONLY validated [`CredentialKey`] addresses
/// and can never accept or store secret values. `Debug` outputs entry count only.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct CredentialsShape {
    ambient_api_keys: BTreeSet<CredentialKey>,
}

impl fmt::Debug for CredentialsShape {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CredentialsShape")
            .field("ambient_api_keys_count", &self.ambient_api_keys.len())
            .finish()
    }
}

impl CredentialsShape {
    /// Construct an empty shape (`version: 1`, `refs: {}`, `records: {}`).
    pub fn new() -> Self {
        Self::default()
    }

    /// Construct a bounded shape from an iterator of validated [`CredentialKey`]s.
    pub fn from_ambient_keys(
        keys: impl IntoIterator<Item = CredentialKey>,
    ) -> Result<Self, CredentialsHostError> {
        let mut shape = Self::new();
        for key in keys {
            shape.insert_ambient_key(key)?;
        }
        Ok(shape)
    }

    /// Insert one ambient-confirmed `api-key` record address, enforcing
    /// [`MAX_RECORDS_ENTRIES`].
    pub fn insert_ambient_key(&mut self, key: CredentialKey) -> Result<bool, CredentialsHostError> {
        let location = "harness-credentials-local-host::CredentialsShape::insert_ambient_key";
        if self.ambient_api_keys.contains(&key) {
            return Ok(false);
        }
        let next = self.ambient_api_keys.len().checked_add(1).ok_or_else(|| {
            CredentialsHostError::new(
                CredentialsHostErrorCode::LimitExceeded,
                format!("ambient record count <= {MAX_RECORDS_ENTRIES}"),
                "records_count=overflow",
                location,
                "stay within MAX_RECORDS_ENTRIES",
            )
        })?;
        if next > MAX_RECORDS_ENTRIES {
            return Err(CredentialsHostError::new(
                CredentialsHostErrorCode::LimitExceeded,
                format!("ambient record count <= {MAX_RECORDS_ENTRIES}"),
                format!("records_count={next}"),
                location,
                "reduce ambient api-key record count within MAX_RECORDS_ENTRIES",
            ));
        }
        Ok(self.ambient_api_keys.insert(key))
    }

    /// Remove one ambient-confirmed record address if present.
    pub fn remove_ambient_key(&mut self, key: &CredentialKey) -> bool {
        self.ambient_api_keys.remove(key)
    }

    /// Borrow the sorted set of ambient-confirmed [`CredentialKey`]s.
    pub fn ambient_api_keys(&self) -> &BTreeSet<CredentialKey> {
        &self.ambient_api_keys
    }

    /// Number of ambient-confirmed record entries.
    pub fn len(&self) -> usize {
        self.ambient_api_keys.len()
    }

    /// Whether no ambient-confirmed records are present.
    pub fn is_empty(&self) -> bool {
        self.ambient_api_keys.is_empty()
    }
}

/// Host-filesystem store for shape-only local credentials documents
/// (`.credentials.yaml`).
///
/// - Path is explicitly injected via [`Self::new`] or [`Self::in_home`] (zero
///   `env` or `cwd` defaults).
/// - Never caches raw document text or secret values.
/// - Consumed on [`Self::close`] (Invariant #4).
/// - `Debug` prints ONLY path byte length and configured byte limit.
#[must_use = "CredentialsFileStore must be explicitly closed via close(self)"]
pub struct CredentialsFileStore {
    path: PathBuf,
    max_document_bytes: usize,
    json_limits: JsonLimits,
}

impl fmt::Debug for CredentialsFileStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CredentialsFileStore")
            .field("path_bytes", &self.path.as_os_str().as_encoded_bytes().len())
            .field("max_document_bytes", &self.max_document_bytes)
            .finish()
    }
}

impl CredentialsFileStore {
    /// Construct a store targeting an explicitly injected credentials file `path`
    /// (`index.ts:64-66`).
    pub fn new(path: impl Into<PathBuf>) -> Result<Self, CredentialsHostError> {
        let path = path.into();
        let location =
            "harness-credentials-local-host::CredentialsFileStore::new (credentials-local/src/index.ts:64-66)";
        validate_target_path(&path, location)?;
        Ok(Self {
            path,
            max_document_bytes: MAX_DOCUMENT_BYTES,
            json_limits: JsonLimits::default(),
        })
    }

    /// Construct a store at `<home>/.credentials.yaml` using an explicitly
    /// injected `home` directory (`index.ts:37,66`).
    pub fn in_home(home: impl Into<PathBuf>) -> Result<Self, CredentialsHostError> {
        let home = home.into();
        let location =
            "harness-credentials-local-host::CredentialsFileStore::in_home (credentials-local/src/index.ts:37,66)";
        validate_raw_path(&home, location)?;
        let joined = home.join(CREDENTIALS_FILENAME);
        validate_target_path(&joined, location)?;
        Ok(Self {
            path: joined,
            max_document_bytes: MAX_DOCUMENT_BYTES,
            json_limits: JsonLimits::default(),
        })
    }

    /// Override Bar v2 document byte and JSON parsing limits.
    pub fn with_limits(
        mut self,
        max_document_bytes: usize,
        json_limits: JsonLimits,
    ) -> Result<Self, CredentialsHostError> {
        let location = "harness-credentials-local-host::CredentialsFileStore::with_limits";
        if max_document_bytes == 0 || json_limits.max_bytes == 0 {
            return Err(CredentialsHostError::new(
                CredentialsHostErrorCode::InvalidPath,
                "positive max_document_bytes and json_limits.max_bytes",
                format!(
                    "max_document_bytes={max_document_bytes}, parse_max={}",
                    json_limits.max_bytes
                ),
                location,
                "configure positive byte limits",
            ));
        }
        self.max_document_bytes = max_document_bytes;
        self.json_limits = json_limits;
        Ok(self)
    }

    /// Borrow the configured credentials document path.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Load and validate the non-secret shape projection of the credentials
    /// document (`index.ts:88-107,174-266,901-917`).
    ///
    /// - Missing file (`ENOENT`) returns [`ValidatedCredentialsDocument::empty`].
    /// - Symlink target fails closed with [`CredentialsHostErrorCode::SymlinkRejected`].
    /// - Unix group/other permission bits (`mode & 0o077 != 0`) fail closed with
    ///   [`CredentialsHostErrorCode::InsecureFilePermissions`] (reporting only
    ///   octal mode, never path).
    /// - Stat-before-read + `take(max + 1)` enforces `max_document_bytes`.
    /// - Empty, whitespace-only, or comment-only YAML file returns
    ///   [`ValidatedCredentialsDocument::empty`].
    /// - Parses strict JSON first (`strict_duplicate_keys = true`), falling
    ///   back to bounded YAML 1.2 subset parsing via `harness_config::parse_yaml_bounded`,
    ///   and validates via `validate_credentials_document`; raw text and parsed
    ///   secret strings are dropped before returning.
    pub fn load_shape(&self) -> Result<ValidatedCredentialsDocument, CredentialsHostError> {
        let location =
            "harness-credentials-local-host::CredentialsFileStore::load_shape (credentials-local/src/index.ts:88-107,115-266,901-917)";
        if let Some(parent) = self.path.parent() {
            harness_host_fs::reject_symlink_parent(parent, location)
                .map_err(|e| CredentialsHostError::from_host_fs_err(e, location))?;
        }
        // Keep lstat -> check_owner_only -> open -> fstat -> check_owner_only -> take(max+1)
        // inline here rather than calling harness_host_fs::read_bounded_file so Unix 0o077
        // mode enforcement always runs before any bytes are read.
        let lmeta = match fs::symlink_metadata(&self.path) {
            Ok(m) => m,
            Err(e) if e.kind() == ErrorKind::NotFound => {
                return Ok(ValidatedCredentialsDocument::empty());
            }
            Err(e) => {
                return Err(CredentialsHostError::from_io(
                    "lstat credentials document",
                    &e,
                    location,
                    "verify parent directory permissions and filesystem health",
                ));
            }
        };

        if lmeta.file_type().is_symlink() {
            return Err(CredentialsHostError::new(
                CredentialsHostErrorCode::SymlinkRejected,
                "regular non-symlink credentials file",
                "is_symlink=true",
                location,
                "replace the symlink with a regular owner-only (0600) credentials file",
            ));
        }
        if !lmeta.is_file() {
            return Err(CredentialsHostError::new(
                CredentialsHostErrorCode::IoError,
                "regular credentials file",
                "is_file=false",
                location,
                "ensure the credentials path points to a regular file, not a directory",
            ));
        }

        #[cfg(unix)]
        check_owner_only(lmeta.permissions().mode(), PlatformKind::Posix)
            .map_err(|e| CredentialsHostError::from_local_err(e, location))?;

        let max_u64 = self.max_document_bytes as u64;
        if lmeta.len() > max_u64 {
            return Err(CredentialsHostError::new(
                CredentialsHostErrorCode::LimitExceeded,
                format!("credentials document <= {} bytes", self.max_document_bytes),
                format!("file_bytes={}", lmeta.len()),
                location,
                "reduce credentials document size within MAX_DOCUMENT_BYTES",
            ));
        }

        let file = match File::open(&self.path) {
            Ok(f) => f,
            Err(e) if e.kind() == ErrorKind::NotFound => {
                return Ok(ValidatedCredentialsDocument::empty());
            }
            Err(e) => {
                return Err(CredentialsHostError::from_io(
                    "open credentials document",
                    &e,
                    location,
                    "verify credentials file permissions",
                ));
            }
        };

        let meta = file.metadata().map_err(|e| {
            CredentialsHostError::from_io(
                "stat opened credentials document",
                &e,
                location,
                "verify credentials file metadata is readable",
            )
        })?;
        if !meta.is_file() {
            return Err(CredentialsHostError::new(
                CredentialsHostErrorCode::IoError,
                "regular credentials file",
                "is_file=false",
                location,
                "ensure the credentials path points to a regular file",
            ));
        }

        #[cfg(unix)]
        check_owner_only(meta.permissions().mode(), PlatformKind::Posix)
            .map_err(|e| CredentialsHostError::from_local_err(e, location))?;

        if meta.len() > max_u64 {
            return Err(CredentialsHostError::new(
                CredentialsHostErrorCode::LimitExceeded,
                format!("credentials document <= {} bytes", self.max_document_bytes),
                format!("file_bytes={}", meta.len()),
                location,
                "reduce credentials document size within MAX_DOCUMENT_BYTES",
            ));
        }

        let initial_cap = usize::try_from(meta.len())
            .unwrap_or(self.max_document_bytes)
            .min(self.max_document_bytes);
        let mut bytes = Vec::with_capacity(initial_cap);
        file.take(max_u64.saturating_add(1))
            .read_to_end(&mut bytes)
            .map_err(|e| {
                CredentialsHostError::from_io(
                    "read credentials document",
                    &e,
                    location,
                    "verify credentials file is readable",
                )
            })?;
        if bytes.len() > self.max_document_bytes {
            return Err(CredentialsHostError::new(
                CredentialsHostErrorCode::LimitExceeded,
                format!("credentials document <= {} bytes", self.max_document_bytes),
                format!("file_bytes>{}", self.max_document_bytes),
                location,
                "reduce credentials document size within MAX_DOCUMENT_BYTES",
            ));
        }

        let text = String::from_utf8(bytes).map_err(|e| {
            CredentialsHostError::invalid_document(
                CredentialsDocumentIssue::Syntax {
                    line: None,
                    column: None,
                },
                "valid UTF-8 credentials document",
                format!("invalid_utf8_at={}", e.utf8_error().valid_up_to()),
                location,
            )
        })?;

        if text.trim().is_empty() {
            return Ok(ValidatedCredentialsDocument::empty());
        }

        let parsed = self.parse_credentials_text(&text, location)?;

        let validated = validate_credentials_document(&parsed, None)
            .map_err(|err| CredentialsHostError::from_local_err(err, location))?;
        Ok(validated)
    }

    fn parse_credentials_text(
        &self,
        text: &str,
        location: &'static str,
    ) -> Result<JsonValue, CredentialsHostError> {
        let strict_limits = self.json_limits.with_strict_duplicate_keys(true);
        match parse_json_with_limits(text, strict_limits) {
            Ok(json) => return Ok(json),
            Err(err)
                if matches!(
                    err.kind,
                    JsonErrorKind::ByteLimitExceeded { .. }
                        | JsonErrorKind::DepthLimitExceeded { .. }
                        | JsonErrorKind::NodeLimitExceeded { .. }
                        | JsonErrorKind::DuplicateKey { .. }
                ) =>
            {
                return Err(map_json_parse_error(text, err.kind, location));
            }
            Err(_) => {}
        }

        let yaml_limits = YamlLimits {
            max_bytes: self.max_document_bytes.min(self.json_limits.max_bytes),
            max_depth: self.json_limits.max_depth,
            max_aliases: DEFAULT_YAML_MAX_ALIASES,
            max_expanded_nodes: self.json_limits.max_nodes,
        };
        let config_val = parse_yaml_bounded(YAML_SOURCE_LABEL, text, yaml_limits).map_err(|err| {
            // Secret hygiene: discard yaml_safe expected/found/location/fix_hint completely
            // because yaml_safe may echo duplicate key text, tags, alias names, or scalars.
            CredentialsHostError::invalid_document(
                CredentialsDocumentIssue::Syntax {
                    line: None,
                    column: None,
                },
                "valid YAML or JSON credentials document",
                format!("yaml_parse_error_code={}", err.code),
                location,
            )
        })?;
        config_value_to_json(config_val, self.json_limits, location)
    }

    /// Atomically write a shape-only ambient credentials document (`0o600` file,
    /// `0o700` parent directory on Unix) (`index.ts:818,839,882,939`,
    /// `atomic-write/src/index.ts:47-84`).
    ///
    /// Overwrite protection: if a file already exists at `self.path`, it is
    /// inspected first and refused fail-closed (leaving original bytes intact)
    /// whenever it is a symlink, has insecure permissions, fails validation, or
    /// contains any `refs`, non-ambient record, or unknown top-level key.
    pub fn write_shape(&self, shape: &CredentialsShape) -> Result<(), CredentialsHostError> {
        let location =
            "harness-credentials-local-host::CredentialsFileStore::write_shape (credentials-local/src/index.ts:818, atomic-write/src/index.ts:47-84)";
        if shape.len() > MAX_RECORDS_ENTRIES {
            return Err(CredentialsHostError::new(
                CredentialsHostErrorCode::LimitExceeded,
                format!("ambient record count <= {MAX_RECORDS_ENTRIES}"),
                format!("records_count={}", shape.len()),
                location,
                "reduce ambient api-key record count within MAX_RECORDS_ENTRIES",
            ));
        }

        let parent = self.path.parent().ok_or_else(|| {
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

        // Overwrite protection: inspect existing target before modifying anything.
        if harness_host_fs::reject_symlink_file(&self.path, location)
            .map_err(|e| CredentialsHostError::from_host_fs_err(e, location))?
        {
            let existing = self.load_shape()?;
            let non_ambient_records = existing
                .records
                .values()
                .filter(|rec| match rec {
                    CredentialRecordShape::ApiKey(api) => !api.is_ambient_confirmed(),
                    CredentialRecordShape::Grant(_) => true,
                })
                .count();
            if !existing.refs.is_empty()
                || non_ambient_records > 0
                || !existing.ignored_keys.is_empty()
            {
                return Err(CredentialsHostError::new(
                    CredentialsHostErrorCode::OverwriteProtected,
                    "empty or shape-only ambient credentials document",
                    format!(
                        "refs_count={}, non_ambient_records={}, ignored_keys_count={}",
                        existing.refs.len(),
                        non_ambient_records,
                        existing.ignored_keys.len()
                    ),
                    location,
                    "refuse shape overwrite of a secret-bearing or foreign document; use load_shape or reset_aside instead",
                ));
            }
        }

        let rendered = render_shape_json(shape, self.max_document_bytes, location)?;

        harness_host_fs::write_owner_only_atomic(
            &self.path,
            parent,
            rendered.as_bytes(),
            location,
        )
        .map_err(|e| CredentialsHostError::from_host_fs_err(e, location))
    }

    /// Move an existing credentials document aside to
    /// `<path>.bak-<stamp_ms>` (or `<path>.bak-<stamp_ms>-<ordinal>` on
    /// collision), preserving file content and permission bits and syncing the
    /// parent directory on POSIX (`document-recovery.ts:216-237`).
    ///
    /// - Missing file returns `Ok(None)`.
    /// - Symlink target fails closed with [`CredentialsHostErrorCode::SymlinkRejected`].
    /// - `stamp_ms` is caller-injected (no clock read).
    pub fn reset_aside(&self, stamp_ms: u64) -> Result<Option<PathBuf>, CredentialsHostError> {
        let location =
            "harness-credentials-local-host::CredentialsFileStore::reset_aside (credentials-local/src/document-recovery.ts:216-237)";
        if let Some(parent) = self.path.parent() {
            harness_host_fs::reject_symlink_parent(parent, location).map_err(|err| {
                let mapped = CredentialsHostError::from_host_fs_err(err, location);
                if mapped.code == CredentialsHostErrorCode::SymlinkRejected {
                    mapped
                } else {
                    CredentialsHostError::new(
                        CredentialsHostErrorCode::DocumentResetFailed,
                        mapped.expected,
                        mapped.found,
                        location,
                        "ensure the parent directory is accessible and rename the credentials file aside manually",
                    )
                }
            })?;
        }
        let meta = match fs::symlink_metadata(&self.path) {
            Ok(m) => m,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
            Err(e) => {
                return Err(CredentialsHostError::reset_failed_io(
                    "lstat credentials document",
                    &e,
                    location,
                ));
            }
        };

        if meta.file_type().is_symlink() {
            return Err(CredentialsHostError::new(
                CredentialsHostErrorCode::SymlinkRejected,
                "regular non-symlink credentials file",
                "is_symlink=true",
                location,
                "inspect and remove the symlink manually rather than resetting it",
            ));
        }
        if !meta.is_file() {
            return Err(CredentialsHostError::new(
                CredentialsHostErrorCode::DocumentResetFailed,
                "regular credentials file",
                "is_file=false",
                location,
                "ensure the credentials path points to a regular file",
            ));
        }

        let mut chosen: Option<PathBuf> = None;
        for ordinal in 0..=MAX_RESET_COLLISION_ATTEMPTS {
            let candidate = build_backup_candidate(&self.path, stamp_ms, ordinal, location)?;
            match fs::symlink_metadata(&candidate) {
                Err(e) if e.kind() == ErrorKind::NotFound => {
                    chosen = Some(candidate);
                    break;
                }
                Ok(_) => continue,
                Err(e) => {
                    return Err(CredentialsHostError::reset_failed_io(
                        "probe backup candidate path",
                        &e,
                        location,
                    ));
                }
            }
        }

        let Some(backup) = chosen else {
            return Err(CredentialsHostError::new(
                CredentialsHostErrorCode::DocumentResetFailed,
                format!("free backup path within {MAX_RESET_COLLISION_ATTEMPTS} collision retries"),
                format!("collision_attempts={MAX_RESET_COLLISION_ATTEMPTS}"),
                location,
                "clean stale .bak files in the credentials directory or use a newer stamp_ms",
            ));
        };

        fs::rename(&self.path, &backup).map_err(|e| {
            CredentialsHostError::reset_failed_io("rename credentials document aside", &e, location)
        })?;

        if let Some(parent) = self.path.parent() {
            harness_host_fs::fsync_directory(parent, location).map_err(|err| {
                CredentialsHostError::new(
                    CredentialsHostErrorCode::DocumentResetFailed,
                    err.expected,
                    err.found,
                    location,
                    "backup rename succeeded but parent directory fsync failed; inspect host filesystem",
                )
            })?;
        }

        Ok(Some(backup))
    }

    /// Explicitly consume this store handle (Blood `ownership.txt:39-48` Invariant #4).
    pub fn close(self) {}
}

fn validate_raw_path(path: &Path, location: &'static str) -> Result<(), CredentialsHostError> {
    let bytes = path.as_os_str().as_encoded_bytes();
    if bytes.is_empty() {
        return Err(CredentialsHostError::new(
            CredentialsHostErrorCode::InvalidPath,
            "explicit non-empty path",
            "path_bytes=0",
            location,
            "supply an explicit non-empty path without relying on env or cwd",
        ));
    }
    if bytes.len() > MAX_SPEC_PATH_BYTES {
        return Err(CredentialsHostError::new(
            CredentialsHostErrorCode::InvalidPath,
            format!("path <= {MAX_SPEC_PATH_BYTES} bytes"),
            format!("path_bytes={}", bytes.len()),
            location,
            "shorten the credentials path within MAX_SPEC_PATH_BYTES",
        ));
    }
    if bytes.contains(&0) {
        return Err(CredentialsHostError::new(
            CredentialsHostErrorCode::InvalidPath,
            "path without NUL bytes",
            "contains_nul=true",
            location,
            "remove NUL bytes from the path",
        ));
    }
    Ok(())
}

fn validate_target_path(path: &Path, location: &'static str) -> Result<(), CredentialsHostError> {
    validate_raw_path(path, location)?;
    if path.file_name().is_none() {
        return Err(CredentialsHostError::new(
            CredentialsHostErrorCode::InvalidPath,
            "credentials file path with a filename component",
            "file_name=none",
            location,
            "pass a file path rather than a root or trailing-dot directory path",
        ));
    }
    let Some(parent) = path.parent() else {
        return Err(CredentialsHostError::new(
            CredentialsHostErrorCode::InvalidPath,
            "credentials file path with an explicit parent directory",
            "parent=none",
            location,
            "join the credentials filename onto an explicit directory path",
        ));
    };
    if parent.as_os_str().is_empty() {
        return Err(CredentialsHostError::new(
            CredentialsHostErrorCode::InvalidPath,
            "credentials file path with an explicit parent directory (no implicit cwd)",
            "parent_bytes=0",
            location,
            "join the credentials filename onto an explicit directory path",
        ));
    }
    Ok(())
}

fn render_shape_json(
    shape: &CredentialsShape,
    max_bytes: usize,
    location: &'static str,
) -> Result<String, CredentialsHostError> {
    let map_limit = |_| {
        CredentialsHostError::new(
            CredentialsHostErrorCode::LimitExceeded,
            format!("rendered shape document <= {max_bytes} bytes"),
            format!("max_bytes={max_bytes}"),
            location,
            "reduce ambient record count or raise max_document_bytes",
        )
    };
    let mut out = String::new();
    let header = format!("{{\"version\":{DOCUMENT_VERSION},\"refs\":{{}},\"records\":{{");
    push_checked_json(&mut out, &header, max_bytes).map_err(map_limit)?;
    for (idx, key) in shape.ambient_api_keys().iter().enumerate() {
        if idx > 0 {
            push_checked_json(&mut out, ",", max_bytes).map_err(map_limit)?;
        }
        push_escaped_json(&mut out, key.as_str(), max_bytes).map_err(map_limit)?;
        push_checked_json(&mut out, ":{\"kind\":\"api-key\"}", max_bytes).map_err(map_limit)?;
    }
    push_checked_json(&mut out, "}}\n", max_bytes).map_err(map_limit)?;
    Ok(out)
}

fn map_json_parse_error(
    text: &str,
    kind: JsonErrorKind,
    location: &'static str,
) -> CredentialsHostError {
    match kind {
        JsonErrorKind::ByteLimitExceeded { limit, .. } => CredentialsHostError::new(
            CredentialsHostErrorCode::LimitExceeded,
            format!("credentials document <= {limit} bytes"),
            format!("limit={limit}"),
            location,
            "reduce credentials document size within configured limits",
        ),
        JsonErrorKind::DepthLimitExceeded { limit, .. } => CredentialsHostError::new(
            CredentialsHostErrorCode::LimitExceeded,
            format!("JSON nesting depth <= {limit}"),
            format!("depth_limit={limit}"),
            location,
            "reduce JSON nesting depth in credentials document",
        ),
        JsonErrorKind::NodeLimitExceeded { limit, .. } => CredentialsHostError::new(
            CredentialsHostErrorCode::LimitExceeded,
            format!("JSON node count <= {limit}"),
            format!("node_limit={limit}"),
            location,
            "reduce JSON node count in credentials document",
        ),
        JsonErrorKind::Syntax { pos, .. } => {
            let (line, column) = compute_line_col(text.as_bytes(), pos);
            CredentialsHostError::invalid_document(
                CredentialsDocumentIssue::Syntax {
                    line: Some(line),
                    column: Some(column),
                },
                "valid YAML or JSON credentials document",
                format!("syntax error at line={line}, column={column}"),
                location,
            )
        }
        JsonErrorKind::DuplicateKey { pos, depth, .. } => {
            let (line, column) = compute_line_col(text.as_bytes(), pos);
            CredentialsHostError::invalid_document(
                CredentialsDocumentIssue::Syntax {
                    line: Some(line),
                    column: Some(column),
                },
                "unique mapping keys in credentials document",
                format!("duplicate key at depth={depth}, line={line}, column={column}"),
                location,
            )
        }
        JsonErrorKind::NonFiniteFloat => CredentialsHostError::invalid_document(
            CredentialsDocumentIssue::Content,
            "finite JSON numbers in credentials document",
            "non_finite_float",
            location,
        ),
    }
}

/// Parse a YAML 1.2 core-schema real scalar already accepted by
/// `harness_config::yaml_safe` (finite decimal or `.inf`/`.nan` spellings).
/// Unparseable residue maps to NaN so typed validation rejects it fail-closed
/// instead of treating it as a string secret.
fn parse_yaml_real(raw: &str) -> f64 {
    match raw {
        ".inf" | ".Inf" | ".INF" | "+.inf" | "+.Inf" | "+.INF" => f64::INFINITY,
        "-.inf" | "-.Inf" | "-.INF" => f64::NEG_INFINITY,
        ".nan" | ".NaN" | ".NAN" => f64::NAN,
        _ => raw.parse::<f64>().unwrap_or(f64::NAN),
    }
}

fn config_value_to_json(
    value: ConfigValue,
    limits: JsonLimits,
    location: &'static str,
) -> Result<JsonValue, CredentialsHostError> {
    let mut nodes: usize = 0;
    config_value_to_json_inner(value, 0, &mut nodes, limits, location)
}

fn config_value_to_json_inner(
    value: ConfigValue,
    depth: usize,
    nodes: &mut usize,
    limits: JsonLimits,
    location: &'static str,
) -> Result<JsonValue, CredentialsHostError> {
    if depth > limits.max_depth {
        return Err(CredentialsHostError::new(
            CredentialsHostErrorCode::LimitExceeded,
            format!("YAML nesting depth <= {}", limits.max_depth),
            format!("depth={depth}"),
            location,
            "reduce nesting depth in credentials document",
        ));
    }
    *nodes = nodes.checked_add(1).ok_or_else(|| {
        CredentialsHostError::new(
            CredentialsHostErrorCode::LimitExceeded,
            format!("YAML node count <= {}", limits.max_nodes),
            "nodes=overflow",
            location,
            "reduce complexity in credentials document",
        )
    })?;
    if *nodes > limits.max_nodes {
        return Err(CredentialsHostError::new(
            CredentialsHostErrorCode::LimitExceeded,
            format!("YAML node count <= {}", limits.max_nodes),
            format!("nodes={}", *nodes),
            location,
            "reduce node count in credentials document",
        ));
    }
    match value {
        ConfigValue::Null => Ok(JsonValue::Null),
        ConfigValue::Bool(b) => Ok(JsonValue::Bool(b)),
        ConfigValue::Int(n) => Ok(JsonValue::Int(n)),
        ConfigValue::String(s) => Ok(JsonValue::String(s)),
        // YAML non-finite floats (.inf/.nan) project to non-finite Float so
        // validate_credentials_document rejects them in typed positions
        // (version -> Version issue, refs value -> non-string entry) exactly
        // like upstream, while ignored top-level keys stay ignored. They are
        // never re-encoded: encode_json_with_options rejects NonFiniteFloat.
        ConfigValue::Real(s) => Ok(JsonValue::Float(parse_yaml_real(&s))),
        ConfigValue::Seq(items) => {
            let next_depth = depth.checked_add(1).ok_or_else(|| {
                CredentialsHostError::new(
                    CredentialsHostErrorCode::LimitExceeded,
                    format!("YAML nesting depth <= {}", limits.max_depth),
                    "depth=overflow",
                    location,
                    "reduce nesting depth in credentials document",
                )
            })?;
            if next_depth > limits.max_depth {
                return Err(CredentialsHostError::new(
                    CredentialsHostErrorCode::LimitExceeded,
                    format!("YAML nesting depth <= {}", limits.max_depth),
                    format!("depth={next_depth}"),
                    location,
                    "reduce nesting depth in credentials document",
                ));
            }
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                out.push(config_value_to_json_inner(
                    item, next_depth, nodes, limits, location,
                )?);
            }
            Ok(JsonValue::Array(out))
        }
        ConfigValue::Map(map) => {
            let next_depth = depth.checked_add(1).ok_or_else(|| {
                CredentialsHostError::new(
                    CredentialsHostErrorCode::LimitExceeded,
                    format!("YAML nesting depth <= {}", limits.max_depth),
                    "depth=overflow",
                    location,
                    "reduce nesting depth in credentials document",
                )
            })?;
            if next_depth > limits.max_depth {
                return Err(CredentialsHostError::new(
                    CredentialsHostErrorCode::LimitExceeded,
                    format!("YAML nesting depth <= {}", limits.max_depth),
                    format!("depth={next_depth}"),
                    location,
                    "reduce nesting depth in credentials document",
                ));
            }
            let mut out = BTreeMap::new();
            for (k, v) in map {
                let converted =
                    config_value_to_json_inner(v, next_depth, nodes, limits, location)?;
                out.insert(k, converted);
            }
            Ok(JsonValue::Object(out))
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

fn build_backup_candidate(
    path: &Path,
    stamp_ms: u64,
    ordinal: u32,
    location: &'static str,
) -> Result<PathBuf, CredentialsHostError> {
    if let Some(path_str) = path.to_str() {
        let formatted = format_backup_path_candidate(path_str, stamp_ms, ordinal)
            .map_err(|e| CredentialsHostError::from_local_err(e, location))?;
        return Ok(PathBuf::from(formatted));
    }

    let suffix = if ordinal == 0 {
        format!(".bak-{stamp_ms}")
    } else {
        format!(".bak-{stamp_ms}-{ordinal}")
    };
    let total_len = path
        .as_os_str()
        .as_encoded_bytes()
        .len()
        .checked_add(suffix.len())
        .ok_or_else(|| {
            CredentialsHostError::new(
                CredentialsHostErrorCode::LimitExceeded,
                format!("backup path <= {MAX_SPEC_PATH_BYTES} bytes"),
                "backup_path_bytes=overflow",
                location,
                "shorten credentials path",
            )
        })?;
    if total_len > MAX_SPEC_PATH_BYTES {
        return Err(CredentialsHostError::new(
            CredentialsHostErrorCode::LimitExceeded,
            format!("backup path <= {MAX_SPEC_PATH_BYTES} bytes"),
            format!("backup_path_bytes={total_len}"),
            location,
            "shorten credentials path within MAX_SPEC_PATH_BYTES",
        ));
    }
    let mut os = OsString::from(path.as_os_str());
    os.push(suffix);
    Ok(PathBuf::from(os))
}
