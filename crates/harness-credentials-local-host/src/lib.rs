//! `harness-credentials-local-host` — Host-filesystem local credentials
//! document store (`.credentials.yaml`) and Cordis service for HarnessX:
//! [`CredentialsFileStore`], [`CredentialsShape`], [`SecretValue`],
//! [`ResolvedSecret`], [`CredentialRecord`], [`CredentialsService`],
//! [`ReferenceUpdatedEvent`], [`RecordUpdatedEvent`], [`ListenerGuard`],
//! `load_shape`, `write_shape`, `reset_aside`, `watch_shape`
//! ([`ShapeWatchHandle`]), `resolve_ref`, `describe_ref`, `set_ref`,
//! `unset_ref`, `read_record`, `describe_record`, `list_records`,
//! `modify_record`, `delete_record`, and consuming `close(self)`.
//!
//! `write_shape` intentionally accepts and persists ONLY non-secret ambient
//! `api-key` record shapes (`CredentialKey` sets) and refuses to overwrite any
//! existing document that contains `refs`, non-ambient records, or unknown
//! top-level keys. `resolve_ref`/`describe_ref`/`set_ref`/`unset_ref` (in
//! `secret.rs`) handle `refs` secret values, `read_record`/`describe_record`/
//! `list_records`/`modify_record`/`delete_record` (in `records.rs`) handle
//! `records` secret payloads, and [`CredentialsService`] (in `service.rs`)
//! wires Cordis `Service` / `FnPlugin` assembly, `credentials/reference-updated`
//! and `credentials/record-updated` contained event fan-out, pre-write disk
//! reconcile, and watcher external-edit diffing using per-entry one-way SHA-256
//! fingerprints without ever caching raw document text or secret plaintext or
//! echoing secrets or full paths into `Debug` or errors.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/credentials/credentials-local/src/index.ts:36-109`
//!     (`CREDENTIALS_FILENAME`, `GROUP_OTHER_BITS`, `DOCUMENT_LOCK_WAIT_MS`,
//!     `assertOwnerOnly` POSIX mode `0o077` check)
//!   - `upstream/dsh/packages/credentials/credentials-local/src/index.ts:115-290,897-950`
//!     (`describeYamlError` secret-safe diagnostics, `DOCUMENT_VERSION`,
//!     `parseCredentialsDocument` `uniqueKeys: true` / alias resolution /
//!     version checks, `renderFlatLayoutMigration`, `loadInitial` ENOENT =
//!     empty store + one-shot `migrateFlatDocument` under writer lock, document
//!     validation reused via `harness_credentials_local::validate_credentials_document`)
//!   - `upstream/dsh/packages/credentials/credentials-local/src/index.ts:692-740,950-970`
//!     (watcher debounce/ready-reconcile/self-write suppression/last-good on
//!     error/delete->empty/quiesce on close, projected to shape-only pure-`std`
//!     polling in `watch.rs`)
//!   - `upstream/dsh/packages/credentials/credentials-local/src/index.ts:671-687,739-770,860-895`
//!     (`inherited`, `dotenvFallback`, `resolve`, `describe`, `set`, `unset`,
//!     four-layer fallback `file > env(process) > project-env > user-env`,
//!     writer-lock read-modify-write for `refs` secret values, implemented in
//!     `secret.rs` under `M2-batch41` M2-092 and extended with optional
//!     `LaunchEnvironmentSnapshot` dotenv fallback under `M2-batch50` M2-101)
//!   - `upstream/dsh/packages/credentials/credentials/src/types.ts:34-60`,
//!     `upstream/dsh/packages/credentials/credentials/src/index.ts:127-149,246-290`,
//!     & `upstream/dsh/packages/credentials/credentials-local/src/index.ts:364-566,772-838`
//!     (`CredentialRecord`, `parseRecords`/`parseRecord`/`assertStorableApiKey`/
//!     `assertJsonValue`/`renderRecord`, `readRecord`/`describeRecord`/
//!     `listRecords`/`modifyRecord`/`deleteRecord`, implemented in `records.rs`
//!     under `M2-batch42` M2-093)
//!   - `upstream/dsh/packages/credentials/credentials-local/src/index.ts:528-603`
//!     (`mutableDocument`, `renderRef`, `renderRecord`, `deleteSectionEntry`:
//!     comment-preserving YAML document editing, `version` stamp rewrite,
//!     first-entry annotation removal, and empty `{}` section handling,
//!     implemented in `yaml_edit.rs` under `M2-batch53` M2-104)
//!   - `upstream/dsh/packages/credentials/credentials/src/types.ts:77-101`,
//!     `upstream/dsh/packages/credentials/credentials/src/index.ts:150-154,196-341`,
//!     & `upstream/dsh/packages/credentials/credentials-local/src/index.ts:606-618,632-740,760-895,950-1031`
//!     (`credentials/reference-updated`, `credentials/record-updated`,
//!     `CredentialProvider`, contained `fanOut`, `sameJsonValue`,
//!     `LocalCredentialProvider`, `reconcileFromDisk`/`changedRefs`/`changedRecords`,
//!     implemented in `service.rs` under `M2-batch43` M2-094)
//!   - `upstream/dsh/packages/credentials/credentials-local/src/index.ts:803-945`
//!     (writer lock `withFileLock` with `DOCUMENT_LOCK_WAIT_MS = 30_000` around
//!     reconcile/inspect + render + atomic write `mode: 0o600`, `dirMode: 0o700`)
//!   - `upstream/dsh/packages/credentials/credentials-local/src/document-recovery.ts:216-237`
//!     (`resetCredentialsDocument`: writer lock around probe + rename to
//!     `<path>.bak-<stamp_ms>[-<ordinal>]`, content and permission bits
//!     unchanged, missing = `None`)
//!   - `upstream/dsh/packages/util/atomic-write/src/index.ts:47-84,87-287` &
//!     `upstream/dsh/packages/storage/storage-json/src/atomic.ts:18-51`
//!     (`writeFileAtomic` + `withFileLock` + POSIX parent fsync, shared via
//!     `harness-host-fs` in `docs/tasks/M2-batch37.yaml` M2-086 and
//!     `docs/tasks/M2-batch38.yaml` M2-088)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/packages.txt:27-30` & `AGENTS.md` §4 Invariant #2
//!     (`declared_caps() -> vec![Cap::Fs]`; pure logic crate
//!     `harness-credentials-local` remains untouched with `caps = []`)
//!   - `upstream/blood-guide/effects.txt:5-23` & Invariant #3 (explicit `path` /
//!     `home` and `stamp_ms` injection; zero `env`, `cwd`, or wall-clock reads)
//!   - `upstream/blood-guide/ownership.txt:39-48` & Invariant #4 (`#[must_use]`
//!     consuming `close(self)` on [`CredentialsFileStore`] and
//!     [`ShapeWatchHandle`], linear-style `FileLockGuard` / `TmpFileGuard`)
//!   - `upstream/blood-guide/style.txt:36-46` & `traps.txt:19-28` (closed error
//!     enum, Bar v2 stat-before-read + `take(max+1)` size cap, checked
//!     arithmetic, redacted `Debug`/errors, zero panics on public APIs)
//! - **Known differences** (`docs/tasks/M2-batch35.yaml`, `docs/tasks/M2-batch37.yaml`, `docs/tasks/M2-batch38.yaml`, `docs/tasks/M2-batch41.yaml`, `docs/tasks/M2-batch42.yaml`, `docs/tasks/M2-batch43.yaml`, `docs/tasks/M2-batch50.yaml`, `docs/tasks/M2-batch51.yaml`, `docs/tasks/M2-batch53.yaml`):
//!   - `refs` secret values (`secret.rs`), `records` secret payloads
//!     (`records.rs`), and [`CredentialsService`] (`service.rs`) use synchronous
//!     APIs with explicit `env_fallback` table or optional
//!     [`LaunchEnvironmentSnapshot`] injection (or Cordis `launchEnvironment`
//!     context service lookup). Single-entry mutations (`set_ref`/`unset_ref`/
//!     `modify_record`/`delete_record`) edit existing block-style YAML text in
//!     place via `yaml_edit.rs` (preserving untouched comments, blank lines, key
//!     order, quote styles, big integer spellings, sibling `|`/`|-`/`>`/`>-`
//!     block scalars, and unknown top-level keys byte-for-byte, rewriting
//!     `version: 1`, dropping a deleted first entry's leading comment block, and
//!     leaving no orphan comments when a section empties to `{}`). Documents
//!     using constructs outside the safe line-level edit subset (root or target-
//!     section non-empty flow mappings, multi-line flow collections, YAML anchors
//!     `&` / aliases `*`, tags `!`, explicit keys `?`, directives `%` / document
//!     markers `---`/`...`, multi-line quoted/plain scalars, `|+`/`>+`/indent-
//!     indicator block scalars, tab indentation, bare `\r`, or irregular
//!     indentation) fail closed by falling back to deterministic parsed-tree YAML
//!     subset rendering (`render_yaml_document`), and every commit enforces full
//!     re-parse + schema validation + round-trip semantic equality before
//!     touching disk. Legacy flat-layout recognition
//!     ([`render_flat_layout_migration`]) and one-shot boot auto-migration run
//!     in [`CredentialsService::new`] / `new_with_launch_environment` /
//!     `new_with_optional_launch_environment` (`loadInitial` + locked re-read
//!     `migrateFlatDocument`, preserving comments, blank lines, and value
//!     spellings verbatim); direct read-only `CredentialsFileStore` methods
//!     (`load_shape`, `resolve_ref`, `describe_ref`, `watch_shape`) and live
//!     watcher/pre-write reconciles do not trigger migration. Empty values in
//!     any fallback layer (`process`, `project-env`, `user-env`) are treated
//!     uniformly as unconfigured and fall through to the next lower layer.
//!   - [`CredentialsService`] retains per-entry one-way SHA-256 fingerprints
//!     (not plaintext Maps), delegates reads fresh to `CredentialsFileStore`
//!     and fails closed with `ServiceClosed` after `shutdown()`, orders external
//!     diff events deterministically in `BTree` key order (`refs` before
//!     `records`), rejects duplicate `start_watch` with `WatchAlreadyActive`,
//!     and runs Cordis `ctx.emit` synchronously with contained error/panic
//!     isolation.
//!   - `watch_shape` uses pure-`std` bounded polling (`10..=60_000ms`) +
//!     debounce (`0..=60_000ms`) with one-way SHA-256 content fingerprinting
//!     instead of `chokidar` + raw text cache (zero new third-party deps, zero
//!     retained secret text, latency <= `poll + debounce`).
//!   - `load_shape` uses `harness_host_fs::reject_symlink_parent` +
//!     `harness_host_fs::open_readonly_nofollow` (`O_NOFOLLOW` on Linux/macOS,
//!     `ELOOP -> SymlinkRejected`) while keeping `lstat -> check_owner_only ->
//!     open_nofollow -> fstat -> check_owner_only -> take(max+1)` ordered so
//!     Unix `0o077` mode enforcement always precedes reading bytes.
//!   - `write_shape` and `reset_aside` hold the cross-process sibling writer
//!     lock (`<path>.lock`, default wait `DOCUMENT_LOCK_WAIT_MS = 30_000`,
//!     configurable via [`CredentialsFileStore::with_lock_wait_ms`]). Dead-holder
//!     takeover probes `/proc/<pid>` on Linux only; non-Linux waits until timeout.
//!   - [`CredentialsFileStore::reset_aside`] takes caller-injected `stamp_ms: u64`
//!     instead of reading `Date.now()`, keeping `declared_caps() == [Cap::Fs]`.
//!   - `O_NOFOLLOW` on other Unix targets/Windows and Windows `fsync_directory`
//!     no-op remain tracked in cross-platform CI.

#![forbid(unsafe_code)]

pub mod atomic;
pub mod error;
pub mod migration;
pub mod records;
pub mod secret;
pub mod service;
pub mod watch;
pub(crate) mod yaml_edit;

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::fmt;
use std::fs;
use std::io::{ErrorKind, Read};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, Weak};

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

use harness_caps::Cap;
use harness_config::{parse_yaml_bounded, ConfigValue, YamlLimits};
use harness_credentials::{CredentialKey, CredentialRecordShape};
pub use harness_credentials::{
    CredentialInfo, CredentialRecordEntry, CredentialRecordInfo, CredentialRecordKind,
    DEFAULT_GRANT_JSON_LIMITS, MAX_CREDENTIAL_VALUE_BYTES, MAX_RECORD_ENV_ENTRIES,
};
pub use harness_credentials_local::{
    CredentialsDocumentIssue, LocalCredentialSource, MigratedDocument,
    ValidatedCredentialsDocument, CREDENTIALS_FILENAME, DOCUMENT_LOCK_WAIT_MS, DOCUMENT_VERSION,
    MAX_DOCUMENT_BYTES, MAX_RECORDS_ENTRIES, MAX_REFS_ENTRIES, MAX_SPEC_PATH_BYTES,
};
#[cfg(unix)]
use harness_credentials_local::{check_owner_only, PlatformKind};
use harness_credentials_local::{format_backup_path_candidate, validate_credentials_document};
pub use harness_host_fs::{
    DEFAULT_LOCK_WAIT_MS, FILE_LOCK_TIMEOUT_CODE, MAX_LOCK_WAIT_MS, MAX_TMP_CREATE_ATTEMPTS,
};
use harness_host_fs::FileLockOptions;
pub use harness_launch_environment::{
    LaunchEnvironmentSnapshot, LaunchEnvironmentSource, DSH_LAUNCH_ENVIRONMENT_KEY,
};
use harness_types::{
    parse_json_with_limits, push_checked_json, push_escaped_json, JsonErrorKind, JsonLimits,
    JsonValue,
};

pub use error::{CredentialsHostError, CredentialsHostErrorCode};
pub use migration::render_flat_layout_migration;
pub use records::CredentialRecord;
pub use secret::{ResolvedSecret, SecretValue};
pub use service::{
    CredentialsService, ListenerGuard, RecordUpdatedEvent, ReferenceUpdatedEvent,
    CREDENTIALS_SERVICE_NAME, MAX_EVENT_LISTENERS, RECORD_UPDATED_EVENT, REFERENCE_UPDATED_EVENT,
};
pub use watch::{
    validate_watch_options, ShapeWatchCallback, ShapeWatchEvent, ShapeWatchHandle,
    ShapeWatchOptions, DEFAULT_WATCH_DEBOUNCE_MS, DEFAULT_WATCH_POLL_INTERVAL_MS,
    MAX_WATCH_DEBOUNCE_MS, MAX_WATCH_POLL_INTERVAL_MS, MIN_WATCH_POLL_INTERVAL_MS,
};
use watch::{spawn_shape_watcher, ContentFingerprint, WatcherBaseline};

/// Constant source label passed to `harness_config::parse_yaml_bounded` (never the file path).
pub(crate) const YAML_SOURCE_LABEL: &str = "credentials";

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
    lock_wait_ms: u64,
    watcher_baselines: Mutex<Vec<Weak<WatcherBaseline>>>,
}

impl fmt::Debug for CredentialsFileStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CredentialsFileStore")
            .field("path_bytes", &self.path.as_os_str().as_encoded_bytes().len())
            .field("max_document_bytes", &self.max_document_bytes)
            .field("lock_wait_ms", &self.lock_wait_ms)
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
            lock_wait_ms: DOCUMENT_LOCK_WAIT_MS,
            watcher_baselines: Mutex::new(Vec::new()),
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
            lock_wait_ms: DOCUMENT_LOCK_WAIT_MS,
            watcher_baselines: Mutex::new(Vec::new()),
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

    /// Override the bounded writer lock wait duration (`0..=MAX_LOCK_WAIT_MS`,
    /// default [`DOCUMENT_LOCK_WAIT_MS`] = `30_000`).
    pub fn with_lock_wait_ms(mut self, wait_ms: u64) -> Result<Self, CredentialsHostError> {
        let location = "harness-credentials-local-host::CredentialsFileStore::with_lock_wait_ms";
        if wait_ms > MAX_LOCK_WAIT_MS {
            return Err(CredentialsHostError::new(
                CredentialsHostErrorCode::LimitExceeded,
                format!("lock_wait_ms <= {MAX_LOCK_WAIT_MS}"),
                format!("lock_wait_ms={wait_ms}"),
                location,
                "configure lock_wait_ms within 0..=MAX_LOCK_WAIT_MS",
            ));
        }
        self.lock_wait_ms = wait_ms;
        Ok(self)
    }

    /// Borrow the configured credentials document path.
    pub fn path(&self) -> &Path {
        &self.path
    }

    pub(crate) fn max_document_bytes_value(&self) -> usize {
        self.max_document_bytes
    }

    pub(crate) fn json_limits_value(&self) -> JsonLimits {
        self.json_limits
    }

    pub(crate) fn lock_wait_ms_value(&self) -> u64 {
        self.lock_wait_ms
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
        let (doc, _) = self.load_shape_with_fingerprint(location)?;
        Ok(doc)
    }

    fn load_shape_with_fingerprint(
        &self,
        location: &'static str,
    ) -> Result<(ValidatedCredentialsDocument, Option<ContentFingerprint>), CredentialsHostError> {
        let Some((bytes, fp)) = probe_raw_bytes(&self.path, self.max_document_bytes, location)?
        else {
            return Ok((ValidatedCredentialsDocument::empty(), None));
        };
        let validated =
            parse_and_validate_bytes(bytes, self.max_document_bytes, self.json_limits, location)?;
        Ok((validated, Some(fp)))
    }

    /// Watch the credentials document and deliver non-secret shape projections
    /// ([`ShapeWatchEvent::Changed`]) or code-only reload errors
    /// ([`ShapeWatchEvent::Error`]) (`index.ts:692-740,950-970`).
    ///
    /// - Validates `options` (`poll_interval_ms` in `10..=60_000`, `debounce_ms`
    ///   in `0..=60_000`) before touching the filesystem.
    /// - Performs synchronous initial load (`loadInitial` semantics); an invalid
    ///   or insecure existing file fails immediately without spawning a thread.
    /// - Runs one `ready` reconcile pass before returning [`ShapeWatchHandle`] to
    ///   close the race between initial load and watcher startup.
    /// - Suppresses unchanged content and self-writes from [`Self::write_shape`]
    ///   using a one-way SHA-256 content fingerprint (never caching raw secrets).
    /// - Preserves the last-good baseline on reload errors so subsequent repairs
    ///   emit `Changed`; deletion emits `Changed(empty)` and recreation emits
    ///   `Changed`.
    /// - Callback panics are isolated via `catch_unwind` so the watcher thread is
    ///   never poisoned and continues observing until [`ShapeWatchHandle::close`].
    pub fn watch_shape(
        &self,
        options: ShapeWatchOptions,
        callback: impl Fn(ShapeWatchEvent) + Send + Sync + 'static,
    ) -> Result<ShapeWatchHandle, CredentialsHostError> {
        let location =
            "harness-credentials-local-host::CredentialsFileStore::watch_shape (credentials-local/src/index.ts:692-740,950-970)";
        validate_watch_options(options, location)?;

        let (_initial_doc, initial_fp) = self.load_shape_with_fingerprint(location)?;
        let baseline = Arc::new(WatcherBaseline::new(initial_fp));
        self.register_watcher_baseline(&baseline);

        spawn_shape_watcher(
            self.path.clone(),
            self.max_document_bytes,
            self.json_limits,
            options,
            baseline,
            Box::new(callback),
            location,
        )
    }

    fn register_watcher_baseline(&self, baseline: &Arc<WatcherBaseline>) {
        let mut guard = self
            .watcher_baselines
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.retain(|w| w.strong_count() > 0);
        guard.push(Arc::downgrade(baseline));
    }

    pub(crate) fn notify_watchers_begin_self_write(&self, fp: ContentFingerprint) {
        let mut guard = self
            .watcher_baselines
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.retain(|w| match w.upgrade() {
            Some(b) => {
                b.begin_self_write(fp);
                true
            }
            None => false,
        });
    }

    pub(crate) fn notify_watchers_commit_self_write(&self, fp: ContentFingerprint) {
        let mut guard = self
            .watcher_baselines
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.retain(|w| match w.upgrade() {
            Some(b) => {
                b.commit_self_write(fp);
                true
            }
            None => false,
        });
    }

    pub(crate) fn notify_watchers_abort_self_write(&self) {
        let mut guard = self
            .watcher_baselines
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.retain(|w| match w.upgrade() {
            Some(b) => {
                b.abort_self_write();
                true
            }
            None => false,
        });
    }

    /// Atomically write a shape-only ambient credentials document (`0o600` file,
    /// `0o700` parent directory on Unix) while holding the cross-process sibling
    /// writer lock (`index.ts:803-945`, `atomic-write/src/index.ts:47-84,252-287`).
    ///
    /// Overwrite protection: if a file already exists at `self.path`, it is
    /// inspected under the writer lock before modifying anything and refused
    /// fail-closed whenever it is a symlink, has insecure permissions, fails
    /// validation, or contains any `refs`, non-ambient record, or unknown
    /// top-level key.
    pub fn write_shape(&self, shape: &CredentialsShape) -> Result<(), CredentialsHostError> {
        let location =
            "harness-credentials-local-host::CredentialsFileStore::write_shape (credentials-local/src/index.ts:803-945, atomic-write/src/index.ts:47-84,252-287)";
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
        // Ensure parent exists (`mkdir(dirname, { recursive: true, mode: 0o700 })`,
        // `index.ts:803,871`) while rejecting an immediate symlink parent first.
        harness_host_fs::ensure_owner_only_dir(parent, location)
            .map_err(|e| CredentialsHostError::from_host_fs_err(e, location))?;

        let lock = harness_host_fs::acquire_file_lock(
            &self.path,
            FileLockOptions::with_wait_ms(self.lock_wait_ms),
            location,
        )
        .map_err(|e| CredentialsHostError::from_host_fs_err(e, location))?;

        let result = (|| -> Result<(), CredentialsHostError> {
            // Overwrite protection: inspect existing target under lock before modifying anything.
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
            let rendered_fp = ContentFingerprint::of(rendered.as_bytes());
            self.notify_watchers_begin_self_write(rendered_fp);

            match harness_host_fs::write_owner_only_atomic(
                &self.path,
                parent,
                rendered.as_bytes(),
                location,
            ) {
                Ok(()) => {
                    self.notify_watchers_commit_self_write(rendered_fp);
                    Ok(())
                }
                Err(e) => {
                    self.notify_watchers_abort_self_write();
                    Err(CredentialsHostError::from_host_fs_err(e, location))
                }
            }
        })();
        lock.release();
        result
    }

    /// Move an existing credentials document aside to
    /// `<path>.bak-<stamp_ms>` (or `<path>.bak-<stamp_ms>-<ordinal>` on
    /// collision) while holding the cross-process sibling writer lock,
    /// preserving file content and permission bits and syncing the parent
    /// directory on POSIX (`document-recovery.ts:216-237`).
    ///
    /// - Missing file (or missing parent directory) returns `Ok(None)`.
    /// - Symlink target or parent fails closed with [`CredentialsHostErrorCode::SymlinkRejected`].
    /// - Writer lock timeout fails closed with [`CredentialsHostErrorCode::LockTimeout`].
    /// - `stamp_ms` is caller-injected (no clock read).
    pub fn reset_aside(&self, stamp_ms: u64) -> Result<Option<PathBuf>, CredentialsHostError> {
        let location =
            "harness-credentials-local-host::CredentialsFileStore::reset_aside (credentials-local/src/document-recovery.ts:216-237)";
        let parent = self.path.parent().ok_or_else(|| {
            CredentialsHostError::new(
                CredentialsHostErrorCode::InvalidPath,
                "credentials path with explicit parent directory",
                "parent=none",
                location,
                "construct CredentialsFileStore with an explicit parent directory",
            )
        })?;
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

        match fs::symlink_metadata(parent) {
            Ok(_) => {}
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
            Err(e) => {
                return Err(CredentialsHostError::reset_failed_io(
                    "lstat credentials parent directory",
                    &e,
                    location,
                ));
            }
        }

        let lock = harness_host_fs::acquire_file_lock(
            &self.path,
            FileLockOptions::with_wait_ms(self.lock_wait_ms),
            location,
        )
        .map_err(|err| {
            let mapped = CredentialsHostError::from_host_fs_err(err, location);
            if matches!(
                mapped.code,
                CredentialsHostErrorCode::SymlinkRejected | CredentialsHostErrorCode::LockTimeout
            ) {
                mapped
            } else {
                CredentialsHostError::new(
                    CredentialsHostErrorCode::DocumentResetFailed,
                    mapped.expected,
                    mapped.found,
                    location,
                    "ensure the parent directory is writable and rename the credentials file aside manually",
                )
            }
        })?;

        let result = (|| -> Result<Option<PathBuf>, CredentialsHostError> {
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
                    format!(
                        "free backup path within {MAX_RESET_COLLISION_ATTEMPTS} collision retries"
                    ),
                    format!("collision_attempts={MAX_RESET_COLLISION_ATTEMPTS}"),
                    location,
                    "clean stale .bak files in the credentials directory or use a newer stamp_ms",
                ));
            };

            fs::rename(&self.path, &backup).map_err(|e| {
                CredentialsHostError::reset_failed_io(
                    "rename credentials document aside",
                    &e,
                    location,
                )
            })?;

            harness_host_fs::fsync_directory(parent, location).map_err(|err| {
                CredentialsHostError::new(
                    CredentialsHostErrorCode::DocumentResetFailed,
                    err.expected,
                    err.found,
                    location,
                    "backup rename succeeded but parent directory fsync failed; inspect host filesystem",
                )
            })?;

            Ok(Some(backup))
        })();
        lock.release();
        result
    }

    /// Explicitly consume this store handle (Blood `ownership.txt:39-48` Invariant #4).
    pub fn close(self) {}
}

/// Bounded read of raw credentials bytes preserving strict `reject_symlink_parent`
/// -> `lstat` -> `check_owner_only` -> `open_readonly_nofollow` (`O_NOFOLLOW`) ->
/// `fstat` -> `check_owner_only` -> `take(max + 1)` ordering.
pub(crate) fn probe_raw_bytes(
    path: &Path,
    max_document_bytes: usize,
    location: &'static str,
) -> Result<Option<(Vec<u8>, ContentFingerprint)>, CredentialsHostError> {
    if let Some(parent) = path.parent() {
        harness_host_fs::reject_symlink_parent(parent, location)
            .map_err(|e| CredentialsHostError::from_host_fs_err(e, location))?;
    }
    let lmeta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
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

    let max_u64 = max_document_bytes as u64;
    if lmeta.len() > max_u64 {
        return Err(CredentialsHostError::new(
            CredentialsHostErrorCode::LimitExceeded,
            format!("credentials document <= {max_document_bytes} bytes"),
            format!("file_bytes={}", lmeta.len()),
            location,
            "reduce credentials document size within MAX_DOCUMENT_BYTES",
        ));
    }

    let Some(file) = harness_host_fs::open_readonly_nofollow(path, location)
        .map_err(|e| CredentialsHostError::from_host_fs_err(e, location))?
    else {
        return Ok(None);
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
            format!("credentials document <= {max_document_bytes} bytes"),
            format!("file_bytes={}", meta.len()),
            location,
            "reduce credentials document size within MAX_DOCUMENT_BYTES",
        ));
    }

    let read_cap = max_u64.checked_add(1).ok_or_else(|| {
        CredentialsHostError::new(
            CredentialsHostErrorCode::LimitExceeded,
            "max_document_bytes < u64::MAX",
            "max_document_bytes=u64::MAX",
            location,
            "configure max_document_bytes below u64::MAX",
        )
    })?;
    let initial_cap = usize::try_from(meta.len())
        .unwrap_or(max_document_bytes)
        .min(max_document_bytes);
    let mut bytes = Vec::with_capacity(initial_cap);
    file.take(read_cap)
        .read_to_end(&mut bytes)
        .map_err(|e| {
            CredentialsHostError::from_io(
                "read credentials document",
                &e,
                location,
                "verify credentials file is readable",
            )
        })?;
    if bytes.len() > max_document_bytes {
        return Err(CredentialsHostError::new(
            CredentialsHostErrorCode::LimitExceeded,
            format!("credentials document <= {max_document_bytes} bytes"),
            format!("file_bytes>{max_document_bytes}"),
            location,
            "reduce credentials document size within MAX_DOCUMENT_BYTES",
        ));
    }

    let fp = ContentFingerprint::of(&bytes);
    Ok(Some((bytes, fp)))
}

pub(crate) fn parse_and_validate_bytes(
    bytes: Vec<u8>,
    max_document_bytes: usize,
    json_limits: JsonLimits,
    location: &'static str,
) -> Result<ValidatedCredentialsDocument, CredentialsHostError> {
    let Some((_config, parsed)) =
        parse_bytes_to_config_and_json(bytes, max_document_bytes, json_limits, location)?
    else {
        return Ok(ValidatedCredentialsDocument::empty());
    };
    validate_credentials_document(&parsed, None)
        .map_err(|err| CredentialsHostError::from_local_err(err, location))
}

pub(crate) fn parse_bytes_to_config_and_json(
    bytes: Vec<u8>,
    max_document_bytes: usize,
    json_limits: JsonLimits,
    location: &'static str,
) -> Result<Option<(ConfigValue, JsonValue)>, CredentialsHostError> {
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
    let result = parse_text_to_config_and_json(&text, max_document_bytes, json_limits, location);
    secret::overwrite_string_best_effort(text);
    result
}

pub(crate) fn parse_text_to_config_and_json(
    text: &str,
    max_document_bytes: usize,
    json_limits: JsonLimits,
    location: &'static str,
) -> Result<Option<(ConfigValue, JsonValue)>, CredentialsHostError> {
    if text.trim().is_empty() {
        return Ok(None);
    }

    let strict_limits = json_limits.with_strict_duplicate_keys(true);
    match parse_json_with_limits(text, strict_limits) {
        Ok(json) => {
            if matches!(json, JsonValue::Null) {
                return Ok(None);
            }
            let config = json_value_to_config(&json, json_limits, location)?;
            return Ok(Some((config, json)));
        }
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
        max_bytes: max_document_bytes.min(json_limits.max_bytes),
        max_depth: json_limits.max_depth,
        max_aliases: DEFAULT_YAML_MAX_ALIASES,
        max_expanded_nodes: json_limits.max_nodes,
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
    if matches!(config_val, ConfigValue::Null) {
        return Ok(None);
    }
    let json_val = config_value_to_json(&config_val, json_limits, location)?;
    Ok(Some((config_val, json_val)))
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

pub(crate) fn config_value_to_json(
    value: &ConfigValue,
    limits: JsonLimits,
    location: &'static str,
) -> Result<JsonValue, CredentialsHostError> {
    let mut nodes: usize = 0;
    config_value_to_json_inner(value, 0, &mut nodes, limits, location)
}

fn config_value_to_json_inner(
    value: &ConfigValue,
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
        ConfigValue::Bool(b) => Ok(JsonValue::Bool(*b)),
        ConfigValue::Int(n) => Ok(JsonValue::Int(*n)),
        ConfigValue::String(s) => Ok(JsonValue::String(s.clone())),
        // YAML non-finite floats (.inf/.nan) project to non-finite Float so
        // validate_credentials_document rejects them in typed positions
        // (version -> Version issue, refs value -> non-string entry) exactly
        // like upstream, while ignored top-level keys stay ignored. They are
        // never re-encoded: encode_json_with_options rejects NonFiniteFloat.
        ConfigValue::Real(s) => Ok(JsonValue::Float(parse_yaml_real(s))),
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
                out.insert(k.clone(), converted);
            }
            Ok(JsonValue::Object(out))
        }
    }
}

pub(crate) fn json_value_to_config(
    value: &JsonValue,
    limits: JsonLimits,
    location: &'static str,
) -> Result<ConfigValue, CredentialsHostError> {
    let mut nodes: usize = 0;
    json_value_to_config_inner(value, 0, &mut nodes, limits, location)
}

fn json_value_to_config_inner(
    value: &JsonValue,
    depth: usize,
    nodes: &mut usize,
    limits: JsonLimits,
    location: &'static str,
) -> Result<ConfigValue, CredentialsHostError> {
    if depth > limits.max_depth {
        return Err(CredentialsHostError::new(
            CredentialsHostErrorCode::LimitExceeded,
            format!("JSON nesting depth <= {}", limits.max_depth),
            format!("depth={depth}"),
            location,
            "reduce nesting depth in credentials document",
        ));
    }
    *nodes = nodes.checked_add(1).ok_or_else(|| {
        CredentialsHostError::new(
            CredentialsHostErrorCode::LimitExceeded,
            format!("JSON node count <= {}", limits.max_nodes),
            "nodes=overflow",
            location,
            "reduce complexity in credentials document",
        )
    })?;
    if *nodes > limits.max_nodes {
        return Err(CredentialsHostError::new(
            CredentialsHostErrorCode::LimitExceeded,
            format!("JSON node count <= {}", limits.max_nodes),
            format!("nodes={}", *nodes),
            location,
            "reduce node count in credentials document",
        ));
    }
    match value {
        JsonValue::Null => Ok(ConfigValue::Null),
        JsonValue::Bool(b) => Ok(ConfigValue::Bool(*b)),
        JsonValue::Int(n) => Ok(ConfigValue::Int(*n)),
        JsonValue::Float(f) => {
            if !f.is_finite() {
                return Err(CredentialsHostError::invalid_document(
                    CredentialsDocumentIssue::Content,
                    "finite JSON numbers in credentials document",
                    "non_finite_float",
                    location,
                ));
            }
            let mut s = f.to_string();
            if !s.contains('.') && !s.contains('e') && !s.contains('E') {
                s.push_str(".0");
            }
            Ok(ConfigValue::Real(s))
        }
        JsonValue::String(s) => Ok(ConfigValue::String(s.clone())),
        JsonValue::Array(items) => {
            let next_depth = depth.checked_add(1).ok_or_else(|| {
                CredentialsHostError::new(
                    CredentialsHostErrorCode::LimitExceeded,
                    format!("JSON nesting depth <= {}", limits.max_depth),
                    "depth=overflow",
                    location,
                    "reduce nesting depth in credentials document",
                )
            })?;
            if next_depth > limits.max_depth {
                return Err(CredentialsHostError::new(
                    CredentialsHostErrorCode::LimitExceeded,
                    format!("JSON nesting depth <= {}", limits.max_depth),
                    format!("depth={next_depth}"),
                    location,
                    "reduce nesting depth in credentials document",
                ));
            }
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                out.push(json_value_to_config_inner(
                    item, next_depth, nodes, limits, location,
                )?);
            }
            Ok(ConfigValue::Seq(out))
        }
        JsonValue::Object(map) => {
            let next_depth = depth.checked_add(1).ok_or_else(|| {
                CredentialsHostError::new(
                    CredentialsHostErrorCode::LimitExceeded,
                    format!("JSON nesting depth <= {}", limits.max_depth),
                    "depth=overflow",
                    location,
                    "reduce nesting depth in credentials document",
                )
            })?;
            if next_depth > limits.max_depth {
                return Err(CredentialsHostError::new(
                    CredentialsHostErrorCode::LimitExceeded,
                    format!("JSON nesting depth <= {}", limits.max_depth),
                    format!("depth={next_depth}"),
                    location,
                    "reduce nesting depth in credentials document",
                ));
            }
            let mut out = BTreeMap::new();
            for (k, v) in map {
                let converted =
                    json_value_to_config_inner(v, next_depth, nodes, limits, location)?;
                out.insert(k.clone(), converted);
            }
            Ok(ConfigValue::Map(out))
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
