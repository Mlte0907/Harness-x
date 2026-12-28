//! `harness-identity-local` — Host-filesystem persistence for DeepSeek
//! `anonymous-user-id`: `<home>/.anonymous-user-id` bare UUID line get-or-create,
//! exclusive-create conflict settlement, best-effort unwritable-home fallback,
//! and explicit per-home in-memory memo cache.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/identity/anonymous-user-id/src/index.ts:18-20`
//!     (`ANONYMOUS_USER_ID_FILE_NAME = '.anonymous-user-id'`, `UUID_PATTERN`)
//!   - `upstream/dsh/packages/identity/anonymous-user-id/src/index.ts:30-44`
//!     (per-path memo, `readPersistedId` absent/corrupt -> `undefined`)
//!   - `upstream/dsh/packages/identity/anonymous-user-id/src/index.ts:56-89`
//!     (`getOrCreateAnonymousUserId`: adopt persisted without generating,
//!     `mkdirSync(recursive)` + `wx` (`O_EXCL`) write `<id>\n`, conflict reread
//!     adopting concurrent winner or overwriting corrupt file, best-effort
//!     in-memory return when home is unwritable)
//!   - Reuses pure parsing & decision logic from `crates/harness-anonymous-user-id/src/lib.rs`
//!     (`parse_persisted_id`, `resolve_anonymous_user_id`,
//!     `settle_exclusive_create_conflict`, `AnonymousUserId`, `PersistPlan`).
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/packages.txt:27-30` & `AGENTS.md` §4 Invariant #2
//!     (`declared_caps() -> vec![Cap::Fs]`; UUID generator is caller-injected so
//!     no ambient RNG or custom crypto-impersonating RNG exists here)
//!   - `upstream/blood-guide/effects.txt:5-23` & Invariant #3 (explicit `home`
//!     path and explicit [`AnonymousUserIdCache`] injection; zero `env`, `cwd`,
//!     or global static state)
//!   - `upstream/blood-guide/ownership.txt:39-48` (linear-style temp-file cleanup
//!     guard on atomic overwrite)
//!   - `upstream/blood-guide/style.txt:36-46` & `traps.txt:19-28` (closed error
//!     enum, Bar v2 stat-before-read size cap, bounded memo cap, zero panics on
//!     public APIs, redacted `Debug` and error fields never echoing full UUIDs)
//! - **Known differences** (`docs/tasks/M2-batch34.yaml`):
//!   - Upstream `resolveDshHome(undefined, options.env ?? process.env)` and
//!     Cordis integration are deferred to the host assembly batch; `home: &Path`
//!     is explicitly injected with no `env`/`cwd` default.
//!   - Upstream defaults `options.randomUUID` to `node:crypto.randomUUID`; here
//!     the generator is always caller-injected (no custom RNG algorithm is
//!     invented, and `declared_caps()` declares `[Cap::Fs]`).
//!   - Upstream keeps a module-level `const memo = new Map<string, AnonymousUserId>()`;
//!     here memoization is an explicit, bounded [`AnonymousUserIdCache`] struct
//!     with identical per-home semantics and zero hidden global state.
//!   - Upstream's overwrite fallback (`index.ts:78`) uses `writeFileSync`; here
//!     the overwrite fallback stages a sibling `O_EXCL` `0o600` temp file +
//!     `sync_all` + `rename` so symlinks are never followed and corrupt files are
//!     replaced atomically (remaining best-effort on unwritable homes).

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fmt;
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{self, ErrorKind, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};

pub use harness_anonymous_user_id::{
    AnonymousUserId, ANONYMOUS_USER_ID_FILE_NAME, MAX_PERSISTED_INPUT_BYTES, UUID_LEN,
};
use harness_anonymous_user_id::{
    resolve_anonymous_user_id, settle_exclusive_create_conflict, AnonymousUserIdError,
    AnonymousUserIdErrorCode, PersistPlan,
};
use harness_caps::Cap;
use harness_types::{ErrorCode, HarnessError};

/// Bar v2 cap on `home` path byte length accepted by `harness-identity-local`.
pub const MAX_HOME_PATH_BYTES: usize = 4096;

/// Bar v2 cap on distinct home entries held by [`AnonymousUserIdCache`].
pub const MAX_MEMO_ENTRIES: usize = 1024;

/// Bar v2 upper bound on sibling temp-file `O_EXCL` creation retries during
/// atomic overwrite of a corrupt `.anonymous-user-id` file.
pub const MAX_TMP_CREATE_ATTEMPTS: usize = 16;

static OVERWRITE_TMP_SEQ: AtomicU64 = AtomicU64::new(1);

/// Host capabilities required by this crate (Invariant #2).
///
/// The UUID generator is caller-injected (no ambient RNG), so only `Cap::Fs`
/// is required.
pub fn declared_caps() -> Vec<Cap> {
    vec![Cap::Fs]
}

/// Closed machine-routable error codes for `harness-identity-local`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum IdentityLocalErrorCode {
    /// Caller supplied an empty, NUL-containing, or oversized `home` path.
    InvalidHome,
    /// Injected generator produced a string that is not a valid 8-4-4-4-12 UUID.
    InvalidGeneratedUuid,
    /// Injected generator produced a string exceeding [`MAX_PERSISTED_INPUT_BYTES`].
    InputTooLarge,
    /// Invalid configuration parameter (e.g. zero or oversized cache capacity).
    InvalidConfig,
}

impl IdentityLocalErrorCode {
    /// All error code variants in declaration order.
    pub const ALL: [Self; 4] = [
        Self::InvalidHome,
        Self::InvalidGeneratedUuid,
        Self::InputTooLarge,
        Self::InvalidConfig,
    ];

    /// Stable uppercase wire string.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InvalidHome => "INVALID_HOME",
            Self::InvalidGeneratedUuid => "INVALID_GENERATED_UUID",
            Self::InputTooLarge => "INPUT_TOO_LARGE",
            Self::InvalidConfig => "INVALID_CONFIG",
        }
    }

    /// Parse one wire error code string.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "INVALID_HOME" => Some(Self::InvalidHome),
            "INVALID_GENERATED_UUID" => Some(Self::InvalidGeneratedUuid),
            "INPUT_TOO_LARGE" => Some(Self::InputTooLarge),
            "INVALID_CONFIG" => Some(Self::InvalidConfig),
            _ => None,
        }
    }
}

impl fmt::Display for IdentityLocalErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Structured five-field error emitted by `harness-identity-local` (`AGENTS.md` §6).
///
/// Never carries raw UUID values or file contents in any field or `Debug` output.
#[derive(Clone, PartialEq, Eq)]
pub struct IdentityLocalError {
    /// Machine-routable failure class.
    pub code: IdentityLocalErrorCode,
    /// Expected precondition.
    pub expected: String,
    /// Redacted observation (lengths/counts only).
    pub found: String,
    /// Module/function and DSH upstream provenance.
    pub location: &'static str,
    /// Actionable remediation hint.
    pub fix_hint: &'static str,
}

impl IdentityLocalError {
    /// Construct a structured [`IdentityLocalError`].
    pub fn new(
        code: IdentityLocalErrorCode,
        expected: impl Into<String>,
        found: impl Into<String>,
        location: &'static str,
        fix_hint: &'static str,
    ) -> Self {
        Self {
            code,
            expected: expected.into(),
            found: found.into(),
            location,
            fix_hint,
        }
    }

    fn from_anonymous_err(err: AnonymousUserIdError) -> Self {
        let code = match err.code {
            AnonymousUserIdErrorCode::InvalidUuid => IdentityLocalErrorCode::InvalidGeneratedUuid,
            AnonymousUserIdErrorCode::InputTooLarge => IdentityLocalErrorCode::InputTooLarge,
        };
        Self {
            code,
            expected: err.expected,
            found: err.found,
            location: err.location,
            fix_hint: err.fix_hint,
        }
    }

    /// Convert into a workspace-standard five-field [`HarnessError`].
    pub fn into_harness_error(self) -> HarnessError {
        let err_code = match self.code {
            IdentityLocalErrorCode::InvalidHome => ErrorCode::InvalidPath,
            IdentityLocalErrorCode::InvalidGeneratedUuid
            | IdentityLocalErrorCode::InputTooLarge => ErrorCode::InvalidId,
            IdentityLocalErrorCode::InvalidConfig => ErrorCode::InvalidInput,
        };
        HarnessError::new(
            err_code,
            self.expected,
            self.found,
            self.location,
            self.fix_hint,
        )
    }
}

impl fmt::Debug for IdentityLocalError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IdentityLocalError")
            .field("code", &self.code)
            .field("expected_len", &self.expected.len())
            .field("found", &self.found)
            .field("location", &self.location)
            .finish()
    }
}

impl fmt::Display for IdentityLocalError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "[{}] at {}: expected {}, found {} (hint: {})",
            self.code, self.location, self.expected, self.found, self.fix_hint
        )
    }
}

impl std::error::Error for IdentityLocalError {}

/// Provenance of the returned anonymous user id (`index.ts:58-88`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum IdentitySource {
    /// Served directly from the explicit in-memory [`AnonymousUserIdCache`]
    /// without reading disk or invoking the generator (`index.ts:58-59`).
    Memo,
    /// Adopted from an existing valid `<home>/.anonymous-user-id` file
    /// without invoking the generator (`index.ts:61-62`).
    Persisted,
    /// Minted from the injected generator because the file was absent or corrupt
    /// (`index.ts:63-85`).
    Generated,
    /// Adopted from a concurrent process's valid write after `O_EXCL` conflicted
    /// (`index.ts:74-75`).
    ConcurrentWinner,
}

/// Detailed resolution outcome returned by [`get_or_create_detailed`] and
/// [`AnonymousUserIdCache::get_or_create_detailed`].
///
/// `Debug` redacts the full UUID via [`AnonymousUserId`]'s length-only `Debug`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdentityResolutionOutcome {
    /// Validated anonymous user id (length-only `Debug`).
    pub id: AnonymousUserId,
    /// Where the id came from.
    pub source: IdentitySource,
    /// Whether the id was observed on or durably written to disk (`false` when
    /// returning an in-memory best-effort id on an unwritable home).
    pub persisted: bool,
}

#[derive(Clone, PartialEq, Eq)]
struct CachedIdentity {
    id: AnonymousUserId,
    persisted: bool,
}

/// Explicit per-home in-memory memo cache replacing upstream's module-level
/// `memo` map (`index.ts:30-31,58-59,87`) with zero hidden global state.
///
/// Keyed by `<home>/.anonymous-user-id` path; bounded by `max_entries`
/// (default [`MAX_MEMO_ENTRIES`]). `Debug` prints only entry count and cap,
/// never any cached UUIDs.
#[derive(Clone, PartialEq, Eq)]
pub struct AnonymousUserIdCache {
    entries: BTreeMap<PathBuf, CachedIdentity>,
    max_entries: usize,
}

impl Default for AnonymousUserIdCache {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for AnonymousUserIdCache {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AnonymousUserIdCache")
            .field("entries_len", &self.entries.len())
            .field("max_entries", &self.max_entries)
            .finish()
    }
}

impl AnonymousUserIdCache {
    /// Construct an empty cache bounded by [`MAX_MEMO_ENTRIES`].
    pub const fn new() -> Self {
        Self {
            entries: BTreeMap::new(),
            max_entries: MAX_MEMO_ENTRIES,
        }
    }

    /// Construct an empty cache with a custom cap in `1..=MAX_MEMO_ENTRIES`.
    pub fn with_max_entries(max_entries: usize) -> Result<Self, IdentityLocalError> {
        let location = "harness-identity-local::AnonymousUserIdCache::with_max_entries";
        if max_entries == 0 || max_entries > MAX_MEMO_ENTRIES {
            return Err(IdentityLocalError::new(
                IdentityLocalErrorCode::InvalidConfig,
                format!("max_entries in 1..={MAX_MEMO_ENTRIES}"),
                format!("max_entries={max_entries}"),
                location,
                "choose a positive cache capacity within MAX_MEMO_ENTRIES",
            ));
        }
        Ok(Self {
            entries: BTreeMap::new(),
            max_entries,
        })
    }

    /// Number of cached homes.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether the cache holds zero entries.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Look up a cached id for `home` without touching the filesystem.
    pub fn get(&self, home: &Path) -> Option<&AnonymousUserId> {
        let file = home.join(ANONYMOUS_USER_ID_FILE_NAME);
        self.entries.get(&file).map(|entry| &entry.id)
    }

    /// Remove all cached entries.
    pub fn clear(&mut self) {
        self.entries.clear();
    }

    /// Resolve or create the anonymous user id for `home`, consulting and
    /// populating this cache (`index.ts:56-89`).
    pub fn get_or_create<F>(
        &mut self,
        home: &Path,
        generate: F,
    ) -> Result<AnonymousUserId, IdentityLocalError>
    where
        F: FnOnce() -> String,
    {
        self.get_or_create_detailed(home, generate).map(|o| o.id)
    }

    /// Resolve or create the anonymous user id for `home` with full outcome
    /// metadata, consulting and populating this cache (`index.ts:56-89`).
    pub fn get_or_create_detailed<F>(
        &mut self,
        home: &Path,
        generate: F,
    ) -> Result<IdentityResolutionOutcome, IdentityLocalError>
    where
        F: FnOnce() -> String,
    {
        let location =
            "harness-identity-local::AnonymousUserIdCache::get_or_create_detailed (anonymous-user-id/src/index.ts:56-89)";
        validate_home_path(home, location)?;
        let file = home.join(ANONYMOUS_USER_ID_FILE_NAME);
        if let Some(cached) = self.entries.get(&file) {
            return Ok(IdentityResolutionOutcome {
                id: cached.id.clone(),
                source: IdentitySource::Memo,
                persisted: cached.persisted,
            });
        }

        let outcome = resolve_on_disk(home, &file, generate)?;
        if self.entries.len() < self.max_entries {
            self.entries.insert(
                file,
                CachedIdentity {
                    id: outcome.id.clone(),
                    persisted: outcome.persisted,
                },
            );
        }
        Ok(outcome)
    }
}

/// Resolve or create `<home>/.anonymous-user-id` directly without a memo cache
/// (`index.ts:56-89`).
///
/// - `home` is explicitly injected (no `env` or `cwd` fallback).
/// - `generate` is called ONLY when `<home>/.anonymous-user-id` is absent,
///   unreadable, oversized, or corrupt; invalid generated UUIDs fail closed
///   without touching disk.
/// - Persistence is best-effort: an unwritable `home` returns the validated
///   in-memory id rather than failing.
pub fn get_or_create<F>(home: &Path, generate: F) -> Result<AnonymousUserId, IdentityLocalError>
where
    F: FnOnce() -> String,
{
    get_or_create_detailed(home, generate).map(|o| o.id)
}

/// Resolve or create `<home>/.anonymous-user-id` directly, returning detailed
/// provenance and persistence status (`index.ts:56-89`).
pub fn get_or_create_detailed<F>(
    home: &Path,
    generate: F,
) -> Result<IdentityResolutionOutcome, IdentityLocalError>
where
    F: FnOnce() -> String,
{
    let location =
        "harness-identity-local::get_or_create_detailed (anonymous-user-id/src/index.ts:56-89)";
    validate_home_path(home, location)?;
    let file = home.join(ANONYMOUS_USER_ID_FILE_NAME);
    resolve_on_disk(home, &file, generate)
}

fn validate_home_path(home: &Path, location: &'static str) -> Result<(), IdentityLocalError> {
    let bytes = home.as_os_str().as_encoded_bytes();
    if bytes.is_empty() {
        return Err(IdentityLocalError::new(
            IdentityLocalErrorCode::InvalidHome,
            "explicit non-empty home directory path",
            "home_bytes=0",
            location,
            "inject an explicit home directory path rather than an empty path",
        ));
    }
    if bytes.len() > MAX_HOME_PATH_BYTES {
        return Err(IdentityLocalError::new(
            IdentityLocalErrorCode::InvalidHome,
            format!("home directory path <= {MAX_HOME_PATH_BYTES} bytes"),
            format!("home_bytes={}", bytes.len()),
            location,
            "shorten the injected home directory path within MAX_HOME_PATH_BYTES",
        ));
    }
    if bytes.contains(&0) {
        return Err(IdentityLocalError::new(
            IdentityLocalErrorCode::InvalidHome,
            "home directory path without NUL bytes",
            "contains_nul=true",
            location,
            "remove NUL bytes from the injected home directory path",
        ));
    }
    Ok(())
}

fn resolve_on_disk<F>(
    home: &Path,
    file: &Path,
    generate: F,
) -> Result<IdentityResolutionOutcome, IdentityLocalError>
where
    F: FnOnce() -> String,
{
    let persisted_text = read_persisted_text_bounded(file);
    let initial = resolve_anonymous_user_id(persisted_text.as_deref(), generate)
        .map_err(IdentityLocalError::from_anonymous_err)?;

    match initial.persist {
        PersistPlan::None => Ok(IdentityResolutionOutcome {
            id: initial.id,
            source: IdentitySource::Persisted,
            persisted: true,
        }),
        PersistPlan::WriteExclusive { content, .. } => {
            if write_exclusive_id(home, file, content.as_bytes()).is_ok() {
                return Ok(IdentityResolutionOutcome {
                    id: initial.id,
                    source: IdentitySource::Generated,
                    persisted: true,
                });
            }

            // `wx` failed: concurrent winner, pre-existing corrupt/symlink file,
            // or unwritable home (`index.ts:69-85`).
            let reread = read_persisted_text_bounded(file);
            let settled = settle_exclusive_create_conflict(initial.id, reread.as_deref());
            match settled.persist {
                PersistPlan::None => Ok(IdentityResolutionOutcome {
                    id: settled.id,
                    source: IdentitySource::ConcurrentWinner,
                    persisted: true,
                }),
                PersistPlan::Overwrite { content, .. } => {
                    let persisted = overwrite_atomic_best_effort(home, file, content.as_bytes());
                    Ok(IdentityResolutionOutcome {
                        id: settled.id,
                        source: IdentitySource::Generated,
                        persisted,
                    })
                }
                PersistPlan::WriteExclusive { .. } => Ok(IdentityResolutionOutcome {
                    id: settled.id,
                    source: IdentitySource::Generated,
                    persisted: false,
                }),
            }
        }
        PersistPlan::Overwrite { content, .. } => {
            let persisted = overwrite_atomic_best_effort(home, file, content.as_bytes());
            Ok(IdentityResolutionOutcome {
                id: initial.id,
                source: IdentitySource::Generated,
                persisted,
            })
        }
    }
}

/// Stat-before-read bounded reader for `<home>/.anonymous-user-id`
/// (`index.ts:33-44` + Bar v2): absent, non-regular, unreadable, oversized
/// (`> MAX_PERSISTED_INPUT_BYTES`), or non-UTF-8 files all return `None`
/// without loading oversized contents into memory.
fn read_persisted_text_bounded(file: &Path) -> Option<String> {
    let handle = File::open(file).ok()?;
    let meta = handle.metadata().ok()?;
    if !meta.is_file() {
        return None;
    }
    let max_u64 = MAX_PERSISTED_INPUT_BYTES as u64;
    if meta.len() > max_u64 {
        return None;
    }

    let initial_cap = usize::try_from(meta.len())
        .unwrap_or(MAX_PERSISTED_INPUT_BYTES)
        .min(MAX_PERSISTED_INPUT_BYTES);
    let mut bytes = Vec::with_capacity(initial_cap);
    handle
        .take(max_u64.saturating_add(1))
        .read_to_end(&mut bytes)
        .ok()?;
    if bytes.len() > MAX_PERSISTED_INPUT_BYTES {
        return None;
    }
    String::from_utf8(bytes).ok()
}

fn write_exclusive_id(home: &Path, file: &Path, content: &[u8]) -> io::Result<()> {
    let mut dir_builder = DirBuilder::new();
    dir_builder.recursive(true);
    #[cfg(unix)]
    dir_builder.mode(0o700);
    dir_builder.create(home)?;

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    opts.mode(0o600);
    let mut handle = opts.open(file)?;
    #[cfg(unix)]
    handle.set_permissions(fs::Permissions::from_mode(0o600))?;
    handle.write_all(content)?;
    handle.sync_all()?;
    drop(handle);
    best_effort_fsync_dir(home);
    Ok(())
}

#[must_use = "TmpGuard must be disarmed after rename or aborted on failure"]
struct TmpGuard {
    path: PathBuf,
    active: bool,
}

impl TmpGuard {
    fn new(path: PathBuf) -> Self {
        Self { path, active: true }
    }

    fn disarm(mut self) {
        self.active = false;
    }

    fn abort(mut self) {
        if self.active {
            let _ = fs::remove_file(&self.path);
            self.active = false;
        }
    }
}

impl Drop for TmpGuard {
    fn drop(&mut self) {
        if self.active {
            let _ = fs::remove_file(&self.path);
            self.active = false;
        }
    }
}

/// Best-effort atomic overwrite using sibling `O_EXCL` `0o600` tmp + `sync_all`
/// + `rename` so symlinks are replaced rather than followed (`index.ts:77-83`).
fn overwrite_atomic_best_effort(home: &Path, file: &Path, content: &[u8]) -> bool {
    let mut dir_builder = DirBuilder::new();
    dir_builder.recursive(true);
    #[cfg(unix)]
    dir_builder.mode(0o700);
    if dir_builder.create(home).is_err() {
        return false;
    }

    let pid = std::process::id();

    let mut opened: Option<(PathBuf, File)> = None;
    for attempt in 0..MAX_TMP_CREATE_ATTEMPTS {
        let seq = OVERWRITE_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let candidate = home.join(format!(
            ".anonymous-user-id.{pid:x}-{seq:x}-{attempt:x}.tmp"
        ));
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        opts.mode(0o600);
        match opts.open(&candidate) {
            Ok(f) => {
                opened = Some((candidate, f));
                break;
            }
            Err(e) if e.kind() == ErrorKind::AlreadyExists => continue,
            Err(_) => return false,
        }
    }
    let Some((tmp_path, mut handle)) = opened else {
        return false;
    };
    let guard = TmpGuard::new(tmp_path.clone());

    #[cfg(unix)]
    if handle
        .set_permissions(fs::Permissions::from_mode(0o600))
        .is_err()
    {
        drop(handle);
        guard.abort();
        return false;
    }
    if handle.write_all(content).is_err() || handle.sync_all().is_err() {
        drop(handle);
        guard.abort();
        return false;
    }
    drop(handle);

    if fs::rename(&tmp_path, file).is_err() {
        guard.abort();
        return false;
    }
    guard.disarm();
    best_effort_fsync_dir(home);
    true
}

fn best_effort_fsync_dir(dir: &Path) {
    #[cfg(unix)]
    if let Ok(handle) = File::open(dir) {
        let _ = handle.sync_all();
    }
    #[cfg(not(unix))]
    let _ = dir;
}
