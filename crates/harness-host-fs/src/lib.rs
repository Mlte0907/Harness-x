//! `harness-host-fs` — Shared host-filesystem primitives for HarnessX host
//! crates (`harness-settings-host`, `harness-credentials-local-host`, and
//! future host stores): owner-only `0o600` sibling atomic file replacement,
//! `0o700` parent directory creation, parent/file symlink rejection with
//! `O_NOFOLLOW`, POSIX parent directory `fsync`, stat+`take(max+1)` bounded
//! file reads, and cross-process sibling writer locks (`withFileLock`).
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/util/atomic-write/src/index.ts:47-84,87-287`
//!     (`WriteFileAtomicOptions { mode: 0o600, dirMode: 0o700 }`, `writeFileAtomic`:
//!     `mkdir(dirname, { recursive: true, mode: 0o700 })`, sibling `O_EXCL` (`wx`)
//!     temp file with `0o600`, atomic rename over target, cleanup temp on failure;
//!     `withFileLock`: sibling `<filename>.lock` `O_EXCL` `0o600` `<pid>\n`,
//!     exponential backoff `20..=200ms`, default wait `2_000ms`, `FILE_LOCK_TIMEOUT`,
//!     claim-serialized dead-holder takeover)
//!   - `upstream/dsh/packages/storage/storage-json/src/atomic.ts:18-51`
//!     (`sync_all()` + POSIX `fsyncDirectory`; Windows no-op)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/packages.txt:27-30` & `AGENTS.md` §4 Invariant #2
//!     (`declared_caps() -> vec![Cap::Fs]`)
//!   - `upstream/blood-guide/effects.txt:5-23` & Invariant #3 (explicit path
//!     parameters only; zero `env`, `cwd`, or wall-clock reads)
//!   - `upstream/blood-guide/ownership.txt:39-48` & Invariant #4 (`#[must_use]`
//!     consuming `TmpFileGuard` and [`FileLockGuard`] guarantee cleanup on every
//!     exit path)
//!   - `upstream/blood-guide/traps.txt:19-28` (Bar v2 checked arithmetic,
//!     bounded retry/wait caps, stat-before-read + `take(max+1)`, zero
//!     `unwrap`/`expect`/`panic`)
//! - **Known differences** (`docs/tasks/M2-batch37.yaml` M2-086, `docs/tasks/M2-batch38.yaml` M2-088):
//!   - Sibling temp names use `pid + atomic sequence + attempt` with bounded
//!     `O_EXCL` retries ([`MAX_TMP_CREATE_ATTEMPTS`]) instead of
//!     `crypto.randomBytes(6)`, avoiding ambient RNG or clock reads.
//!   - `O_NOFOLLOW` open hardening uses target-OS `cfg` constants on Linux and
//!     macOS (no `libc` dependency), mapping `ELOOP` to
//!     [`HostFsErrorCode::SymlinkRejected`]; other Unix targets and Windows fall
//!     back to `lstat` symlink checks (tracked in cross-platform CI).
//!   - Dead-holder lock takeover probes `/proc/<pid>` on Linux only; macOS/Windows/
//!     other Unix targets wait until timeout rather than guessing liveness.
//!   - Windows `fsync_directory` is a no-op (aligned with `atomic.ts:42-50`);
//!     real Windows host verification is tracked in cross-platform CI.

#![forbid(unsafe_code)]

pub mod error;
pub mod lock;

use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{self, ErrorKind, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};

use harness_caps::Cap;

pub use error::{HostFsError, HostFsErrorCode};
pub use lock::{
    acquire_file_lock, with_file_lock, FileLockGuard, FileLockOptions, DEFAULT_LOCK_WAIT_MS,
    FILE_LOCK_TIMEOUT_CODE, LOCK_RETRY_INITIAL_MS, LOCK_RETRY_MAX_MS, MAX_LOCK_WAIT_MS,
};

/// Bar v2 upper bound on sibling temp-file `O_EXCL` creation retries.
pub const MAX_TMP_CREATE_ATTEMPTS: usize = 16;

static HOST_FS_TMP_SEQ: AtomicU64 = AtomicU64::new(1);

/// Host capabilities required by this I/O-boundary crate (Invariant #2).
pub fn declared_caps() -> Vec<Cap> {
    vec![Cap::Fs]
}

#[must_use = "TmpFileGuard must be disarmed after rename or aborted on failure"]
struct TmpFileGuard {
    path: PathBuf,
    active: bool,
}

impl TmpFileGuard {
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

impl Drop for TmpFileGuard {
    fn drop(&mut self) {
        if self.active {
            let _ = fs::remove_file(&self.path);
            self.active = false;
        }
    }
}

/// Reject an immediate parent directory that is itself a symbolic link.
///
/// A missing parent (`NotFound`) is allowed (`Ok(())`) so callers can either
/// treat the target file as absent or create the directory via
/// [`ensure_owner_only_dir`].
pub fn reject_symlink_parent(parent: &Path, location: &'static str) -> Result<(), HostFsError> {
    match fs::symlink_metadata(parent) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(HostFsError::new(
                    HostFsErrorCode::SymlinkRejected,
                    "non-symlink parent directory",
                    "parent_is_symlink=true",
                    location,
                    "replace the symlinked parent directory with a real directory",
                ));
            }
            Ok(())
        }
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
        Err(e) => Err(HostFsError::from_io(
            "lstat parent directory",
            &e,
            location,
            "verify parent directory permissions and filesystem health",
        )),
    }
}

/// Reject a target file path that is itself a symbolic link.
///
/// Returns `Ok(false)` when `path` does not exist (`NotFound`), `Ok(true)` when
/// an entry exists and is not a symbolic link, `Err(SymlinkRejected)` when it
/// is a symbolic link, and `Err(IoError)` on other `lstat` failures.
pub fn reject_symlink_file(path: &Path, location: &'static str) -> Result<bool, HostFsError> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(HostFsError::new(
                    HostFsErrorCode::SymlinkRejected,
                    "non-symlink target file",
                    "is_symlink=true",
                    location,
                    "replace the symlink with a regular file",
                ));
            }
            Ok(true)
        }
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(false),
        Err(e) => Err(HostFsError::from_io(
            "lstat target file",
            &e,
            location,
            "verify parent directory permissions and filesystem health",
        )),
    }
}

/// Ensure `parent` exists as an owner-only (`0o700` on Unix) directory tree,
/// rejecting an immediate symlink parent fail-closed before creation.
pub fn ensure_owner_only_dir(parent: &Path, location: &'static str) -> Result<(), HostFsError> {
    reject_symlink_parent(parent, location)?;

    let mut dir_builder = DirBuilder::new();
    dir_builder.recursive(true);
    #[cfg(unix)]
    dir_builder.mode(0o700);
    dir_builder.create(parent).map_err(|e| {
        HostFsError::from_io(
            "create parent directory",
            &e,
            location,
            "ensure the parent directory path is writable and not blocked by a file",
        )
    })
}

/// Atomically write `data` to `target` with parent directory creation (`0o700`
/// on Unix), sibling `O_EXCL` temp file (`0o600` on Unix), `sync_all`,
/// `rename`, temp-file cleanup on every failure path, and POSIX parent
/// directory `fsync`.
///
/// Fails closed if `parent` is a symbolic link.
pub fn write_owner_only_atomic(
    target: &Path,
    parent: &Path,
    data: &[u8],
    location: &'static str,
) -> Result<(), HostFsError> {
    ensure_owner_only_dir(parent, location)?;

    let (tmp_path, mut file) = create_sibling_tmp(parent, location)?;
    let guard = TmpFileGuard::new(tmp_path.clone());

    #[cfg(unix)]
    if let Err(e) = file.set_permissions(fs::Permissions::from_mode(0o600)) {
        drop(file);
        guard.abort();
        return Err(HostFsError::from_io(
            "chmod sibling tmp file",
            &e,
            location,
            "verify directory permissions allow setting mode 0o600 on temporary files",
        ));
    }

    if let Err(e) = file.write_all(data) {
        drop(file);
        guard.abort();
        return Err(HostFsError::from_io(
            "write sibling tmp file",
            &e,
            location,
            "verify free disk space and write permissions on parent directory",
        ));
    }

    if let Err(e) = file.sync_all() {
        drop(file);
        guard.abort();
        return Err(HostFsError::from_io(
            "sync sibling tmp file",
            &e,
            location,
            "inspect host filesystem durability error and retry",
        ));
    }

    drop(file);

    if let Err(e) = fs::rename(&tmp_path, target) {
        guard.abort();
        return Err(HostFsError::from_io(
            "rename sibling tmp over target",
            &e,
            location,
            "verify target path is not a directory and parent directory is writable",
        ));
    }

    guard.disarm();
    fsync_directory(parent, location)?;
    Ok(())
}

fn create_sibling_tmp(parent: &Path, location: &'static str) -> Result<(PathBuf, File), HostFsError> {
    let pid = std::process::id();

    for attempt in 0..MAX_TMP_CREATE_ATTEMPTS {
        let seq = HOST_FS_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let candidate = parent.join(format!(".harness-host-fs.{pid:x}-{seq:x}-{attempt:x}.tmp"));
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        opts.mode(0o600);
        match opts.open(&candidate) {
            Ok(file) => return Ok((candidate, file)),
            Err(e) if e.kind() == ErrorKind::AlreadyExists => continue,
            Err(e) => {
                return Err(HostFsError::from_io(
                    "create sibling tmp file",
                    &e,
                    location,
                    "ensure parent directory exists and is writable",
                ));
            }
        }
    }

    Err(HostFsError::new(
        HostFsErrorCode::LimitExceeded,
        format!("unique sibling tmp file within {MAX_TMP_CREATE_ATTEMPTS} attempts"),
        format!("attempts={MAX_TMP_CREATE_ATTEMPTS}, io_error_kind=AlreadyExists"),
        location,
        "clean stale temporary files in the target directory and retry",
    ))
}

/// Platform `O_NOFOLLOW` custom open flag (zero `libc` dependency;
/// `docs/tasks/M2-batch38.yaml` M2-088).
#[cfg(all(
    target_os = "linux",
    any(
        target_arch = "arm",
        target_arch = "aarch64",
        target_arch = "powerpc",
        target_arch = "powerpc64"
    )
))]
const O_NOFOLLOW_FLAG: i32 = 0o100000;

#[cfg(all(
    target_os = "linux",
    not(any(
        target_arch = "arm",
        target_arch = "aarch64",
        target_arch = "powerpc",
        target_arch = "powerpc64"
    ))
))]
const O_NOFOLLOW_FLAG: i32 = 0o400000;

#[cfg(target_os = "macos")]
const O_NOFOLLOW_FLAG: i32 = 0x100;

/// Platform `ELOOP` errno returned when `O_NOFOLLOW` refuses a symbolic link.
#[cfg(target_os = "linux")]
const ELOOP_ERRNO: i32 = 40;

#[cfg(target_os = "macos")]
const ELOOP_ERRNO: i32 = 62;

fn apply_o_nofollow(opts: &mut OpenOptions) {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        opts.custom_flags(O_NOFOLLOW_FLAG);
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = opts;
    }
}

fn is_eloop(err: &io::Error) -> bool {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        err.raw_os_error() == Some(ELOOP_ERRNO)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = err;
        false
    }
}

/// Open an existing file (or directory) for reading with `O_NOFOLLOW` on Linux
/// and macOS (`docs/tasks/M2-batch38.yaml` M2-088).
///
/// - Returns `Ok(None)` on `NotFound`.
/// - Maps `ELOOP` (`O_NOFOLLOW` symlink rejection) to
///   [`HostFsErrorCode::SymlinkRejected`].
/// - Maps any other error to [`HostFsErrorCode::IoError`].
pub fn open_readonly_nofollow(
    path: &Path,
    location: &'static str,
) -> Result<Option<File>, HostFsError> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    apply_o_nofollow(&mut opts);
    match opts.open(path) {
        Ok(file) => Ok(Some(file)),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
        Err(e) if is_eloop(&e) => Err(HostFsError::new(
            HostFsErrorCode::SymlinkRejected,
            "regular non-symlink file",
            "is_symlink=true",
            location,
            "replace the symlink with a regular file",
        )),
        Err(e) => Err(HostFsError::from_io(
            "open target file",
            &e,
            location,
            "verify file permissions",
        )),
    }
}

/// Persist directory-entry changes on POSIX (opening with `O_NOFOLLOW` on
/// Linux/macOS); no-op on non-Unix platforms
/// (`storage-json/src/atomic.ts:42-50`).
pub fn fsync_directory(dir: &Path, location: &'static str) -> Result<(), HostFsError> {
    #[cfg(unix)]
    {
        let mut opts = OpenOptions::new();
        opts.read(true);
        apply_o_nofollow(&mut opts);
        let handle = opts.open(dir).map_err(|e| {
            if is_eloop(&e) {
                HostFsError::new(
                    HostFsErrorCode::SymlinkRejected,
                    "non-symlink parent directory",
                    "is_symlink=true",
                    location,
                    "replace the symlinked parent directory with a real directory",
                )
            } else {
                HostFsError::from_io(
                    "open parent directory for fsync",
                    &e,
                    location,
                    "verify parent directory exists and is readable",
                )
            }
        })?;
        handle.sync_all().map_err(|e| {
            HostFsError::from_io(
                "fsync parent directory",
                &e,
                location,
                "verify filesystem supports directory fsync",
            )
        })?;
    }
    #[cfg(not(unix))]
    let _ = (dir, location);
    Ok(())
}

/// Read up to `max_bytes` from regular non-symlink file `path`.
///
/// - Rejects immediate parent-directory symlinks and target-file symlinks.
/// - Returns `Ok(None)` when `path` does not exist (including a `NotFound` race
///   between `lstat` and `open`).
/// - Rejects non-regular files (directories, FIFOs, sockets) with `IoError`.
/// - Enforces Bar v2 stat-before-read, re-stat after `open`, and
///   `take(max_bytes + 1)` byte cap with checked arithmetic, returning
///   `LimitExceeded` if the file exceeds `max_bytes`.
pub fn read_bounded_file(
    path: &Path,
    max_bytes: usize,
    location: &'static str,
) -> Result<Option<Vec<u8>>, HostFsError> {
    let max_u64 = u64::try_from(max_bytes).map_err(|_| {
        HostFsError::new(
            HostFsErrorCode::LimitExceeded,
            "max_bytes representable in u64",
            "max_bytes=overflow",
            location,
            "configure a smaller bounded read limit",
        )
    })?;
    let read_cap = max_u64.checked_add(1).ok_or_else(|| {
        HostFsError::new(
            HostFsErrorCode::LimitExceeded,
            "max_bytes < u64::MAX",
            "max_bytes=u64::MAX",
            location,
            "configure max_bytes below u64::MAX",
        )
    })?;

    if let Some(parent) = path.parent() {
        reject_symlink_parent(parent, location)?;
    }

    let lmeta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(HostFsError::from_io(
                "lstat target file",
                &e,
                location,
                "verify parent directory permissions and filesystem health",
            ));
        }
    };

    if lmeta.file_type().is_symlink() {
        return Err(HostFsError::new(
            HostFsErrorCode::SymlinkRejected,
            "regular non-symlink file",
            "is_symlink=true",
            location,
            "replace the symlink with a regular file",
        ));
    }
    if !lmeta.is_file() {
        return Err(HostFsError::new(
            HostFsErrorCode::IoError,
            "regular file",
            "is_file=false",
            location,
            "ensure the path points to a regular file, not a directory",
        ));
    }
    if lmeta.len() > max_u64 {
        return Err(HostFsError::new(
            HostFsErrorCode::LimitExceeded,
            format!("file <= {max_bytes} bytes"),
            format!("file_bytes={}", lmeta.len()),
            location,
            "reduce file size within configured byte limit",
        ));
    }

    let Some(file) = open_readonly_nofollow(path, location)? else {
        return Ok(None);
    };

    let meta = file.metadata().map_err(|e| {
        HostFsError::from_io(
            "stat opened file",
            &e,
            location,
            "verify file metadata is readable",
        )
    })?;
    if !meta.is_file() {
        return Err(HostFsError::new(
            HostFsErrorCode::IoError,
            "regular file",
            "is_file=false",
            location,
            "ensure the path points to a regular file",
        ));
    }
    if meta.len() > max_u64 {
        return Err(HostFsError::new(
            HostFsErrorCode::LimitExceeded,
            format!("file <= {max_bytes} bytes"),
            format!("file_bytes={}", meta.len()),
            location,
            "reduce file size within configured byte limit",
        ));
    }

    let initial_cap = usize::try_from(meta.len())
        .unwrap_or(max_bytes)
        .min(max_bytes);
    let mut bytes = Vec::with_capacity(initial_cap);
    file.take(read_cap).read_to_end(&mut bytes).map_err(|e| {
        HostFsError::from_io(
            "read target file",
            &e,
            location,
            "verify file is readable",
        )
    })?;
    if bytes.len() > max_bytes {
        return Err(HostFsError::new(
            HostFsErrorCode::LimitExceeded,
            format!("file <= {max_bytes} bytes"),
            format!("file_bytes>{max_bytes}"),
            location,
            "reduce file size within configured byte limit",
        ));
    }

    Ok(Some(bytes))
}
