//! Owner-only `0o600` sibling atomic file replacement and POSIX parent
//! directory fsync for `harness-credentials-local-host`.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/util/atomic-write/src/index.ts:47-84`
//!     (`WriteFileAtomicOptions { mode: 0o600, dirMode: 0o700 }`, `writeFileAtomic`:
//!     `mkdir(dirname, { recursive: true, mode: 0o700 })`, sibling `O_EXCL` (`wx`)
//!     temp file with `0o600`, rename over target, cleanup temp on failure)
//!   - `upstream/dsh/packages/storage/storage-json/src/atomic.ts:18-51`
//!     (`sync_all()` + POSIX `fsyncDirectory`; Windows no-op)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/ownership.txt:39-48` & Invariant #4 (`#[must_use]`
//!     [`TmpFileGuard`] guarantees sibling temp-file cleanup on every error path)
//!   - `upstream/blood-guide/traps.txt:19-28` (Bar v2 bounded retry cap, no
//!     clock read so `declared_caps() == [Cap::Fs]`)
//! - **Known differences** (`docs/tasks/M2-batch35.yaml`):
//!   - Sibling temp names use `pid + atomic sequence + attempt (no clock read)`
//!     with bounded `O_EXCL` retries instead of `crypto.randomBytes(6)`, avoiding
//!     ambient RNG dependencies.
//!   - Symlink hardening (batch34 A2 + batch35 A1): both target file symlinks
//!     and immediate parent-directory symlinks are rejected fail-closed before
//!     creating or writing temporary files.
//!   - Windows `fsync_directory` is a no-op (aligned with `atomic.ts:42-50`), and
//!     any `rename` failure runs [`TmpFileGuard`] cleanup; real Windows host
//!     verification of directory-flush equivalents and read-only/busy file
//!     replacement cleanup is tracked in cross-platform CI/host batches (not
//!     claimed as verified on Linux; batch34 Advisory A1).

use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};

use crate::error::{CredentialsHostError, CredentialsHostErrorCode};

/// Bar v2 upper bound on sibling temp-file `O_EXCL` creation retries.
pub const MAX_TMP_CREATE_ATTEMPTS: usize = 16;

static CRED_TMP_SEQ: AtomicU64 = AtomicU64::new(1);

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

/// Reject an immediate parent directory that is itself a symbolic link
/// (batch35 Advisory A1). A missing parent (`NotFound`) is allowed here so
/// callers can decide whether to treat the file as absent or create the tree.
pub(crate) fn reject_symlink_parent(
    parent: &Path,
    location: &'static str,
) -> Result<(), CredentialsHostError> {
    match fs::symlink_metadata(parent) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(CredentialsHostError::new(
                    CredentialsHostErrorCode::SymlinkRejected,
                    "non-symlink parent directory",
                    "parent_is_symlink=true",
                    location,
                    "replace the symlinked parent directory with a real directory",
                ));
            }
            Ok(())
        }
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
        Err(e) => Err(CredentialsHostError::from_io(
            "lstat credentials parent directory",
            &e,
            location,
            "verify parent directory permissions and filesystem health",
        )),
    }
}

/// Atomically write `data` to `target` with parent directory creation (`0o700`
/// on Unix), sibling `O_EXCL` temp file (`0o600` on Unix), `sync_all`,
/// `rename`, and POSIX parent directory `fsync`.
///
/// Fails closed if `parent` is a symbolic link (batch35 A1).
pub(crate) fn write_owner_only_atomic(
    target: &Path,
    parent: &Path,
    data: &[u8],
    location: &'static str,
) -> Result<(), CredentialsHostError> {
    reject_symlink_parent(parent, location)?;

    let mut dir_builder = DirBuilder::new();
    dir_builder.recursive(true);
    #[cfg(unix)]
    dir_builder.mode(0o700);
    dir_builder.create(parent).map_err(|e| {
        CredentialsHostError::from_io(
            "create credentials parent directory",
            &e,
            location,
            "ensure the credentials parent directory path is writable and not blocked by a file",
        )
    })?;

    let (tmp_path, mut file) = create_sibling_tmp(parent, location)?;
    let guard = TmpFileGuard::new(tmp_path.clone());

    #[cfg(unix)]
    if let Err(e) = file.set_permissions(fs::Permissions::from_mode(0o600)) {
        drop(file);
        guard.abort();
        return Err(CredentialsHostError::from_io(
            "chmod sibling credentials tmp file",
            &e,
            location,
            "verify directory permissions allow setting mode 0o600 on temporary files",
        ));
    }

    if let Err(e) = file.write_all(data) {
        drop(file);
        guard.abort();
        return Err(CredentialsHostError::from_io(
            "write sibling credentials tmp file",
            &e,
            location,
            "verify free disk space and write permissions on parent directory",
        ));
    }

    if let Err(e) = file.sync_all() {
        drop(file);
        guard.abort();
        return Err(CredentialsHostError::from_io(
            "sync sibling credentials tmp file",
            &e,
            location,
            "inspect host filesystem durability error and retry",
        ));
    }

    drop(file);

    if let Err(e) = fs::rename(&tmp_path, target) {
        guard.abort();
        return Err(CredentialsHostError::from_io(
            "rename sibling credentials tmp over target",
            &e,
            location,
            "verify target path is not a directory and parent directory is writable",
        ));
    }

    guard.disarm();
    fsync_directory(parent, location)?;
    Ok(())
}

fn create_sibling_tmp(
    parent: &Path,
    location: &'static str,
) -> Result<(PathBuf, File), CredentialsHostError> {
    let pid = std::process::id();

    for attempt in 0..MAX_TMP_CREATE_ATTEMPTS {
        let seq = CRED_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let candidate = parent.join(format!(".credentials.{pid:x}-{seq:x}-{attempt:x}.tmp"));
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        opts.mode(0o600);
        match opts.open(&candidate) {
            Ok(file) => return Ok((candidate, file)),
            Err(e) if e.kind() == ErrorKind::AlreadyExists => continue,
            Err(e) => {
                return Err(CredentialsHostError::from_io(
                    "create sibling credentials tmp file",
                    &e,
                    location,
                    "ensure parent directory exists and is writable",
                ));
            }
        }
    }

    Err(CredentialsHostError::new(
        CredentialsHostErrorCode::LimitExceeded,
        format!("unique sibling tmp file within {MAX_TMP_CREATE_ATTEMPTS} attempts"),
        format!("attempts={MAX_TMP_CREATE_ATTEMPTS}, io_error_kind=AlreadyExists"),
        location,
        "clean stale temporary files in the credentials directory and retry",
    ))
}

/// Persist directory-entry changes on POSIX; no-op on non-Unix platforms
/// (`storage-json/src/atomic.ts:42-50`).
pub(crate) fn fsync_directory(
    dir: &Path,
    location: &'static str,
) -> Result<(), CredentialsHostError> {
    #[cfg(unix)]
    {
        let handle = File::open(dir).map_err(|e| {
            CredentialsHostError::from_io(
                "open parent directory for fsync",
                &e,
                location,
                "verify parent directory exists and is readable",
            )
        })?;
        handle.sync_all().map_err(|e| {
            CredentialsHostError::from_io(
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
