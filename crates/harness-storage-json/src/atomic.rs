//! Crash-durable atomic file replacement and POSIX parent-directory fsync.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/storage/storage-json/src/atomic.ts:18-34`
//!     (`writeAtomic`: sibling `.<unique>.tmp` created with `wx`/0o600, write full
//!     content + `sync()`, close, `rename` over target, POSIX `fsyncDirectory`,
//!     cleanup tmp on any failure)
//!   - `upstream/dsh/packages/storage/storage-json/src/atomic.ts:42-50`
//!     (`fsyncDirectory`: open parent read-only + `sync()` on POSIX; no-op on Windows)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/ownership.txt:39-48` & Invariant #4 (`#[must_use]`
//!     [`TmpFileGuard`] guarantees sibling temp-file cleanup on every error path)
//!   - `upstream/blood-guide/traps.txt:19-28` (Bar v2 payload byte cap, bounded
//!     `O_EXCL` retry cap, zero panics on empty/NUL/malformed paths)
//! - **Known differences** (`docs/tasks/M2-batch34.yaml`, `docs/tasks/M2-batch35.yaml`):
//!   - Sibling temp names use `pid + atomic sequence + attempt (no clock read)` with
//!     bounded `O_EXCL` retries instead of `crypto.randomUUID()`, avoiding extra
//!     third-party dependencies and without claiming cryptographic randomness.
//!   - Windows `fsync_directory` is a no-op (aligned with `atomic.ts:42-50`), and
//!     any `rename` failure runs [`TmpFileGuard`] cleanup; real Windows host
//!     verification of directory-flush equivalents and read-only/busy target
//!     replacement cleanup is tracked in cross-platform CI/host batches (not
//!     claimed as verified on Linux; batch34 Advisory A1).

use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

use harness_types::DEFAULT_MAX_JSON_BYTES;

use crate::error::{StorageJsonError, StorageJsonErrorCode};

/// Default Bar v2 byte cap for atomic unit writes and reads (256 KiB, aligned
/// with `harness_types::DEFAULT_MAX_JSON_BYTES`).
pub const DEFAULT_MAX_FILE_BYTES: usize = DEFAULT_MAX_JSON_BYTES;

/// Bar v2 cap on UTF-8/OS path byte length accepted by storage-json host APIs.
pub const MAX_PATH_BYTES: usize = 4096;

/// Bar v2 upper bound on sibling temp-file `O_EXCL` creation retries on `AlreadyExists`.
pub const MAX_TMP_CREATE_ATTEMPTS: usize = 16;

static TMP_SEQ: AtomicU64 = AtomicU64::new(1);

/// Linear-style guard ensuring a sibling temp file is removed on any failure
/// prior to successful rename (`atomic.ts:29-33`; Blood `ownership.txt:39-48`).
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

pub(crate) fn validate_path_basic(
    path: &Path,
    location: &'static str,
) -> Result<(), StorageJsonError> {
    let os_bytes = path.as_os_str().as_encoded_bytes();
    if os_bytes.is_empty() {
        return Err(StorageJsonError::new(
            StorageJsonErrorCode::InvalidInput,
            "non-empty filesystem path",
            "path_bytes=0",
            location,
            "supply an explicit non-empty filesystem path",
        ));
    }
    if os_bytes.len() > MAX_PATH_BYTES {
        return Err(StorageJsonError::new(
            StorageJsonErrorCode::LimitExceeded,
            format!("filesystem path <= {MAX_PATH_BYTES} bytes"),
            format!("path_bytes={}", os_bytes.len()),
            location,
            "shorten the configured path within MAX_PATH_BYTES",
        ));
    }
    if os_bytes.contains(&0) {
        return Err(StorageJsonError::new(
            StorageJsonErrorCode::InvalidInput,
            "filesystem path without NUL bytes",
            "contains_nul=true",
            location,
            "remove NUL bytes from the filesystem path",
        ));
    }
    Ok(())
}

/// Durably replace `path` with `data` using [`DEFAULT_MAX_FILE_BYTES`] as the
/// payload byte cap (`atomic.ts:18-34`).
///
/// - Parent directory must already exist (fail-closed; creating `root` is the
///   backend's responsibility).
/// - Creates a sibling `.<unique>.tmp` with `O_EXCL` and mode `0o600` (Unix),
///   writes full content, `sync_all`, closes handle, `rename`s over `path`
///   (replacing a symlink target itself without following it), and syncs the
///   parent directory on POSIX.
/// - Cleans up the sibling temp file on any error before `rename` succeeds.
pub fn write_atomic(path: &Path, data: &[u8]) -> Result<(), StorageJsonError> {
    write_atomic_with_limit(path, data, DEFAULT_MAX_FILE_BYTES)
}

/// Durably replace `path` with `data`, enforcing an explicit `max_bytes` payload
/// cap (`atomic.ts:18-34`).
pub fn write_atomic_with_limit(
    path: &Path,
    data: &[u8],
    max_bytes: usize,
) -> Result<(), StorageJsonError> {
    let location = "harness-storage-json::atomic::write_atomic (storage-json/src/atomic.ts:18-34)";
    validate_path_basic(path, location)?;
    if max_bytes == 0 {
        return Err(StorageJsonError::new(
            StorageJsonErrorCode::InvalidInput,
            "max_bytes >= 1",
            "max_bytes=0",
            location,
            "configure a positive max_bytes limit",
        ));
    }
    if data.len() > max_bytes {
        return Err(StorageJsonError::new(
            StorageJsonErrorCode::LimitExceeded,
            format!("atomic write payload <= {max_bytes} bytes"),
            format!("data_bytes={}", data.len()),
            location,
            "reduce payload size or raise max_bytes within safe limits",
        ));
    }
    if path.file_name().is_none() {
        return Err(StorageJsonError::new(
            StorageJsonErrorCode::InvalidInput,
            "target file path with a file name",
            "file_name=none",
            location,
            "pass a file path rather than a root or trailing-dot directory path",
        ));
    }
    let Some(parent) = path.parent() else {
        return Err(StorageJsonError::new(
            StorageJsonErrorCode::InvalidInput,
            "target path with an explicit parent directory",
            "parent=none",
            location,
            "pass a path inside an explicit parent directory",
        ));
    };
    if parent.as_os_str().is_empty() {
        return Err(StorageJsonError::new(
            StorageJsonErrorCode::InvalidInput,
            "target path with an explicit parent directory (no implicit cwd)",
            "parent_bytes=0",
            location,
            "join the filename onto an explicit directory path instead of a bare filename",
        ));
    }

    // Fail-closed when parent directory does not exist or is not a directory.
    let parent_meta = fs::metadata(parent).map_err(|e| {
        StorageJsonError::from_io(
            "stat parent directory",
            &e,
            location,
            "ensure the parent directory exists before calling write_atomic",
        )
    })?;
    if !parent_meta.is_dir() {
        return Err(StorageJsonError::new(
            StorageJsonErrorCode::IoError,
            "existing parent directory",
            "parent_is_dir=false",
            location,
            "pass a target path whose parent is an existing directory",
        ));
    }

    let (tmp_path, mut file) = create_sibling_tmp(parent, location)?;
    let guard = TmpFileGuard::new(tmp_path.clone());

    #[cfg(unix)]
    if let Err(e) = file.set_permissions(fs::Permissions::from_mode(0o600)) {
        drop(file);
        guard.abort();
        return Err(StorageJsonError::from_io(
            "chmod sibling tmp file",
            &e,
            location,
            "verify directory permissions allow setting mode 0o600 on temporary files",
        ));
    }

    if let Err(e) = file.write_all(data) {
        drop(file);
        guard.abort();
        return Err(StorageJsonError::from_io(
            "write sibling tmp file",
            &e,
            location,
            "verify free disk space and write permissions on parent directory",
        ));
    }

    if let Err(e) = file.sync_all() {
        drop(file);
        guard.abort();
        return Err(StorageJsonError::from_io(
            "sync sibling tmp file",
            &e,
            location,
            "inspect host filesystem durability error and retry",
        ));
    }

    // Close the handle before rename (required on Windows and matches atomic.ts:26).
    drop(file);

    // POSIX rename replaces a symlink entry itself without following it.
    if let Err(e) = fs::rename(&tmp_path, path) {
        guard.abort();
        return Err(StorageJsonError::from_io(
            "rename sibling tmp over target",
            &e,
            location,
            "verify target path is not a directory and parent directory is writable",
        ));
    }

    // Rename succeeded; disarm guard before directory sync so tmp path is never unlinked.
    guard.disarm();
    fsync_directory(parent)?;
    Ok(())
}

fn create_sibling_tmp(
    parent: &Path,
    location: &'static str,
) -> Result<(PathBuf, File), StorageJsonError> {
    let pid = std::process::id();

    for attempt in 0..MAX_TMP_CREATE_ATTEMPTS {
        let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let candidate = parent.join(format!(".{pid:x}-{seq:x}-{attempt:x}.tmp"));
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        opts.mode(0o600);
        match opts.open(&candidate) {
            Ok(file) => return Ok((candidate, file)),
            Err(e) if e.kind() == ErrorKind::AlreadyExists => continue,
            Err(e) => {
                return Err(StorageJsonError::from_io(
                    "create sibling tmp file",
                    &e,
                    location,
                    "ensure parent directory exists and is writable",
                ));
            }
        }
    }

    Err(StorageJsonError::new(
        StorageJsonErrorCode::IoError,
        format!("unique sibling tmp file within {MAX_TMP_CREATE_ATTEMPTS} attempts"),
        format!("attempts={MAX_TMP_CREATE_ATTEMPTS}, io_error_kind=AlreadyExists"),
        location,
        "clean stale temporary files in the storage directory and retry",
    ))
}

/// Persist directory-entry changes on POSIX; no-op on non-Unix platforms
/// (`atomic.ts:42-50`).
pub fn fsync_directory(path: &Path) -> Result<(), StorageJsonError> {
    let location =
        "harness-storage-json::atomic::fsync_directory (storage-json/src/atomic.ts:42-50)";
    validate_path_basic(path, location)?;
    #[cfg(unix)]
    {
        let dir = File::open(path).map_err(|e| {
            StorageJsonError::from_io(
                "open directory for fsync",
                &e,
                location,
                "verify directory exists and is readable",
            )
        })?;
        dir.sync_all().map_err(|e| {
            StorageJsonError::from_io(
                "fsync directory",
                &e,
                location,
                "verify filesystem supports directory fsync",
            )
        })?;
    }
    Ok(())
}
