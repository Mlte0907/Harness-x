//! Cross-process sibling writer lock (`withFileLock` / `acquire_file_lock`).
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/util/atomic-write/src/index.ts:87-287`
//!     (`isLockContention`, `holderExited`, `readLockRecord`, `takeOverExitedLock`,
//!     `LOCK_RETRY_INITIAL_MS = 20`, `LOCK_RETRY_MAX_MS = 200`,
//!     `DEFAULT_LOCK_WAIT_MS = 2_000`, `FileLockOptions`, `FileLockError` /
//!     `FILE_LOCK_TIMEOUT`, `withFileLock` sibling `<filename>.lock` `O_EXCL` `0o600`
//!     with `<pid>\n` record, parent directory required to exist)
//!   - `upstream/dsh/packages/credentials/credentials-local/src/index.ts:79`
//!     (`DOCUMENT_LOCK_WAIT_MS = 30_000`, upper bound on lock wait duration)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/ownership.txt:39-48` & `AGENTS.md` §4 Invariant #4
//!     (`#[must_use]` consuming [`FileLockGuard::release`] + defensive `Drop`
//!     removing the lock file ONLY when it still carries this holder's PID record)
//!   - `upstream/blood-guide/traps.txt:19-28` (Bar v2 bounded wait `0..=30_000`,
//!     bounded exponential backoff `20..=200ms`, bounded takeover retry cap,
//!     checked arithmetic, zero `unwrap`/`expect`/`panic`, zero path leakage in
//!     `Debug` and `LockTimeout` errors)
//! - **Known differences** (`docs/tasks/M2-batch38.yaml` M2-088):
//!   - Pure-`std` `forbid(unsafe_code)` dead-holder liveness probe uses Linux
//!     `/proc/<pid>` existence (guarded by `/proc/self` availability); on
//!     macOS/Windows/other Unix without `/proc` or `kill(pid, 0)`, liveness
//!     cannot be proven in safe `std`, so contenders always wait until timeout
//!     rather than guessing.
//!   - Claim file for dead-holder takeover is named `<lock_path>.takeover-<pid>`
//!     (bijective for validated `^\d+\n$` records) instead of a SHA-256 prefix.
//!   - Releasing a lock checks that the lock file still records this process's
//!     `<pid>\n` via `O_NOFOLLOW` bounded read so a delayed release never
//!     deletes a successor's lock.

use std::ffi::OsString;
use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant};

#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;

use crate::error::{HostFsError, HostFsErrorCode};
use crate::{open_readonly_nofollow, reject_symlink_parent};

/// Wire code for writer lock acquisition timeout (`atomic-write/src/index.ts:214`).
pub const FILE_LOCK_TIMEOUT_CODE: &str = "FILE_LOCK_TIMEOUT";

/// Default maximum wait duration in milliseconds (`atomic-write/src/index.ts:191`).
pub const DEFAULT_LOCK_WAIT_MS: u64 = 2_000;

/// Bar v2 upper bound on lock wait duration in milliseconds
/// (`credentials-local/src/index.ts:79` `DOCUMENT_LOCK_WAIT_MS = 30_000`).
pub const MAX_LOCK_WAIT_MS: u64 = 30_000;

/// Initial contention backoff delay in milliseconds (`atomic-write/src/index.ts:180`).
pub const LOCK_RETRY_INITIAL_MS: u64 = 20;

/// Maximum contention backoff delay in milliseconds (`atomic-write/src/index.ts:181`).
pub const LOCK_RETRY_MAX_MS: u64 = 200;

/// Bar v2 cap on bytes read from a sibling `.lock` record (`<u32>\n` is <= 11 bytes).
const MAX_LOCK_RECORD_BYTES: usize = 64;

/// Bar v2 cap on consecutive dead-holder takeovers without sleeping so a
/// pathological loop cannot spin forever even when `wait_ms == 0`.
const MAX_CONSECUTIVE_TAKEOVERS: usize = 16;

/// Acquisition options for [`acquire_file_lock`] and [`with_file_lock`]
/// (`atomic-write/src/index.ts:194-208`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileLockOptions {
    /// Maximum wait time in milliseconds (`0..=MAX_LOCK_WAIT_MS`).
    pub wait_ms: u64,
}

impl Default for FileLockOptions {
    fn default() -> Self {
        Self {
            wait_ms: DEFAULT_LOCK_WAIT_MS,
        }
    }
}

impl FileLockOptions {
    /// Construct options with an explicit wait duration (`0..=MAX_LOCK_WAIT_MS`).
    pub const fn with_wait_ms(wait_ms: u64) -> Self {
        Self { wait_ms }
    }
}

/// Explicit consuming guard for an acquired sibling `<filename>.lock` file
/// (`atomic-write/src/index.ts:252-287`, Blood `ownership.txt:39-48` Invariant #4).
///
/// Call [`Self::release`] to release the lock explicitly. Dropping performs the
/// same defensive cleanup. Cleanup removes the lock file ONLY if it still
/// records this process's `<pid>\n`, so a stale guard never deletes a
/// successor's lock.
///
/// `Debug` redacts path and PID details, exposing only `wait_ms` and `held`.
#[must_use = "FileLockGuard must be explicitly released via release(self)"]
pub struct FileLockGuard {
    lock_path: PathBuf,
    owner_record: String,
    wait_ms: u64,
    held: bool,
}

impl FileLockGuard {
    /// Whether this guard currently holds the lock.
    pub fn is_held(&self) -> bool {
        self.held
    }

    /// Configured wait duration used to acquire this lock.
    pub fn wait_ms(&self) -> u64 {
        self.wait_ms
    }

    /// Explicitly release this writer lock (Blood Invariant #4).
    pub fn release(mut self) {
        self.release_inner();
    }

    fn release_inner(&mut self) {
        if !self.held {
            return;
        }
        self.held = false;
        if let Some(current) = read_lock_record(&self.lock_path) {
            if current == self.owner_record {
                let _ = fs::remove_file(&self.lock_path);
            }
        }
    }
}

impl Drop for FileLockGuard {
    fn drop(&mut self) {
        self.release_inner();
    }
}

impl fmt::Debug for FileLockGuard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FileLockGuard")
            .field("wait_ms", &self.wait_ms)
            .field("held", &self.held)
            .finish()
    }
}

struct ClaimFileGuard {
    path: PathBuf,
}

impl Drop for ClaimFileGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

/// Acquire the cross-process sibling writer lock (`<target>.lock`) with
/// bounded exponential backoff (`20..=200ms`) and safe dead-holder takeover
/// (`atomic-write/src/index.ts:100-287`).
///
/// - Parent directory MUST already exist (upstream contract); missing parent
///   fails closed with [`HostFsErrorCode::IoError`] without creating
///   directories.
/// - Immediate symlink parent directory fails closed with
///   [`HostFsErrorCode::SymlinkRejected`].
/// - `options.wait_ms` must be within `0..=MAX_LOCK_WAIT_MS` (else
///   [`HostFsErrorCode::LimitExceeded`]).
/// - Lock timeout fails with [`HostFsErrorCode::LockTimeout`]
///   (`FILE_LOCK_TIMEOUT`) whose `found` reports only `wait_ms=<n>` (no path).
pub fn acquire_file_lock(
    target: &Path,
    options: FileLockOptions,
    location: &'static str,
) -> Result<FileLockGuard, HostFsError> {
    if options.wait_ms > MAX_LOCK_WAIT_MS {
        return Err(HostFsError::new(
            HostFsErrorCode::LimitExceeded,
            format!("wait_ms <= {MAX_LOCK_WAIT_MS}"),
            format!("wait_ms={}", options.wait_ms),
            location,
            "configure FileLockOptions::wait_ms within 0..=MAX_LOCK_WAIT_MS",
        ));
    }

    if target.file_name().is_none() {
        return Err(HostFsError::new(
            HostFsErrorCode::IoError,
            "target file path with a filename component",
            "file_name=none",
            location,
            "supply a file path with an explicit filename and parent directory",
        ));
    }
    let Some(parent) = target.parent() else {
        return Err(HostFsError::new(
            HostFsErrorCode::IoError,
            "target file path with an explicit parent directory",
            "parent=none",
            location,
            "supply a file path with an explicit parent directory",
        ));
    };
    if parent.as_os_str().is_empty() {
        return Err(HostFsError::new(
            HostFsErrorCode::IoError,
            "target file path with a non-empty parent directory",
            "parent_bytes=0",
            location,
            "join the target filename onto an explicit directory path",
        ));
    }

    reject_symlink_parent(parent, location)?;

    let lock_path = append_suffix(target, ".lock");
    let pid = std::process::id();
    let owner_record = format!("{pid}\n");

    let wait_duration = Duration::from_millis(options.wait_ms);
    let started = Instant::now();
    let deadline = started.checked_add(wait_duration);
    let mut delay_ms = LOCK_RETRY_INITIAL_MS;
    let mut retried_unconfirmed_perm = false;
    let mut consecutive_takeovers: usize = 0;

    loop {
        match create_lock_file(&lock_path, &owner_record) {
            Ok(()) => {
                return Ok(FileLockGuard {
                    lock_path,
                    owner_record,
                    wait_ms: options.wait_ms,
                    held: true,
                });
            }
            Err(err) => {
                if !is_lock_contention(&err, &lock_path) {
                    // Windows can release the competing lock between exclusive create and lstat
                    // (`atomic-write/src/index.ts:269-273`).
                    if !cfg!(windows)
                        || err.kind() != ErrorKind::PermissionDenied
                        || retried_unconfirmed_perm
                    {
                        return Err(HostFsError::from_io(
                            "create writer lock file",
                            &err,
                            location,
                            "ensure the parent directory exists and is writable",
                        ));
                    }
                    retried_unconfirmed_perm = true;
                } else if consecutive_takeovers < MAX_CONSECUTIVE_TAKEOVERS
                    && take_over_exited_lock(&lock_path, &owner_record, location)?
                {
                    consecutive_takeovers = consecutive_takeovers.saturating_add(1);
                    continue;
                }
            }
        }

        let now = Instant::now();
        let remaining = match deadline {
            Some(dl) => {
                if now >= dl {
                    return Err(HostFsError::new(
                        HostFsErrorCode::LockTimeout,
                        "uncontended writer lock within wait_ms",
                        format!("wait_ms={}", options.wait_ms),
                        location,
                        "retry after the competing writer releases the lock or raise wait_ms within MAX_LOCK_WAIT_MS",
                    ));
                }
                dl.saturating_duration_since(now)
            }
            None => Duration::from_millis(delay_ms),
        };

        let sleep_dur = remaining.min(Duration::from_millis(delay_ms));
        if !sleep_dur.is_zero() {
            thread::sleep(sleep_dur);
        }
        consecutive_takeovers = 0;
        delay_ms = delay_ms.saturating_mul(2).min(LOCK_RETRY_MAX_MS);
    }
}

/// Hold the cross-process writer lock for `target` around `op`, explicitly
/// releasing the lock on both success and error outcomes
/// (`atomic-write/src/index.ts:252-287`).
pub fn with_file_lock<T, E, F>(
    target: &Path,
    options: FileLockOptions,
    location: &'static str,
    map_lock_err: impl FnOnce(HostFsError) -> E,
    op: F,
) -> Result<T, E>
where
    F: FnOnce() -> Result<T, E>,
{
    let guard = acquire_file_lock(target, options, location).map_err(map_lock_err)?;
    let result = op();
    guard.release();
    result
}

fn append_suffix(base: &Path, suffix: &str) -> PathBuf {
    let mut os = OsString::from(base.as_os_str());
    os.push(suffix);
    PathBuf::from(os)
}

fn create_lock_file(lock_path: &Path, owner_record: &str) -> std::io::Result<()> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    opts.mode(0o600);
    let mut file = opts.open(lock_path)?;
    if let Err(err) = file
        .write_all(owner_record.as_bytes())
        .and_then(|()| file.flush())
    {
        drop(file);
        let _ = fs::remove_file(lock_path);
        return Err(err);
    }
    Ok(())
}

/// Whether an exclusive create error indicates lock contention (`atomic-write/src/index.ts:87-98`).
fn is_lock_contention(err: &std::io::Error, lock_path: &Path) -> bool {
    if err.kind() == ErrorKind::AlreadyExists {
        return true;
    }
    if err.kind() != ErrorKind::PermissionDenied {
        return false;
    }
    fs::symlink_metadata(lock_path).is_ok()
}

/// Parse a strict `^\d+\n$` lock PID record that can be probed for exit
/// (`atomic-write/src/index.ts:100-115`).
///
/// Rejects empty/incomplete records, non-digit characters, PID 0, PIDs
/// exceeding `i32::MAX`, and the current process's own PID.
fn parse_takeover_pid(record: &str) -> Option<u32> {
    let digits = record.strip_suffix('\n')?;
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let pid = digits.parse::<u32>().ok()?;
    if pid == 0 || pid > (i32::MAX as u32) {
        return None;
    }
    if pid == std::process::id() {
        return None;
    }
    Some(pid)
}

/// Whether the recorded holder is proven to have exited (`atomic-write/src/index.ts:100-115`).
///
/// On Linux with `/proc` mounted (`/proc/self` accessible), `NotFound` for
/// `/proc/<pid>` proves exit. On non-Linux targets (or when `/proc` is
/// unavailable), liveness is unproven in pure safe `std`, so this conservatively
/// returns `false` and contenders wait until timeout.
fn holder_exited(record: &str) -> bool {
    let Some(pid) = parse_takeover_pid(record) else {
        return false;
    };
    #[cfg(target_os = "linux")]
    {
        if fs::symlink_metadata("/proc/self").is_err() {
            return false;
        }
        let proc_entry = format!("/proc/{pid}");
        match fs::symlink_metadata(&proc_entry) {
            Err(err) if err.kind() == ErrorKind::NotFound => true,
            _ => false,
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = pid;
        false
    }
}

/// Read the bounded `<pid>\n` lock record without following symlinks
/// (`atomic-write/src/index.ts:118-126`).
fn read_lock_record(lock_path: &Path) -> Option<String> {
    let file = match open_readonly_nofollow(lock_path, "harness-host-fs::lock::read_lock_record") {
        Ok(Some(f)) => f,
        _ => return None,
    };
    let meta = file.metadata().ok()?;
    if !meta.is_file() || meta.len() > (MAX_LOCK_RECORD_BYTES as u64) {
        return None;
    }
    let read_cap = (MAX_LOCK_RECORD_BYTES as u64).checked_add(1)?;
    let mut bytes = Vec::with_capacity(MAX_LOCK_RECORD_BYTES);
    file.take(read_cap).read_to_end(&mut bytes).ok()?;
    if bytes.len() > MAX_LOCK_RECORD_BYTES {
        return None;
    }
    String::from_utf8(bytes).ok()
}

/// Serialize dead-holder lock removal on a per-record claim file, re-reading
/// and re-probing under the claim before unlinking the lock
/// (`atomic-write/src/index.ts:138-172`).
fn take_over_exited_lock(
    lock_path: &Path,
    owner_record: &str,
    location: &'static str,
) -> Result<bool, HostFsError> {
    let Some(record) = read_lock_record(lock_path) else {
        return Ok(false);
    };
    let Some(dead_pid) = parse_takeover_pid(&record) else {
        return Ok(false);
    };
    if !holder_exited(&record) {
        return Ok(false);
    }

    let claim_path = append_suffix(lock_path, &format!(".takeover-{dead_pid}"));
    if let Err(err) = create_lock_file(&claim_path, owner_record) {
        if err.kind() == ErrorKind::AlreadyExists || err.kind() == ErrorKind::PermissionDenied {
            return Ok(false);
        }
        return Err(HostFsError::from_io(
            "create lock takeover claim file",
            &err,
            location,
            "verify parent directory is writable",
        ));
    }
    let _claim_guard = ClaimFileGuard { path: claim_path };

    if read_lock_record(lock_path).as_deref() != Some(record.as_str()) || !holder_exited(&record) {
        return Ok(false);
    }

    match fs::remove_file(lock_path) {
        Ok(()) => Ok(true),
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(true),
        Err(_) => Ok(false),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_takeover_pid_rejects_incomplete_zero_self_and_overflow() {
        let self_pid = std::process::id();
        assert_eq!(parse_takeover_pid(""), None);
        assert_eq!(parse_takeover_pid("12345"), None); // missing trailing newline
        assert_eq!(parse_takeover_pid("12345\r\n"), None);
        assert_eq!(parse_takeover_pid(" 12345\n"), None);
        assert_eq!(parse_takeover_pid("12345\n\n"), None);
        assert_eq!(parse_takeover_pid("0\n"), None);
        assert_eq!(parse_takeover_pid("2147483648\n"), None); // i32::MAX + 1
        assert_eq!(parse_takeover_pid("99999999999999999999\n"), None);
        assert_eq!(parse_takeover_pid(&format!("{self_pid}\n")), None);

        let other = if self_pid == 1 { 2 } else { 1 };
        assert_eq!(parse_takeover_pid(&format!("{other}\n")), Some(other));
    }
}
