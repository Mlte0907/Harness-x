//! Structured machine-readable errors for `harness-host-fs`.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/util/atomic-write/src/index.ts:47-84,210-231`
//!     (atomic sibling write failure handling and cleanup; `FileLockError` / `FILE_LOCK_TIMEOUT`)
//!   - `upstream/dsh/packages/storage/storage-json/src/atomic.ts:18-51`
//!     (durable sync + directory fsync failure boundaries)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/style.txt:36-46` (closed error discriminant enum)
//!   - `upstream/blood-guide/traps.txt:19-28` & `AGENTS.md` §6 (structured
//!     five-field errors; `Debug` redacts `expected` to `expected_len` and
//!     records only counts/kinds in `found` — never raw file contents or full
//!     filesystem paths)

use std::fmt;
use std::io;

use harness_types::{ErrorCode, HarnessError};

/// Closed machine-routable error codes for `harness-host-fs`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HostFsErrorCode {
    /// Immediate parent directory or target file is a symbolic link.
    SymlinkRejected,
    /// File size, lock wait duration, or sibling temp-file retry count exceeded configured Bar v2 caps.
    LimitExceeded,
    /// Cross-process writer lock remained held past `wait_ms` (`FILE_LOCK_TIMEOUT`, `atomic-write/src/index.ts:210-231`).
    LockTimeout,
    /// Host filesystem operation failed (`lstat`, `open`, `stat`, `read`, `write`, `sync`, `rename`, `mkdir`, `chmod`).
    IoError,
}

impl HostFsErrorCode {
    /// All error code variants in declaration order.
    pub const ALL: [Self; 4] = [
        Self::SymlinkRejected,
        Self::LimitExceeded,
        Self::LockTimeout,
        Self::IoError,
    ];

    /// Stable uppercase wire string.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SymlinkRejected => "SYMLINK_REJECTED",
            Self::LimitExceeded => "LIMIT_EXCEEDED",
            Self::LockTimeout => "FILE_LOCK_TIMEOUT",
            Self::IoError => "IO_ERROR",
        }
    }

    /// Parse one wire error code string.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "SYMLINK_REJECTED" => Some(Self::SymlinkRejected),
            "LIMIT_EXCEEDED" => Some(Self::LimitExceeded),
            "FILE_LOCK_TIMEOUT" => Some(Self::LockTimeout),
            "IO_ERROR" => Some(Self::IoError),
            _ => None,
        }
    }
}

impl fmt::Display for HostFsErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Structured five-field error (`AGENTS.md` §6) emitted by `harness-host-fs`.
///
/// Never stores or prints raw document bytes or full filesystem paths. `Debug`
/// reports `expected_len` rather than raw `expected` text, and `found` holds
/// only counts, flags, or `io::ErrorKind` labels.
#[derive(Clone, PartialEq, Eq)]
pub struct HostFsError {
    /// Machine-routable failure class.
    pub code: HostFsErrorCode,
    /// Expected precondition or invariant.
    pub expected: String,
    /// Redacted observation (counts, flags, or `io_error_kind` only).
    pub found: String,
    /// Module/function and DSH upstream provenance.
    pub location: &'static str,
    /// Actionable remediation hint.
    pub fix_hint: &'static str,
}

impl HostFsError {
    /// Construct a structured [`HostFsError`].
    pub fn new(
        code: HostFsErrorCode,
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

    /// Construct an [`HostFsErrorCode::IoError`] recording only `err.kind()`
    /// (never raw OS error messages or paths).
    pub fn from_io(
        op: &'static str,
        err: &io::Error,
        location: &'static str,
        fix_hint: &'static str,
    ) -> Self {
        Self::new(
            HostFsErrorCode::IoError,
            format!("successful filesystem {op}"),
            format!("io_error_kind={:?}", err.kind()),
            location,
            fix_hint,
        )
    }

    /// Convert into a workspace-standard five-field [`HarnessError`].
    pub fn into_harness_error(self) -> HarnessError {
        let err_code = match self.code {
            HostFsErrorCode::SymlinkRejected => ErrorCode::CapabilityDenied,
            HostFsErrorCode::LimitExceeded => ErrorCode::InvalidInput,
            HostFsErrorCode::LockTimeout | HostFsErrorCode::IoError => ErrorCode::IoError,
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

impl fmt::Debug for HostFsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HostFsError")
            .field("code", &self.code)
            .field("expected_len", &self.expected.len())
            .field("found", &self.found)
            .field("location", &self.location)
            .finish()
    }
}

impl fmt::Display for HostFsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "[{}] at {}: expected {}, found {} (hint: {})",
            self.code, self.location, self.expected, self.found, self.fix_hint
        )
    }
}

impl std::error::Error for HostFsError {}

impl From<HostFsError> for HarnessError {
    fn from(value: HostFsError) -> Self {
        value.into_harness_error()
    }
}
