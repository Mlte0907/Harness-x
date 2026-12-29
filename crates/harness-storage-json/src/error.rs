//! Structured machine-readable errors for `harness-storage-json`.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/storage/storage/src/error.ts:7-36` (`StorageErrorCode`)
//!   - `upstream/dsh/packages/storage/storage-json/src/index.ts:49-101`
//!     (closed, malformed-medium, duplicate open)
//!   - `upstream/dsh/packages/storage/storage-json/src/single-unit.ts:109-151`
//!     (closed, undeclared table, undeclared global slot)
//!   - `upstream/dsh/packages/storage/storage-json/src/per-record-unit.ts:192-353`
//!     (closed, unknown-state quarantine on unrecoverable staged delete,
//!     undeclared table, undeclared global slot, unsafe per-record key)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/style.txt:36-46` (closed discriminant enum)
//!   - `upstream/blood-guide/traps.txt:19-28` & `AGENTS.md` §6 (structured
//!     five-field errors; values, keys, and file contents never enter `Debug` or
//!     error strings)

use std::fmt;
use std::io;

use harness_storage_domain::{StorageError, StorageErrorCode};
use harness_types::{ErrorCode, HarnessError};

/// Closed machine-routable error codes for `harness-storage-json`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum StorageJsonErrorCode {
    /// Caller supplied invalid root path, target path, record key, backup stamp, or limit options.
    InvalidInput,
    /// Layout does not match the called opener (`open` requires `single`, `open_per_record` requires `per-record`).
    UnsupportedLayout,
    /// Unit name is already open on this backend (`index.ts:53-56`).
    AlreadyOpen,
    /// Operation attempted after backend close (`index.ts:50`, `single-unit.ts:132-135`, `per-record-unit.ts:310-313`).
    Closed,
    /// Table name was not declared in the unit descriptor (`single-unit.ts:147-151`, `per-record-unit.ts:320-324`).
    UndeclaredTable,
    /// `set_global` called on a unit with `has_global == false` (`single-unit.ts:109-111`, `per-record-unit.ts:291-293`).
    GlobalNotDeclared,
    /// On-disk file is invalid UTF-8, invalid JSON, or fails unit envelope validation.
    MalformedMedium,
    /// On-disk unit version is neither current nor listed in `compatible_versions`.
    VersionMismatch,
    /// Failed batch deletion could not restore staged documents; unit is quarantined until closed (`per-record-unit.ts:264-270`).
    UnknownState,
    /// Input, payload, file size, batch size, scan count, or record count exceeded Bar v2 limits.
    LimitExceeded,
    /// Host filesystem operation failed (`open`, `read`, `write`, `sync`, `rename`, `mkdir`, symlink violation).
    IoError,
}

impl StorageJsonErrorCode {
    /// All error code variants in declaration order.
    pub const ALL: [Self; 11] = [
        Self::InvalidInput,
        Self::UnsupportedLayout,
        Self::AlreadyOpen,
        Self::Closed,
        Self::UndeclaredTable,
        Self::GlobalNotDeclared,
        Self::MalformedMedium,
        Self::VersionMismatch,
        Self::UnknownState,
        Self::LimitExceeded,
        Self::IoError,
    ];

    /// Stable uppercase wire string.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InvalidInput => "INVALID_INPUT",
            Self::UnsupportedLayout => "UNSUPPORTED_LAYOUT",
            Self::AlreadyOpen => "ALREADY_OPEN",
            Self::Closed => "CLOSED",
            Self::UndeclaredTable => "UNDECLARED_TABLE",
            Self::GlobalNotDeclared => "GLOBAL_NOT_DECLARED",
            Self::MalformedMedium => "MALFORMED_MEDIUM",
            Self::VersionMismatch => "VERSION_MISMATCH",
            Self::UnknownState => "UNKNOWN_STATE",
            Self::LimitExceeded => "LIMIT_EXCEEDED",
            Self::IoError => "IO_ERROR",
        }
    }

    /// Parse one wire error code string.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "INVALID_INPUT" => Some(Self::InvalidInput),
            "UNSUPPORTED_LAYOUT" => Some(Self::UnsupportedLayout),
            "ALREADY_OPEN" => Some(Self::AlreadyOpen),
            "CLOSED" => Some(Self::Closed),
            "UNDECLARED_TABLE" => Some(Self::UndeclaredTable),
            "GLOBAL_NOT_DECLARED" => Some(Self::GlobalNotDeclared),
            "MALFORMED_MEDIUM" => Some(Self::MalformedMedium),
            "VERSION_MISMATCH" => Some(Self::VersionMismatch),
            "UNKNOWN_STATE" => Some(Self::UnknownState),
            "LIMIT_EXCEEDED" => Some(Self::LimitExceeded),
            "IO_ERROR" => Some(Self::IoError),
            _ => None,
        }
    }
}

impl fmt::Display for StorageJsonErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Structured five-field error emitted by `harness-storage-json` (`AGENTS.md` §6).
///
/// Record values, global values, record keys, and raw file contents are never
/// stored in any field. `Debug` outputs structured metadata only.
#[derive(Clone, PartialEq, Eq)]
pub struct StorageJsonError {
    /// Machine-routable failure class.
    pub code: StorageJsonErrorCode,
    /// Expected precondition or invariant.
    pub expected: String,
    /// Redacted observation (counts/lengths/IO error kind only).
    pub found: String,
    /// Module/function and DSH upstream provenance.
    pub location: &'static str,
    /// Actionable remediation hint.
    pub fix_hint: &'static str,
}

impl StorageJsonError {
    /// Construct a structured [`StorageJsonError`].
    pub fn new(
        code: StorageJsonErrorCode,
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

    pub(crate) fn from_io(
        op: &'static str,
        err: &io::Error,
        location: &'static str,
        fix_hint: &'static str,
    ) -> Self {
        Self::new(
            StorageJsonErrorCode::IoError,
            format!("successful filesystem {op}"),
            format!("io_error_kind={:?}", err.kind()),
            location,
            fix_hint,
        )
    }

    pub(crate) fn from_storage_error(err: StorageError, location: &'static str) -> Self {
        let code = match err.code {
            StorageErrorCode::VersionMismatch => StorageJsonErrorCode::VersionMismatch,
            StorageErrorCode::Closed => StorageJsonErrorCode::Closed,
            StorageErrorCode::UnknownState => StorageJsonErrorCode::UnknownState,
            _ => StorageJsonErrorCode::MalformedMedium,
        };
        Self::new(
            code,
            "valid JSON storage document",
            format!("storage_error_code={}", err.code.as_str()),
            location,
            err.fix_hint,
        )
    }

    /// Convert into a workspace-standard five-field [`HarnessError`].
    pub fn into_harness_error(self) -> HarnessError {
        let err_code = match self.code {
            StorageJsonErrorCode::InvalidInput
            | StorageJsonErrorCode::UnsupportedLayout
            | StorageJsonErrorCode::UndeclaredTable
            | StorageJsonErrorCode::GlobalNotDeclared
            | StorageJsonErrorCode::LimitExceeded => ErrorCode::InvalidInput,
            StorageJsonErrorCode::AlreadyOpen
            | StorageJsonErrorCode::Closed
            | StorageJsonErrorCode::UnknownState => ErrorCode::InvalidState,
            StorageJsonErrorCode::MalformedMedium => ErrorCode::CorruptLog,
            StorageJsonErrorCode::VersionMismatch => ErrorCode::SequenceMismatch,
            StorageJsonErrorCode::IoError => ErrorCode::IoError,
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

impl fmt::Debug for StorageJsonError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StorageJsonError")
            .field("code", &self.code)
            .field("expected_len", &self.expected.len())
            .field("found", &self.found)
            .field("location", &self.location)
            .finish()
    }
}

impl fmt::Display for StorageJsonError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "[{}] at {}: expected {}, found {} (hint: {})",
            self.code, self.location, self.expected, self.found, self.fix_hint
        )
    }
}

impl std::error::Error for StorageJsonError {}
