//! Structured machine-readable errors for `harness-settings-host`.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/settings/settings/src/index.ts:44-64,375-425`
//!     (`SettingsConflictError` / `SETTINGS_CONFLICT` with `expected`/`actual`,
//!     entry/schema/volatile preconditions)
//!   - `upstream/dsh/packages/settings/settings/src/types.ts:10-77`
//!     (client-safe secret redaction contract: secret values never cross wire or logs)
//!   - `upstream/dsh/packages/util/atomic-write/src/index.ts:210-231`
//!     (`FileLockError` / `FILE_LOCK_TIMEOUT`)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/style.txt:36-46` (closed discriminant enum)
//!   - `upstream/blood-guide/traps.txt:19-28` & `AGENTS.md` §6 (structured
//!     five-field errors; setting values, secrets, raw keys, and full filesystem
//!     paths never enter `Debug`, `Display`, or `found`)

use std::fmt;
use std::io;

use harness_host_fs::{HostFsError, HostFsErrorCode};
use harness_settings_form::{
    SettingsConflict, SettingsFormError, SettingsFormErrorCode, SETTINGS_CONFLICT_CODE,
};
use harness_types::{ErrorCode, HarnessError};

/// Closed machine-routable error codes for `harness-settings-host`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SettingsHostErrorCode {
    /// Caller supplied an empty, NUL-containing, oversized (>4096 bytes), or parentless path, or invalid limits.
    InvalidPath,
    /// Target file or immediate parent directory is a symbolic link (batch35 A1).
    SymlinkRejected,
    /// Document is invalid UTF-8, malformed JSON, non-object root, or non-object section.
    DocumentInvalid,
    /// JSON document contains duplicate object keys at any nesting level.
    DuplicateKey,
    /// Entry or schema is missing (`index.ts:382`).
    EntryNotConfigurable,
    /// Schema exposes no `meta.volatile` fields (`index.ts:384`).
    NoVolatileFields,
    /// Field path or written leaf is not beneath a `meta.volatile` node (`index.ts:386,405`).
    NonVolatilePath,
    /// Optimistic revision mismatch (`SETTINGS_CONFLICT`, `index.ts:48,392-394`).
    SettingsConflict,
    /// Invalid namespace id, non-object write root, non-JSON shape, or array index out of range.
    InvalidWriteInput,
    /// Revision counter reached `u64::MAX` and cannot be incremented safely.
    RevisionOverflow,
    /// `<legacy_path>.imported` already exists; fail closed without overwriting.
    ImportedFileExists,
    /// File size, JSON bounds, namespace/section count, key length, wait duration, or temp retries exceeded Bar v2 caps.
    LimitExceeded,
    /// Cross-process writer lock remained held past `wait_ms` (`FILE_LOCK_TIMEOUT`, `atomic-write/src/index.ts:210-231`).
    LockTimeout,
    /// Host filesystem operation failed (`open`, `stat`, `read`, `write`, `sync`, `rename`, `mkdir`).
    IoError,
}

impl SettingsHostErrorCode {
    /// All error code variants in declaration order.
    pub const ALL: [Self; 14] = [
        Self::InvalidPath,
        Self::SymlinkRejected,
        Self::DocumentInvalid,
        Self::DuplicateKey,
        Self::EntryNotConfigurable,
        Self::NoVolatileFields,
        Self::NonVolatilePath,
        Self::SettingsConflict,
        Self::InvalidWriteInput,
        Self::RevisionOverflow,
        Self::ImportedFileExists,
        Self::LimitExceeded,
        Self::LockTimeout,
        Self::IoError,
    ];

    /// Stable uppercase wire string.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InvalidPath => "INVALID_PATH",
            Self::SymlinkRejected => "SYMLINK_REJECTED",
            Self::DocumentInvalid => "SETTINGS_DOCUMENT_INVALID",
            Self::DuplicateKey => "SETTINGS_DUPLICATE_KEY",
            Self::EntryNotConfigurable => "ENTRY_NOT_CONFIGURABLE",
            Self::NoVolatileFields => "NO_VOLATILE_FIELDS",
            Self::NonVolatilePath => "NON_VOLATILE_PATH",
            Self::SettingsConflict => SETTINGS_CONFLICT_CODE,
            Self::InvalidWriteInput => "INVALID_WRITE_INPUT",
            Self::RevisionOverflow => "REVISION_OVERFLOW",
            Self::ImportedFileExists => "IMPORTED_FILE_EXISTS",
            Self::LimitExceeded => "LIMIT_EXCEEDED",
            Self::LockTimeout => "FILE_LOCK_TIMEOUT",
            Self::IoError => "IO_ERROR",
        }
    }

    /// Parse one wire error code string.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "INVALID_PATH" => Some(Self::InvalidPath),
            "SYMLINK_REJECTED" => Some(Self::SymlinkRejected),
            "SETTINGS_DOCUMENT_INVALID" => Some(Self::DocumentInvalid),
            "SETTINGS_DUPLICATE_KEY" => Some(Self::DuplicateKey),
            "ENTRY_NOT_CONFIGURABLE" => Some(Self::EntryNotConfigurable),
            "NO_VOLATILE_FIELDS" => Some(Self::NoVolatileFields),
            "NON_VOLATILE_PATH" => Some(Self::NonVolatilePath),
            "SETTINGS_CONFLICT" => Some(Self::SettingsConflict),
            "INVALID_WRITE_INPUT" => Some(Self::InvalidWriteInput),
            "REVISION_OVERFLOW" => Some(Self::RevisionOverflow),
            "IMPORTED_FILE_EXISTS" => Some(Self::ImportedFileExists),
            "LIMIT_EXCEEDED" => Some(Self::LimitExceeded),
            "FILE_LOCK_TIMEOUT" => Some(Self::LockTimeout),
            "IO_ERROR" => Some(Self::IoError),
            _ => None,
        }
    }
}

impl fmt::Display for SettingsHostErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Structured five-field error (`AGENTS.md` §6) emitted by `harness-settings-host`.
///
/// Carries structured [`SettingsConflict`] (`expected`, `actual`) when
/// `code == SettingsHostErrorCode::SettingsConflict`. Never stores or prints
/// raw setting values, secret payloads, key text, or full filesystem paths.
#[derive(Clone, PartialEq, Eq)]
pub struct SettingsHostError {
    /// Machine-routable failure class.
    pub code: SettingsHostErrorCode,
    /// Expected precondition or invariant.
    pub expected: String,
    /// Redacted observation (lengths, counts, depth, line/col, revisions, or IO kind only).
    pub found: String,
    /// Module/function and DSH upstream provenance.
    pub location: &'static str,
    /// Actionable remediation hint.
    pub fix_hint: &'static str,
    /// Structured conflict details when `code == SettingsHostErrorCode::SettingsConflict`.
    pub conflict: Option<SettingsConflict>,
}

impl SettingsHostError {
    /// Construct a structured [`SettingsHostError`] without conflict metadata.
    pub fn new(
        code: SettingsHostErrorCode,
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
            conflict: None,
        }
    }

    pub(crate) fn from_io(
        op: &'static str,
        err: &io::Error,
        location: &'static str,
        fix_hint: &'static str,
    ) -> Self {
        Self::new(
            SettingsHostErrorCode::IoError,
            format!("successful filesystem {op}"),
            format!("io_error_kind={:?}", err.kind()),
            location,
            fix_hint,
        )
    }

    pub(crate) fn from_host_fs_err(err: HostFsError, location: &'static str) -> Self {
        let code = match err.code {
            HostFsErrorCode::SymlinkRejected => SettingsHostErrorCode::SymlinkRejected,
            HostFsErrorCode::LimitExceeded => SettingsHostErrorCode::LimitExceeded,
            HostFsErrorCode::LockTimeout => SettingsHostErrorCode::LockTimeout,
            HostFsErrorCode::IoError => SettingsHostErrorCode::IoError,
        };
        Self {
            code,
            expected: err.expected,
            found: err.found,
            location,
            fix_hint: err.fix_hint,
            conflict: None,
        }
    }

    pub(crate) fn from_form_err(err: SettingsFormError, location: &'static str) -> Self {
        let code = match err.code {
            SettingsFormErrorCode::EntryNotConfigurable
            | SettingsFormErrorCode::EntryNoLongerConfigurable => {
                SettingsHostErrorCode::EntryNotConfigurable
            }
            SettingsFormErrorCode::NoVolatileFields => SettingsHostErrorCode::NoVolatileFields,
            SettingsFormErrorCode::NonVolatilePath => SettingsHostErrorCode::NonVolatilePath,
            SettingsFormErrorCode::SettingsConflict => SettingsHostErrorCode::SettingsConflict,
            SettingsFormErrorCode::InvalidRoot
            | SettingsFormErrorCode::InvalidJsonShape
            | SettingsFormErrorCode::ArrayIndexOutOfRange
            | SettingsFormErrorCode::InvalidNamespace => SettingsHostErrorCode::InvalidWriteInput,
            SettingsFormErrorCode::RevisionOverflow => SettingsHostErrorCode::RevisionOverflow,
            SettingsFormErrorCode::InputTooLarge | SettingsFormErrorCode::LimitExceeded => {
                SettingsHostErrorCode::LimitExceeded
            }
        };
        Self {
            code,
            expected: err.expected,
            found: err.found,
            location,
            fix_hint: err.fix_hint,
            conflict: err.conflict,
        }
    }

    /// Convert into a workspace-standard five-field [`HarnessError`].
    pub fn into_harness_error(self) -> HarnessError {
        let err_code = match self.code {
            SettingsHostErrorCode::InvalidPath => ErrorCode::InvalidPath,
            SettingsHostErrorCode::SymlinkRejected => ErrorCode::CapabilityDenied,
            SettingsHostErrorCode::EntryNotConfigurable => ErrorCode::NotFound,
            SettingsHostErrorCode::SettingsConflict
            | SettingsHostErrorCode::RevisionOverflow
            | SettingsHostErrorCode::ImportedFileExists => ErrorCode::InvalidState,
            SettingsHostErrorCode::DocumentInvalid
            | SettingsHostErrorCode::DuplicateKey
            | SettingsHostErrorCode::NoVolatileFields
            | SettingsHostErrorCode::NonVolatilePath
            | SettingsHostErrorCode::InvalidWriteInput
            | SettingsHostErrorCode::LimitExceeded => ErrorCode::InvalidInput,
            SettingsHostErrorCode::LockTimeout | SettingsHostErrorCode::IoError => {
                ErrorCode::IoError
            }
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

impl fmt::Debug for SettingsHostError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SettingsHostError")
            .field("code", &self.code)
            .field("expected_len", &self.expected.len())
            .field("found", &self.found)
            .field("location", &self.location)
            .field("conflict", &self.conflict)
            .finish()
    }
}

impl fmt::Display for SettingsHostError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "[{}] at {}: expected {}, found {} (hint: {})",
            self.code, self.location, self.expected, self.found, self.fix_hint
        )
    }
}

impl std::error::Error for SettingsHostError {}

impl From<SettingsHostError> for HarnessError {
    fn from(value: SettingsHostError) -> Self {
        value.into_harness_error()
    }
}
