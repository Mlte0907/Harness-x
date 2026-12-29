//! Structured machine-readable errors for `harness-credentials-local-host`.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/credentials/credentials-local/src/document-recovery.ts:24-59`
//!     (`CREDENTIALS_DOCUMENT_ERROR_CODES`, `CredentialsDocumentIssue`, `RECOVERY_ADVICE`)
//!   - `upstream/dsh/packages/credentials/credentials-local/src/index.ts:88-109,174-266`
//!     (`assertOwnerOnly`, `parseCredentialsDocument`)
//!   - `upstream/dsh/packages/util/atomic-write/src/index.ts:210-231`
//!     (`FileLockError` / `FILE_LOCK_TIMEOUT`)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/style.txt:36-46` (closed discriminant enum)
//!   - `upstream/blood-guide/traps.txt:19-28` & `AGENTS.md` §6 (structured
//!     five-field errors; raw secret values, raw document text, and full
//!     filesystem paths never enter `Debug`, `Display`, or `found`)

use std::fmt;
use std::io;

use harness_credentials_local::{
    CredentialsDocumentIssue, LocalCredentialsError, LocalCredentialsErrorCode, RECOVERY_ADVICE,
};
use harness_host_fs::{HostFsError, HostFsErrorCode};
use harness_types::{ErrorCode, HarnessError};

/// Closed machine-routable error codes for `harness-credentials-local-host`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CredentialsHostErrorCode {
    /// Caller supplied an empty, NUL-containing, oversized, or parentless path or invalid config.
    InvalidPath,
    /// Target credentials file or immediate parent directory is a symbolic link (rejected on load, write, and reset; batch34 A2 / batch35 A1).
    SymlinkRejected,
    /// POSIX file mode has group or other permission bits set (`mode & 0o077 != 0`, `index.ts:88-107`).
    InsecureFilePermissions,
    /// Credentials document is invalid UTF-8, invalid YAML/JSON syntax, contains duplicate keys or unresolved aliases, or fails schema validation.
    DocumentInvalid,
    /// Existing file carries secret-bearing `refs`, non-ambient records, or unknown top-level keys; shape overwrite refused.
    OverwriteProtected,
    /// Moving the credentials document aside failed (`CREDENTIALS_DOCUMENT_RESET_FAILED`, `document-recovery.ts:216-237`).
    DocumentResetFailed,
    /// File size, JSON bounds, record count, wait/poll/debounce bounds, or retry count exceeded Bar v2 limits.
    LimitExceeded,
    /// Cross-process writer lock remained held past `wait_ms` (`FILE_LOCK_TIMEOUT`, `atomic-write/src/index.ts:210-231`).
    LockTimeout,
    /// Caller supplied an empty secret value (`credentials-local/src/index.ts:760-765`); use `unset_ref` instead.
    EmptyCredentialValue,
    /// Caller-supplied `modify_record` mutator callback panicked; isolated without poisoning lock or disk.
    MutatorPanicked,
    /// `CredentialsService` has been shut down or disposed (`credentials-local/src/index.ts:794,821,862`).
    ServiceClosed,
    /// A watcher is already active on this `CredentialsService` instance.
    WatchAlreadyActive,
    /// Host filesystem operation failed (`open`, `stat`, `read`, `write`, `sync`, `rename`, `mkdir`).
    IoError,
}

impl CredentialsHostErrorCode {
    /// All error code variants in declaration order.
    pub const ALL: [Self; 13] = [
        Self::InvalidPath,
        Self::SymlinkRejected,
        Self::InsecureFilePermissions,
        Self::DocumentInvalid,
        Self::OverwriteProtected,
        Self::DocumentResetFailed,
        Self::LimitExceeded,
        Self::LockTimeout,
        Self::EmptyCredentialValue,
        Self::MutatorPanicked,
        Self::ServiceClosed,
        Self::WatchAlreadyActive,
        Self::IoError,
    ];

    /// Stable uppercase wire string.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InvalidPath => "INVALID_PATH",
            Self::SymlinkRejected => "SYMLINK_REJECTED",
            Self::InsecureFilePermissions => "INSECURE_FILE_PERMISSIONS",
            Self::DocumentInvalid => "CREDENTIALS_DOCUMENT_INVALID",
            Self::OverwriteProtected => "OVERWRITE_PROTECTED",
            Self::DocumentResetFailed => "CREDENTIALS_DOCUMENT_RESET_FAILED",
            Self::LimitExceeded => "LIMIT_EXCEEDED",
            Self::LockTimeout => "FILE_LOCK_TIMEOUT",
            Self::EmptyCredentialValue => "EMPTY_CREDENTIAL_VALUE",
            Self::MutatorPanicked => "MUTATOR_PANICKED",
            Self::ServiceClosed => "SERVICE_CLOSED",
            Self::WatchAlreadyActive => "WATCH_ALREADY_ACTIVE",
            Self::IoError => "IO_ERROR",
        }
    }

    /// Parse one wire error code string.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "INVALID_PATH" => Some(Self::InvalidPath),
            "SYMLINK_REJECTED" => Some(Self::SymlinkRejected),
            "INSECURE_FILE_PERMISSIONS" => Some(Self::InsecureFilePermissions),
            "CREDENTIALS_DOCUMENT_INVALID" => Some(Self::DocumentInvalid),
            "OVERWRITE_PROTECTED" => Some(Self::OverwriteProtected),
            "CREDENTIALS_DOCUMENT_RESET_FAILED" => Some(Self::DocumentResetFailed),
            "LIMIT_EXCEEDED" => Some(Self::LimitExceeded),
            "FILE_LOCK_TIMEOUT" => Some(Self::LockTimeout),
            "EMPTY_CREDENTIAL_VALUE" => Some(Self::EmptyCredentialValue),
            "MUTATOR_PANICKED" => Some(Self::MutatorPanicked),
            "SERVICE_CLOSED" => Some(Self::ServiceClosed),
            "WATCH_ALREADY_ACTIVE" => Some(Self::WatchAlreadyActive),
            "IO_ERROR" => Some(Self::IoError),
            _ => None,
        }
    }
}

impl fmt::Display for CredentialsHostErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Structured five-field error (`AGENTS.md` §6) emitted by
/// `harness-credentials-local-host`, carrying [`CredentialsDocumentIssue`] when
/// `code == CredentialsHostErrorCode::DocumentInvalid`.
///
/// Never stores or prints raw secret values, raw document source lines, or full
/// filesystem paths.
#[derive(Clone, PartialEq, Eq)]
pub struct CredentialsHostError {
    /// Machine-routable failure class.
    pub code: CredentialsHostErrorCode,
    /// Structured document issue projection when `code == DocumentInvalid`.
    pub issue: Option<CredentialsDocumentIssue>,
    /// Expected precondition or invariant.
    pub expected: String,
    /// Redacted observation (byte counts, entry counts, octal mode, or IO kind only).
    pub found: String,
    /// Module/function and DSH upstream provenance.
    pub location: &'static str,
    /// Actionable remediation hint.
    pub fix_hint: &'static str,
}

impl CredentialsHostError {
    /// Construct a structured [`CredentialsHostError`] without a document issue.
    pub fn new(
        code: CredentialsHostErrorCode,
        expected: impl Into<String>,
        found: impl Into<String>,
        location: &'static str,
        fix_hint: &'static str,
    ) -> Self {
        Self {
            code,
            issue: None,
            expected: expected.into(),
            found: found.into(),
            location,
            fix_hint,
        }
    }

    /// Construct a [`CredentialsHostErrorCode::DocumentInvalid`] error with its
    /// structured [`CredentialsDocumentIssue`] projection.
    pub fn invalid_document(
        issue: CredentialsDocumentIssue,
        expected: impl Into<String>,
        found: impl Into<String>,
        location: &'static str,
    ) -> Self {
        Self {
            code: CredentialsHostErrorCode::DocumentInvalid,
            issue: Some(issue),
            expected: expected.into(),
            found: found.into(),
            location,
            fix_hint: RECOVERY_ADVICE,
        }
    }

    pub(crate) fn from_io(
        op: &'static str,
        err: &io::Error,
        location: &'static str,
        fix_hint: &'static str,
    ) -> Self {
        Self::new(
            CredentialsHostErrorCode::IoError,
            format!("successful filesystem {op}"),
            format!("io_error_kind={:?}", err.kind()),
            location,
            fix_hint,
        )
    }

    pub(crate) fn reset_failed_io(
        op: &'static str,
        err: &io::Error,
        location: &'static str,
    ) -> Self {
        Self::new(
            CredentialsHostErrorCode::DocumentResetFailed,
            format!("successful reset {op}"),
            format!("io_error_kind={:?}", err.kind()),
            location,
            "ensure the parent directory is writable and rename the credentials file aside manually",
        )
    }

    pub(crate) fn from_host_fs_err(err: HostFsError, location: &'static str) -> Self {
        let code = match err.code {
            HostFsErrorCode::SymlinkRejected => CredentialsHostErrorCode::SymlinkRejected,
            HostFsErrorCode::LimitExceeded => CredentialsHostErrorCode::LimitExceeded,
            HostFsErrorCode::LockTimeout => CredentialsHostErrorCode::LockTimeout,
            HostFsErrorCode::IoError => CredentialsHostErrorCode::IoError,
        };
        Self {
            code,
            issue: None,
            expected: err.expected,
            found: err.found,
            location,
            fix_hint: err.fix_hint,
        }
    }

    pub(crate) fn from_local_err(err: LocalCredentialsError, location: &'static str) -> Self {
        let code = match err.code {
            LocalCredentialsErrorCode::DocumentInvalid => CredentialsHostErrorCode::DocumentInvalid,
            LocalCredentialsErrorCode::DocumentResetFailed => {
                CredentialsHostErrorCode::DocumentResetFailed
            }
            LocalCredentialsErrorCode::InsecureFilePermissions => {
                CredentialsHostErrorCode::InsecureFilePermissions
            }
            LocalCredentialsErrorCode::InvalidSpec => CredentialsHostErrorCode::InvalidPath,
            LocalCredentialsErrorCode::InputTooLarge | LocalCredentialsErrorCode::LimitExceeded => {
                CredentialsHostErrorCode::LimitExceeded
            }
            LocalCredentialsErrorCode::InvalidStorableRecord
            | LocalCredentialsErrorCode::InvalidJsonValue
            | LocalCredentialsErrorCode::InvalidVocabulary => {
                CredentialsHostErrorCode::DocumentInvalid
            }
        };
        Self {
            code,
            issue: err.issue,
            expected: err.expected,
            found: err.found,
            location,
            fix_hint: err.fix_hint,
        }
    }

    /// Convert into a workspace-standard five-field [`HarnessError`].
    pub fn into_harness_error(self) -> HarnessError {
        let err_code = match self.code {
            CredentialsHostErrorCode::InvalidPath => ErrorCode::InvalidPath,
            CredentialsHostErrorCode::SymlinkRejected
            | CredentialsHostErrorCode::InsecureFilePermissions => ErrorCode::CapabilityDenied,
            CredentialsHostErrorCode::OverwriteProtected
            | CredentialsHostErrorCode::ServiceClosed
            | CredentialsHostErrorCode::WatchAlreadyActive => ErrorCode::InvalidState,
            CredentialsHostErrorCode::DocumentInvalid
            | CredentialsHostErrorCode::LimitExceeded
            | CredentialsHostErrorCode::EmptyCredentialValue => ErrorCode::InvalidInput,
            CredentialsHostErrorCode::MutatorPanicked => ErrorCode::EffectFailed,
            CredentialsHostErrorCode::DocumentResetFailed
            | CredentialsHostErrorCode::LockTimeout
            | CredentialsHostErrorCode::IoError => ErrorCode::IoError,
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

impl fmt::Debug for CredentialsHostError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CredentialsHostError")
            .field("code", &self.code)
            .field("issue", &self.issue)
            .field("expected_len", &self.expected.len())
            .field("found", &self.found)
            .field("location", &self.location)
            .finish()
    }
}

impl fmt::Display for CredentialsHostError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "[{}] at {}: expected {}, found {} (hint: {})",
            self.code, self.location, self.expected, self.found, self.fix_hint
        )
    }
}

impl std::error::Error for CredentialsHostError {}
