//! Structured machine-readable errors for `harness-settings-forms`.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/settings/settings/src/index.ts:44-64,259-275,375-425`
//!     (`SettingsConflictError` / `SETTINGS_CONFLICT`, duplicate presentation
//!     refusal, entry/schema/volatile write preconditions, closed effect state)
//!   - `upstream/dsh/packages/boot/config-editor/src/index.ts:67-80`
//!     (unique profile entry ids)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/style.txt:36-46` (closed error discriminant enum)
//!   - `upstream/blood-guide/traps.txt:19-28` & `AGENTS.md` §6 (structured
//!     five-field errors; raw setting values, secrets, key text, owner keys,
//!     and filesystem paths never enter `Debug`, `Display`, or `found`)

use std::fmt;

use harness_settings_form::{
    SettingsConflict, SettingsFormError, SettingsFormErrorCode, SETTINGS_CONFLICT_CODE,
};
use harness_settings_host::{SettingsHostError, SettingsHostErrorCode};
use harness_types::{ErrorCode, HarnessError, JsonError, JsonErrorKind};

/// Closed machine-routable error codes for `harness-settings-forms`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SettingsFormsErrorCode {
    /// Service has been shut down / closed (`index.ts:233`).
    Closed,
    /// Entry snapshot has empty or invalid id, namespace, or fiber uid.
    InvalidSnapshot,
    /// Two snapshots share the same `entry_id` (`config-editor/src/index.ts:67-80`).
    DuplicateEntryId,
    /// Two snapshots share the same `ns` (`config-editor/src/index.ts:67-80`).
    DuplicateNamespace,
    /// Presentation `owner_key` is empty or invalid.
    InvalidOwnerKey,
    /// Presentation policy is already registered for `owner_key` (`index.ts:266`).
    PresentationAlreadyConfigured,
    /// Target entry or its `Config` schema is missing (`index.ts:382`).
    EntryNotConfigurable,
    /// Target entry is inactive / no longer configurable (`index.ts:390`).
    EntryNoLongerConfigurable,
    /// Target schema exposes no `meta.volatile` fields (`index.ts:384`).
    NoVolatileFields,
    /// Field path or written leaf is not beneath a `meta.volatile` node (`index.ts:386,405`).
    NonVolatilePath,
    /// Stale `expected_revision` refused (`SETTINGS_CONFLICT`, `index.ts:48,392`).
    SettingsConflict,
    /// Invalid write payload shape (non-object root, non-finite float, volatile wrapper, array index).
    InvalidWriteInput,
    /// Revision counter reached `u64::MAX` and cannot be incremented safely.
    RevisionOverflow,
    /// Persisted or legacy settings document is invalid UTF-8, JSON, or shape.
    DocumentInvalid,
    /// Persisted or legacy JSON document contains duplicate object keys.
    DuplicateKey,
    /// Target file or immediate parent directory is a symbolic link.
    SymlinkRejected,
    /// `<legacy_path>.imported` already exists.
    ImportedFileExists,
    /// Invalid explicit path or store limits.
    InvalidPath,
    /// Bar v2 cap exceeded (namespaces, depth, nodes, bytes, lock wait, generation).
    LimitExceeded,
    /// Cross-process writer lock timed out (`FILE_LOCK_TIMEOUT`).
    LockTimeout,
    /// Internal synchronization lock was poisoned.
    LockPoisoned,
    /// Host filesystem operation failed.
    IoError,
}

impl SettingsFormsErrorCode {
    /// Stable uppercase wire string.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Closed => "SETTINGS_FORMS_CLOSED",
            Self::InvalidSnapshot => "INVALID_SNAPSHOT",
            Self::DuplicateEntryId => "DUPLICATE_ENTRY_ID",
            Self::DuplicateNamespace => "DUPLICATE_NAMESPACE",
            Self::InvalidOwnerKey => "INVALID_OWNER_KEY",
            Self::PresentationAlreadyConfigured => "PRESENTATION_ALREADY_CONFIGURED",
            Self::EntryNotConfigurable => "ENTRY_NOT_CONFIGURABLE",
            Self::EntryNoLongerConfigurable => "ENTRY_NO_LONGER_CONFIGURABLE",
            Self::NoVolatileFields => "NO_VOLATILE_FIELDS",
            Self::NonVolatilePath => "NON_VOLATILE_PATH",
            Self::SettingsConflict => SETTINGS_CONFLICT_CODE,
            Self::InvalidWriteInput => "INVALID_WRITE_INPUT",
            Self::RevisionOverflow => "REVISION_OVERFLOW",
            Self::DocumentInvalid => "SETTINGS_DOCUMENT_INVALID",
            Self::DuplicateKey => "SETTINGS_DUPLICATE_KEY",
            Self::SymlinkRejected => "SYMLINK_REJECTED",
            Self::ImportedFileExists => "IMPORTED_FILE_EXISTS",
            Self::InvalidPath => "INVALID_PATH",
            Self::LimitExceeded => "LIMIT_EXCEEDED",
            Self::LockTimeout => "FILE_LOCK_TIMEOUT",
            Self::LockPoisoned => "LOCK_POISONED",
            Self::IoError => "IO_ERROR",
        }
    }

    pub(crate) const fn fix_hint(self) -> &'static str {
        match self {
            Self::Closed => "construct a new SettingsForms instance; closed instances reject all operations",
            Self::InvalidSnapshot => "supply non-empty bounded entry_id, ns, and active fiber_uid",
            Self::DuplicateEntryId => "ensure every SettingsEntrySnapshot has a unique entry_id",
            Self::DuplicateNamespace => "ensure every SettingsEntrySnapshot has a unique ns",
            Self::InvalidOwnerKey => "supply a non-empty bounded presentation owner_key",
            Self::PresentationAlreadyConfigured => {
                "dispose the existing PresentationGuard before calling configure again for the same owner"
            }
            Self::EntryNotConfigurable => "target an entry that exists and declares a Config schema",
            Self::EntryNoLongerConfigurable => "target an active entry returned by describe()",
            Self::NoVolatileFields => "declare meta.volatile on at least one editable schema field",
            Self::NonVolatilePath => "edit only paths beneath a declared meta.volatile schema node",
            Self::SettingsConflict => {
                "re-read describe() and retry the write with the latest namespace revision"
            }
            Self::InvalidWriteInput => {
                "supply finite JSON-shaped values and canonical in-range array indices"
            }
            Self::RevisionOverflow => "recreate SettingsForms and its store before overflowing u64::MAX",
            Self::DocumentInvalid => "fix JSON-subset syntax and object structure in the settings file",
            Self::DuplicateKey => "remove duplicate object keys from the settings JSON file",
            Self::SymlinkRejected => "replace the symlinked settings file or parent directory",
            Self::ImportedFileExists => {
                "inspect or remove the existing .imported file before retrying legacy import"
            }
            Self::InvalidPath => "supply an explicit bounded file path with an explicit parent directory",
            Self::LimitExceeded => "stay within the documented Bar v2 count, depth, node, and byte caps",
            Self::LockTimeout => "retry after the concurrent writer releases the file lock",
            Self::LockPoisoned => "recreate SettingsForms after an internal lock fault",
            Self::IoError => "verify filesystem permissions and disk health",
        }
    }
}

impl fmt::Display for SettingsFormsErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Structured five-field error (`AGENTS.md` §6) emitted by `harness-settings-forms`.
///
/// Never embeds raw setting values, secret payloads, key text, owner keys, or
/// filesystem paths in `Debug`, `Display`, or `found`.
#[derive(Clone, PartialEq, Eq)]
pub struct SettingsFormsError {
    /// Machine-routable failure class.
    pub code: SettingsFormsErrorCode,
    /// Expected precondition or invariant.
    pub expected: String,
    /// Redacted observation (lengths, counts, revisions, depths, or codes only).
    pub found: String,
    /// Module/function and DSH upstream provenance.
    pub location: &'static str,
    /// Actionable remediation hint.
    pub fix_hint: &'static str,
    /// Structured conflict metadata when `code == SettingsFormsErrorCode::SettingsConflict`.
    pub conflict: Option<SettingsConflict>,
}

impl SettingsFormsError {
    /// Construct a structured [`SettingsFormsError`] without conflict metadata.
    pub fn new(
        code: SettingsFormsErrorCode,
        expected: impl Into<String>,
        found: impl Into<String>,
        location: &'static str,
    ) -> Self {
        Self {
            code,
            expected: expected.into(),
            found: found.into(),
            location,
            fix_hint: code.fix_hint(),
            conflict: None,
        }
    }

    pub(crate) fn closed(location: &'static str) -> Self {
        Self::new(
            SettingsFormsErrorCode::Closed,
            "open SettingsForms service",
            "closed=true",
            location,
        )
    }

    pub(crate) fn limit_exceeded(
        what: &str,
        found: usize,
        cap: usize,
        location: &'static str,
    ) -> Self {
        Self::new(
            SettingsFormsErrorCode::LimitExceeded,
            format!("{what} <= {cap}"),
            format!("{what}={found}"),
            location,
        )
    }

    pub(crate) fn from_form_err(err: SettingsFormError, location: &'static str) -> Self {
        let code = match err.code {
            SettingsFormErrorCode::EntryNotConfigurable => {
                SettingsFormsErrorCode::EntryNotConfigurable
            }
            SettingsFormErrorCode::EntryNoLongerConfigurable => {
                SettingsFormsErrorCode::EntryNoLongerConfigurable
            }
            SettingsFormErrorCode::NoVolatileFields => SettingsFormsErrorCode::NoVolatileFields,
            SettingsFormErrorCode::NonVolatilePath => SettingsFormsErrorCode::NonVolatilePath,
            SettingsFormErrorCode::SettingsConflict => SettingsFormsErrorCode::SettingsConflict,
            SettingsFormErrorCode::InvalidRoot
            | SettingsFormErrorCode::InvalidJsonShape
            | SettingsFormErrorCode::ArrayIndexOutOfRange
            | SettingsFormErrorCode::InvalidNamespace => SettingsFormsErrorCode::InvalidWriteInput,
            SettingsFormErrorCode::RevisionOverflow => SettingsFormsErrorCode::RevisionOverflow,
            SettingsFormErrorCode::InputTooLarge | SettingsFormErrorCode::LimitExceeded => {
                SettingsFormsErrorCode::LimitExceeded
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

    pub(crate) fn from_host_err(err: SettingsHostError, location: &'static str) -> Self {
        let code = match err.code {
            SettingsHostErrorCode::InvalidPath => SettingsFormsErrorCode::InvalidPath,
            SettingsHostErrorCode::SymlinkRejected => SettingsFormsErrorCode::SymlinkRejected,
            SettingsHostErrorCode::DocumentInvalid => SettingsFormsErrorCode::DocumentInvalid,
            SettingsHostErrorCode::DuplicateKey => SettingsFormsErrorCode::DuplicateKey,
            SettingsHostErrorCode::EntryNotConfigurable => {
                SettingsFormsErrorCode::EntryNotConfigurable
            }
            SettingsHostErrorCode::NoVolatileFields => SettingsFormsErrorCode::NoVolatileFields,
            SettingsHostErrorCode::NonVolatilePath => SettingsFormsErrorCode::NonVolatilePath,
            SettingsHostErrorCode::SettingsConflict => SettingsFormsErrorCode::SettingsConflict,
            SettingsHostErrorCode::InvalidWriteInput => SettingsFormsErrorCode::InvalidWriteInput,
            SettingsHostErrorCode::RevisionOverflow => SettingsFormsErrorCode::RevisionOverflow,
            SettingsHostErrorCode::ImportedFileExists => SettingsFormsErrorCode::ImportedFileExists,
            SettingsHostErrorCode::LimitExceeded => SettingsFormsErrorCode::LimitExceeded,
            SettingsHostErrorCode::LockTimeout => SettingsFormsErrorCode::LockTimeout,
            SettingsHostErrorCode::IoError => SettingsFormsErrorCode::IoError,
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

    pub(crate) fn from_json_err(err: JsonError, location: &'static str) -> Self {
        match err.kind {
            JsonErrorKind::ByteLimitExceeded { limit, .. } => Self::new(
                SettingsFormsErrorCode::LimitExceeded,
                format!("encoded JSON <= {limit} bytes"),
                format!("byte_limit={limit}"),
                location,
            ),
            JsonErrorKind::DepthLimitExceeded { limit, .. } => Self::new(
                SettingsFormsErrorCode::LimitExceeded,
                format!("JSON depth <= {limit}"),
                format!("depth_limit={limit}"),
                location,
            ),
            JsonErrorKind::NodeLimitExceeded { limit, .. } => Self::new(
                SettingsFormsErrorCode::LimitExceeded,
                format!("JSON nodes <= {limit}"),
                format!("node_limit={limit}"),
                location,
            ),
            JsonErrorKind::NonFiniteFloat => Self::new(
                SettingsFormsErrorCode::InvalidWriteInput,
                "finite JSON numbers",
                "non_finite_float",
                location,
            ),
            JsonErrorKind::Syntax { pos, .. } | JsonErrorKind::DuplicateKey { pos, .. } => {
                Self::new(
                    SettingsFormsErrorCode::DocumentInvalid,
                    "valid JSON encoding",
                    format!("json_error_pos={pos}"),
                    location,
                )
            }
        }
    }

    /// Convert into a workspace-standard five-field [`HarnessError`].
    pub fn into_harness_error(self) -> HarnessError {
        let code = match self.code {
            SettingsFormsErrorCode::Closed
            | SettingsFormsErrorCode::PresentationAlreadyConfigured
            | SettingsFormsErrorCode::EntryNoLongerConfigurable
            | SettingsFormsErrorCode::SettingsConflict
            | SettingsFormsErrorCode::RevisionOverflow
            | SettingsFormsErrorCode::ImportedFileExists
            | SettingsFormsErrorCode::LockPoisoned => ErrorCode::InvalidState,
            SettingsFormsErrorCode::EntryNotConfigurable => ErrorCode::NotFound,
            SettingsFormsErrorCode::InvalidPath => ErrorCode::InvalidPath,
            SettingsFormsErrorCode::SymlinkRejected => ErrorCode::CapabilityDenied,
            SettingsFormsErrorCode::InvalidSnapshot
            | SettingsFormsErrorCode::DuplicateEntryId
            | SettingsFormsErrorCode::DuplicateNamespace
            | SettingsFormsErrorCode::InvalidOwnerKey
            | SettingsFormsErrorCode::NoVolatileFields
            | SettingsFormsErrorCode::NonVolatilePath
            | SettingsFormsErrorCode::InvalidWriteInput
            | SettingsFormsErrorCode::DocumentInvalid
            | SettingsFormsErrorCode::DuplicateKey
            | SettingsFormsErrorCode::LimitExceeded => ErrorCode::InvalidInput,
            SettingsFormsErrorCode::LockTimeout | SettingsFormsErrorCode::IoError => {
                ErrorCode::IoError
            }
        };
        HarnessError::new(
            code,
            self.expected,
            self.found,
            self.location,
            self.fix_hint,
        )
    }
}

impl fmt::Debug for SettingsFormsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SettingsFormsError")
            .field("code", &self.code)
            .field("expected_len", &self.expected.len())
            .field("found", &self.found)
            .field("location", &self.location)
            .field("conflict", &self.conflict)
            .finish()
    }
}

impl fmt::Display for SettingsFormsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "[{}] at {}: expected {}, found {} (hint: {})",
            self.code, self.location, self.expected, self.found, self.fix_hint
        )
    }
}

impl std::error::Error for SettingsFormsError {}

impl From<SettingsFormsError> for HarnessError {
    fn from(value: SettingsFormsError) -> Self {
        value.into_harness_error()
    }
}
