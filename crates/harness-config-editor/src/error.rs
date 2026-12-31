//! Structured machine-readable errors for `harness-config-editor`.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/boot/config-editor/src/index.ts:173-386`
//!     (`overridden(id)`, entry availability/active/duplicate/removal/change/rollback rejections)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/effects.txt:5-75`, `upstream/blood-guide/traps.txt:19-28`,
//!     and `AGENTS.md` §6 (structured five-field error diagnostics; never embed
//!     `pnpm` environment values, raw YAML text, panic payloads, or raw config values in
//!     errors or `Debug`).

use std::fmt;

use harness_host_fs::{HostFsError, HostFsErrorCode};
use harness_types::{ErrorCode, HarnessError};

/// Maximum UTF-8 byte length of an entry `id` rendered into structured error diagnostics.
const MAX_ERROR_ID_BYTES: usize = 256;

/// Closed machine-routable error code enum for `harness-config-editor`.
///
/// Note: `ConfigEditorService` rewrites patch files as canonical block YAML without preserving
/// hand-written YAML comments or formatting; manually commented patch YAML files are not
/// recommended for editing via `ConfigEditorService`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ConfigEditorErrorCode {
    /// Required field (`name`, `dir`, `patch_path`, `home`, `command`, env key, etc.) is empty.
    EmptyField,
    /// Input string or path contains a NUL byte (`\0`).
    ContainsNul,
    /// Input string or path exceeded a Bar v2 byte cap.
    InputTooLarge,
    /// Collection count, patch count, entry count, or nesting depth exceeded a Bar v2 cap.
    LimitExceeded,
    /// Arithmetic overflow on bounded counts or layer offsets.
    ArithmeticOverflow,
    /// Entry configuration is overridden by a home patch or command-line overlay
    /// (`upstream/dsh/packages/boot/config-editor/src/index.ts:384-386`).
    Overridden,
    /// Service has been shut down or its Cordis fiber was disposed.
    Closed,
    /// Target Loader entry is no longer present or lacks an active fiber before synchronization
    /// (`upstream/dsh/packages/boot/config-editor/src/index.ts:218,272`).
    EntryUnavailable,
    /// Target Loader entry disappeared or was replaced during reload synchronization
    /// (`upstream/dsh/packages/boot/config-editor/src/index.ts:275`).
    EntryChangedDuringReload,
    /// Target plugin fiber is not `Active` when `edit()` requires an active plugin
    /// (`upstream/dsh/packages/boot/config-editor/src/index.ts:235`).
    PluginNotActive,
    /// Row `id` already exists in the composed profile (`index.ts:174`).
    EntryAlreadyExists,
    /// Row `id` is not directly listed in an `insert` item of the profile patch (`index.ts:211`).
    NotInsertedByProfile,
    /// Patch file is malformed YAML, not a top-level YAML sequence, contains disallowed tags
    /// (such as `!!js`), or failed deterministic round-trip verification.
    InvalidPatch,
    /// Profile or home patch changed concurrently during a home-layer edit (`index.ts:339`).
    ConfigChangedDuringEdit,
    /// Patch file was modified externally after a rejected write; rollback refused to overwrite
    /// (`index.ts:351-353`).
    ExternalModification,
    /// Reconcile callback rejected the composed patches or panicked.
    ReconcileFailed,
    /// Active plugin config validation failed or an injected callback panicked.
    ValidationFailed,
    /// Cross-process writer lock timed out (`harness-host-fs` `FILE_LOCK_TIMEOUT`).
    LockTimeout,
    /// Symlinked patch file or parent directory rejected fail-closed (`harness-host-fs`).
    SymlinkRejected,
    /// Host filesystem read/write/lock/UTF-8 I/O failure or missing required overlay file.
    IoError,
}

impl ConfigEditorErrorCode {
    /// Stable uppercase wire identifier.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::EmptyField => "EMPTY_FIELD",
            Self::ContainsNul => "CONTAINS_NUL",
            Self::InputTooLarge => "INPUT_TOO_LARGE",
            Self::LimitExceeded => "LIMIT_EXCEEDED",
            Self::ArithmeticOverflow => "ARITHMETIC_OVERFLOW",
            Self::Overridden => "CONFIG_OVERRIDDEN",
            Self::Closed => "CONFIG_EDITOR_CLOSED",
            Self::EntryUnavailable => "ENTRY_UNAVAILABLE",
            Self::EntryChangedDuringReload => "ENTRY_CHANGED_DURING_RELOAD",
            Self::PluginNotActive => "PLUGIN_NOT_ACTIVE",
            Self::EntryAlreadyExists => "ENTRY_ALREADY_EXISTS",
            Self::NotInsertedByProfile => "NOT_INSERTED_BY_PROFILE",
            Self::InvalidPatch => "INVALID_PATCH",
            Self::ConfigChangedDuringEdit => "CONFIG_CHANGED_DURING_EDIT",
            Self::ExternalModification => "EXTERNAL_MODIFICATION",
            Self::ReconcileFailed => "RECONCILE_FAILED",
            Self::ValidationFailed => "VALIDATION_FAILED",
            Self::LockTimeout => "FILE_LOCK_TIMEOUT",
            Self::SymlinkRejected => "SYMLINK_REJECTED",
            Self::IoError => "IO_ERROR",
        }
    }

    const fn harness_error_code(self) -> ErrorCode {
        match self {
            Self::EmptyField
            | Self::ContainsNul
            | Self::InputTooLarge
            | Self::LimitExceeded
            | Self::ArithmeticOverflow
            | Self::InvalidPatch
            | Self::ValidationFailed => ErrorCode::InvalidInput,
            Self::EntryUnavailable => ErrorCode::NotFound,
            Self::Overridden
            | Self::Closed
            | Self::EntryChangedDuringReload
            | Self::PluginNotActive
            | Self::EntryAlreadyExists
            | Self::NotInsertedByProfile
            | Self::ConfigChangedDuringEdit
            | Self::ExternalModification
            | Self::ReconcileFailed => ErrorCode::InvalidState,
            Self::SymlinkRejected => ErrorCode::CapabilityDenied,
            Self::LockTimeout | Self::IoError => ErrorCode::IoError,
        }
    }

    const fn fix_hint(self) -> &'static str {
        match self {
            Self::EmptyField => "supply a non-empty value for the required profile/config field",
            Self::ContainsNul => "remove NUL bytes from all profile paths, names, and env entries",
            Self::InputTooLarge => "bound string and path byte lengths within Bar v2 limits",
            Self::LimitExceeded => "stay within the documented Bar v2 depth/entry/patch cap",
            Self::ArithmeticOverflow => "supply bounded layer/patch lengths that do not overflow",
            Self::Overridden => {
                "edit or remove the overriding entry in the home patch or command-line overlay before modifying this profile"
            }
            Self::Closed => "use an active ConfigEditorService before shutdown or Cordis fiber disposal",
            Self::EntryUnavailable => "reload addressable entries before editing or use edit_row for disabled rows",
            Self::EntryChangedDuringReload => "re-read entries() after reload and retry the edit against the current entry",
            Self::PluginNotActive => "ensure the plugin fiber is active or call edit_row() for inactive/failed rows",
            Self::EntryAlreadyExists => "choose a unique row id not already present in the composed profile",
            Self::NotInsertedByProfile => "only rows directly listed in a profile patch insert item can be removed",
            Self::InvalidPatch => "repair the patch YAML so it is a valid top-level YAML sequence without unsupported tags",
            Self::ConfigChangedDuringEdit => "reload the profile and home patch files and retry the edit",
            Self::ExternalModification => "reload the externally modified patch file before applying further edits",
            Self::ReconcileFailed => "fix the rejected configuration or plugin startup failure and retry",
            Self::ValidationFailed => "supply a configuration accepted by the active plugin without panicking callbacks",
            Self::LockTimeout => "retry after the competing writer releases the profile or home patch lock",
            Self::SymlinkRejected => "replace the symlinked patch file or parent directory with a regular file/directory",
            Self::IoError => "verify patch directory existence, permissions, overlay files, and valid UTF-8 content",
        }
    }
}

impl fmt::Display for ConfigEditorErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Structured five-field error (`AGENTS.md` §6) for `harness-config-editor`.
///
/// Never embeds `pnpm` env values, raw YAML contents, panic payloads, or raw plugin
/// configuration payloads.
#[derive(Clone, PartialEq, Eq)]
pub struct ConfigEditorError {
    /// Machine-routable failure class.
    pub code: ConfigEditorErrorCode,
    /// Expected precondition.
    pub expected: String,
    /// Observed redacted failure summary (key names, lengths, counts, or bounded entry id only).
    pub found: String,
    /// Module/function and DSH source provenance location.
    pub location: &'static str,
    /// Actionable fix hint.
    pub fix_hint: &'static str,
}

impl ConfigEditorError {
    /// Construct a structured [`ConfigEditorError`] without raw config values.
    pub fn new(
        code: ConfigEditorErrorCode,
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
        }
    }

    pub(crate) fn empty_field(field: &str, location: &'static str) -> Self {
        Self::new(
            ConfigEditorErrorCode::EmptyField,
            format!("non-empty `{field}`"),
            format!("`{field}` was empty"),
            location,
        )
    }

    pub(crate) fn contains_nul(field: &str, location: &'static str) -> Self {
        Self::new(
            ConfigEditorErrorCode::ContainsNul,
            format!("`{field}` without NUL bytes"),
            format!("`{field}` contained NUL byte"),
            location,
        )
    }

    pub(crate) fn input_too_large(
        field: &str,
        found_bytes: usize,
        cap_bytes: usize,
        location: &'static str,
    ) -> Self {
        Self::new(
            ConfigEditorErrorCode::InputTooLarge,
            format!("`{field}` byte length <= {cap_bytes}"),
            format!("`{field}` byte length = {found_bytes}"),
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
            ConfigEditorErrorCode::LimitExceeded,
            format!("{what} <= {cap}"),
            format!("{what} = {found}"),
            location,
        )
    }

    pub(crate) fn arithmetic_overflow(what: &str, location: &'static str) -> Self {
        Self::new(
            ConfigEditorErrorCode::ArithmeticOverflow,
            format!("{what} within usize bounds"),
            format!("{what} overflowed usize"),
            location,
        )
    }

    /// Structured error matching DSH `overridden(id)`
    /// (`upstream/dsh/packages/boot/config-editor/src/index.ts:384-386`).
    ///
    /// Includes only the bounded entry `id` in the diagnostic text; never echoes config values.
    pub fn overridden(id: &str) -> Self {
        let bounded = truncate_utf8_bytes(id, MAX_ERROR_ID_BYTES);
        Self::new(
            ConfigEditorErrorCode::Overridden,
            "entry configuration editable in the target layer without higher-layer override",
            format!(
                "Configuration for \"{bounded}\" is overridden by a home patch or command-line overlay"
            ),
            "harness-config-editor::error::overridden (upstream: packages/boot/config-editor/src/index.ts:384-386)",
        )
    }

    pub(crate) fn closed(location: &'static str) -> Self {
        Self::new(
            ConfigEditorErrorCode::Closed,
            "open ConfigEditorService",
            "closed=true",
            location,
        )
    }

    pub(crate) fn entry_unavailable(location: &'static str) -> Self {
        Self::new(
            ConfigEditorErrorCode::EntryUnavailable,
            "addressable active Loader entry",
            "Configuration entry is no longer available",
            location,
        )
    }

    pub(crate) fn entry_changed_during_reload(location: &'static str) -> Self {
        Self::new(
            ConfigEditorErrorCode::EntryChangedDuringReload,
            "unchanged Loader entry identity across reload",
            "Configuration entry changed during reload",
            location,
        )
    }

    pub(crate) fn plugin_not_active(location: &'static str) -> Self {
        Self::new(
            ConfigEditorErrorCode::PluginNotActive,
            "entry fiber in Active state",
            "Configuration plugin is no longer active",
            location,
        )
    }

    pub(crate) fn entry_already_exists(id: &str, location: &'static str) -> Self {
        let bounded = truncate_utf8_bytes(id, MAX_ERROR_ID_BYTES);
        Self::new(
            ConfigEditorErrorCode::EntryAlreadyExists,
            "unique row id not present in composed profile",
            format!("Configuration entry \"{bounded}\" already exists"),
            location,
        )
    }

    pub(crate) fn not_inserted_by_profile(id: &str, location: &'static str) -> Self {
        let bounded = truncate_utf8_bytes(id, MAX_ERROR_ID_BYTES);
        Self::new(
            ConfigEditorErrorCode::NotInsertedByProfile,
            "row directly listed in a profile patch insert item",
            format!("Configuration entry \"{bounded}\" is not a row this profile adds"),
            location,
        )
    }

    pub(crate) fn invalid_patch(
        expected: impl Into<String>,
        found: impl Into<String>,
        location: &'static str,
    ) -> Self {
        Self::new(ConfigEditorErrorCode::InvalidPatch, expected, found, location)
    }

    pub(crate) fn config_changed_during_edit(location: &'static str) -> Self {
        Self::new(
            ConfigEditorErrorCode::ConfigChangedDuringEdit,
            "unchanged profile and home patches during home-layer edit",
            "Configuration changed during the edit; reload and try again",
            location,
        )
    }

    pub(crate) fn external_modification(layer_label: &'static str, location: &'static str) -> Self {
        Self::new(
            ConfigEditorErrorCode::ExternalModification,
            format!("unmodified {layer_label} patch on disk before rollback"),
            format!(
                "The {layer_label} patch changed after the write was rejected; reload to apply the current file"
            ),
            location,
        )
    }

    pub(crate) fn callback_panicked(
        code: ConfigEditorErrorCode,
        callback_name: &'static str,
        location: &'static str,
    ) -> Self {
        Self::new(
            code,
            format!("{callback_name} completes without panicking"),
            format!("{callback_name} panicked (payload redacted)"),
            location,
        )
    }

    pub(crate) fn from_host_fs(err: HostFsError, location: &'static str) -> Self {
        let code = match err.code {
            HostFsErrorCode::SymlinkRejected => ConfigEditorErrorCode::SymlinkRejected,
            HostFsErrorCode::LimitExceeded => ConfigEditorErrorCode::LimitExceeded,
            HostFsErrorCode::LockTimeout => ConfigEditorErrorCode::LockTimeout,
            HostFsErrorCode::IoError => ConfigEditorErrorCode::IoError,
        };
        // HostFsError::found carries only counts/flags/io_error_kind/wait_ms (never file bytes or paths).
        Self::new(code, err.expected, err.found, location)
    }

    /// Convert into a workspace-standard five-field [`HarnessError`].
    pub fn into_harness_error(self) -> HarnessError {
        HarnessError::new(
            self.code.harness_error_code(),
            self.expected,
            self.found,
            self.location,
            self.fix_hint,
        )
    }
}

impl fmt::Debug for ConfigEditorError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConfigEditorError")
            .field("code", &self.code)
            .field("expected", &self.expected)
            .field("found", &self.found)
            .field("location", &self.location)
            .finish()
    }
}

impl fmt::Display for ConfigEditorError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "[{}] at {}: expected {}, found {} (hint: {})",
            self.code, self.location, self.expected, self.found, self.fix_hint
        )
    }
}

impl std::error::Error for ConfigEditorError {}

impl From<ConfigEditorError> for HarnessError {
    fn from(value: ConfigEditorError) -> Self {
        value.into_harness_error()
    }
}

/// Construct a workspace-standard structured [`HarnessError`] for DSH `overridden(id)`
/// (`upstream/dsh/packages/boot/config-editor/src/index.ts:384-386`).
///
/// Embeds only the entry `id` (bounded by UTF-8 byte cap); never echoes configuration values.
pub fn overridden_error(id: &str) -> HarnessError {
    ConfigEditorError::overridden(id).into_harness_error()
}

fn truncate_utf8_bytes(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}
