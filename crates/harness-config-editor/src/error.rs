//! Structured machine-readable errors for `harness-config-editor`.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/boot/config-editor/src/index.ts:384-386` (`overridden(id)`)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/effects.txt:5-75`, `upstream/blood-guide/traps.txt:19-28`,
//!     and `AGENTS.md` §6 (structured five-field error diagnostics; never embed
//!     `pnpm` environment values or raw config values in errors or `Debug`).

use std::fmt;

use harness_types::{ErrorCode, HarnessError};

/// Maximum UTF-8 byte length of an entry `id` rendered into [`overridden_error`].
const MAX_ERROR_ID_BYTES: usize = 256;

/// Closed machine-routable error code enum for `harness-config-editor`.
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
        }
    }

    const fn harness_error_code(self) -> ErrorCode {
        match self {
            Self::EmptyField
            | Self::ContainsNul
            | Self::InputTooLarge
            | Self::LimitExceeded
            | Self::ArithmeticOverflow => ErrorCode::InvalidInput,
            Self::Overridden => ErrorCode::InvalidState,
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
/// Never embeds `pnpm` env values or raw plugin configuration payloads.
#[derive(Clone, PartialEq, Eq)]
pub struct ConfigEditorError {
    /// Machine-routable failure class.
    pub code: ConfigEditorErrorCode,
    /// Expected precondition.
    pub expected: String,
    /// Observed redacted failure summary (key names, lengths, counts, or entry id only).
    pub found: String,
    /// Module/function and DSH source provenance location.
    pub location: &'static str,
    /// Actionable fix hint.
    pub fix_hint: &'static str,
}

impl ConfigEditorError {
    pub(crate) fn new(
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
