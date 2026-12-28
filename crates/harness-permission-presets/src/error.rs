//! Structured five-field errors for `harness-permission-presets`.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/interaction/permission-presets/src/index.ts:211-226,356-380,451,517`
//!     (reserved preset names, unconfined executor check, missing/unknown default preset,
//!     unknown preset, duplicate Auto registration, Auto restore without active integration,
//!     bad-request Remote rejection)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/effects.txt:5-23` & `AGENTS.md` §6 (structured five-field error;
//!     redacted `Debug` never leaks user-supplied preset strings or veto text)

use std::fmt;

use harness_types::{ErrorCode, HarnessError};

/// Closed machine-routable error code vocabulary for `harness-permission-presets`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PermissionPresetErrorCode {
    /// Preset table contained reserved key `"custom"` or `"auto"` (`index.ts:211-216`).
    ReservedPresetName,
    /// Mounted shell executor has no `sandboxMode` confinement (`index.ts:217-219`).
    UnconfinedExecutor,
    /// Composed defaults match no preset and no explicit `defaultPreset` was configured (`index.ts:221-223`).
    MissingDefaultPreset,
    /// Requested preset or configured default is not present in the available table (`index.ts:226,452`).
    UnknownPreset,
    /// Attempted to register Auto while already active (`index.ts:380`).
    AutoAlreadyRegistered,
    /// Attempted to restore or select `"auto"` without an active Auto integration (`index.ts:517`).
    AutoUnavailable,
    /// Auto admission callback rejected the selection or restore (`index.ts:487,519`).
    AutoAdmissionDenied,
    /// Remote `set` named a session that is not held live (`index.ts:369`).
    SessionNotLive,
    /// Listener vetoed a knob write during preset switch (`index.ts:357`).
    SwitchVetoed,
    /// Malformed preset/option/selection input (empty, untrimmed, duplicate, invalid enum).
    InvalidInput,
    /// Structural count or byte limit exceeded (Bar v2 DoS cap).
    LimitExceeded,
}

/// Complete list of wire error code strings.
pub const PERMISSION_PRESET_ERROR_CODES: &[&str] = &[
    "RESERVED_PRESET_NAME",
    "UNCONFINED_EXECUTOR",
    "MISSING_DEFAULT_PRESET",
    "UNKNOWN_PRESET",
    "AUTO_ALREADY_REGISTERED",
    "AUTO_UNAVAILABLE",
    "AUTO_ADMISSION_DENIED",
    "SESSION_NOT_LIVE",
    "SWITCH_VETOED",
    "INVALID_INPUT",
    "LIMIT_EXCEEDED",
];

impl PermissionPresetErrorCode {
    /// Stable uppercase wire string.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ReservedPresetName => "RESERVED_PRESET_NAME",
            Self::UnconfinedExecutor => "UNCONFINED_EXECUTOR",
            Self::MissingDefaultPreset => "MISSING_DEFAULT_PRESET",
            Self::UnknownPreset => "UNKNOWN_PRESET",
            Self::AutoAlreadyRegistered => "AUTO_ALREADY_REGISTERED",
            Self::AutoUnavailable => "AUTO_UNAVAILABLE",
            Self::AutoAdmissionDenied => "AUTO_ADMISSION_DENIED",
            Self::SessionNotLive => "SESSION_NOT_LIVE",
            Self::SwitchVetoed => "SWITCH_VETOED",
            Self::InvalidInput => "INVALID_INPUT",
            Self::LimitExceeded => "LIMIT_EXCEEDED",
        }
    }

    /// Parse a wire error code string.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "RESERVED_PRESET_NAME" => Some(Self::ReservedPresetName),
            "UNCONFINED_EXECUTOR" => Some(Self::UnconfinedExecutor),
            "MISSING_DEFAULT_PRESET" => Some(Self::MissingDefaultPreset),
            "UNKNOWN_PRESET" => Some(Self::UnknownPreset),
            "AUTO_ALREADY_REGISTERED" => Some(Self::AutoAlreadyRegistered),
            "AUTO_UNAVAILABLE" => Some(Self::AutoUnavailable),
            "AUTO_ADMISSION_DENIED" => Some(Self::AutoAdmissionDenied),
            "SESSION_NOT_LIVE" => Some(Self::SessionNotLive),
            "SWITCH_VETOED" => Some(Self::SwitchVetoed),
            "INVALID_INPUT" => Some(Self::InvalidInput),
            "LIMIT_EXCEEDED" => Some(Self::LimitExceeded),
            _ => None,
        }
    }

    /// Map to workspace-level [`ErrorCode`].
    pub const fn to_harness_code(self) -> ErrorCode {
        match self {
            Self::UnknownPreset | Self::SessionNotLive => ErrorCode::NotFound,
            Self::AutoAlreadyRegistered | Self::AutoUnavailable => ErrorCode::InvalidState,
            Self::AutoAdmissionDenied | Self::SwitchVetoed => ErrorCode::EffectFailed,
            Self::ReservedPresetName
            | Self::UnconfinedExecutor
            | Self::MissingDefaultPreset
            | Self::InvalidInput
            | Self::LimitExceeded => ErrorCode::InvalidInput,
        }
    }
}

impl fmt::Display for PermissionPresetErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Structured five-field diagnostic error for `harness-permission-presets`.
#[derive(Clone, PartialEq, Eq)]
pub struct PermissionPresetError {
    /// Machine-routable failure class.
    pub code: PermissionPresetErrorCode,
    /// Actionable message (mirrors DSH error text where applicable).
    pub message: String,
    /// Expected precondition or value shape.
    pub expected: String,
    /// Observed failure summary (never embeds raw secret material).
    pub found: String,
    /// Module/function provenance location with upstream reference.
    pub location: &'static str,
    /// Actionable remediation hint.
    pub fix_hint: &'static str,
}

impl PermissionPresetError {
    /// Construct a structured [`PermissionPresetError`].
    pub fn new(
        code: PermissionPresetErrorCode,
        message: impl Into<String>,
        expected: impl Into<String>,
        found: impl Into<String>,
        location: &'static str,
        fix_hint: &'static str,
    ) -> Self {
        Self {
            code,
            message: message.into(),
            expected: expected.into(),
            found: found.into(),
            location,
            fix_hint,
        }
    }

    /// Convert into a workspace-standard [`HarnessError`].
    pub fn into_harness_error(self) -> HarnessError {
        HarnessError::new(
            self.code.to_harness_code(),
            self.expected,
            self.found,
            self.location,
            self.fix_hint,
        )
    }
}

impl fmt::Debug for PermissionPresetError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PermissionPresetError")
            .field("code", &self.code)
            .field("message_bytes", &self.message.len())
            .field("location", &self.location)
            .finish()
    }
}

impl fmt::Display for PermissionPresetError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "[{}] {} (expected: {}, found: {}, at: {}, hint: {})",
            self.code, self.message, self.expected, self.found, self.location, self.fix_hint
        )
    }
}

impl std::error::Error for PermissionPresetError {}

impl From<PermissionPresetError> for HarnessError {
    fn from(value: PermissionPresetError) -> Self {
        value.into_harness_error()
    }
}
