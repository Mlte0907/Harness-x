//! Structured five-field errors for `harness-tool-present`.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/deliverables/tool-present/src/index.ts:34-36,79-93`
//!     (`maxFiles` validation, `ToolContextUnavailableError`, `ToolArgsError`, `FsError`
//!     with `FS_NOT_FOUND` and `FS_NOT_REGULAR_FILE`)
//!   - `upstream/dsh/packages/deliverables/tool-present/README.md:30`
//!     (`FS_PERMISSION_DENIED` provider-denied path error code)
//!   - `upstream/dsh/packages/deliverables/tool-present/tests/present.spec.ts:135-217`
//!   - `upstream/dsh/packages/deliverables/tool-present/tests/built-errors.e2e.ts:46-52`
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/effects.txt:5-23` & `AGENTS.md` §6 (structured five-field error;
//!     redacted `Debug` never leaks file paths, descriptions, or raw input strings)

use std::fmt;

use harness_types::{ErrorCode, HarnessError};

/// Closed machine-routable error code vocabulary for `harness-tool-present`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ToolPresentErrorCode {
    /// Plugin deployment limit (`maxFiles`) is not a positive safe integer within bounds
    /// (`index.ts:34-36`).
    InvalidConfig,
    /// Tool arguments failed schema or value validation (`ToolArgsError` / `INVALID_ARGS`,
    /// `index.ts:82,87`).
    InvalidArgs,
    /// Missing agent session, closed turn, or missing workspace (`ToolContextUnavailableError` /
    /// `TOOL_CONTEXT_UNAVAILABLE`, `index.ts:79-83`).
    ToolContextUnavailable,
    /// Target file does not exist (`FsError` / `FS_NOT_FOUND`, `index.ts:91`).
    FsNotFound,
    /// Target is a directory, final symlink, or other non-regular entry (`FsError` /
    /// `FS_NOT_REGULAR_FILE`, `index.ts:89,92`).
    FsNotRegularFile,
    /// Filesystem provider denied access to the path (`FsError` / `FS_PERMISSION_DENIED`,
    /// `README.md:30`).
    FsPermissionDenied,
    /// Structural JSON, path, description, pending tracker, or render byte/count limit exceeded
    /// (Bar v2).
    LimitExceeded,
}

/// Complete list of wire error code strings.
pub const TOOL_PRESENT_ERROR_CODES: &[&str] = &[
    "INVALID_CONFIG",
    "INVALID_ARGS",
    "TOOL_CONTEXT_UNAVAILABLE",
    "FS_NOT_FOUND",
    "FS_NOT_REGULAR_FILE",
    "FS_PERMISSION_DENIED",
    "LIMIT_EXCEEDED",
];

impl ToolPresentErrorCode {
    /// Stable uppercase wire string.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InvalidConfig => "INVALID_CONFIG",
            Self::InvalidArgs => "INVALID_ARGS",
            Self::ToolContextUnavailable => "TOOL_CONTEXT_UNAVAILABLE",
            Self::FsNotFound => "FS_NOT_FOUND",
            Self::FsNotRegularFile => "FS_NOT_REGULAR_FILE",
            Self::FsPermissionDenied => "FS_PERMISSION_DENIED",
            Self::LimitExceeded => "LIMIT_EXCEEDED",
        }
    }

    /// Parse a wire error code string.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "INVALID_CONFIG" => Some(Self::InvalidConfig),
            "INVALID_ARGS" => Some(Self::InvalidArgs),
            "TOOL_CONTEXT_UNAVAILABLE" => Some(Self::ToolContextUnavailable),
            "FS_NOT_FOUND" => Some(Self::FsNotFound),
            "FS_NOT_REGULAR_FILE" => Some(Self::FsNotRegularFile),
            "FS_PERMISSION_DENIED" => Some(Self::FsPermissionDenied),
            "LIMIT_EXCEEDED" => Some(Self::LimitExceeded),
            _ => None,
        }
    }

    /// Map to workspace-level [`ErrorCode`].
    pub const fn to_harness_code(self) -> ErrorCode {
        match self {
            Self::InvalidConfig | Self::InvalidArgs | Self::LimitExceeded => {
                ErrorCode::InvalidInput
            }
            Self::ToolContextUnavailable => ErrorCode::InvalidState,
            Self::FsNotFound => ErrorCode::NotFound,
            Self::FsNotRegularFile => ErrorCode::InvalidPath,
            Self::FsPermissionDenied => ErrorCode::CapabilityDenied,
        }
    }
}

impl fmt::Display for ToolPresentErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Structured five-field diagnostic error for `harness-tool-present`.
#[derive(Clone, PartialEq, Eq)]
pub struct ToolPresentError {
    /// Machine-routable failure class.
    pub code: ToolPresentErrorCode,
    /// Redacted summary message.
    pub message: String,
    /// Expected precondition or input shape.
    pub expected: String,
    /// Observed failure summary (redacted).
    pub found: String,
    /// Module/function provenance location with upstream reference.
    pub location: &'static str,
    /// Actionable remediation hint.
    pub fix_hint: &'static str,
}

impl ToolPresentError {
    /// Construct a structured [`ToolPresentError`].
    pub fn new(
        code: ToolPresentErrorCode,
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

impl fmt::Debug for ToolPresentError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ToolPresentError")
            .field("code", &self.code)
            .field("message_bytes", &self.message.len())
            .field("location", &self.location)
            .finish()
    }
}

impl fmt::Display for ToolPresentError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "[{}] {} (expected: {}, found: {}, at: {}, hint: {})",
            self.code, self.message, self.expected, self.found, self.location, self.fix_hint
        )
    }
}

impl std::error::Error for ToolPresentError {}

impl From<ToolPresentError> for HarnessError {
    fn from(value: ToolPresentError) -> Self {
        value.into_harness_error()
    }
}
