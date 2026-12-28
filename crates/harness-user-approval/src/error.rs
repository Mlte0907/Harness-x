//! Structured five-field errors for `harness-user-approval`.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/interaction/user-approval/src/index.ts:118-122,241-248`
//!     (invalid policy rejection before log mutation, outside-open-turn precondition)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/effects.txt:5-23` & `AGENTS.md` §6 (structured five-field error;
//!     redacted `Debug` never leaks user reasons, tool names, or opaque IDs)

use std::fmt;

use harness_types::{ErrorCode, HarnessError};

/// Closed machine-routable error codes for `harness-user-approval`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum UserApprovalErrorCode {
    /// Attempted `approval.request()` outside an open turn (`index.ts:241-248`).
    OutsideOpenTurn,
    /// Supplied approval policy string was not `"ask"` or `"never"` (`index.ts:118-122`).
    InvalidPolicy,
    /// Supplied approval outcome string was outside the closed 4-value vocabulary (`index.ts:55`).
    InvalidOutcome,
    /// Approval request payload failed validation (empty tool name, blank reason, bad locale).
    InvalidRequest,
    /// Late decision, error, abort, or tick attempted on an already-terminal approval machine
    /// (`docs/tasks/M2-batch23.yaml` A3).
    AlreadySettled,
    /// Referenced approval request id was not found in the tracker.
    UnknownRequest,
    /// Invalid or overflowing timeout duration.
    InvalidTimeout,
    /// Structural count or byte limit exceeded (Bar v2 DoS cap).
    LimitExceeded,
}

/// Complete list of wire error code strings.
pub const USER_APPROVAL_ERROR_CODES: &[&str] = &[
    "OUTSIDE_OPEN_TURN",
    "INVALID_POLICY",
    "INVALID_OUTCOME",
    "INVALID_REQUEST",
    "ALREADY_SETTLED",
    "UNKNOWN_REQUEST",
    "INVALID_TIMEOUT",
    "LIMIT_EXCEEDED",
];

impl UserApprovalErrorCode {
    /// Stable uppercase wire string.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::OutsideOpenTurn => "OUTSIDE_OPEN_TURN",
            Self::InvalidPolicy => "INVALID_POLICY",
            Self::InvalidOutcome => "INVALID_OUTCOME",
            Self::InvalidRequest => "INVALID_REQUEST",
            Self::AlreadySettled => "ALREADY_SETTLED",
            Self::UnknownRequest => "UNKNOWN_REQUEST",
            Self::InvalidTimeout => "INVALID_TIMEOUT",
            Self::LimitExceeded => "LIMIT_EXCEEDED",
        }
    }

    /// Parse a wire error code string.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "OUTSIDE_OPEN_TURN" => Some(Self::OutsideOpenTurn),
            "INVALID_POLICY" => Some(Self::InvalidPolicy),
            "INVALID_OUTCOME" => Some(Self::InvalidOutcome),
            "INVALID_REQUEST" => Some(Self::InvalidRequest),
            "ALREADY_SETTLED" => Some(Self::AlreadySettled),
            "UNKNOWN_REQUEST" => Some(Self::UnknownRequest),
            "INVALID_TIMEOUT" => Some(Self::InvalidTimeout),
            "LIMIT_EXCEEDED" => Some(Self::LimitExceeded),
            _ => None,
        }
    }

    /// Map to workspace-level [`ErrorCode`].
    pub const fn to_harness_code(self) -> ErrorCode {
        match self {
            Self::OutsideOpenTurn | Self::AlreadySettled => ErrorCode::InvalidState,
            Self::UnknownRequest => ErrorCode::NotFound,
            Self::InvalidPolicy
            | Self::InvalidOutcome
            | Self::InvalidRequest
            | Self::InvalidTimeout
            | Self::LimitExceeded => ErrorCode::InvalidInput,
        }
    }
}

impl fmt::Display for UserApprovalErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Structured five-field diagnostic error for `harness-user-approval`.
#[derive(Clone, PartialEq, Eq)]
pub struct UserApprovalError {
    /// Machine-routable failure class.
    pub code: UserApprovalErrorCode,
    /// Actionable summary (never embeds raw user reasons or tool arguments).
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

impl UserApprovalError {
    /// Construct a structured [`UserApprovalError`].
    pub fn new(
        code: UserApprovalErrorCode,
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

impl fmt::Debug for UserApprovalError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UserApprovalError")
            .field("code", &self.code)
            .field("message_bytes", &self.message.len())
            .field("location", &self.location)
            .finish()
    }
}

impl fmt::Display for UserApprovalError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "[{}] {} (expected: {}, found: {}, at: {}, hint: {})",
            self.code, self.message, self.expected, self.found, self.location, self.fix_hint
        )
    }
}

impl std::error::Error for UserApprovalError {}

impl From<UserApprovalError> for HarnessError {
    fn from(value: UserApprovalError) -> Self {
        value.into_harness_error()
    }
}
