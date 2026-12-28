//! Structured five-field errors for `harness-tool-ask-user`.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/interaction/tool-ask-user/src/timed.ts:11-23,202`
//!     (`ToolArgsError` / `INVALID_ARGS`, `ToolContextUnavailableError` / `TOOL_CONTEXT_UNAVAILABLE`)
//!   - `upstream/dsh/packages/interaction/tool-ask-user/tests/tool-ask-user.spec.ts:580-700`
//!     (`UserQuestionError` propagation: `NO_PROVIDER`, `DELEGATED_CALLER`, `EMPTY_QUESTIONS`)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/effects.txt:5-23` & `AGENTS.md` §6 (structured five-field error;
//!     redacted `Debug` never leaks question text, option labels, or answers)

use std::fmt;

use harness_types::{ErrorCode, HarnessError};
use harness_user_questions::{UserQuestionError, UserQuestionErrorCode};

/// Closed machine-routable error code vocabulary for `harness-tool-ask-user`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ToolAskUserErrorCode {
    /// Tool argument validation failed (`ToolArgsError` / `INVALID_ARGS`, `timed.ts:13,20`).
    InvalidArgs,
    /// Timed path requires a live agent (`ToolContextUnavailableError` / `TOOL_CONTEXT_UNAVAILABLE`,
    /// `timed.ts:202`).
    ToolContextUnavailable,
    /// Delegated validation or state error from `harness-user-questions`.
    UserQuestionError,
    /// Late answer, timeout, abort, or tick attempted on a terminal timed ask session (A3).
    AlreadySettled,
    /// Structural JSON or text length DoS limit exceeded (Bar v2).
    LimitExceeded,
}

/// Complete list of wire error code strings.
pub const TOOL_ASK_USER_ERROR_CODES: &[&str] = &[
    "INVALID_ARGS",
    "TOOL_CONTEXT_UNAVAILABLE",
    "USER_QUESTION_ERROR",
    "ALREADY_SETTLED",
    "LIMIT_EXCEEDED",
];

impl ToolAskUserErrorCode {
    /// Stable uppercase wire string.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InvalidArgs => "INVALID_ARGS",
            Self::ToolContextUnavailable => "TOOL_CONTEXT_UNAVAILABLE",
            Self::UserQuestionError => "USER_QUESTION_ERROR",
            Self::AlreadySettled => "ALREADY_SETTLED",
            Self::LimitExceeded => "LIMIT_EXCEEDED",
        }
    }

    /// Parse a wire error code string.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "INVALID_ARGS" => Some(Self::InvalidArgs),
            "TOOL_CONTEXT_UNAVAILABLE" => Some(Self::ToolContextUnavailable),
            "USER_QUESTION_ERROR" => Some(Self::UserQuestionError),
            "ALREADY_SETTLED" => Some(Self::AlreadySettled),
            "LIMIT_EXCEEDED" => Some(Self::LimitExceeded),
            _ => None,
        }
    }

    /// Map to workspace-level [`ErrorCode`].
    pub const fn to_harness_code(self) -> ErrorCode {
        match self {
            Self::InvalidArgs | Self::LimitExceeded => ErrorCode::InvalidInput,
            Self::ToolContextUnavailable | Self::AlreadySettled => ErrorCode::InvalidState,
            Self::UserQuestionError => ErrorCode::InvalidInput,
        }
    }
}

impl fmt::Display for ToolAskUserErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Structured five-field diagnostic error for `harness-tool-ask-user`.
#[derive(Clone, PartialEq, Eq)]
pub struct ToolAskUserError {
    /// Machine-routable failure class.
    pub code: ToolAskUserErrorCode,
    /// Underlying [`UserQuestionErrorCode`] when propagated from `harness-user-questions`.
    pub user_question_code: Option<UserQuestionErrorCode>,
    /// Actionable error summary.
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

impl ToolAskUserError {
    /// Construct a structured [`ToolAskUserError`].
    pub fn new(
        code: ToolAskUserErrorCode,
        message: impl Into<String>,
        expected: impl Into<String>,
        found: impl Into<String>,
        location: &'static str,
        fix_hint: &'static str,
    ) -> Self {
        Self {
            code,
            user_question_code: None,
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

impl From<UserQuestionError> for ToolAskUserError {
    fn from(err: UserQuestionError) -> Self {
        let code = if err.code == UserQuestionErrorCode::LimitExceeded {
            ToolAskUserErrorCode::LimitExceeded
        } else {
            ToolAskUserErrorCode::UserQuestionError
        };
        Self {
            code,
            user_question_code: Some(err.code),
            message: err.message,
            expected: err.expected,
            found: err.found,
            location: err.location,
            fix_hint: err.fix_hint,
        }
    }
}

impl fmt::Debug for ToolAskUserError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ToolAskUserError")
            .field("code", &self.code)
            .field("user_question_code", &self.user_question_code)
            .field("message_bytes", &self.message.len())
            .field("location", &self.location)
            .finish()
    }
}

impl fmt::Display for ToolAskUserError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "[{}] {} (expected: {}, found: {}, at: {}, hint: {})",
            self.code, self.message, self.expected, self.found, self.location, self.fix_hint
        )
    }
}

impl std::error::Error for ToolAskUserError {}

impl From<ToolAskUserError> for HarnessError {
    fn from(value: ToolAskUserError) -> Self {
        value.into_harness_error()
    }
}
