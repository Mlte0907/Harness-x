//! Closed user-questions error codes and structured five-field error type.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/interaction/user-questions/src/index.ts:55-89,149-160,213-228,300,360-420`
//!     (`UserQuestionError`, `EMPTY_QUESTIONS`, `BAD_TIMEOUT`, `BAD_INTENT`, `BAD_ANSWER`,
//!     `ASK_ABORTED`, `ASK_TIMED_OUT`, `ASK_CANCELLED`, `CALLER_NOT_LIVE`, `DELEGATED_CALLER`,
//!     `NO_PROVIDER`, `PROVIDER_ERROR`, `DUPLICATE_WAIT`, `REPLY_QUEUED`)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/style.txt:36-46` (closed error code enum)
//!   - `AGENTS.md` §6 (structured five-field diagnostics; question text, options, details,
//!     and user answers are never echoed verbatim)

use std::fmt;

/// Stable error class name matching DSH `UserQuestionError.name` (`index.ts:57`).
pub const USER_QUESTION_ERROR_NAME: &str = "UserQuestionError";

/// All closed `UserQuestionErrorCode` wire strings.
pub const USER_QUESTION_ERROR_CODES: [&str; 16] = [
    "EMPTY_QUESTIONS",
    "BAD_TIMEOUT",
    "BAD_INTENT",
    "BAD_ANSWER",
    "ASK_ABORTED",
    "ASK_TIMED_OUT",
    "ASK_CANCELLED",
    "CALLER_NOT_LIVE",
    "DELEGATED_CALLER",
    "NO_PROVIDER",
    "PROVIDER_ERROR",
    "DUPLICATE_WAIT",
    "REPLY_QUEUED",
    "INVALID_TIMEOUT_ID",
    "INVALID_PROJECTION_STATE",
    "LIMIT_EXCEEDED",
];

/// Closed error codes raised by `harness-user-questions`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum UserQuestionErrorCode {
    /// Question batch is empty (`index.ts:363`).
    EmptyQuestions,
    /// Timeout duration does not fit a positive platform timer `1..=2_147_483_647` (`index.ts:63`).
    BadTimeout,
    /// Presentation intent (`plan-review` or `approval`) failed structural validation (`index.ts:382-415`).
    BadIntent,
    /// Answer batch does not name each question of the call exactly once (`index.ts:226`).
    BadAnswer,
    /// Request was aborted before the user answered (`index.ts:69`).
    AskAborted,
    /// Question wait or blocking deadline expired before the user answered (`index.ts:302,429`).
    AskTimedOut,
    /// User cancelled the question prompt (`user-questions.spec.ts:154`).
    AskCancelled,
    /// Supplied agent is not the live root registry instance (`index.ts:153`).
    CallerNotLive,
    /// Live calling agent has `subagent` origin (`index.ts:159`).
    DelegatedCaller,
    /// No user-questions answerer accepted the request (`index.ts:452`).
    NoProvider,
    /// Answerer failed with an unclassified error (`index.ts:471`).
    ProviderError,
    /// Question call already has an active foreground wait (`index.ts:300`).
    DuplicateWait,
    /// A late reply is already queued or claimed for this call (`index.ts:214`).
    ReplyQueued,
    /// Branded `QuestionTimeoutId` is empty or exceeds maximum byte length.
    InvalidTimeoutId,
    /// Checkpointed or decoded projection view violates invariants (e.g. duplicate callIds).
    InvalidProjectionState,
    /// Structural count, byte, depth, or arithmetic DoS limit was exceeded.
    LimitExceeded,
}

impl UserQuestionErrorCode {
    /// Wire string representation matching upstream `UserQuestionError.code`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::EmptyQuestions => "EMPTY_QUESTIONS",
            Self::BadTimeout => "BAD_TIMEOUT",
            Self::BadIntent => "BAD_INTENT",
            Self::BadAnswer => "BAD_ANSWER",
            Self::AskAborted => "ASK_ABORTED",
            Self::AskTimedOut => "ASK_TIMED_OUT",
            Self::AskCancelled => "ASK_CANCELLED",
            Self::CallerNotLive => "CALLER_NOT_LIVE",
            Self::DelegatedCaller => "DELEGATED_CALLER",
            Self::NoProvider => "NO_PROVIDER",
            Self::ProviderError => "PROVIDER_ERROR",
            Self::DuplicateWait => "DUPLICATE_WAIT",
            Self::ReplyQueued => "REPLY_QUEUED",
            Self::InvalidTimeoutId => "INVALID_TIMEOUT_ID",
            Self::InvalidProjectionState => "INVALID_PROJECTION_STATE",
            Self::LimitExceeded => "LIMIT_EXCEEDED",
        }
    }

    /// Parse a wire error code string.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "EMPTY_QUESTIONS" => Some(Self::EmptyQuestions),
            "BAD_TIMEOUT" => Some(Self::BadTimeout),
            "BAD_INTENT" => Some(Self::BadIntent),
            "BAD_ANSWER" => Some(Self::BadAnswer),
            "ASK_ABORTED" => Some(Self::AskAborted),
            "ASK_TIMED_OUT" => Some(Self::AskTimedOut),
            "ASK_CANCELLED" => Some(Self::AskCancelled),
            "CALLER_NOT_LIVE" => Some(Self::CallerNotLive),
            "DELEGATED_CALLER" => Some(Self::DelegatedCaller),
            "NO_PROVIDER" => Some(Self::NoProvider),
            "PROVIDER_ERROR" => Some(Self::ProviderError),
            "DUPLICATE_WAIT" => Some(Self::DuplicateWait),
            "REPLY_QUEUED" => Some(Self::ReplyQueued),
            "INVALID_TIMEOUT_ID" => Some(Self::InvalidTimeoutId),
            "INVALID_PROJECTION_STATE" => Some(Self::InvalidProjectionState),
            "LIMIT_EXCEEDED" => Some(Self::LimitExceeded),
            _ => None,
        }
    }
}

impl fmt::Display for UserQuestionErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Structured five-field failure returned by `harness-user-questions` (`AGENTS.md` §6).
///
/// Raw question text, option labels, plan details, and user answers are never echoed in `Debug`.
#[derive(Clone, PartialEq, Eq)]
pub struct UserQuestionError {
    /// Closed error code.
    pub code: UserQuestionErrorCode,
    /// Concise diagnostic message.
    pub message: String,
    /// Expected precondition or input shape.
    pub expected: String,
    /// Observed invalid state or redacted summary.
    pub found: String,
    /// Module/function location with upstream provenance.
    pub location: &'static str,
    /// Actionable remediation hint.
    pub fix_hint: &'static str,
}

impl UserQuestionError {
    /// Construct a structured five-field user-question error.
    pub fn new(
        code: UserQuestionErrorCode,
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

    /// Stable error class name (`index.ts:57`).
    pub const fn name(&self) -> &'static str {
        USER_QUESTION_ERROR_NAME
    }
}

impl fmt::Debug for UserQuestionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UserQuestionError")
            .field("code", &self.code)
            .field("message_bytes", &self.message.len())
            .field("expected", &self.expected)
            .field("found", &self.found)
            .field("location", &self.location)
            .field("fix_hint", &self.fix_hint)
            .finish()
    }
}

impl fmt::Display for UserQuestionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}[{}]: {} (expected {}, found {} at {}; hint: {})",
            USER_QUESTION_ERROR_NAME,
            self.code,
            self.message,
            self.expected,
            self.found,
            self.location,
            self.fix_hint
        )
    }
}

impl std::error::Error for UserQuestionError {}
