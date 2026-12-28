//! Client-safe question, intent, option, answer, projection view, and timeout vocabulary.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/interaction/user-questions/src/types.ts:1-185`
//!     (`AskUserQuestionOption`, `AskUserQuestionIntent`, `AskUserQuestionItem`,
//!     `AskUserQuestionAnswerItem`, `AskUserQuestionAnswer`, `UserQuestionState`,
//!     `PendingUserQuestion`, `SettledUserQuestion`, `UserQuestionProjectionView`,
//!     `QuestionTimeoutId`, `QuestionTimeoutEvent`)
//!   - `upstream/dsh/packages/interaction/user-questions/src/projection.ts:28,36,319,331`
//!     (`ASK_USER_QUESTION_TOOL`, `TIMED_WAIT_PARAMETER`, projection key/version)
//!   - `upstream/dsh/packages/interaction/user-questions/src/index.ts:40-65,103`
//!     (`AskUserQuestionRequest`, `TimedUserQuestionResult`, `validateTimeout`, service name)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/style.txt:36-46` (closed enums `AskUserQuestionIntent`,
//!     `UserQuestionState`, `QuestionTimeoutEvent`, `TimedUserQuestionResult`, `CallerAttestation`)
//!   - `AGENTS.md` §6 (manual `Debug` redacts all question text, option labels, plan details,
//!     localized copy, answers, custom text, and opaque IDs)

use std::collections::BTreeMap;
use std::fmt;
use std::str::FromStr;

use harness_types::ToolCallId;

use crate::error::{UserQuestionError, UserQuestionErrorCode};

/// Cordis service name (`index.ts:103`).
pub const SERVICE_NAME: &str = "userQuestions";

/// Tool name tracked by the user-questions projection (`projection.ts:28`).
pub const ASK_USER_QUESTION_TOOL: &str = "ask_user_question";

/// Parameter name distinguishing the timed `ask_user_question` schema from legacy blocking (`projection.ts:36`).
pub const TIMED_WAIT_PARAMETER: &str = "timeout";

/// Session projection key (`projection.ts:319`).
pub const PROJECTION_KEY: &str = "userQuestions";

/// Session projection state version (`projection.ts:331`).
pub const PROJECTION_STATE_VERSION: u32 = 2;

/// Synthetic error code appended by session resume repair for unfinished tool calls (`projection.ts:3, 261`).
pub const TOOL_OUTCOME_UNKNOWN: &str = "TOOL_OUTCOME_UNKNOWN";

/// Maximum positive platform timer timeout in milliseconds (`2^31 - 1`, `index.ts:62`).
pub const MAX_TIMEOUT_MS: u64 = 2_147_483_647;

/// Maximum accepted UTF-8 byte length for a [`QuestionTimeoutId`] (DoS cap).
pub const MAX_TIMEOUT_ID_BYTES: usize = 256;

/// Maximum questions allowed in one batch (DoS cap).
pub const MAX_QUESTIONS_PER_BATCH: usize = 64;

/// Maximum options allowed on one question (DoS cap).
pub const MAX_OPTIONS_PER_QUESTION: usize = 64;

/// Maximum active timed questions tracked simultaneously in one Session (DoS cap).
pub const MAX_ACTIVE_QUESTIONS: usize = 1_024;

/// Maximum settled timed questions retained in one Session projection (DoS cap).
pub const MAX_SETTLED_QUESTIONS: usize = 4_096;

/// Maximum concurrent Client claims attached to one foreground [`crate::TimedQuestionWait`] (DoS cap).
pub const MAX_CLAIMS_PER_WAIT: usize = 256;

/// Maximum UTF-8 byte length for any individual question/option/answer text field (DoS cap).
pub const MAX_TEXT_FIELD_BYTES: usize = 65_536;

/// Branded Host-issued identity of a live blocking question deadline (`types.ts:144`).
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct QuestionTimeoutId(String);

impl QuestionTimeoutId {
    /// Construct a validated non-empty, bounded [`QuestionTimeoutId`].
    pub fn new(raw: impl Into<String>) -> Result<Self, UserQuestionError> {
        let value = raw.into();
        let location = "harness-user-questions::types::QuestionTimeoutId::new (types.ts:144)";
        if value.is_empty() {
            return Err(UserQuestionError::new(
                UserQuestionErrorCode::InvalidTimeoutId,
                "QuestionTimeoutId must be non-empty.",
                format!("non-empty QuestionTimeoutId (1..={MAX_TIMEOUT_ID_BYTES} bytes)"),
                "0 bytes",
                location,
                "supply a non-empty QuestionTimeoutId",
            ));
        }
        if value.len() > MAX_TIMEOUT_ID_BYTES {
            return Err(UserQuestionError::new(
                UserQuestionErrorCode::InvalidTimeoutId,
                "QuestionTimeoutId exceeds maximum byte length.",
                format!("<= {MAX_TIMEOUT_ID_BYTES} bytes"),
                format!("{} bytes", value.len()),
                location,
                "use a bounded QuestionTimeoutId",
            ));
        }
        Ok(Self(value))
    }

    /// Borrow the underlying opaque timeout id string.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Consume the wrapper and return the owned `String`.
    pub fn into_inner(self) -> String {
        self.0
    }
}

impl fmt::Debug for QuestionTimeoutId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "QuestionTimeoutId(<{} bytes>)", self.0.len())
    }
}

impl fmt::Display for QuestionTimeoutId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl AsRef<str> for QuestionTimeoutId {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl FromStr for QuestionTimeoutId {
    type Err = UserQuestionError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::new(s)
    }
}

/// One selectable answer offered to the user (`types.ts:11-16`).
#[derive(Clone, PartialEq, Eq)]
pub struct AskUserQuestionOption {
    /// User-facing option label.
    pub label: String,
    /// Optional extra context rendered by capable UIs.
    pub description: Option<String>,
}

impl AskUserQuestionOption {
    /// Construct an option with a label and no description.
    pub fn new(label: impl Into<String>) -> Self {
        Self {
            label: label.into(),
            description: None,
        }
    }
}

impl fmt::Debug for AskUserQuestionOption {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AskUserQuestionOption")
            .field("label_bytes", &self.label.len())
            .field(
                "description_bytes",
                &self.description.as_ref().map(String::len),
            )
            .finish()
    }
}

/// Localized copy with required English fallback (`types.ts:47-51`).
#[derive(Clone, PartialEq, Eq)]
pub struct LocalizedCopy {
    /// English fallback text.
    pub en: String,
    /// Additional locale translations keyed by BCP-47 tag.
    pub locales: BTreeMap<String, String>,
}

impl fmt::Debug for LocalizedCopy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LocalizedCopy")
            .field("en_bytes", &self.en.len())
            .field("locales_len", &self.locales.len())
            .finish()
    }
}

/// Persistent approval action labels paired behind a remember toggle (`types.ts:43`).
#[derive(Clone, PartialEq, Eq)]
pub struct ApprovalRememberLabels {
    /// Persistent allow option label.
    pub approve: String,
    /// Persistent deny option label.
    pub reject: String,
}

impl fmt::Debug for ApprovalRememberLabels {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ApprovalRememberLabels")
            .field("approve_bytes", &self.approve.len())
            .field("reject_bytes", &self.reject.len())
            .finish()
    }
}

/// Human-recognition subject metadata for approval cards (`types.ts:45`).
#[derive(Clone, PartialEq, Eq)]
pub struct ApprovalSubject {
    /// Display name (never an authorization identity).
    pub name: String,
    /// Optional admitted icon URL/source.
    pub icon: Option<String>,
}

impl fmt::Debug for ApprovalSubject {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ApprovalSubject")
            .field("name_bytes", &self.name.len())
            .field("icon_bytes", &self.icon.as_ref().map(String::len))
            .finish()
    }
}

/// Localized copy bundle for fixed approval presentation cards (`types.ts:47-51`).
#[derive(Clone, PartialEq, Eq)]
pub struct ApprovalDisplay {
    /// Localized question prompt.
    pub question: LocalizedCopy,
    /// Optional localized scope detail.
    pub detail: Option<LocalizedCopy>,
    /// Optional localized approve copy.
    pub approve: Option<LocalizedCopy>,
}

impl fmt::Debug for ApprovalDisplay {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ApprovalDisplay")
            .field("question", &self.question)
            .field("detail", &self.detail)
            .field("approve", &self.approve)
            .finish()
    }
}

/// Caller-declared presentation intent (`types.ts:25-52`).
#[derive(Clone, PartialEq, Eq)]
pub enum AskUserQuestionIntent {
    /// Plan review (`kind: 'plan-review'`, `types.ts:26-36`).
    PlanReview {
        /// Option label that approves the plan; every other option declines it.
        approve: String,
        /// Optional logged tool invocation holding the reviewed plan.
        call_id: Option<ToolCallId>,
    },
    /// Blocking permission decision (`kind: 'approval'`, `types.ts:37-52`).
    Approval {
        /// Option label granting the requested scope.
        approve: String,
        /// Option label refusing the requested access.
        reject: String,
        /// Optional persistent choices paired behind a remember toggle.
        remember: Option<ApprovalRememberLabels>,
        /// Optional human-recognition metadata.
        subject: Option<ApprovalSubject>,
        /// Optional localized question/scope copy.
        display: Option<ApprovalDisplay>,
    },
}

impl fmt::Debug for AskUserQuestionIntent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PlanReview { approve, call_id } => f
                .debug_struct("AskUserQuestionIntent::PlanReview")
                .field("approve_bytes", &approve.len())
                .field("call_id_bytes", &call_id.as_ref().map(|c| c.as_str().len()))
                .finish(),
            Self::Approval {
                approve,
                reject,
                remember,
                subject,
                display,
            } => f
                .debug_struct("AskUserQuestionIntent::Approval")
                .field("approve_bytes", &approve.len())
                .field("reject_bytes", &reject.len())
                .field("remember", remember)
                .field("subject", subject)
                .field("display", display)
                .finish(),
        }
    }
}

/// One question in a user-questions request (`types.ts:55-70`).
#[derive(Clone, PartialEq, Eq)]
pub struct AskUserQuestionItem {
    /// Stable caller-provided question id, echoed in the answer.
    pub id: String,
    /// The question to display.
    pub question: String,
    /// Optional supporting detail kept out of option labels.
    pub detail: Option<String>,
    /// Optional short heading/group label.
    pub header: Option<String>,
    /// Optional selectable choices.
    pub options: Option<Vec<AskUserQuestionOption>>,
    /// Whether more than one option may be selected (defaults to single-select).
    pub multi_select: Option<bool>,
    /// Optional presentation intent.
    pub intent: Option<AskUserQuestionIntent>,
}

impl AskUserQuestionItem {
    /// Construct a minimal question item.
    pub fn new(id: impl Into<String>, question: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            question: question.into(),
            detail: None,
            header: None,
            options: None,
            multi_select: None,
            intent: None,
        }
    }
}

impl fmt::Debug for AskUserQuestionItem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AskUserQuestionItem")
            .field("id_bytes", &self.id.len())
            .field("question_bytes", &self.question.len())
            .field("detail_bytes", &self.detail.as_ref().map(String::len))
            .field("header_bytes", &self.header.as_ref().map(String::len))
            .field("options_len", &self.options.as_ref().map(Vec::len))
            .field("multi_select", &self.multi_select)
            .field("intent", &self.intent)
            .finish()
    }
}

/// Answer to one question (`types.ts:73-80`).
#[derive(Clone, PartialEq, Eq)]
pub struct AskUserQuestionAnswerItem {
    /// Answered question id.
    pub id: String,
    /// Selected option labels.
    pub selected: Vec<String>,
    /// Optional free-text "Other" answer.
    pub custom: Option<String>,
}

impl fmt::Debug for AskUserQuestionAnswerItem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AskUserQuestionAnswerItem")
            .field("id_bytes", &self.id.len())
            .field("selected_len", &self.selected.len())
            .field("custom_bytes", &self.custom.as_ref().map(String::len))
            .finish()
    }
}

/// The human's complete structured answer batch (`types.ts:83-86`).
#[derive(Clone, Default, PartialEq, Eq)]
pub struct AskUserQuestionAnswer {
    /// Structured answers keyed by question id.
    pub answers: Vec<AskUserQuestionAnswerItem>,
}

impl fmt::Debug for AskUserQuestionAnswer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AskUserQuestionAnswer")
            .field("answers_len", &self.answers.len())
            .finish()
    }
}

/// Lifecycle state of an unanswered timed question (`types.ts:89`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum UserQuestionState {
    /// Tool call may still return the answer inside its foreground wait (`"open"`).
    Open,
    /// Tool call returned pending or interrupted; answer arrives as a late reply (`"continued"`).
    Continued,
}

impl UserQuestionState {
    /// Wire string representation.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Continued => "continued",
        }
    }

    /// Parse a wire state string.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "open" => Some(Self::Open),
            "continued" => Some(Self::Continued),
            _ => None,
        }
    }
}

impl fmt::Display for UserQuestionState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One unanswered timed `ask_user_question` call reconstructed from the Session log (`types.ts:92-96`).
#[derive(Clone, PartialEq, Eq)]
pub struct PendingUserQuestion {
    /// Tool call identity.
    pub call_id: ToolCallId,
    /// Questions asked in the call.
    pub questions: Vec<AskUserQuestionItem>,
    /// Current state (`open` or `continued`).
    pub state: UserQuestionState,
}

impl fmt::Debug for PendingUserQuestion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PendingUserQuestion")
            .field("call_id_bytes", &self.call_id.as_str().len())
            .field("questions_len", &self.questions.len())
            .field("state", &self.state)
            .finish()
    }
}

/// One timed `ask_user_question` call and the answers it settled with (`types.ts:105-110`).
#[derive(Clone, PartialEq, Eq)]
pub struct SettledUserQuestion {
    /// Settled tool call identity.
    pub call_id: ToolCallId,
    /// Recorded answer batch (empty when a late reply carried none).
    pub answers: Vec<AskUserQuestionAnswerItem>,
}

impl fmt::Debug for SettledUserQuestion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SettledUserQuestion")
            .field("call_id_bytes", &self.call_id.as_str().len())
            .field("answers_len", &self.answers.len())
            .finish()
    }
}

/// Both halves of one Session's timed `ask_user_question` state (`types.ts:117-122`).
#[derive(Clone, Default, PartialEq, Eq)]
pub struct UserQuestionProjectionView {
    /// Calls that can still take an answer, in ask order.
    pub active: Vec<PendingUserQuestion>,
    /// Calls an answer settled, in settlement order.
    pub settled: Vec<SettledUserQuestion>,
}

impl fmt::Debug for UserQuestionProjectionView {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UserQuestionProjectionView")
            .field("active_len", &self.active.len())
            .field("settled_len", &self.settled.len())
            .finish()
    }
}

/// Event yielded by observing a blocking question deadline (`types.ts:147`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QuestionTimeoutEvent {
    /// Remaining milliseconds until expiry on the Host clock.
    RemainingMs(u64),
    /// Expiry was permanently disabled via `hold`.
    Held,
}

/// Timed ask result returned when the foreground answer window closes (`index.ts:52`).
#[derive(Clone, PartialEq, Eq)]
pub enum TimedUserQuestionResult {
    /// User answered inside the foreground wait window.
    Answered(AskUserQuestionAnswer),
    /// Window closed without an answer; question continues as a late-reply call.
    Pending {
        /// Tool call identity that transitioned to pending.
        call_id: ToolCallId,
    },
}

impl fmt::Debug for TimedUserQuestionResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Answered(ans) => f
                .debug_tuple("TimedUserQuestionResult::Answered")
                .field(ans)
                .finish(),
            Self::Pending { call_id } => f
                .debug_struct("TimedUserQuestionResult::Pending")
                .field("call_id_bytes", &call_id.as_str().len())
                .finish(),
        }
    }
}

/// Caller-supplied attestation of the live agent (`index.ts:149-160`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CallerAttestation {
    /// Exact live root agent instance with non-subagent origin.
    LiveRoot,
    /// Agent is absent from registry or stale instance reusing a live id.
    NotLive,
    /// Live agent has explicit `subagent` origin.
    Subagent,
}

/// Foreground wait metadata attached to a timed request (`types.ts:158`).
#[derive(Clone, PartialEq, Eq)]
pub struct AskRequestWait {
    /// Tool call identity.
    pub call_id: ToolCallId,
    /// Whether this wait is a timed wait.
    pub timed: bool,
}

impl fmt::Debug for AskRequestWait {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AskRequestWait")
            .field("call_id_bytes", &self.call_id.as_str().len())
            .field("timed", &self.timed)
            .finish()
    }
}

/// Pure request shape validated by [`crate::validation::validate_ask_request`] (`index.ts:43-50`).
#[derive(Clone, PartialEq, Eq)]
pub struct AskUserQuestionRequest {
    /// Questions to present to the human.
    pub questions: Vec<AskUserQuestionItem>,
    /// Optional calling agent attestation (`None` for agentless ask).
    pub caller: Option<CallerAttestation>,
    /// Whether the caller's signal is already aborted.
    pub aborted: bool,
    /// Optional foreground wait handle (mutually exclusive with `timeout_ms`).
    pub wait: Option<AskRequestWait>,
    /// Optional positive blocking timeout in milliseconds (mutually exclusive with `wait`).
    pub timeout_ms: Option<u64>,
}

impl fmt::Debug for AskUserQuestionRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AskUserQuestionRequest")
            .field("questions_len", &self.questions.len())
            .field("caller", &self.caller)
            .field("aborted", &self.aborted)
            .field("wait", &self.wait)
            .field("timeout_ms", &self.timeout_ms)
            .finish()
    }
}
