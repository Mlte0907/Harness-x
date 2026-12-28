//! Pure vocabulary types, constants, tool arguments, execution context, and output shapes for
//! `harness-tool-ask-user`.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/interaction/tool-ask-user/src/index.ts:15-42,95`
//!     (`Config`, `name`, `description`, `ask_user_question`, `host: 'independent'`)
//!   - `upstream/dsh/packages/interaction/tool-ask-user/src/timed.ts:11-62,106-112`
//!     (`skippedAnswerGuidance`, timed `description`, `pendingNotice`, `ToolQuestion`,
//!     `ToolAnswerResult`, timeout bounds `-1` or `1..=2_147_483`)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/style.txt:36-46` (closed enums `AskUserToolMode`, `ToolAskUserOutput`,
//!     `RenderedTextBlock`)
//!   - `AGENTS.md` §6 (manual `Debug` redacts all question text, IDs, options, headers, answers,
//!     custom text, pending notices, and rendered JSON)

use std::fmt;

use harness_types::{JsonValue, ToolCallId};
pub use harness_user_questions::{
    AskUserQuestionAnswer, AskUserQuestionAnswerItem, AskUserQuestionItem, AskUserQuestionOption,
    CallerAttestation, TimedUserQuestionResult, ASK_USER_QUESTION_TOOL, MAX_JSON_BYTES,
    MAX_JSON_DEPTH, MAX_JSON_NODES, MAX_OPTIONS_PER_QUESTION, MAX_QUESTIONS_PER_BATCH,
    MAX_TEXT_FIELD_BYTES, TIMED_WAIT_PARAMETER,
};

/// Cordis plugin name (`index.ts:27`).
pub const PLUGIN_NAME: &str = "tool-ask-user";

/// Registered tool name (`index.ts:39`, `timed.ts:109`).
pub const TOOL_NAME: &str = ASK_USER_QUESTION_TOOL;

/// Tool execution host affinity (`index.ts:40`, `timed.ts:110`).
pub const TOOL_HOST: &str = "independent";

/// Default foreground wait in seconds (`index.ts:24`, `timed.ts:106`).
pub const DEFAULT_TIMEOUT_SECS: i64 = 120;

/// Sentinel value indicating an indefinite blocking wait (`index.ts:24`, `timed.ts:12`).
pub const INDEFINITE_TIMEOUT_SECS: i64 = -1;

/// Minimum positive foreground wait in seconds (`index.ts:24`, `timed.ts:12`).
pub const MIN_TIMEOUT_SECS: i64 = 1;

/// Maximum positive foreground wait in seconds (`2_147_483 * 1000 <= 2^31 - 1`, `index.ts:24`, `timed.ts:12`).
pub const MAX_TIMEOUT_SECS: i64 = 2_147_483;

/// Shared guidance on skipped answers (`timed.ts:26-27`).
pub const SKIPPED_ANSWER_GUIDANCE: &str = "An answer item with empty selected and no custom means the user skipped that question: continue without it, do not ask it again, and do not treat the skip as permission.";

/// Legacy blocking tool description (`index.ts:30-31`).
pub const LEGACY_DESCRIPTION: &str = "Ask the user a concise question when you need confirmation, a choice, or missing information before proceeding. An answer item with empty selected and no custom means the user skipped that question: continue without it, do not ask it again, and do not treat the skip as permission.";

/// Opt-in timed tool description (`timed.ts:29-32`).
pub const TIMED_DESCRIPTION: &str = "Ask brief, direct, self-contained questions about missing information, preferences, or decisions. Use user-facing terms; assume no knowledge of background work or internal names. Use distinct stable question IDs. An answer item with empty selected and no custom means the user skipped that question: continue without it, do not ask it again, and do not treat the skip as permission. A pending result instead means no answer batch arrived before the timeout and the user can still answer.";

/// Pending result `message` field embedded in the JSON object (`timed.ts:42-45`).
pub const PENDING_NOTICE: &str = "No answer batch arrived before the timeout. This is pending, not a skipped answer. Continue useful independent work. The user can still answer; their reply will be a user message identified as answer_to_pending_question with this callId and the original questions. Do not treat this as permission.";

/// Tool registration mode selected by Cordis config (`index.ts:17, 23`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub enum AskUserToolMode {
    /// Blocking legacy `ask_user_question` without `timeout` parameter (default).
    #[default]
    Legacy,
    /// Opt-in timed `ask_user_question` carrying the `timeout` parameter.
    Timed,
}

impl AskUserToolMode {
    /// Canonical wire string.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Legacy => "legacy",
            Self::Timed => "timed",
        }
    }

    /// Parse wire mode string.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "legacy" => Some(Self::Legacy),
            "timed" => Some(Self::Timed),
            _ => None,
        }
    }
}

/// Pure tool configuration (`index.ts:15-25`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AskUserToolConfig {
    /// Selected tool mode (`Legacy` by default).
    pub mode: AskUserToolMode,
    /// Default foreground wait in seconds (`120` by default; `-1` or `1..=2_147_483`).
    pub timeout_secs: i64,
}

impl Default for AskUserToolConfig {
    fn default() -> Self {
        Self {
            mode: AskUserToolMode::Legacy,
            timeout_secs: DEFAULT_TIMEOUT_SECS,
        }
    }
}

impl AskUserToolConfig {
    /// Construct a timed configuration with the given default timeout in seconds.
    pub const fn timed(timeout_secs: i64) -> Self {
        Self {
            mode: AskUserToolMode::Timed,
            timeout_secs,
        }
    }

    /// Construct a legacy blocking configuration.
    pub const fn legacy() -> Self {
        Self {
            mode: AskUserToolMode::Legacy,
            timeout_secs: DEFAULT_TIMEOUT_SECS,
        }
    }
}

/// Option in model-supplied tool arguments (`timed.ts:51`).
#[derive(Clone, PartialEq, Eq)]
pub struct ToolQuestionOption {
    /// Short user-facing option label.
    pub label: String,
    /// Optional tradeoff/impact sentence.
    pub description: Option<String>,
}

impl ToolQuestionOption {
    /// Construct an option with only a label.
    pub fn new(label: impl Into<String>) -> Self {
        Self {
            label: label.into(),
            description: None,
        }
    }

    /// Attach a description.
    pub fn with_description(mut self, description: impl Into<String>) -> Self {
        self.description = Some(description.into());
        self
    }
}

impl fmt::Debug for ToolQuestionOption {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ToolQuestionOption")
            .field("label_bytes", &self.label.len())
            .field(
                "description_bytes",
                &self.description.as_ref().map(String::len),
            )
            .finish()
    }
}

/// One question in model-supplied tool arguments (`timed.ts:47-53`).
#[derive(Clone, PartialEq, Eq)]
pub struct ToolQuestionInput {
    /// Stable question id echoed in the answer.
    pub id: String,
    /// Question prompt shown to the user.
    pub question: String,
    /// Optional short heading.
    pub header: Option<String>,
    /// Optional choices.
    pub options: Option<Vec<ToolQuestionOption>>,
    /// Snake-case tool parameter mapped to `multiSelect` on service request.
    pub multi_select: Option<bool>,
}

impl ToolQuestionInput {
    /// Construct a minimal question input.
    pub fn new(id: impl Into<String>, question: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            question: question.into(),
            header: None,
            options: None,
            multi_select: None,
        }
    }
}

impl fmt::Debug for ToolQuestionInput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ToolQuestionInput")
            .field("id_bytes", &self.id.len())
            .field("question_bytes", &self.question.len())
            .field("header_bytes", &self.header.as_ref().map(String::len))
            .field("options_len", &self.options.as_ref().map(Vec::len))
            .field("multi_select", &self.multi_select)
            .finish()
    }
}

/// Parsed `ask_user_question` tool arguments (`index.ts:43-76`, `timed.ts:112-151`).
#[derive(Clone, PartialEq, Eq)]
pub struct ToolAskUserArgs {
    /// Questions to ask.
    pub questions: Vec<ToolQuestionInput>,
    /// Optional per-call timeout override in seconds (only consulted in `Timed` mode).
    pub timeout_secs: Option<i64>,
}

impl fmt::Debug for ToolAskUserArgs {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ToolAskUserArgs")
            .field("questions_len", &self.questions.len())
            .field("timeout_secs", &self.timeout_secs)
            .finish()
    }
}

/// Caller execution context supplied by the tool runner (`index.ts:97`, `timed.ts:198`).
#[derive(Clone, PartialEq, Eq)]
pub struct ExecutionContext {
    /// Current tool call identity.
    pub call_id: ToolCallId,
    /// Live agent attestation (`None` when invoked without a live agent).
    pub caller: Option<CallerAttestation>,
    /// Whether the tool's abort signal is already aborted.
    pub aborted: bool,
}

impl ExecutionContext {
    /// Construct an active execution context.
    pub fn new(call_id: ToolCallId, caller: Option<CallerAttestation>) -> Self {
        Self {
            call_id,
            caller,
            aborted: false,
        }
    }

    /// Mark the execution signal as pre-aborted.
    pub const fn with_aborted(mut self, aborted: bool) -> Self {
        self.aborted = aborted;
        self
    }
}

impl fmt::Debug for ExecutionContext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ExecutionContext")
            .field("call_id_bytes", &self.call_id.as_str().len())
            .field("caller", &self.caller)
            .field("aborted", &self.aborted)
            .finish()
    }
}

/// Detached model-facing answer item (`index.ts:111-115`, `timed.ts:55-61`).
#[derive(Clone, PartialEq, Eq)]
pub struct ToolAnswerItem {
    /// Echoed question id.
    pub id: String,
    /// Selected option labels.
    pub selected: Vec<String>,
    /// Optional custom free-form answer (omitted from JSON when `None`).
    pub custom: Option<String>,
}

impl fmt::Debug for ToolAnswerItem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ToolAnswerItem")
            .field("id_bytes", &self.id.len())
            .field("selected_len", &self.selected.len())
            .field("custom_bytes", &self.custom.as_ref().map(String::len))
            .finish()
    }
}

/// Structured output returned by `ask_user_question` (`index.ts:110-116`, `timed.ts:154-210`).
#[derive(Clone, PartialEq, Eq)]
pub enum ToolAskUserOutput {
    /// User submitted an answer batch before the wait closed.
    Answers {
        /// Detached answer items.
        answers: Vec<ToolAnswerItem>,
    },
    /// Foreground wait expired; questions stay answerable via late reply.
    Pending {
        /// Tool call identity.
        call_id: ToolCallId,
        /// Embedded instruction (`PENDING_NOTICE`) so JSON readers recognize pending results.
        message: String,
    },
}

impl fmt::Debug for ToolAskUserOutput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Answers { answers } => f
                .debug_struct("ToolAskUserOutput::Answers")
                .field("answers_len", &answers.len())
                .finish(),
            Self::Pending { call_id, message } => f
                .debug_struct("ToolAskUserOutput::Pending")
                .field("call_id_bytes", &call_id.as_str().len())
                .field("message_bytes", &message.len())
                .finish(),
        }
    }
}

/// Rendered tool content block (`[{ type: 'text', text: JSON.stringify(value) }]`).
#[derive(Clone, PartialEq, Eq)]
pub enum RenderedTextBlock {
    /// Text content block holding rendered JSON.
    Text(String),
}

impl fmt::Debug for RenderedTextBlock {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Text(t) => write!(f, "RenderedTextBlock::Text(<{} bytes>)", t.len()),
        }
    }
}

/// Pure tool schema descriptor returned by [`crate::build_tool_schema`].
#[derive(Clone, PartialEq)]
pub struct ToolSchemaDescriptor {
    /// Tool name (`"ask_user_question"`).
    pub name: &'static str,
    /// Host affinity (`"independent"`).
    pub host: &'static str,
    /// Model-facing tool description.
    pub description: String,
    /// JSON Schema object for tool parameters (compatible with
    /// `harness_user_questions::is_timed_ask_user_question_schema`).
    pub parameters: JsonValue,
}

impl fmt::Debug for ToolSchemaDescriptor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ToolSchemaDescriptor")
            .field("name", &self.name)
            .field("host", &self.host)
            .field("description_bytes", &self.description.len())
            .field("parameters", &self.parameters)
            .finish()
    }
}
