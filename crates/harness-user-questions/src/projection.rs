//! Pure fold of `ask_user_question` Session events into open, continued, and settled questions.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/interaction/user-questions/src/projection.ts:1-332`
//!     (`UserQuestionFold`, `UserQuestionProjectionState`, `isTimedAskUserQuestionSchema`,
//!     `questionsOf`, `isPendingResult`, `answerBatchOf`, `settleQuestion`,
//!     `applyUserQuestionEvent`, `foldUserQuestions`, `userQuestionProjectionDefinition`)
//!   - Tests mirrored: `upstream/dsh/packages/interaction/user-questions/tests/projection.spec.ts:1-301`
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/style.txt:36-46` (closed `ContentTextBlock`, `UserQuestionProjectionEvent`)
//!   - `upstream/blood-guide/traps.txt:19-28` (bounded JSON decoding, active/settled count caps,
//!     text byte caps, zero panics)

use std::collections::BTreeSet;
use std::fmt;

use harness_types::ToolCallId;

use crate::error::{UserQuestionError, UserQuestionErrorCode};
use crate::json::{parse_json, JsonValue};
use crate::types::{
    AskUserQuestionAnswerItem, AskUserQuestionItem, AskUserQuestionOption, PendingUserQuestion,
    SettledUserQuestion, UserQuestionProjectionView, UserQuestionState, ASK_USER_QUESTION_TOOL,
    MAX_ACTIVE_QUESTIONS, MAX_OPTIONS_PER_QUESTION, MAX_QUESTIONS_PER_BATCH, MAX_SETTLED_QUESTIONS,
    MAX_TEXT_FIELD_BYTES, TIMED_WAIT_PARAMETER, TOOL_OUTCOME_UNKNOWN,
};

/// Minimal tool schema slice recorded in a `request/header` event (`projection.ts:124`).
#[derive(Clone, PartialEq)]
pub struct ToolSchemaHeader {
    /// Tool name.
    pub name: String,
    /// JSON Schema object for tool parameters.
    pub parameters: JsonValue,
}

impl fmt::Debug for ToolSchemaHeader {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ToolSchemaHeader")
            .field("name", &self.name)
            .field("parameters", &self.parameters)
            .finish()
    }
}

/// Content block slice inside tool results and user messages (`projection.ts:162, 179`).
#[derive(Clone, PartialEq, Eq)]
pub enum ContentTextBlock {
    /// Text content block (`type: 'text'`).
    Text(String),
    /// Any non-text content block (ignored when searching for the first text block).
    Other,
}

impl fmt::Debug for ContentTextBlock {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Text(t) => write!(f, "ContentTextBlock::Text(<{} bytes>)", t.len()),
            Self::Other => f.write_str("ContentTextBlock::Other"),
        }
    }
}

/// Pure Session event slice consumed by [`apply_user_question_event`] (`projection.ts:231-298`).
#[derive(Clone, PartialEq)]
pub enum UserQuestionProjectionEvent {
    /// `request/header` event; `tools` is `None` when omitted or non-array (e.g. seeded placeholder).
    RequestHeader {
        /// Assembled tool schemas seen by the model, when present as a list.
        tools: Option<Vec<ToolSchemaHeader>>,
    },
    /// `tool/call` event.
    ToolCall {
        /// Tool call identity.
        call_id: ToolCallId,
        /// Invoked tool name.
        name: String,
        /// Raw JSON arguments string.
        arguments: String,
    },
    /// `tool/result` event.
    ToolResult {
        /// Tool call identity being resolved.
        call_id: ToolCallId,
        /// Content blocks of the tool result message.
        content: Vec<ContentTextBlock>,
        /// Whether the tool result message is marked `isError: true`.
        is_error: bool,
        /// Optional structured error code (`event.data.error?.code`).
        error_code: Option<String>,
    },
    /// `tool/ptc-dispatch` event (`projection.ts:276-288`).
    ToolPtcDispatch {
        /// Sub-call identity.
        sub_call_id: ToolCallId,
        /// Dispatched tool name.
        name: String,
        /// Serialized JSON arguments of the PTC sub-call.
        arguments_json: String,
        /// Whether the PTC dispatch errored.
        is_error: bool,
        /// Content blocks of the PTC dispatch result.
        content: Vec<ContentTextBlock>,
    },
    /// `user/message` event; `reply_call_id` is `Some(call_id)` iff `source.kind == 'user-question-reply'`.
    UserMessage {
        /// Target call id when `source.kind == 'user-question-reply'`.
        reply_call_id: Option<ToolCallId>,
        /// Content blocks of the user message.
        content: Vec<ContentTextBlock>,
    },
    /// Any unrelated Session event (including `agent/inbox/spliced` or `turn/start`).
    Other,
}

impl fmt::Debug for UserQuestionProjectionEvent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::RequestHeader { tools } => f
                .debug_struct("UserQuestionProjectionEvent::RequestHeader")
                .field("tools_len", &tools.as_ref().map(Vec::len))
                .finish(),
            Self::ToolCall {
                call_id,
                name,
                arguments,
            } => f
                .debug_struct("UserQuestionProjectionEvent::ToolCall")
                .field("call_id_bytes", &call_id.as_str().len())
                .field("name", name)
                .field("arguments_bytes", &arguments.len())
                .finish(),
            Self::ToolResult {
                call_id,
                content,
                is_error,
                error_code,
            } => f
                .debug_struct("UserQuestionProjectionEvent::ToolResult")
                .field("call_id_bytes", &call_id.as_str().len())
                .field("content_len", &content.len())
                .field("is_error", is_error)
                .field("error_code", error_code)
                .finish(),
            Self::ToolPtcDispatch {
                sub_call_id,
                name,
                arguments_json,
                is_error,
                content,
            } => f
                .debug_struct("UserQuestionProjectionEvent::ToolPtcDispatch")
                .field("sub_call_id_bytes", &sub_call_id.as_str().len())
                .field("name", name)
                .field("arguments_bytes", &arguments_json.len())
                .field("is_error", is_error)
                .field("content_len", &content.len())
                .finish(),
            Self::UserMessage {
                reply_call_id,
                content,
            } => f
                .debug_struct("UserQuestionProjectionEvent::UserMessage")
                .field(
                    "reply_call_id_bytes",
                    &reply_call_id.as_ref().map(|c| c.as_str().len()),
                )
                .field("content_len", &content.len())
                .finish(),
            Self::Other => f.write_str("UserQuestionProjectionEvent::Other"),
        }
    }
}

/// Pure fold state (`projection.ts:18-21`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UserQuestionFold {
    /// Whether the latest `request/header` declares the timed `ask_user_question` schema.
    pub timed: bool,
    /// Active and settled timed questions.
    pub questions: UserQuestionProjectionView,
}

/// Host projection state including fork-inherited prefix length (`projection.ts:24-26`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UserQuestionProjectionState {
    /// Fork-inherited event prefix length; events with `seq < inherited_event_count` are skipped.
    pub inherited_event_count: u64,
    /// Pure fold state.
    pub fold: UserQuestionFold,
}

/// Whether one logged tool schema is the timed `ask_user_question` schema (`projection.ts:124-128`).
pub fn is_timed_ask_user_question_schema(tool_name: &str, parameters: &JsonValue) -> bool {
    if tool_name != ASK_USER_QUESTION_TOOL {
        return false;
    }
    parameters
        .as_object()
        .and_then(|obj| obj.get("properties"))
        .and_then(JsonValue::as_object)
        .is_some_and(|props| props.contains_key(TIMED_WAIT_PARAMETER))
}

/// Parse the question batch out of logged `ask_user_question` JSON arguments (`projection.ts:135-160`).
///
/// Maps snake_case `multi_select` into `AskUserQuestionItem::multi_select` and allows extra keys
/// (matching `toolQuestionSchema.loose()`). Returns `None` on malformed JSON, empty `questions`,
/// or exceeded DoS caps.
pub fn questions_of(arguments_text: &str) -> Option<Vec<AskUserQuestionItem>> {
    let parsed = parse_json(arguments_text).ok()?;
    let root = parsed.as_object()?;
    let raw_questions = root.get("questions")?.as_array()?;
    if raw_questions.is_empty() || raw_questions.len() > MAX_QUESTIONS_PER_BATCH {
        return None;
    }
    let mut out = Vec::with_capacity(raw_questions.len());
    for raw_q in raw_questions {
        let q_obj = raw_q.as_object()?;
        let id = q_obj.get("id")?.as_str()?;
        let question = q_obj.get("question")?.as_str()?;
        if id.len() > MAX_TEXT_FIELD_BYTES || question.len() > MAX_TEXT_FIELD_BYTES {
            return None;
        }
        let header = match q_obj.get("header") {
            None => None,
            Some(v) => {
                let s = v.as_str()?;
                if s.len() > MAX_TEXT_FIELD_BYTES {
                    return None;
                }
                Some(s.to_owned())
            }
        };
        let options = match q_obj.get("options") {
            None => None,
            Some(v) => {
                let arr = v.as_array()?;
                if arr.len() > MAX_OPTIONS_PER_QUESTION {
                    return None;
                }
                let mut opts = Vec::with_capacity(arr.len());
                for raw_opt in arr {
                    let opt_obj = raw_opt.as_object()?;
                    let label = opt_obj.get("label")?.as_str()?;
                    if label.len() > MAX_TEXT_FIELD_BYTES {
                        return None;
                    }
                    let description = match opt_obj.get("description") {
                        None => None,
                        Some(dv) => {
                            let ds = dv.as_str()?;
                            if ds.len() > MAX_TEXT_FIELD_BYTES {
                                return None;
                            }
                            Some(ds.to_owned())
                        }
                    };
                    opts.push(AskUserQuestionOption {
                        label: label.to_owned(),
                        description,
                    });
                }
                Some(opts)
            }
        };
        let multi_select = match q_obj.get("multi_select") {
            None => None,
            Some(v) => Some(v.as_bool()?),
        };
        out.push(AskUserQuestionItem {
            id: id.to_owned(),
            question: question.to_owned(),
            detail: None,
            header,
            options,
            multi_select,
            intent: None,
        });
    }
    Some(out)
}

/// Whether the first text block of `content` parses as a JSON object with `pending === true`
/// (`projection.ts:162-172`).
pub fn is_pending_result(content: &[ContentTextBlock]) -> bool {
    let Some(text) = first_text_block(content) else {
        return false;
    };
    let Ok(parsed) = parse_json(text) else {
        return false;
    };
    parsed
        .as_object()
        .and_then(|obj| obj.get("pending"))
        .and_then(JsonValue::as_bool)
        == Some(true)
}

/// Read the answer batch out of the first text block of a tool result or late reply
/// (`projection.ts:179-192`).
pub fn answer_batch_of(content: &[ContentTextBlock]) -> Option<Vec<AskUserQuestionAnswerItem>> {
    let text = first_text_block(content)?;
    let parsed = parse_json(text).ok()?;
    let root = parsed.as_object()?;
    let raw_answers = root.get("answers")?.as_array()?;
    if raw_answers.len() > MAX_QUESTIONS_PER_BATCH {
        return None;
    }
    let mut out = Vec::with_capacity(raw_answers.len());
    for raw_item in raw_answers {
        let obj = raw_item.as_object()?;
        // `answerSchema` is `.strict()` (`projection.ts:87-95`).
        for key in obj.keys() {
            if !matches!(key.as_str(), "id" | "selected" | "custom") {
                return None;
            }
        }
        let id = obj.get("id")?.as_str()?;
        if id.len() > MAX_TEXT_FIELD_BYTES {
            return None;
        }
        let selected_arr = obj.get("selected")?.as_array()?;
        if selected_arr.len() > MAX_OPTIONS_PER_QUESTION {
            return None;
        }
        let mut selected = Vec::with_capacity(selected_arr.len());
        for entry in selected_arr {
            let s = entry.as_str()?;
            if s.len() > MAX_TEXT_FIELD_BYTES {
                return None;
            }
            selected.push(s.to_owned());
        }
        let custom = match obj.get("custom") {
            None => None,
            Some(v) => {
                let s = v.as_str()?;
                if s.len() > MAX_TEXT_FIELD_BYTES {
                    return None;
                }
                Some(s.to_owned())
            }
        };
        out.push(AskUserQuestionAnswerItem {
            id: id.to_owned(),
            selected,
            custom,
        });
    }
    Some(out)
}

fn first_text_block(content: &[ContentTextBlock]) -> Option<&str> {
    content.iter().find_map(|block| match block {
        ContentTextBlock::Text(text) => Some(text.as_str()),
        ContentTextBlock::Other => None,
    })
}

fn settle_question(
    view: &mut UserQuestionProjectionView,
    call_id: &ToolCallId,
    answers: Vec<AskUserQuestionAnswerItem>,
) {
    let Some(pos) = view.active.iter().position(|q| &q.call_id == call_id) else {
        return;
    };
    let removed = view.active.remove(pos);
    if view.settled.len() < MAX_SETTLED_QUESTIONS {
        view.settled.push(SettledUserQuestion {
            call_id: removed.call_id,
            answers,
        });
    }
}

/// Apply one Session event to this Session's question fold (`projection.ts:231-298`).
pub fn apply_user_question_event(
    fold: &UserQuestionFold,
    event: &UserQuestionProjectionEvent,
) -> UserQuestionFold {
    match event {
        UserQuestionProjectionEvent::RequestHeader { tools } => {
            let timed = tools.as_ref().is_some_and(|list| {
                list.iter()
                    .any(|t| is_timed_ask_user_question_schema(&t.name, &t.parameters))
            });
            if timed == fold.timed {
                fold.clone()
            } else {
                UserQuestionFold {
                    timed,
                    questions: fold.questions.clone(),
                }
            }
        }
        UserQuestionProjectionEvent::ToolCall {
            call_id,
            name,
            arguments,
        } => {
            if !fold.timed || name != ASK_USER_QUESTION_TOOL {
                return fold.clone();
            }
            let Some(questions) = questions_of(arguments) else {
                return fold.clone();
            };
            let mut next = fold.clone();
            next.questions.active.retain(|q| &q.call_id != call_id);
            if next.questions.active.len() < MAX_ACTIVE_QUESTIONS {
                next.questions.active.push(PendingUserQuestion {
                    call_id: call_id.clone(),
                    questions,
                    state: UserQuestionState::Open,
                });
            }
            next
        }
        UserQuestionProjectionEvent::ToolResult {
            call_id,
            content,
            is_error,
            error_code,
        } => {
            if !fold.questions.active.iter().any(|q| &q.call_id == call_id) {
                return fold.clone();
            }
            let mut next = fold.clone();
            if is_pending_result(content) || error_code.as_deref() == Some(TOOL_OUTCOME_UNKNOWN) {
                for q in &mut next.questions.active {
                    if &q.call_id == call_id {
                        q.state = UserQuestionState::Continued;
                    }
                }
                return next;
            }
            let answers = if error_code.is_none() && !*is_error {
                answer_batch_of(content)
            } else {
                None
            };
            match answers {
                Some(batch) => settle_question(&mut next.questions, call_id, batch),
                None => next.questions.active.retain(|q| &q.call_id != call_id),
            }
            next
        }
        UserQuestionProjectionEvent::ToolPtcDispatch {
            sub_call_id,
            name,
            arguments_json,
            is_error,
            content,
        } => {
            if name != ASK_USER_QUESTION_TOOL || *is_error || !is_pending_result(content) {
                return fold.clone();
            }
            let Some(questions) = questions_of(arguments_json) else {
                return fold.clone();
            };
            let mut next = fold.clone();
            next.questions.active.retain(|q| &q.call_id != sub_call_id);
            if next.questions.active.len() < MAX_ACTIVE_QUESTIONS {
                next.questions.active.push(PendingUserQuestion {
                    call_id: sub_call_id.clone(),
                    questions,
                    state: UserQuestionState::Continued,
                });
            }
            next
        }
        UserQuestionProjectionEvent::UserMessage {
            reply_call_id: Some(call_id),
            content,
        } => {
            if !fold.questions.active.iter().any(|q| &q.call_id == call_id) {
                return fold.clone();
            }
            let mut next = fold.clone();
            let batch = answer_batch_of(content).unwrap_or_default();
            settle_question(&mut next.questions, call_id, batch);
            next
        }
        UserQuestionProjectionEvent::UserMessage {
            reply_call_id: None,
            ..
        }
        | UserQuestionProjectionEvent::Other => fold.clone(),
    }
}

/// Fold a whole Session event slice into its question view (`projection.ts:305-307`).
pub fn fold_user_questions(events: &[UserQuestionProjectionEvent]) -> UserQuestionProjectionView {
    let mut fold = UserQuestionFold::default();
    for event in events {
        fold = apply_user_question_event(&fold, event);
    }
    fold.questions
}

/// Validate a checkpointed or wire [`UserQuestionProjectionView`] (`projection.ts:76-106`).
///
/// Rejects duplicate `call_id`s in `active`, empty question batches, or exceeded DoS caps.
pub fn validate_projection_view(view: &UserQuestionProjectionView) -> Result<(), UserQuestionError> {
    let location = "harness-user-questions::projection::validate_projection_view (projection.ts:76)";
    if view.active.len() > MAX_ACTIVE_QUESTIONS {
        return Err(UserQuestionError::new(
            UserQuestionErrorCode::LimitExceeded,
            "Active questions exceed MAX_ACTIVE_QUESTIONS.",
            format!("<= {MAX_ACTIVE_QUESTIONS} active questions"),
            format!("{} active questions", view.active.len()),
            location,
            "bound active timed user questions",
        ));
    }
    if view.settled.len() > MAX_SETTLED_QUESTIONS {
        return Err(UserQuestionError::new(
            UserQuestionErrorCode::LimitExceeded,
            "Settled questions exceed MAX_SETTLED_QUESTIONS.",
            format!("<= {MAX_SETTLED_QUESTIONS} settled questions"),
            format!("{} settled questions", view.settled.len()),
            location,
            "bound settled timed user questions",
        ));
    }
    let mut seen = BTreeSet::new();
    for item in &view.active {
        if !seen.insert(item.call_id.as_str()) {
            return Err(UserQuestionError::new(
                UserQuestionErrorCode::InvalidProjectionState,
                "callIds must be unique across active pending questions.",
                "unique active callIds",
                "duplicate active callId",
                location,
                "deduplicate active callIds before restoring checkpoint",
            ));
        }
        if item.questions.is_empty() {
            return Err(UserQuestionError::new(
                UserQuestionErrorCode::InvalidProjectionState,
                "PendingUserQuestion must contain at least one question.",
                ">= 1 question",
                "0 questions",
                location,
                "supply at least one question per active entry",
            ));
        }
    }
    Ok(())
}

/// Pure Session projection wrapper enforcing `inherited_event_count` (`projection.ts:318-331`).
pub struct UserQuestionProjection;

impl UserQuestionProjection {
    /// Initialize projection state from fork-inherited prefix length (`projection.ts:325`).
    pub fn init(inherited_event_count: u64) -> UserQuestionProjectionState {
        UserQuestionProjectionState {
            inherited_event_count,
            fold: UserQuestionFold::default(),
        }
    }

    /// Apply one sequenced event, skipping events inherited from a parent Session (`projection.ts:326-329`).
    pub fn apply(
        state: &UserQuestionProjectionState,
        seq: u64,
        event: &UserQuestionProjectionEvent,
    ) -> UserQuestionProjectionState {
        if seq < state.inherited_event_count {
            return state.clone();
        }
        UserQuestionProjectionState {
            inherited_event_count: state.inherited_event_count,
            fold: apply_user_question_event(&state.fold, event),
        }
    }
}
