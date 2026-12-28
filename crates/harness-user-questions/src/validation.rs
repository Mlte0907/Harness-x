//! Pure request/intent/timeout/answer validation, late-reply formatting, and queued-reply tracking.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/interaction/user-questions/src/index.ts:61-65,95,111-160,206-255,358-420`
//!     (`validateTimeout`, `assertLiveRoot`, `validateAsk`, `answer` batch validation & payload
//!     serialization, `queuedReplies` lifecycle tracking)
//!   - Tests mirrored:
//!     - `upstream/dsh/packages/interaction/user-questions/tests/user-questions.spec.ts:200-360,720-1080`
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/style.txt:36-46` (fail-closed validation returning five-field
//!     [`UserQuestionError`])
//!   - `upstream/blood-guide/traps.txt:19-28` (strict float/integer timeout checks, checked limits,
//!     zero panics)

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use harness_types::{MessageId, ToolCallId};

use crate::error::{UserQuestionError, UserQuestionErrorCode};
use crate::json::{push_checked, push_escaped, MAX_JSON_BYTES};
use crate::types::{
    AskUserQuestionAnswer, AskUserQuestionIntent, AskUserQuestionItem, AskUserQuestionRequest,
    CallerAttestation, PendingUserQuestion, UserQuestionState, ASK_USER_QUESTION_TOOL,
    MAX_ACTIVE_QUESTIONS, MAX_OPTIONS_PER_QUESTION, MAX_QUESTIONS_PER_BATCH, MAX_TEXT_FIELD_BYTES,
    MAX_TIMEOUT_MS,
};

/// Validate a positive integer platform timer duration `1..=2_147_483_647` (`index.ts:61-65`).
pub fn validate_timeout_ms(timeout_ms: u64) -> Result<(), UserQuestionError> {
    if timeout_ms < 1 || timeout_ms > MAX_TIMEOUT_MS {
        return Err(UserQuestionError::new(
            UserQuestionErrorCode::BadTimeout,
            "timeout must fit a positive platform timer",
            format!("integer in 1..={MAX_TIMEOUT_MS}"),
            format!("{timeout_ms}"),
            "harness-user-questions::validation::validate_timeout_ms (index.ts:61)",
            "supply timeoutMs in 1..=2_147_483_647",
        ));
    }
    Ok(())
}

/// Validate a raw JS-number timeout (rejecting `0`, negative, fractional, NaN, Infinity, or
/// `> 2_147_483_647`, `user-questions.spec.ts:1049`).
pub fn validate_timeout_f64(timeout_ms: f64) -> Result<u64, UserQuestionError> {
    let location = "harness-user-questions::validation::validate_timeout_f64 (index.ts:61)";
    if !timeout_ms.is_finite()
        || timeout_ms.fract() != 0.0
        || timeout_ms < 1.0
        || timeout_ms > MAX_TIMEOUT_MS as f64
    {
        return Err(UserQuestionError::new(
            UserQuestionErrorCode::BadTimeout,
            "timeout must fit a positive platform timer",
            format!("finite integer in 1..={MAX_TIMEOUT_MS}"),
            "invalid numeric timeout",
            location,
            "supply a positive integer timeoutMs <= 2_147_483_647",
        ));
    }
    Ok(timeout_ms as u64)
}

/// Validate live root caller attestation (`index.ts:149-160`).
pub fn validate_caller(caller: CallerAttestation) -> Result<(), UserQuestionError> {
    match caller {
        CallerAttestation::LiveRoot => Ok(()),
        CallerAttestation::NotLive => Err(UserQuestionError::new(
            UserQuestionErrorCode::CallerNotLive,
            "human interaction requires the exact live calling agent when an agent is supplied",
            "live root agent instance",
            "unattested or stale agent",
            "harness-user-questions::validation::validate_caller (index.ts:151)",
            "pass the exact live root agent from the registry",
        )),
        CallerAttestation::Subagent => Err(UserQuestionError::new(
            UserQuestionErrorCode::DelegatedCaller,
            "human interaction is unavailable while the calling agent is owned by another live agent; include the unresolved question or decision in the child agent's final result",
            "root session origin",
            "subagent origin",
            "harness-user-questions::validation::validate_caller (index.ts:156)",
            "return the unresolved question in the subagent's final result",
        )),
    }
}

/// Validate a full [`AskUserQuestionRequest`] before dispatch (`index.ts:358-420`).
pub fn validate_ask_request(request: &AskUserQuestionRequest) -> Result<(), UserQuestionError> {
    let location = "harness-user-questions::validation::validate_ask_request (index.ts:358)";
    if request.aborted {
        return Err(UserQuestionError::new(
            UserQuestionErrorCode::AskAborted,
            "ask_user_question was aborted before the user answered",
            "active non-aborted request",
            "already aborted signal",
            location,
            "retry with an active signal",
        ));
    }
    if request.questions.is_empty() {
        return Err(UserQuestionError::new(
            UserQuestionErrorCode::EmptyQuestions,
            "ask_user_question requires at least one question",
            ">= 1 question",
            "0 questions",
            location,
            "supply at least one question item",
        ));
    }
    if request.questions.len() > MAX_QUESTIONS_PER_BATCH {
        return Err(UserQuestionError::new(
            UserQuestionErrorCode::LimitExceeded,
            "question batch exceeds MAX_QUESTIONS_PER_BATCH",
            format!("<= {MAX_QUESTIONS_PER_BATCH} questions"),
            format!("{} questions", request.questions.len()),
            location,
            "reduce the number of questions in one batch",
        ));
    }
    if request.wait.is_some() && request.timeout_ms.is_some() {
        return Err(UserQuestionError::new(
            UserQuestionErrorCode::BadTimeout,
            "wait and timeoutMs are mutually exclusive",
            "either wait or timeoutMs, not both",
            "both wait and timeoutMs supplied",
            location,
            "use wait for timed asks or timeoutMs for blocking timeouts",
        ));
    }
    if let Some(caller) = request.caller {
        validate_caller(caller)?;
    }

    for question in &request.questions {
        validate_question_bounds(question, location)?;
        let Some(ref intent) = question.intent else {
            continue;
        };
        let options = question.options.as_deref().unwrap_or(&[]);
        match intent {
            AskUserQuestionIntent::PlanReview { approve, .. } => {
                if !options.iter().any(|opt| opt.label == *approve) {
                    return Err(UserQuestionError::new(
                        UserQuestionErrorCode::BadIntent,
                        "question declares intent plan-review whose approve label names none of its options",
                        "approve label matching an offered option",
                        "unoffered approve label",
                        location,
                        "ensure intent.approve matches one of question.options[].label",
                    ));
                }
                if question.detail.is_none() {
                    return Err(UserQuestionError::new(
                        UserQuestionErrorCode::BadIntent,
                        "question declares intent plan-review without the detail it reviews",
                        "non-absent detail markdown",
                        "missing detail",
                        location,
                        "supply question.detail containing the plan to review",
                    ));
                }
            }
            AskUserQuestionIntent::Approval {
                approve,
                reject,
                remember,
                ..
            } => {
                let mut labels: Vec<&str> = vec![approve.as_str(), reject.as_str()];
                if let Some(rem) = remember {
                    labels.push(rem.approve.as_str());
                    labels.push(rem.reject.as_str());
                }
                if labels
                    .iter()
                    .any(|&label| !options.iter().any(|opt| opt.label == label))
                {
                    return Err(UserQuestionError::new(
                        UserQuestionErrorCode::BadIntent,
                        "question declares intent approval whose action label names none of its options",
                        "all approval action labels offered in options",
                        "unoffered approval action label",
                        location,
                        "ensure every approval action label appears in question.options",
                    ));
                }
                if question.detail.is_none() {
                    return Err(UserQuestionError::new(
                        UserQuestionErrorCode::BadIntent,
                        "question declares intent approval without the scope detail it requires",
                        "non-absent scope detail",
                        "missing detail",
                        location,
                        "supply question.detail describing the requested scope",
                    ));
                }
                if request.questions.len() != 1 {
                    return Err(UserQuestionError::new(
                        UserQuestionErrorCode::BadIntent,
                        format!(
                            "approval presentation requires one question; received {}",
                            request.questions.len()
                        ),
                        "1 question",
                        format!("{} questions", request.questions.len()),
                        location,
                        "ask approval prompts as a single-question batch",
                    ));
                }
                if question.multi_select == Some(true) {
                    return Err(UserQuestionError::new(
                        UserQuestionErrorCode::BadIntent,
                        "approval question does not support multiSelect",
                        "multiSelect absent or false",
                        "multiSelect == true",
                        location,
                        "disable multiSelect for approval questions",
                    ));
                }
                if request.wait.is_some() {
                    return Err(UserQuestionError::new(
                        UserQuestionErrorCode::BadIntent,
                        "approval question requires a blocking request without wait",
                        "wait == None",
                        "wait present",
                        location,
                        "use blocking ask() without wait for approval intents",
                    ));
                }
                let unique: BTreeSet<&str> = labels.iter().copied().collect();
                if unique.len() != labels.len() {
                    return Err(UserQuestionError::new(
                        UserQuestionErrorCode::BadIntent,
                        "approval question requires distinct action labels",
                        "distinct action labels",
                        "duplicate action labels",
                        location,
                        "make approve, reject, and remember labels pairwise distinct",
                    ));
                }
                if options.len() != labels.len() {
                    return Err(UserQuestionError::new(
                        UserQuestionErrorCode::BadIntent,
                        format!(
                            "approval question requires {} options matching its actions; received {}",
                            labels.len(),
                            options.len()
                        ),
                        format!("{} options", labels.len()),
                        format!("{} options", options.len()),
                        location,
                        "provide exactly one option per approval action",
                    ));
                }
            }
        }
    }

    if let Some(timeout_ms) = request.timeout_ms {
        validate_timeout_ms(timeout_ms)?;
    }

    Ok(())
}

fn validate_question_bounds(
    question: &AskUserQuestionItem,
    location: &'static str,
) -> Result<(), UserQuestionError> {
    if question.id.len() > MAX_TEXT_FIELD_BYTES
        || question.question.len() > MAX_TEXT_FIELD_BYTES
        || question
            .detail
            .as_ref()
            .is_some_and(|d| d.len() > MAX_TEXT_FIELD_BYTES)
        || question
            .header
            .as_ref()
            .is_some_and(|h| h.len() > MAX_TEXT_FIELD_BYTES)
    {
        return Err(UserQuestionError::new(
            UserQuestionErrorCode::LimitExceeded,
            "Question text field exceeds MAX_TEXT_FIELD_BYTES.",
            format!("<= {MAX_TEXT_FIELD_BYTES} bytes per field"),
            "oversized question text field",
            location,
            "bound question text fields",
        ));
    }
    if let Some(ref opts) = question.options {
        if opts.len() > MAX_OPTIONS_PER_QUESTION {
            return Err(UserQuestionError::new(
                UserQuestionErrorCode::LimitExceeded,
                "Question options exceed MAX_OPTIONS_PER_QUESTION.",
                format!("<= {MAX_OPTIONS_PER_QUESTION} options"),
                format!("{} options", opts.len()),
                location,
                "reduce option count",
            ));
        }
        for opt in opts {
            if opt.label.len() > MAX_TEXT_FIELD_BYTES
                || opt
                    .description
                    .as_ref()
                    .is_some_and(|d| d.len() > MAX_TEXT_FIELD_BYTES)
            {
                return Err(UserQuestionError::new(
                    UserQuestionErrorCode::LimitExceeded,
                    "Option text field exceeds MAX_TEXT_FIELD_BYTES.",
                    format!("<= {MAX_TEXT_FIELD_BYTES} bytes per field"),
                    "oversized option text field",
                    location,
                    "bound option label and description lengths",
                ));
            }
        }
    }
    Ok(())
}

/// Validate a late answer batch against its `continued` [`PendingUserQuestion`] (`index.ts:221-228`).
///
/// Rejects batches that are not `continued`, or that do not name each question of the call
/// exactly once (`BAD_ANSWER`).
pub fn validate_late_answer(
    pending: &PendingUserQuestion,
    answer: &AskUserQuestionAnswer,
) -> Result<(), UserQuestionError> {
    let location = "harness-user-questions::validation::validate_late_answer (index.ts:221)";
    if pending.state != UserQuestionState::Continued {
        return Err(UserQuestionError::new(
            UserQuestionErrorCode::BadAnswer,
            "Only continued questions may accept a late reply.",
            "state == continued",
            "state == open",
            location,
            "wait until the timed question transitions to continued before late-answering",
        ));
    }
    let mut answered_ids = BTreeSet::new();
    for item in &answer.answers {
        if !answered_ids.insert(item.id.as_str()) {
            return Err(UserQuestionError::new(
                UserQuestionErrorCode::BadAnswer,
                format!(
                    "the answer batch must name each of its {} questions exactly once",
                    pending.questions.len()
                ),
                format!("{} unique question ids", pending.questions.len()),
                "duplicate question id in answer batch",
                location,
                "include each question id exactly once",
            ));
        }
    }
    if answered_ids.len() != pending.questions.len()
        || !pending
            .questions
            .iter()
            .all(|q| answered_ids.contains(q.id.as_str()))
    {
        return Err(UserQuestionError::new(
            UserQuestionErrorCode::BadAnswer,
            format!(
                "the answer batch must name each of its {} questions exactly once",
                pending.questions.len()
            ),
            format!("exact match for {} question ids", pending.questions.len()),
            format!("{} distinct answer ids", answered_ids.len()),
            location,
            "include an answer entry for every asked question id",
        ));
    }
    Ok(())
}

/// Serialize the exact steered late-reply JSON text (`index.ts:233-236`).
///
/// Format:
/// `{"kind":"answer_to_pending_question","tool":"ask_user_question","callId":...,"questions":[...],"answers":[...]}`
pub fn format_late_reply_payload(
    call_id: &ToolCallId,
    questions: &[AskUserQuestionItem],
    answer: &AskUserQuestionAnswer,
) -> Result<String, UserQuestionError> {
    let location = "harness-user-questions::validation::format_late_reply_payload (index.ts:233)";
    let mut out = String::new();
    push_checked(
        &mut out,
        "{\"kind\":\"answer_to_pending_question\",\"tool\":",
        MAX_JSON_BYTES,
        location,
    )?;
    push_escaped(&mut out, ASK_USER_QUESTION_TOOL, MAX_JSON_BYTES, location)?;
    push_checked(&mut out, ",\"callId\":", MAX_JSON_BYTES, location)?;
    push_escaped(&mut out, call_id.as_str(), MAX_JSON_BYTES, location)?;
    push_checked(&mut out, ",\"questions\":[", MAX_JSON_BYTES, location)?;

    for (qi, q) in questions.iter().enumerate() {
        if qi > 0 {
            push_checked(&mut out, ",", MAX_JSON_BYTES, location)?;
        }
        push_checked(&mut out, "{\"id\":", MAX_JSON_BYTES, location)?;
        push_escaped(&mut out, &q.id, MAX_JSON_BYTES, location)?;
        push_checked(&mut out, ",\"question\":", MAX_JSON_BYTES, location)?;
        push_escaped(&mut out, &q.question, MAX_JSON_BYTES, location)?;
        if let Some(ref detail) = q.detail {
            push_checked(&mut out, ",\"detail\":", MAX_JSON_BYTES, location)?;
            push_escaped(&mut out, detail, MAX_JSON_BYTES, location)?;
        }
        if let Some(ref header) = q.header {
            push_checked(&mut out, ",\"header\":", MAX_JSON_BYTES, location)?;
            push_escaped(&mut out, header, MAX_JSON_BYTES, location)?;
        }
        if let Some(ref options) = q.options {
            push_checked(&mut out, ",\"options\":[", MAX_JSON_BYTES, location)?;
            for (oi, opt) in options.iter().enumerate() {
                if oi > 0 {
                    push_checked(&mut out, ",", MAX_JSON_BYTES, location)?;
                }
                push_checked(&mut out, "{\"label\":", MAX_JSON_BYTES, location)?;
                push_escaped(&mut out, &opt.label, MAX_JSON_BYTES, location)?;
                if let Some(ref desc) = opt.description {
                    push_checked(&mut out, ",\"description\":", MAX_JSON_BYTES, location)?;
                    push_escaped(&mut out, desc, MAX_JSON_BYTES, location)?;
                }
                push_checked(&mut out, "}", MAX_JSON_BYTES, location)?;
            }
            push_checked(&mut out, "]", MAX_JSON_BYTES, location)?;
        }
        if let Some(ms) = q.multi_select {
            push_checked(
                &mut out,
                if ms {
                    ",\"multiSelect\":true"
                } else {
                    ",\"multiSelect\":false"
                },
                MAX_JSON_BYTES,
                location,
            )?;
        }
        push_checked(&mut out, "}", MAX_JSON_BYTES, location)?;
    }

    push_checked(&mut out, "],\"answers\":[", MAX_JSON_BYTES, location)?;
    for (ai, ans) in answer.answers.iter().enumerate() {
        if ai > 0 {
            push_checked(&mut out, ",", MAX_JSON_BYTES, location)?;
        }
        push_checked(&mut out, "{\"id\":", MAX_JSON_BYTES, location)?;
        push_escaped(&mut out, &ans.id, MAX_JSON_BYTES, location)?;
        push_checked(&mut out, ",\"selected\":[", MAX_JSON_BYTES, location)?;
        for (si, sel) in ans.selected.iter().enumerate() {
            if si > 0 {
                push_checked(&mut out, ",", MAX_JSON_BYTES, location)?;
            }
            push_escaped(&mut out, sel, MAX_JSON_BYTES, location)?;
        }
        push_checked(&mut out, "]", MAX_JSON_BYTES, location)?;
        if let Some(ref custom) = ans.custom {
            push_checked(&mut out, ",\"custom\":", MAX_JSON_BYTES, location)?;
            push_escaped(&mut out, custom, MAX_JSON_BYTES, location)?;
        }
        push_checked(&mut out, "}", MAX_JSON_BYTES, location)?;
    }

    push_checked(&mut out, "]}", MAX_JSON_BYTES, location)?;
    Ok(out)
}

#[derive(Clone, PartialEq, Eq)]
struct QueuedReply {
    message_id: MessageId,
    claimed_turn: Option<u64>,
}

/// Pure per-Session tracker for queued/claimed late replies (`index.ts:95, 111-145, 206-247`).
///
/// Prevents duplicate late replies for the same `call_id` while permitting retries if the queued
/// message is discarded, its turn ends without admission, or steering fails before queueing.
#[derive(Clone, Default)]
pub struct QueuedReplyTracker {
    queued: BTreeMap<ToolCallId, QueuedReply>,
}

impl fmt::Debug for QueuedReplyTracker {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("QueuedReplyTracker")
            .field("queued_len", &self.queued.len())
            .finish()
    }
}

impl QueuedReplyTracker {
    /// Create an empty tracker for one Session.
    pub fn new() -> Self {
        Self::default()
    }

    /// Whether a reply for `call_id` is currently reserved or present in the caller's inbox.
    pub fn is_queued(&self, call_id: &ToolCallId) -> bool {
        self.queued.contains_key(call_id)
    }

    /// Reserve `call_id` for a steered late reply (`index.ts:206-243`).
    ///
    /// Fails with [`UserQuestionErrorCode::ReplyQueued`] if already reserved or if
    /// `already_in_durable_inbox` is true.
    pub fn reserve(
        &mut self,
        call_id: ToolCallId,
        message_id: MessageId,
        already_in_durable_inbox: bool,
    ) -> Result<(), UserQuestionError> {
        let location = "harness-user-questions::validation::QueuedReplyTracker::reserve (index.ts:212)";
        if self.queued.contains_key(&call_id) || already_in_durable_inbox {
            return Err(UserQuestionError::new(
                UserQuestionErrorCode::ReplyQueued,
                "a reply is already queued for this question",
                "no queued reply for callId",
                "reply already queued",
                location,
                "wait for the queued reply to be admitted or discarded before retrying",
            ));
        }
        if self.queued.len() >= MAX_ACTIVE_QUESTIONS {
            return Err(UserQuestionError::new(
                UserQuestionErrorCode::LimitExceeded,
                "Queued reply tracker reached MAX_ACTIVE_QUESTIONS.",
                format!("< {MAX_ACTIVE_QUESTIONS} queued replies"),
                format!("{} queued replies", self.queued.len()),
                location,
                "drain queued replies before enqueueing more",
            ));
        }
        self.queued.insert(
            call_id,
            QueuedReply {
                message_id,
                claimed_turn: None,
            },
        );
        Ok(())
    }

    /// Handle `agent/inbox/claimed` for a `user-question-reply` message (`index.ts:111-122`).
    ///
    /// Preserves an existing reservation for a different `message_id` (`user-questions.spec.ts:810`).
    pub fn on_inbox_claimed(&mut self, call_id: ToolCallId, message_id: MessageId, turn: u64) {
        match self.queued.get_mut(&call_id) {
            None => {
                if self.queued.len() < MAX_ACTIVE_QUESTIONS {
                    self.queued.insert(
                        call_id,
                        QueuedReply {
                            message_id,
                            claimed_turn: Some(turn),
                        },
                    );
                }
            }
            Some(existing) if existing.message_id == message_id => {
                existing.claimed_turn = Some(turn);
            }
            Some(_) => {}
        }
    }

    /// Handle `agent/inbox/discarded` (`index.ts:123-126`).
    pub fn on_inbox_discarded(&mut self, call_id: &ToolCallId, message_id: &MessageId) {
        self.release_matching(call_id, message_id);
    }

    /// Handle `user/message` admission (`index.ts:128-130`).
    pub fn on_user_message_admitted(&mut self, call_id: &ToolCallId, message_id: &MessageId) {
        self.release_matching(call_id, message_id);
    }

    /// Handle `turn/end`, releasing any reply claimed by that turn that was never admitted
    /// (`index.ts:131-137`).
    pub fn on_turn_end(&mut self, turn: u64) {
        self.queued.retain(|_, reply| reply.claimed_turn != Some(turn));
    }

    /// Roll back a reservation if steering failed before queueing (`index.ts:242-246`).
    pub fn release_on_steer_error(&mut self, call_id: &ToolCallId, message_id: &MessageId) {
        self.release_matching(call_id, message_id);
    }

    fn release_matching(&mut self, call_id: &ToolCallId, message_id: &MessageId) {
        if self
            .queued
            .get(call_id)
            .is_some_and(|reply| &reply.message_id == message_id)
        {
            self.queued.remove(call_id);
        }
    }
}
