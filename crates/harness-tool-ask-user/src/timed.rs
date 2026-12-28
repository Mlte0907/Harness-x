//! Execution planning, timed-wait session wrapper (reusing [`harness_user_questions::TimedQuestionWait`]),
//! and compact JSON output rendering for `harness-tool-ask-user`.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/interaction/tool-ask-user/src/index.ts:95-117`
//!     (legacy `execute` + `render`)
//!   - `upstream/dsh/packages/interaction/tool-ask-user/src/timed.ts:89-98,193-210`
//!     (`answerResult`, `render`, timed `execute`: `timeout !== -1` requires live agent,
//!     `timeout * 1000` ms, `pending` attaches `pendingNotice`, `timeout === -1` uses
//!     `wait: { callId }` without `timed`)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/effects.txt:5-23` (pure clock-injected wrapper reusing
//!     `harness_user_questions::TimedQuestionWait` without duplicating wait state logic)
//!   - `upstream/blood-guide/traps.txt:19-28` (checked `timeout * 1000` multiplication, bounded
//!     JSON encoding via `harness-types`, zero panics)
//!   - `docs/tasks/M2-batch23.yaml` A3 (terminal states strictly reject late answers/timeouts/ticks)

use std::fmt;

use harness_types::{push_checked_json, push_escaped_json, ToolCallId};
use harness_user_questions::{
    validate_ask_request, validate_timeout_ms, AskRequestWait, AskUserQuestionAnswer,
    AskUserQuestionRequest, ClaimId, TimedQuestionWait, TimedUserQuestionResult,
};

use crate::error::{ToolAskUserError, ToolAskUserErrorCode};
use crate::schema::{to_service_questions, validate_question_ids, validate_timeout_secs};
use crate::types::{
    AskUserToolConfig, AskUserToolMode, ExecutionContext, RenderedTextBlock, ToolAnswerItem,
    ToolAskUserArgs, ToolAskUserOutput, INDEFINITE_TIMEOUT_SECS, MAX_JSON_BYTES, PENDING_NOTICE,
};

/// Pure dispatch plan computed by [`plan_execution`] (`index.ts:97-116`, `timed.ts:198-210`).
#[derive(Clone, PartialEq, Eq)]
pub enum DispatchPlan {
    /// Legacy blocking ask (unkeyed request: `wait = None`, `timeout_ms = None`).
    BlockingLegacy {
        /// Validated request ready for `userQuestions.ask`.
        request: AskUserQuestionRequest,
    },
    /// Timed tool with `timeout == -1` (indefinite wait keyed by `call_id` with `timed = false`).
    IndefiniteKeyed {
        /// Validated request ready for `userQuestions.ask`.
        request: AskUserQuestionRequest,
    },
    /// Timed tool with positive `timeout` (foreground deadline in milliseconds; live agent required).
    TimedForeground {
        /// Validated request carrying `wait = Some(AskRequestWait { call_id, timed: true })`.
        request: AskUserQuestionRequest,
        /// Tool call identity.
        call_id: ToolCallId,
        /// Positive foreground wait duration in milliseconds (`timeout_secs * 1000`).
        timeout_ms: u64,
    },
}

impl fmt::Debug for DispatchPlan {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BlockingLegacy { request } => f
                .debug_struct("DispatchPlan::BlockingLegacy")
                .field("request", request)
                .finish(),
            Self::IndefiniteKeyed { request } => f
                .debug_struct("DispatchPlan::IndefiniteKeyed")
                .field("request", request)
                .finish(),
            Self::TimedForeground {
                request,
                call_id,
                timeout_ms,
            } => f
                .debug_struct("DispatchPlan::TimedForeground")
                .field("request", request)
                .field("call_id_bytes", &call_id.as_str().len())
                .field("timeout_ms", timeout_ms)
                .finish(),
        }
    }
}

/// Validate config, tool arguments, and caller execution context, returning a [`DispatchPlan`]
/// ready for host wiring (`index.ts:97-116`, `timed.ts:198-210`).
///
/// Reuses [`harness_user_questions::validate_ask_request`] and
/// [`harness_user_questions::validate_timeout_ms`] so caller/empty-question/abort/bounds checks
/// stay single-source.
pub fn plan_execution(
    config: &AskUserToolConfig,
    args: &ToolAskUserArgs,
    exec: &ExecutionContext,
) -> Result<DispatchPlan, ToolAskUserError> {
    let location = "harness-tool-ask-user::timed::plan_execution (timed.ts:198)";
    let questions = to_service_questions(&args.questions);

    if config.mode == AskUserToolMode::Legacy {
        let request = AskUserQuestionRequest {
            questions,
            caller: exec.caller,
            aborted: exec.aborted,
            wait: None,
            timeout_ms: None,
        };
        validate_ask_request(&request)?;
        return Ok(DispatchPlan::BlockingLegacy { request });
    }

    let default_timeout = validate_timeout_secs(config.timeout_secs)?;
    let effective_timeout = validate_timeout_secs(args.timeout_secs.unwrap_or(default_timeout))?;
    validate_question_ids(&args.questions)?;

    if effective_timeout != INDEFINITE_TIMEOUT_SECS {
        if exec.caller.is_none() {
            return Err(ToolAskUserError::new(
                ToolAskUserErrorCode::ToolContextUnavailable,
                "timed questions require a live agent",
                "Some(CallerAttestation)",
                "None (no live agent)",
                location,
                "invoke timed ask_user_question with a live root agent or set timeout = -1",
            ));
        }
        let secs_u64 = u64::try_from(effective_timeout).map_err(|_| {
            ToolAskUserError::new(
                ToolAskUserErrorCode::InvalidArgs,
                "timeout must be positive",
                "timeout >= 1",
                "negative timeout",
                location,
                "supply timeout in 1..=2147483 seconds",
            )
        })?;
        let timeout_ms = secs_u64.checked_mul(1_000).ok_or_else(|| {
            ToolAskUserError::new(
                ToolAskUserErrorCode::InvalidArgs,
                "timeout_ms overflowed u64",
                "timeout_secs * 1000 <= MAX_TIMEOUT_MS",
                "overflow",
                location,
                "supply timeout in 1..=2147483 seconds",
            )
        })?;
        validate_timeout_ms(timeout_ms)?;

        let request = AskUserQuestionRequest {
            questions,
            caller: exec.caller,
            aborted: exec.aborted,
            wait: Some(AskRequestWait {
                call_id: exec.call_id.clone(),
                timed: true,
            }),
            timeout_ms: None,
        };
        validate_ask_request(&request)?;
        return Ok(DispatchPlan::TimedForeground {
            request,
            call_id: exec.call_id.clone(),
            timeout_ms,
        });
    }

    let request = AskUserQuestionRequest {
        questions,
        caller: exec.caller,
        aborted: exec.aborted,
        wait: Some(AskRequestWait {
            call_id: exec.call_id.clone(),
            timed: false,
        }),
        timeout_ms: None,
    };
    validate_ask_request(&request)?;
    Ok(DispatchPlan::IndefiniteKeyed { request })
}

#[derive(Clone, PartialEq, Eq)]
enum TimedSessionState {
    Waiting,
    Settled(ToolAskUserOutput),
    Aborted,
}

/// Pure timed `ask_user_question` session delegating all foreground deadline and claim tracking
/// to [`harness_user_questions::TimedQuestionWait`] (zero duplicated state machine) while
/// enforcing terminal-state rejection of late decisions (`docs/tasks/M2-batch23.yaml` A3).
#[derive(Clone)]
pub struct TimedAskSession {
    call_id: ToolCallId,
    wait: TimedQuestionWait,
    state: TimedSessionState,
}

impl fmt::Debug for TimedAskSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let state_label = match &self.state {
            TimedSessionState::Waiting => "Waiting",
            TimedSessionState::Settled(ToolAskUserOutput::Answers { .. }) => "Settled(Answers)",
            TimedSessionState::Settled(ToolAskUserOutput::Pending { .. }) => "Settled(Pending)",
            TimedSessionState::Aborted => "Aborted",
        };
        f.debug_struct("TimedAskSession")
            .field("call_id_bytes", &self.call_id.as_str().len())
            .field("wait", &self.wait)
            .field("state", &state_label)
            .finish()
    }
}

impl TimedAskSession {
    /// Start a timed foreground session using an injected `now_ms: u64` clock.
    pub fn new(
        call_id: ToolCallId,
        now_ms: u64,
        timeout_ms: u64,
        parent_aborted: bool,
    ) -> Result<Self, ToolAskUserError> {
        let wait = TimedQuestionWait::new(now_ms, timeout_ms, parent_aborted)?;
        let state = if parent_aborted {
            TimedSessionState::Aborted
        } else {
            TimedSessionState::Waiting
        };
        Ok(Self {
            call_id,
            wait,
            state,
        })
    }

    /// Whether this session has reached a terminal state (`Settled` or `Aborted`).
    pub const fn is_terminal(&self) -> bool {
        !matches!(self.state, TimedSessionState::Waiting)
    }

    /// Whether this session was aborted fail-closed.
    pub const fn is_aborted(&self) -> bool {
        matches!(self.state, TimedSessionState::Aborted)
    }

    /// Borrow the settled output when settled (returns `None` while waiting or when aborted).
    pub fn settled_output(&self) -> Option<&ToolAskUserOutput> {
        match &self.state {
            TimedSessionState::Settled(out) => Some(out),
            TimedSessionState::Waiting | TimedSessionState::Aborted => None,
        }
    }

    /// Attach a Client claim, delegating to [`TimedQuestionWait::attach`].
    pub fn attach_claim(
        &mut self,
        now_ms: u64,
        signal_aborted: bool,
    ) -> Result<Option<(ClaimId, u64)>, ToolAskUserError> {
        if self.is_terminal() {
            return Ok(None);
        }
        let attached = self.wait.attach(now_ms, signal_aborted)?;
        if attached.is_none() && self.wait.is_closed() {
            // Unattended wait already expired at `now_ms`.
            self.state = TimedSessionState::Settled(pending_output(self.call_id.clone()));
        }
        Ok(attached)
    }

    /// Release a Client claim, delegating to [`TimedQuestionWait::release`].
    pub fn release_claim(&mut self, claim_id: ClaimId, now_ms: u64) -> Option<u64> {
        self.wait.release(claim_id, now_ms)
    }

    /// Next host timer delay in milliseconds, delegating to [`TimedQuestionWait::next_timer_delay_ms`].
    pub fn next_timer_delay_ms(&self, now_ms: u64) -> Option<u64> {
        if self.is_terminal() {
            return None;
        }
        self.wait.next_timer_delay_ms(now_ms)
    }

    /// Settle the session with a user answer batch inside the foreground wait.
    ///
    /// Rejects late answers after timeout/settlement/abort with [`ToolAskUserErrorCode::AlreadySettled`].
    pub fn resolve_answer(
        &mut self,
        answer: &AskUserQuestionAnswer,
    ) -> Result<ToolAskUserOutput, ToolAskUserError> {
        self.ensure_waiting("harness-tool-ask-user::timed::TimedAskSession::resolve_answer")?;
        self.wait.close();
        let output = output_from_answer(answer);
        self.state = TimedSessionState::Settled(output.clone());
        Ok(output)
    }

    /// Settle the session as pending when the Client signals `ASK_TIMED_OUT`
    /// (`tool-ask-user.spec.ts:523-569`).
    ///
    /// Rejects if already terminal (`AlreadySettled`).
    pub fn on_client_timed_out(&mut self) -> Result<ToolAskUserOutput, ToolAskUserError> {
        self.ensure_waiting(
            "harness-tool-ask-user::timed::TimedAskSession::on_client_timed_out",
        )?;
        self.wait.close();
        let output = pending_output(self.call_id.clone());
        self.state = TimedSessionState::Settled(output.clone());
        Ok(output)
    }

    /// Advance the injected clock to `now_ms`, delegating expiry to [`TimedQuestionWait::tick`].
    ///
    /// Returns `Ok(Some(Pending))` when expiry occurs, `Ok(None)` while still waiting, or
    /// `Err(AlreadySettled)` if already terminal.
    pub fn tick(&mut self, now_ms: u64) -> Result<Option<ToolAskUserOutput>, ToolAskUserError> {
        self.ensure_waiting("harness-tool-ask-user::timed::TimedAskSession::tick")?;
        if self.wait.tick(now_ms) {
            let output = pending_output(self.call_id.clone());
            self.state = TimedSessionState::Settled(output.clone());
            return Ok(Some(output));
        }
        Ok(None)
    }

    /// Handle parent tool signal abort fail-closed. Rejects if already terminal.
    pub fn on_parent_aborted(&mut self) -> Result<(), ToolAskUserError> {
        self.ensure_waiting(
            "harness-tool-ask-user::timed::TimedAskSession::on_parent_aborted",
        )?;
        self.wait.on_parent_aborted();
        self.state = TimedSessionState::Aborted;
        Ok(())
    }

    fn ensure_waiting(&self, location: &'static str) -> Result<(), ToolAskUserError> {
        if self.is_terminal() {
            return Err(ToolAskUserError::new(
                ToolAskUserErrorCode::AlreadySettled,
                "timed ask_user_question session is already settled; late decision rejected",
                "Waiting session",
                "terminal session",
                location,
                "route late answers through userQuestions.answer() instead of foreground settlement",
            ));
        }
        Ok(())
    }
}

/// Build the pending tool output embedding `PENDING_NOTICE` (`timed.ts:42-45, 204`).
pub fn pending_output(call_id: ToolCallId) -> ToolAskUserOutput {
    ToolAskUserOutput::Pending {
        call_id,
        message: PENDING_NOTICE.to_owned(),
    }
}

/// Copy service-owned answers into a detached [`ToolAskUserOutput::Answers`] (`index.ts:110-116`,
/// `timed.ts:91-98`).
pub fn output_from_answer(answer: &AskUserQuestionAnswer) -> ToolAskUserOutput {
    ToolAskUserOutput::Answers {
        answers: answer
            .answers
            .iter()
            .map(|a| ToolAnswerItem {
                id: a.id.clone(),
                selected: a.selected.clone(),
                custom: a.custom.clone(),
            })
            .collect(),
    }
}

/// Map a [`TimedUserQuestionResult`] from `harness-user-questions` to [`ToolAskUserOutput`]
/// (`timed.ts:204`).
pub fn output_from_timed_result(result: TimedUserQuestionResult) -> ToolAskUserOutput {
    match result {
        TimedUserQuestionResult::Answered(ans) => output_from_answer(&ans),
        TimedUserQuestionResult::Pending { call_id } => pending_output(call_id),
    }
}

/// Render [`ToolAskUserOutput`] to compact JSON matching `JSON.stringify(value)` (`index.ts:95`,
/// `timed.ts:193`), bounded by `MAX_JSON_BYTES`.
pub fn render_output_json(output: &ToolAskUserOutput) -> Result<String, ToolAskUserError> {
    let location = "harness-tool-ask-user::timed::render_output_json (timed.ts:193)";
    let map_err = |err: harness_types::JsonError| {
        ToolAskUserError::new(
            ToolAskUserErrorCode::LimitExceeded,
            err.message,
            err.expected,
            err.found,
            location,
            err.fix_hint,
        )
    };
    let mut out = String::new();
    match output {
        ToolAskUserOutput::Pending { call_id, message } => {
            push_checked_json(&mut out, "{\"pending\":true,\"callId\":", MAX_JSON_BYTES)
                .map_err(map_err)?;
            push_escaped_json(&mut out, call_id.as_str(), MAX_JSON_BYTES).map_err(map_err)?;
            push_checked_json(&mut out, ",\"message\":", MAX_JSON_BYTES).map_err(map_err)?;
            push_escaped_json(&mut out, message, MAX_JSON_BYTES).map_err(map_err)?;
            push_checked_json(&mut out, "}", MAX_JSON_BYTES).map_err(map_err)?;
        }
        ToolAskUserOutput::Answers { answers } => {
            push_checked_json(&mut out, "{\"answers\":[", MAX_JSON_BYTES).map_err(map_err)?;
            for (i, ans) in answers.iter().enumerate() {
                if i > 0 {
                    push_checked_json(&mut out, ",", MAX_JSON_BYTES).map_err(map_err)?;
                }
                push_checked_json(&mut out, "{\"id\":", MAX_JSON_BYTES).map_err(map_err)?;
                push_escaped_json(&mut out, &ans.id, MAX_JSON_BYTES).map_err(map_err)?;
                push_checked_json(&mut out, ",\"selected\":[", MAX_JSON_BYTES).map_err(map_err)?;
                for (j, sel) in ans.selected.iter().enumerate() {
                    if j > 0 {
                        push_checked_json(&mut out, ",", MAX_JSON_BYTES).map_err(map_err)?;
                    }
                    push_escaped_json(&mut out, sel, MAX_JSON_BYTES).map_err(map_err)?;
                }
                push_checked_json(&mut out, "]", MAX_JSON_BYTES).map_err(map_err)?;
                if let Some(ref custom) = ans.custom {
                    push_checked_json(&mut out, ",\"custom\":", MAX_JSON_BYTES).map_err(map_err)?;
                    push_escaped_json(&mut out, custom, MAX_JSON_BYTES).map_err(map_err)?;
                }
                push_checked_json(&mut out, "}", MAX_JSON_BYTES).map_err(map_err)?;
            }
            push_checked_json(&mut out, "]}", MAX_JSON_BYTES).map_err(map_err)?;
        }
    }
    Ok(out)
}

/// Render [`ToolAskUserOutput`] into tool content blocks (`[{ type: 'text', text }]`,
/// `index.ts:95`, `timed.ts:193`).
pub fn render_content_blocks(
    output: &ToolAskUserOutput,
) -> Result<Vec<RenderedTextBlock>, ToolAskUserError> {
    Ok(vec![RenderedTextBlock::Text(render_output_json(output)?)])
}
