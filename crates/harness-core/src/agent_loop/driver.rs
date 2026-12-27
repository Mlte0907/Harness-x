//! Synchronous `AgentLoop` driver injecting `LlmProvider`, `ToolsService`, and `AgentLogSink`.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/core/agent-loop/src/agent.ts:154-560` (`ReactLoopAgent` turn/step
//!     loop, inbox claiming, `max-tokens` handling, `concludesTurn` termination, structured error
//!     propagation)
//!   - `upstream/dsh/packages/core/agent-loop/src/index.ts:144-210` (`AgentLoop` lifecycle & config)
//!   - `upstream/dsh/packages/core/agent/src/runtime-types.ts:152,477-481` (`AgentStatus`,
//!     `concludesTurn` vs next-step steering)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/effects.txt:5-23` (zero ambient I/O: injected `LlmProvider`,
//!     `ToolsService`, `AgentLogSink`, `CapabilityGate`, deterministic message-id counter)
//!   - `upstream/blood-guide/ownership.txt:42-48` (`#[must_use]` + consuming `close(self)` per
//!     Invariant #4)
//!   - `docs/blood-design.md` §1–§4 & `AGENTS.md` §4 Invariants #1–#4
//! - **Own design (`own-design`)**:
//!   - Synchronous turn/step execution over `LlmProvider::complete` and `ToolsService::dispatch`
//!     (async streaming, Cordis waterfalls `agent/pre-step`/`agent/request-finish`, and parallel
//!     tool batching deferred; recorded in `known_differences`).
//!   - Explicit `max_turns` upper bound preventing runaway tool-call loops with structured
//!     `ErrorCode::InvalidState`.
//!   - Intercepted tools (`CapabilityDenied` / `NotFound` from `ToolsService::dispatch`) are
//!     recorded in `AgentLogSink` and fed back to the model as `is_error = true` tool results so
//!     the model can observe the denial and recover cleanly (M1-002 integration + Invariant #1).

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use harness_caps::CapabilityGate;
use harness_llm::{
    AssistantMessage, CallConfig, CompletionRequest, LlmProvider, Message, StopReason, TokenUsage,
    ToolSpec,
};
use harness_types::{ErrorCode, HarnessError, MessageId, SessionId};

use crate::agent_loop::inbox::{InboxHandle, InboxTarget};
use crate::agent_loop::sink::{AgentLogEntry, AgentLogSink, TurnEndReason};
use crate::tools::{
    ToolDispatchError, ToolExecutionRequest, ToolExecutionResult, ToolInput, ToolRegistry,
    ToolsService,
};

/// Default upper bound on model steps per turn (`own-design`).
pub const DEFAULT_MAX_TURNS: u32 = 16;

/// Externally observable lifecycle status mirroring DSH `AgentStatus`
/// (`upstream/dsh/packages/core/agent/src/runtime-types.ts:152`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AgentStatus {
    Idle,
    Running,
}

/// Configuration for [`AgentLoop`].
#[derive(Debug, Clone, PartialEq)]
pub struct AgentLoopConfig {
    /// Model/provider call configuration (never contains raw secrets).
    pub call_config: CallConfig,
    /// Optional system prompt admitted once before the first model call.
    pub system_prompt: Option<String>,
    /// Maximum model round-trips (steps) permitted within one turn before returning a structured
    /// `InvalidState` error (`own-design`).
    pub max_turns: u32,
    /// Optional session identity stamped onto [`CompletionRequest`].
    pub session_id: Option<SessionId>,
}

impl AgentLoopConfig {
    /// Create a configuration for `call_config` with [`DEFAULT_MAX_TURNS`].
    pub fn new(call_config: CallConfig) -> Self {
        Self {
            call_config,
            system_prompt: None,
            max_turns: DEFAULT_MAX_TURNS,
            session_id: None,
        }
    }

    /// Set the system prompt text.
    pub fn with_system_prompt(mut self, prompt: impl Into<String>) -> Self {
        self.system_prompt = Some(prompt.into());
        self
    }

    /// Override `max_turns` (must be `>= 1`).
    pub fn with_max_turns(mut self, max_turns: u32) -> Self {
        self.max_turns = max_turns;
        self
    }

    /// Attach a [`SessionId`].
    pub fn with_session_id(mut self, session_id: SessionId) -> Self {
        self.session_id = Some(session_id);
        self
    }

    /// Validate configuration invariants.
    pub fn validate(&self) -> Result<(), HarnessError> {
        self.call_config
            .validate()
            .map_err(|e| e.to_harness_error())?;
        if self.max_turns == 0 {
            return Err(HarnessError::new(
                ErrorCode::InvalidInput,
                "AgentLoopConfig.max_turns >= 1",
                "max_turns = 0",
                "harness-core::agent_loop::AgentLoopConfig::validate",
                "set max_turns to at least 1",
            ));
        }
        Ok(())
    }
}

/// Structured result of one completed turn.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TurnOutcome {
    /// 1-based turn index.
    pub turn: u32,
    /// Number of LLM steps executed in this turn.
    pub steps: u32,
    /// Final model text (or concluding tool output when terminated via `concludes_turn`).
    pub final_text: String,
    /// Last assistant message emitted during this turn, if any.
    pub last_assistant_message: Option<AssistantMessage>,
    /// Model-facing output of the tool that set `concludes_turn = true`, if any.
    pub concluding_tool_output: Option<String>,
    /// Whether this turn concluded early because a tool returned `concludes_turn = true`.
    pub concluded_by_tool: bool,
    /// Terminal turn reason.
    pub reason: TurnEndReason,
    /// Aggregated token usage across all steps of this turn.
    pub total_usage: TokenUsage,
}

/// Summary returned when explicitly consuming an [`AgentLoop`] via [`AgentLoop::close`]
/// (Invariant #4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentLoopSummary {
    /// Total turns started and run by this loop.
    pub turns_run: u32,
    /// Complete model-visible conversation history accumulated by this loop.
    pub history: Vec<Message>,
    /// Number of unconsumed messages remaining in the inbox at close time.
    pub pending_inbox: usize,
}

struct RunningGuard {
    status: Arc<Mutex<AgentStatus>>,
}

impl RunningGuard {
    fn enter(status: Arc<Mutex<AgentStatus>>) -> Self {
        *status.lock().expect("AgentLoop status mutex poisoned") = AgentStatus::Running;
        Self { status }
    }
}

impl Drop for RunningGuard {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.status.lock() {
            *guard = AgentStatus::Idle;
        }
    }
}

/// Synchronous single-session agent loop over injected [`LlmProvider`], [`ToolsService`], and
/// [`AgentLogSink`].
#[must_use = "AgentLoop owns session conversation state; call close() explicitly when finished"]
pub struct AgentLoop {
    config: AgentLoopConfig,
    provider: Arc<dyn LlmProvider>,
    tools: ToolsService,
    sink: Arc<dyn AgentLogSink>,
    inbox: InboxHandle,
    history: Vec<Message>,
    system_committed: bool,
    turn_counter: u32,
    msg_seq: AtomicU64,
    pub(super) status: Arc<Mutex<AgentStatus>>,
}

impl AgentLoop {
    /// Construct a validated [`AgentLoop`] with injected provider, tool registry, and log sink.
    pub fn new(
        config: AgentLoopConfig,
        provider: Arc<dyn LlmProvider>,
        tools: ToolsService,
        sink: Arc<dyn AgentLogSink>,
    ) -> Result<Self, HarnessError> {
        config.validate()?;
        Ok(Self {
            config,
            provider,
            tools,
            sink,
            inbox: InboxHandle::new(),
            history: Vec::new(),
            system_committed: false,
            turn_counter: 0,
            msg_seq: AtomicU64::new(1),
            status: Arc::new(Mutex::new(AgentStatus::Idle)),
        })
    }

    /// Borrow a cloneable thread-safe [`InboxHandle`] so callers or tools can enqueue follow-ups
    /// or steering messages while a turn is running.
    pub fn inbox(&self) -> InboxHandle {
        self.inbox.clone()
    }

    /// Current lifecycle status (`Idle` or `Running`).
    pub fn status(&self) -> AgentStatus {
        *self.status.lock().expect("AgentLoop status mutex poisoned")
    }

    /// Read-only view of the model-visible conversation history committed so far.
    pub fn history(&self) -> &[Message] {
        &self.history
    }

    /// Queue a follow-up user message for the next turn.
    pub fn followup(&self, message: Message) -> Result<(), HarnessError> {
        self.inbox.followup(message)
    }

    /// Queue a steering user message for the next step boundary.
    pub fn steer(&self, message: Message) -> Result<(), HarnessError> {
        self.inbox.steer(message)
    }

    /// Allocate a deterministic `MessageId`, wrap `text` in `Message::user`, and enqueue onto
    /// `target`.
    pub fn send_user_text(
        &self,
        target: InboxTarget,
        text: impl Into<String>,
    ) -> Result<MessageId, HarnessError> {
        let id = self.next_msg_id();
        self.inbox
            .enqueue(target, Message::user(id.clone(), text))?;
        Ok(id)
    }

    /// Convenience: enqueue `user_text` onto `NextTurn` and immediately drive one turn.
    pub fn run_text_turn(
        &mut self,
        user_text: impl Into<String>,
        gate: &CapabilityGate,
    ) -> Result<TurnOutcome, HarnessError> {
        self.send_user_text(InboxTarget::NextTurn, user_text)?;
        match self.run_next_turn(gate)? {
            Some(outcome) => Ok(outcome),
            None => Err(HarnessError::new(
                ErrorCode::InvalidState,
                "queued user turn to be claimed",
                "inbox unexpectedly empty after enqueue",
                "harness-core::agent_loop::AgentLoop::run_text_turn",
                "ensure no concurrent caller cleared the inbox before run_text_turn",
            )),
        }
    }

    /// Drain all currently pending inbox work turn by turn in FIFO order until empty.
    pub fn run_all_pending(
        &mut self,
        gate: &CapabilityGate,
    ) -> Result<Vec<TurnOutcome>, HarnessError> {
        let mut outcomes = Vec::new();
        while let Some(outcome) = self.run_next_turn(gate)? {
            outcomes.push(outcome);
        }
        Ok(outcomes)
    }

    /// Drive a single turn by claiming pending inbox messages (`NextStep` + one `NextTurn`).
    ///
    /// Returns `Ok(None)` when the inbox is empty.
    pub fn run_next_turn(
        &mut self,
        gate: &CapabilityGate,
    ) -> Result<Option<TurnOutcome>, HarnessError> {
        let initial = self.inbox.claim(InboxTarget::NextTurn);
        if initial.is_empty() {
            return Ok(None);
        }

        let _running = RunningGuard::enter(Arc::clone(&self.status));
        self.turn_counter = self.turn_counter.saturating_add(1);
        let turn = self.turn_counter;

        self.sink.record(&AgentLogEntry::TurnStarted { turn })?;

        let mut step: u32 = 0;
        let mut total_usage = TokenUsage::default();
        let mut concluding_tool_output: Option<String> = None;
        let mut pending_user_messages = initial;

        loop {
            step = step.saturating_add(1);
            if step > self.config.max_turns {
                let limit = self.config.max_turns;
                let mut err = HarnessError::new(
                    ErrorCode::InvalidState,
                    format!("step count <= max_turns ({limit})"),
                    format!("agent turn {turn} exceeded max_turns={limit} without reaching a terminal response"),
                    "harness-core::agent_loop::AgentLoop::run_next_turn",
                    format!("increase AgentLoopConfig::max_turns above {limit} or break the tool-call cycle"),
                );
                if let Err(sink_err) = self.sink.record(&AgentLogEntry::TurnEnded {
                    turn,
                    reason: TurnEndReason::MaxTurnsExceeded { limit },
                }) {
                    err.found = format!("{} [turn-end sink error: {sink_err}]", err.found);
                }
                return Err(err);
            }

            self.sink.record(&AgentLogEntry::StepStarted { turn, step })?;

            // Admit system prompt once before the first model call (Invariant #1: logged first).
            if !self.system_committed {
                if let Some(ref sys) = self.config.system_prompt {
                    let sys_msg = Message::system(self.next_msg_id(), sys.clone());
                    self.commit_message(turn, step, sys_msg)?;
                }
                self.system_committed = true;
            }

            // Admit claimed user/steering messages (Invariant #1: logged BEFORE provider call).
            for msg in pending_user_messages.drain(..) {
                self.commit_message(turn, step, msg)?;
            }

            // Assemble request strictly from committed history + registered tool schemas.
            let tool_specs: Vec<ToolSpec> = self
                .tools
                .get_all()
                .into_iter()
                .map(|m| ToolSpec::new(m.name, m.description))
                .collect();
            let mut request =
                CompletionRequest::new(self.config.call_config.clone(), self.history.clone())
                    .with_tools(tool_specs);
            if let Some(ref sid) = self.config.session_id {
                request = request.with_session_id(sid.clone());
            }

            // Execute model completion; provider errors propagate structurally without swallowing.
            let response = match self.provider.complete(&request) {
                Ok(resp) => resp,
                Err(llm_err) => {
                    let reason = TurnEndReason::Error {
                        code: llm_err.code.as_code_string(),
                        message: llm_err.message.clone(),
                    };
                    let err = self.record_turn_error_boundary(
                        turn,
                        step,
                        reason,
                        llm_err.to_harness_error(),
                    );
                    return Err(err);
                }
            };

            match &response.stop_reason {
                StopReason::Error { error } | StopReason::Aborted { error } => {
                    let reason = TurnEndReason::Error {
                        code: error.code.as_code_string(),
                        message: error.message.clone(),
                    };
                    let err = self.record_turn_error_boundary(
                        turn,
                        step,
                        reason,
                        error.to_harness_error(),
                    );
                    return Err(err);
                }
                _ => {}
            }

            if let Some(usage) = response.usage {
                total_usage.accumulate(&usage);
            }

            // Commit assistant response to sink & history (Invariant #1).
            self.commit_message(turn, step, response.message.to_message())?;
            let last_assistant = Some(response.message.clone());

            // Max-tokens ceiling terminates turn cleanly without executing truncated tool calls
            // (matches DSH agent.ts:532).
            if matches!(response.stop_reason, StopReason::MaxTokens { .. }) {
                self.sink.record(&AgentLogEntry::StepEnded { turn, step })?;
                self.sink.record(&AgentLogEntry::TurnEnded {
                    turn,
                    reason: TurnEndReason::MaxTokens,
                })?;
                return Ok(Some(TurnOutcome {
                    turn,
                    steps: step,
                    final_text: response.message.text(),
                    last_assistant_message: last_assistant,
                    concluding_tool_output: None,
                    concluded_by_tool: false,
                    reason: TurnEndReason::MaxTokens,
                    total_usage,
                }));
            }

            let tool_calls: Vec<_> = response
                .message
                .tool_uses()
                .into_iter()
                .map(|(id, name, args)| (id.clone(), name.to_owned(), args.to_owned()))
                .collect();

            if tool_calls.is_empty() {
                let steered = self.inbox.claim(InboxTarget::NextStep);
                self.sink.record(&AgentLogEntry::StepEnded { turn, step })?;
                if !steered.is_empty() {
                    pending_user_messages = steered;
                    continue;
                }
                self.sink.record(&AgentLogEntry::TurnEnded {
                    turn,
                    reason: TurnEndReason::Completed,
                })?;
                return Ok(Some(TurnOutcome {
                    turn,
                    steps: step,
                    final_text: response.message.text(),
                    last_assistant_message: last_assistant,
                    concluding_tool_output: None,
                    concluded_by_tool: false,
                    reason: TurnEndReason::Completed,
                    total_usage,
                }));
            }

            // Execute each requested tool via ToolsService::dispatch and feed results back.
            let mut step_concluded = false;
            for (call_id, tool_name, arguments) in tool_calls {
                let tool_req = ToolExecutionRequest::new(
                    call_id.clone(),
                    tool_name.clone(),
                    ToolInput::text(arguments),
                );
                let (rendered, is_error) = match self.tools.dispatch_classified(&tool_req, gate) {
                    Ok(ToolExecutionResult::Success(success)) => {
                        let text = success.content.join("\n");
                        if success.concludes_turn {
                            step_concluded = true;
                            concluding_tool_output = Some(text.clone());
                        }
                        (text, false)
                    }
                    Ok(ToolExecutionResult::Failure(failure)) => {
                        (failure.content.join("\n"), true)
                    }
                    // M1-002 integration + M1-008 A3: ONLY explicit tool-gate denials and unknown
                    // tool interceptions are fed back to the model as tool error results.
                    Err(
                        ToolDispatchError::CapabilityDenied(err)
                        | ToolDispatchError::ToolNotFound(err),
                    ) => (format!("Error [{}]: {}", err.code, err), true),
                    // Audit-sink failures (even when carrying ErrorCode::CapabilityDenied or
                    // NotFound from an underlying denied log backend) ALWAYS abort the turn
                    // fail-closed without feeding a tool_result back to the model (Invariant #1).
                    Err(ToolDispatchError::AuditSinkFailed(infra_err)) => {
                        let reason = TurnEndReason::Error {
                            code: infra_err.code.as_str().to_owned(),
                            message: infra_err.found.clone(),
                        };
                        let err = self.record_turn_error_boundary(turn, step, reason, infra_err);
                        return Err(err);
                    }
                };

                let tool_msg =
                    Message::tool_result(self.next_msg_id(), call_id, rendered, is_error);
                // Invariant #1: tool result (including intercepted denials) committed BEFORE next
                // provider call.
                self.commit_message(turn, step, tool_msg)?;
            }

            // Claim any next-step steering messages queued while tools were running (busy queuing).
            let steered = self.inbox.claim(InboxTarget::NextStep);
            self.sink.record(&AgentLogEntry::StepEnded { turn, step })?;

            // `concludes_turn` ends the turn once next-step steering is empty (runtime-types.ts:477).
            if step_concluded && steered.is_empty() {
                self.sink.record(&AgentLogEntry::TurnEnded {
                    turn,
                    reason: TurnEndReason::Completed,
                })?;
                let final_text = concluding_tool_output
                    .clone()
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| {
                        last_assistant
                            .as_ref()
                            .map(|m| m.text())
                            .unwrap_or_default()
                    });
                return Ok(Some(TurnOutcome {
                    turn,
                    steps: step,
                    final_text,
                    last_assistant_message: last_assistant,
                    concluding_tool_output,
                    concluded_by_tool: true,
                    reason: TurnEndReason::Completed,
                    total_usage,
                }));
            }

            pending_user_messages = steered;
        }
    }

    /// Explicitly consume this [`AgentLoop`] and return its final summary (Invariant #4).
    pub fn close(self) -> AgentLoopSummary {
        AgentLoopSummary {
            turns_run: self.turn_counter,
            history: self.history,
            pending_inbox: self.inbox.len(),
        }
    }

    fn commit_message(&mut self, turn: u32, step: u32, message: Message) -> Result<(), HarnessError> {
        self.sink.record(&AgentLogEntry::MessageCommitted {
            turn,
            step,
            message: message.clone(),
        })?;
        self.history.push(message);
        Ok(())
    }

    fn record_turn_error_boundary(
        &self,
        turn: u32,
        step: u32,
        reason: TurnEndReason,
        mut primary_err: HarnessError,
    ) -> HarnessError {
        let mut sink_notes = Vec::new();
        if let Err(e) = self.sink.record(&AgentLogEntry::StepEnded { turn, step }) {
            sink_notes.push(format!("step_end: {e}"));
        }
        if let Err(e) = self.sink.record(&AgentLogEntry::TurnEnded { turn, reason }) {
            sink_notes.push(format!("turn_end: {e}"));
        }
        if !sink_notes.is_empty() {
            primary_err.found = format!(
                "{} [sink boundary errors: {}]",
                primary_err.found,
                sink_notes.join("; ")
            );
        }
        primary_err
    }

    fn next_msg_id(&self) -> MessageId {
        let seq = self.msg_seq.fetch_add(1, Ordering::SeqCst);
        MessageId::new(format!("agent-msg-{seq}")).expect("non-empty id")
    }
}
