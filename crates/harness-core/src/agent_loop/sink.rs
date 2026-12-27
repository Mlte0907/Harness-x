//! Injected agent-loop audit log sink enforcing Invariant #1 (*Model-Visible Means Logged*) with
//! zero direct I/O (Invariant #3).
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/core/agent-loop/src/agent.ts:294,316,336,367,418,526` (`turn/start`,
//!     `step/start`, `user/message`, `assistant/message`, `step/end`, `turn/end`)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/effects.txt:5-23` (sink injection, zero ambient I/O)
//!   - `docs/blood-design.md` §2 & §3; `AGENTS.md` §4 Invariants #1 & #3
//! - **Own design (`own-design`)**:
//!   - `AgentLogSink` trait + `AgentLogEntry` enum decouple agent-loop durable logging from storage
//!     backends so every model-visible message and tool result is committed to the sink BEFORE
//!     entering any `LlmProvider::complete` request.

use std::sync::Mutex;

use harness_llm::Message;
use harness_types::HarnessError;

/// Why an agent turn ended (subset of DSH `TurnEndReason`, `agent.ts:297-368`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TurnEndReason {
    /// Normal completion (text reply with no pending tool calls, or `concludes_turn` tool result).
    Completed,
    /// Model hit output token cap (`StopReason::MaxTokens`).
    MaxTokens,
    /// Step loop reached `AgentLoopConfig::max_turns` guard ceiling (`own-design`).
    MaxTurnsExceeded { limit: u32 },
    /// Provider or infrastructure failure ended the turn.
    Error { code: String, message: String },
}

/// One append-only event emitted by [`crate::AgentLoop`] to its injected [`AgentLogSink`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AgentLogEntry {
    /// Turn boundary opened (`turn/start`).
    TurnStarted { turn: u32 },
    /// Step boundary opened (`step/start`).
    StepStarted { turn: u32, step: u32 },
    /// Model-visible message (system, user, assistant, or tool result) committed to log BEFORE
    /// entering any subsequent LLM request (Invariant #1).
    MessageCommitted {
        turn: u32,
        step: u32,
        message: Message,
    },
    /// Step boundary closed (`step/end`).
    StepEnded { turn: u32, step: u32 },
    /// Turn boundary closed (`turn/end`).
    TurnEnded { turn: u32, reason: TurnEndReason },
}

/// Injected append-only sink receiving every agent-loop lifecycle and model-visible message event
/// (`own-design`, Invariants #1 & #3).
pub trait AgentLogSink: Send + Sync {
    /// Persist/record one [`AgentLogEntry`]. Failure stops the turn fail-closed.
    fn record(&self, entry: &AgentLogEntry) -> Result<(), HarnessError>;
}

/// Thread-safe in-memory [`AgentLogSink`] for deterministic tests and replay (`own-design`).
#[derive(Debug, Default)]
pub struct MemoryAgentSink {
    entries: Mutex<Vec<AgentLogEntry>>,
}

impl MemoryAgentSink {
    /// Create an empty in-memory agent sink.
    pub fn new() -> Self {
        Self::default()
    }

    /// Snapshot all recorded entries in exact emission order.
    pub fn entries(&self) -> Vec<AgentLogEntry> {
        self.entries
            .lock()
            .expect("MemoryAgentSink mutex poisoned")
            .clone()
    }

    /// Snapshot every committed [`Message`] in exact emission order.
    pub fn committed_messages(&self) -> Vec<Message> {
        self.entries
            .lock()
            .expect("MemoryAgentSink mutex poisoned")
            .iter()
            .filter_map(|e| match e {
                AgentLogEntry::MessageCommitted { message, .. } => Some(message.clone()),
                _ => None,
            })
            .collect()
    }

    /// Total number of recorded entries.
    pub fn len(&self) -> usize {
        self.entries
            .lock()
            .expect("MemoryAgentSink mutex poisoned")
            .len()
    }

    /// Returns `true` when no entries have been recorded.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl AgentLogSink for MemoryAgentSink {
    fn record(&self, entry: &AgentLogEntry) -> Result<(), HarnessError> {
        self.entries
            .lock()
            .expect("MemoryAgentSink mutex poisoned")
            .push(entry.clone());
        Ok(())
    }
}

/// Closure-backed [`AgentLogSink`] adapter for bridging into `harness-log` or custom hooks.
pub struct FnAgentSink<F> {
    callback: F,
}

impl<F> FnAgentSink<F>
where
    F: Fn(&AgentLogEntry) -> Result<(), HarnessError> + Send + Sync,
{
    /// Wrap a callback as an [`AgentLogSink`].
    pub fn new(callback: F) -> Self {
        Self { callback }
    }
}

impl<F> AgentLogSink for FnAgentSink<F>
where
    F: Fn(&AgentLogEntry) -> Result<(), HarnessError> + Send + Sync,
{
    fn record(&self, entry: &AgentLogEntry) -> Result<(), HarnessError> {
        (self.callback)(entry)
    }
}
