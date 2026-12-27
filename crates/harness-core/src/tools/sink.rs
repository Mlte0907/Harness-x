//! Injected tool dispatch audit sink enforcing Invariant #1 (*Model-Visible Means Logged*) with
//! zero direct I/O (Invariant #3).
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/core/tools/src/index.ts:554` (tool call/result logging seam)
//!   - `upstream/dsh/packages/core/tools/src/pipeline.ts:522` (`tools/result` durable observation)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/effects.txt:5-23` (capability/sink injection via `needs`, zero ambient IO)
//!   - `docs/blood-design.md` §2 & §3; `AGENTS.md` §4 Invariants #1 & #3
//! - **Own design (`own-design`)**:
//!   - `ToolLogSink` trait + `ToolDispatchRecord` decouple tool dispatch audit logging from
//!     storage/filesystem backends so both successful/failed runs AND intercepted/denied calls are
//!     deterministically recorded without any direct `std::fs` or wall-clock access.

use std::sync::Mutex;

use harness_types::{HarnessError, ToolCallId};

use crate::tools::contracts::{ToolExecutionFailure, ToolExecutionSuccess, ToolInput};

/// Classification of a recorded tool dispatch outcome (`own-design`, Invariant #1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ToolDispatchOutcome {
    /// Tool body ran and produced a successful outcome (after post-hooks).
    Succeeded(ToolExecutionSuccess),
    /// Tool body ran and failed, or a post-execute hook blocked the result.
    Failed(ToolExecutionFailure),
    /// Call was intercepted before the tool body executed (unknown tool, `CapabilityDenied`,
    /// `PreToolDecision` deny/cancel/ask-unavailable, or monotonic `ToolGuard` denial).
    Intercepted {
        /// Stable uppercase code identifying the interception class.
        code: String,
        /// Structured reason explaining why the call was intercepted.
        reason: String,
    },
}

/// One immutable audit record emitted for every [`crate::ToolsService::dispatch`] call
/// (`own-design`, Invariant #1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolDispatchRecord {
    /// Call identifier from [`crate::ToolExecutionRequest`].
    pub call_id: ToolCallId,
    /// Requested tool name.
    pub tool_name: String,
    /// Input arguments passed to dispatch.
    pub arguments: ToolInput,
    /// Final outcome or pre-execution interception details.
    pub outcome: ToolDispatchOutcome,
}

/// Injected audit sink receiving every tool dispatch call and outcome (`own-design`, Invariants #1 & #3).
///
/// Implementations may forward into `harness-log` (`AppendOnlyLog` / `ActiveSession`) or capture
/// records in memory for deterministic replay and testing.
pub trait ToolLogSink: Send + Sync {
    /// Record one tool dispatch attempt and its outcome.
    fn record(&self, record: &ToolDispatchRecord) -> Result<(), HarnessError>;
}

/// Thread-safe in-memory [`ToolLogSink`] for deterministic tests and replay (`own-design`).
#[derive(Debug, Default)]
pub struct MemoryToolSink {
    records: Mutex<Vec<ToolDispatchRecord>>,
}

impl MemoryToolSink {
    /// Create an empty in-memory sink.
    pub fn new() -> Self {
        Self::default()
    }

    /// Snapshot all recorded dispatch entries in call order.
    pub fn records(&self) -> Vec<ToolDispatchRecord> {
        self.records
            .lock()
            .expect("MemoryToolSink mutex poisoned")
            .clone()
    }

    /// Number of recorded dispatch entries.
    pub fn len(&self) -> usize {
        self.records
            .lock()
            .expect("MemoryToolSink mutex poisoned")
            .len()
    }

    /// Returns `true` if no entries have been recorded yet.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl ToolLogSink for MemoryToolSink {
    fn record(&self, record: &ToolDispatchRecord) -> Result<(), HarnessError> {
        self.records
            .lock()
            .expect("MemoryToolSink mutex poisoned")
            .push(record.clone());
        Ok(())
    }
}

/// Closure-backed [`ToolLogSink`] adapter allowing callers to inject arbitrary callbacks or
/// bridge into `harness-log` (`own-design`).
pub struct FnToolSink<F> {
    callback: F,
}

impl<F> FnToolSink<F>
where
    F: Fn(&ToolDispatchRecord) -> Result<(), HarnessError> + Send + Sync,
{
    /// Wrap a callback as a [`ToolLogSink`].
    pub fn new(callback: F) -> Self {
        Self { callback }
    }
}

impl<F> ToolLogSink for FnToolSink<F>
where
    F: Fn(&ToolDispatchRecord) -> Result<(), HarnessError> + Send + Sync,
{
    fn record(&self, record: &ToolDispatchRecord) -> Result<(), HarnessError> {
        (self.callback)(record)
    }
}
