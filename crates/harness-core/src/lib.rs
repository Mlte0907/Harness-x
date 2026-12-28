//! `harness-core` — HarnessX core runtime: tool registry, capability-gated dispatch, pre/post
//! decision & monotonic guard chain, synchronous `AgentLoop` driver with inbox, and injected
//! audit sinks.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/core/tools/src/contracts.ts:15,57,380-535` (`RUN_CODE_NAME`,
//!     `ToolDefinition`, `ToolNotFoundError`, `ToolExecutionSuccess`, `ToolExecutionFailure`,
//!     `ToolExecutionResult`, `PreToolDecision`, `PostToolDecision`, `ToolGuard`, `ToolGuardDenial`)
//!   - `upstream/dsh/packages/core/tools/src/registry.ts:17-50` (`ToolRegistry` contract)
//!   - `upstream/dsh/packages/core/tools/src/index.ts:107-600` (`ToolsService`: register, get,
//!     getAll, guard, checkGuards)
//!   - `upstream/dsh/packages/core/tools/src/entries.ts:39-57` (`assertToolDefinition`, reserving
//!     `run_code`)
//!   - `upstream/dsh/packages/core/tools/src/error-codes.ts:9-20` (`APPROVAL_ERROR_NAME`,
//!     `APPROVAL_UNAVAILABLE`)
//!   - `upstream/dsh/packages/core/tools/src/pipeline.ts:310-345,550-635` (pre-execute, fail-closed
//!     `ask`, monotonic guard check, post-execute `accept`/`block`)
//!   - `upstream/dsh/packages/core/agent-loop/src/agent.ts:154-560` (`ReactLoopAgent` turn/step
//!     driver, max-tokens handling, `concludesTurn` termination, structured error propagation)
//!   - `upstream/dsh/packages/core/agent-loop/src/index.ts:144-210` (`AgentLoop` lifecycle)
//!   - `upstream/dsh/packages/core/agent-loop/src/inbox.ts:46-260` (`ReactLoopInbox` next-turn &
//!     next-step queues, duplicate id check, `claim`/`clear`)
//!   - `upstream/dsh/packages/core/agent/src/types.ts:40-46` (`InboxTarget`, `InboxState`)
//!   - `upstream/dsh/packages/core/agent/src/runtime-types.ts:152,477-481` (`AgentStatus`,
//!     `concludesTurn` vs next-step steering)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/packages.txt:15-30` (`caps = []` deny-by-default, explicit `Grant`)
//!   - `upstream/blood-guide/effects.txt:5-23` (`needs`/`provide` zero ambient side effects)
//!   - `upstream/blood-guide/ownership.txt:42-48` (`#[must_use]` + consuming `close(self)` per
//!     Invariant #4)
//!   - `upstream/blood-guide/style.txt:36-46` (discriminated enums making invalid states unrepresentable)
//!   - `docs/blood-design.md` §1, §2, §3, §4 & `AGENTS.md` §4 Invariants #1, #2, #3, #4
//! - **Own design (`own-design`)**:
//!   - `ToolInput` (`Text` / `Map`) passes opaque string or structured key-value arguments without
//!     JSON Schema validation (`schema.ts` / `json-schema.ts` deferred; see `known_differences`).
//!   - `ToolDefinition::declared_caps` (default `[]`) paired with `CapabilityGate` enforcement in
//!     `ToolsService::dispatch` ensures unapproved tools are intercepted with `CapabilityDenied`
//!     before executing (Invariant #2).
//!   - Mandatory injected `ToolLogSink` & `AgentLogSink` record every dispatch attempt, message,
//!     and tool outcome—including intercepted/denied calls—before entering model context with zero
//!     direct I/O (Invariants #1 & #3).
//!   - Synchronous `ToolsService::dispatch()` and `AgentLoop` driver with explicit `max_turns`
//!     guard, busy-safe `InboxHandle`, and consuming `AgentLoop::close(self)` (async streaming,
//!     parallel tool batching, and Cordis waterfall hooks deferred; see `known_differences`).

#![forbid(unsafe_code)]

pub mod agent_loop;
pub mod tools;

pub use agent_loop::{
    AgentInbox, AgentLogEntry, AgentLogSink, AgentLoop, AgentLoopConfig, AgentLoopSummary,
    AgentStatus, FnAgentSink, InboxHandle, InboxTarget, MemoryAgentSink, TurnEndReason,
    TurnOutcome, DEFAULT_MAX_TURNS,
};
pub use tools::{
    tool_not_found_error, FnToolSink, MemoryToolSink, PostToolDecision, PreToolDecision,
    ToolDefinition, ToolDispatchError, ToolDispatchOutcome, ToolDispatchRecord, ToolErrorInfo,
    ToolExecutionFailure, ToolExecutionRequest, ToolExecutionResult, ToolExecutionSuccess,
    ToolFailure, ToolGuardDenial, ToolInput, ToolLogSink, ToolMetadata, ToolRegistry,
    ToolsService, APPROVAL_CANCELLED, APPROVAL_ERROR_NAME, APPROVAL_REJECTED,
    APPROVAL_UNAVAILABLE, RUN_CODE_NAME, TOOL_ABORTED_BEFORE_DISPATCH,
};
