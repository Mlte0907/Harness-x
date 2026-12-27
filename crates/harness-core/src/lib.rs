//! `harness-core` — HarnessX core runtime: tool registry, capability-gated tool dispatch,
//! pre/post decision & monotonic guard chain, and injected dispatch audit sink.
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
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/packages.txt:15-30` (`caps = []` deny-by-default, explicit `Grant`)
//!   - `upstream/blood-guide/effects.txt:5-23` (`needs`/`provide` zero ambient side effects)
//!   - `upstream/blood-guide/style.txt:36-46` (discriminated enums making invalid states unrepresentable)
//!   - `docs/blood-design.md` §1, §2, §3 & `AGENTS.md` §4 Invariants #1, #2, #3
//! - **Own design (`own-design`)**:
//!   - `ToolInput` (`Text` / `Map`) passes opaque string or structured key-value arguments without
//!     JSON Schema validation (`schema.ts` / `json-schema.ts` deferred; see `known_differences`).
//!   - `ToolDefinition::declared_caps` (default `[]`) paired with `CapabilityGate` enforcement in
//!     `ToolsService::dispatch` ensures unapproved tools are intercepted with `CapabilityDenied`
//!     before executing (Invariant #2).
//!   - Mandatory injected `ToolLogSink` (`MemoryToolSink`, `FnToolSink`) records every dispatch
//!     attempt and outcome—including intercepted/denied calls—with zero direct I/O (Invariants #1 & #3).
//!   - Synchronous single-call `ToolsService::dispatch()` subset (async batch/parallel execution in
//!     `batch.ts` & full `pipeline.ts` deferred; see `known_differences`).

pub mod tools;

pub use tools::{
    tool_not_found_error, FnToolSink, MemoryToolSink, PostToolDecision, PreToolDecision,
    ToolDefinition, ToolDispatchOutcome, ToolDispatchRecord, ToolErrorInfo, ToolExecutionFailure,
    ToolExecutionRequest, ToolExecutionResult, ToolExecutionSuccess, ToolFailure, ToolGuardDenial,
    ToolInput, ToolLogSink, ToolMetadata, ToolRegistry, ToolsService, APPROVAL_ERROR_NAME,
    APPROVAL_UNAVAILABLE, RUN_CODE_NAME, TOOL_ABORTED_BEFORE_DISPATCH,
};
