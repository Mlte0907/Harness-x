//! Tool registry, capability-gated dispatch, pre/post guard chain, and audit sink.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/core/tools/src/contracts.ts`
//!   - `upstream/dsh/packages/core/tools/src/registry.ts`
//!   - `upstream/dsh/packages/core/tools/src/index.ts`
//!   - `upstream/dsh/packages/core/tools/src/entries.ts`
//!   - `upstream/dsh/packages/core/tools/src/error-codes.ts`
//!   - `upstream/dsh/packages/core/tools/src/pipeline.ts`
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `docs/blood-design.md` §1 (deny-by-default `CapabilityGate`), §2 (zero ambient I/O),
//!     §3 (append-only model-visible logging).

pub mod contracts;
pub mod registry;
pub mod sink;

pub use contracts::{
    tool_not_found_error, PostToolDecision, PreToolDecision, ToolDefinition, ToolDispatchError,
    ToolErrorInfo, ToolExecutionFailure, ToolExecutionRequest, ToolExecutionResult,
    ToolExecutionSuccess, ToolFailure, ToolGuardDenial, ToolInput, ToolMetadata,
    APPROVAL_CANCELLED, APPROVAL_ERROR_NAME, APPROVAL_REJECTED, APPROVAL_UNAVAILABLE,
    RUN_CODE_NAME, TOOL_ABORTED_BEFORE_DISPATCH,
};
pub use registry::{ToolRegistry, ToolsService};
pub use sink::{FnToolSink, MemoryToolSink, ToolDispatchOutcome, ToolDispatchRecord, ToolLogSink};
