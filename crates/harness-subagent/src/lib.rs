//! `harness-subagent` — Pure-`std` subagent capability seam, manager/catalog/descriptor/control/
//! lifecycle pure logic, and `tool-subagent` / `tool-subagent-control` pure logic.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/subagent/subagent/src/types.ts:1-319`
//!   - `upstream/dsh/packages/subagent/subagent/src/error.ts:1-103`
//!   - `upstream/dsh/packages/subagent/subagent/src/depth.ts:1-52`
//!   - `upstream/dsh/packages/subagent/subagent/src/names.ts:1-113`
//!   - `upstream/dsh/packages/subagent/subagent/src/catalog.ts:1-194`
//!   - `upstream/dsh/packages/subagent/subagent/src/descriptor.ts:1-176`
//!   - `upstream/dsh/packages/subagent/subagent/src/model-selection.ts:1-52`
//!   - `upstream/dsh/packages/subagent/subagent/src/control-types.ts:1-147`
//!   - `upstream/dsh/packages/subagent/subagent/src/control.ts:1-168`
//!   - `upstream/dsh/packages/subagent/subagent/src/list-children.ts:1-184`
//!   - `upstream/dsh/packages/subagent/subagent/src/lifecycle.ts:1-115`
//!   - `upstream/dsh/packages/subagent/subagent/src/activation.ts:1-238`
//!   - `upstream/dsh/packages/subagent/subagent/src/child-agent.ts:39-64`
//!   - `upstream/dsh/packages/subagent/subagent/src/manager.ts:1-1613`
//!   - `upstream/dsh/packages/subagent/subagent/src/index.ts:1-654`
//!   - `upstream/dsh/packages/subagent/tool-subagent/src/{index,model-selection,preset-selection,list-models}.ts`
//!   - `upstream/dsh/packages/subagent/tool-subagent-control/src/{index,list-agents,wait-agent}.ts`
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/packages.txt:15-30` & `AGENTS.md` §4 Invariant #2 (tools default
//!     `declared_caps = []` for pure in-memory coordination; opt-in minimal caps for host wiring)
//!   - `upstream/blood-guide/effects.txt:5-23` & `AGENTS.md` §4 Invariant #3 (`#![forbid(unsafe_code)]`,
//!     zero ambient FS/Net/Process/Clock I/O)
//!   - `upstream/blood-guide/ownership.txt:42-48` & `AGENTS.md` §4 Invariant #4 (`#[must_use]`
//!     consuming handles: `SiblingNameReservation`, `CapacitySlot`, `ProviderRegistration`,
//!     `ManagedActivation`)
//!   - `AGENTS.md` §4 Invariant #1 (append-only `LifecycleLog` & catalog projection)
//!   - `AGENTS.md` §6 (structured five-field `SubagentError`)
//! - **Deferred Scope (recorded in `docs/tasks/M2-batch11.yaml`)**:
//!   - Real providers (`acp`, `claude-code`, `codex`, `dsh-sdk`, `fork`, `spawn-in-process`),
//!     live `AgentLoop` & Cordis host wiring, and full archive/timing/identity projection persistence.

#![forbid(unsafe_code)]

pub mod catalog;
pub mod control;
pub mod depth;
pub mod descriptor;
pub mod error;
pub mod lifecycle;
pub mod manager;
pub mod names;
pub mod tools;
pub mod types;

pub use catalog::{
    catalog_names, CatalogDiagnosticReason, SubagentActivity, SubagentCatalogEntry,
    SubagentCatalogEvent, SubagentCatalogMode, SubagentCatalogState, SubagentCatalogStore,
    SubagentDescendantListEntry, SubagentListEntry, SUBAGENT_CATALOG_VERSION,
};
pub use control::{
    map_model_selection_error, map_prompt_error, validate_interrupt_request,
    validate_prompt_request, validate_select_model_request, ControlRejection,
    ControlRejectionCode, SubagentDelivery, SubagentInterruptReceipt, SubagentPromptReceipt,
    SubagentPromptRequest, SubagentSelectModelReceipt, SubagentSelectModelRequest,
};
pub use depth::{
    delegation_depth_of, resolve_child_depth, resolve_max_depth, validate_max_depth,
    MaxDepthPolicy, DEFAULT_MAX_DEPTH,
};
pub use descriptor::{
    fold_subagent_descriptor, parse_subagent_descriptor, require_initial_model,
    restoration_options, snapshot_subagent_descriptor, DescriptorSessionEvent,
    SubagentDescriptorData, SubagentDescriptorMode, ToolRestriction, SUBAGENT_DESCRIPTOR_VERSION,
};
pub use error::{SubagentError, SubagentErrorCode};
pub use lifecycle::{
    epoch_stop_reason, ActivationState, CapacityPool, CapacitySlot, ConsumedTurnEndKind,
    LifecycleLog, SubagentLifecycleEvent,
};
pub use manager::{
    LiveAgentRecord, ManagedActivation, ProviderRegistration, SubagentRuntime,
    SubagentRuntimeConfig, DEFAULT_MAX_ACTIVE_SUBAGENTS,
};
pub use names::{
    agent_address, is_agent_name, join_agent_path, parent_agent_path, SiblingNameReservation,
    SiblingNameReservations, MAX_AGENT_NAME_LEN, ROOT_AGENT_NAME,
};
pub use tools::{
    assert_allowed_model_routes, assert_allowed_model_selection, delegation_model_request,
    has_configured_llm_selection, has_delegation_model_request, interrupt_agent_tool,
    list_agents_tool, parse_subagent_args, project_list_agents_entry, provider_wording,
    render_depth_limit_context, render_interrupt_agent_output, render_list_agents_output,
    render_list_subagent_models, render_send_message_output, render_subagent_identity_context,
    render_subagent_start_output, render_wait_agent_output, requested_agent_options,
    send_message_tool, subagent_tool,
    validate_wait_agent_timeout_ms, wait_agent_tool, AllowedModelRoute, DelegationModelRequest,
    ListAgentsEntry, ListAgentsOutput, ListAgentsStatus, LlmProviderCatalogEntry,
    ModelCatalogEntry, ModelEffortInfo, ModelSelectionPolicy, PresetSelectionConfig,
    SubagentPresetSelection, SubagentToolArgs, SubagentToolContext, ToolSubagentConfig,
    WaitAgentTracker, DEFAULT_WAIT_TIMEOUT_MS, MAX_WAIT_TIMEOUT_MS, MIN_WAIT_TIMEOUT_MS,
};
pub use types::{
    AgentModelSelection, AgentRouteDefaults, ResolvedSubagentStartRequest, SubagentActivationSpec,
    SubagentAgentOptions, SubagentCapabilities, SubagentCapacity, SubagentDeliveryPolicy,
    SubagentInterruptAuthority, SubagentMemberNames, SubagentProvider, SubagentResult,
    SubagentRunEndInfo, SubagentRunHandle, SubagentRunId, SubagentRunInfo, SubagentStopReason,
    MAX_DIAGNOSTIC_BYTES,
};
