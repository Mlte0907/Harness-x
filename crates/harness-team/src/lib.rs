//! `harness-team` — Pure-`std` Agent Teams task board, DAG validator, append-only journal &
//! projection, and `tool-agent-team` pure logic.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/team/agent-team/src/types.ts:1-192`
//!   - `upstream/dsh/packages/team/agent-team/src/error.ts:1-11`
//!   - `upstream/dsh/packages/team/agent-team/src/validation.ts:1-34`
//!   - `upstream/dsh/packages/team/agent-team/src/task-graph.ts:1-69`
//!   - `upstream/dsh/packages/team/agent-team/src/task-view.ts:1-59`
//!   - `upstream/dsh/packages/team/agent-team/src/projection.ts:1-214`
//!   - `upstream/dsh/packages/team/agent-team/src/journal.ts:1-76`
//!   - `upstream/dsh/packages/team/agent-team/src/task-board.ts:1-286`
//!   - `upstream/dsh/packages/team/agent-team/src/index.ts:1-167`
//!   - `upstream/dsh/packages/team/tool-agent-team/src/index.ts:1-262`
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `AGENTS.md` §4 Invariant #1 (append-only `TeamJournal` event log; incremental projection
//!     equals deterministic full replay)
//!   - `upstream/blood-guide/packages.txt:15-30` & `AGENTS.md` §4 Invariant #2 (`team_task_*`
//!     tools default `declared_caps = []` as pure Lead-board operations)
//!   - `upstream/blood-guide/effects.txt:5-23` & `AGENTS.md` §4 Invariant #3 (`#![forbid(unsafe_code)]`,
//!     zero ambient FS/Net/Process/Clock I/O)
//!   - `upstream/blood-guide/ownership.txt:42-48` & `AGENTS.md` §4 Invariant #4 (`#[must_use]`
//!     consuming `TeamTransaction` handle)
//!   - `AGENTS.md` §6 (structured five-field `TeamError`)

#![forbid(unsafe_code)]

pub mod error;
pub mod journal;
pub mod projection;
pub mod task_board;
pub mod task_graph;
pub mod task_view;
pub mod tools;
pub mod types;
pub mod validation;

pub use error::{TeamError, TeamErrorCode};
pub use journal::{InMemoryDurability, TeamDurabilityHook, TeamJournal, TeamTransaction};
pub use projection::{
    apply_projection_event, empty_team_state, replay_team_events, team_projection_view,
    TeamProjectionState,
};
pub use task_board::{
    AssigneeResolver, StaticAssigneeResolver, SubagentAssigneeResolver, TeamCaller, TeamTaskBoard,
};
pub use task_graph::{assert_task_graph_candidate, TeamTaskGraphViolation};
pub use task_view::{project_task_view, ready_tasks, scopes_overlap, task_ready};
pub use tools::{
    filter_and_paginate_tasks, reject_removed_tool_config_keys, render_named_task_view_json,
    render_task_list_output_json, team_task_create_tool, team_task_get_tool, team_task_list_tool,
    team_task_update_tool, validate_task_list_filter, with_owner_name, NamedTaskView,
    TeamTaskListFilter, TeamTaskListOutput, TeamToolContext, DEFAULT_TASK_LIST_LIMIT,
    MAX_TASK_LIST_LIMIT, REMOVED_TEAM_TOOL_CONFIG_KEYS, TEAM_POLICY, TEAM_TOOL_NAMES,
};
pub use types::{
    CreateTeamTaskRequest, TeamConfig, TeamEvent, TeamId, TeamMemberPhase, TeamMessageId,
    TeamProjection, TeamTaskAction, TeamTaskId, TeamTaskSnapshot, TeamTaskStatus, TeamTaskView,
    UpdateTeamTaskRequest, DEFAULT_MAX_TASKS, REMOVED_TEAM_CONFIG_KEYS, TEAM_EVENT_VERSION,
};
pub use validation::{
    required_text, write_scope, MAX_TASK_DESCRIPTION_CHARS, MAX_TASK_SUBJECT_CHARS,
};
