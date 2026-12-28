//! Model-facing `tool-agent-team` parameter validation, filtering/pagination, compact JSON
//! rendering, policy guidance, and `harness-core` [`ToolDefinition`] factories.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/team/tool-agent-team/src/index.ts:1-262` (`TEAM_POLICY`,
//!     `REMOVED_CONFIG_KEYS`, `TEAM_TOOL_NAMES`, `NamedTaskView`, `withOwnerName`,
//!     `team_task_create`, `team_task_list`, `team_task_get`, `team_task_update`)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/packages.txt:15-30` & `AGENTS.md` §4 Invariant #2 (`declared_caps`
//!     defaults to `[]` for all four Team task-board tools because they operate purely on the
//!     in-memory Lead task journal with zero ambient FS/Net/Process side effects)
//!   - `AGENTS.md` §4 Invariant #3 (pure-`std` JSON rendering; zero external JSON crate)

use std::sync::Arc;

use harness_caps::Cap;
use harness_core::{
    ToolDefinition, ToolErrorInfo, ToolExecutionRequest, ToolExecutionSuccess, ToolFailure,
    ToolInput,
};
use harness_subagent::SubagentRuntime;
use harness_types::SessionId;

use crate::error::{TeamError, TeamErrorCode};
use crate::task_board::{TeamCaller, TeamTaskBoard};
use crate::types::{
    CreateTeamTaskRequest, TeamTaskAction, TeamTaskId, TeamTaskStatus, TeamTaskView,
    UpdateTeamTaskRequest,
};

/// Names of the four shared Team task tools (`tool-agent-team/src/index.ts:81`).
pub const TEAM_TOOL_NAMES: &[&str] = &[
    "team_task_create",
    "team_task_list",
    "team_task_get",
    "team_task_update",
];

/// Removed legacy config keys for `tool-agent-team` (`tool-agent-team/src/index.ts:25`).
pub const REMOVED_TEAM_TOOL_CONFIG_KEYS: &[&str] =
    &["interrupt", "freshProvider", "forkProvider"];

/// Default page limit for `team_task_list` (`tool-agent-team/src/index.ts:179`).
pub const DEFAULT_TASK_LIST_LIMIT: usize = 50;
/// Maximum page limit for `team_task_list` (`tool-agent-team/src/index.ts:181`).
pub const MAX_TASK_LIST_LIMIT: usize = 100;

/// Model-facing collaboration guidance shared by Lead and teammates (`tool-agent-team/src/index.ts:28-35`).
pub const TEAM_POLICY: &str = "Agent Teams is available in this session.\n\n\
The Team Lead and all teammates share the same working directory and filesystem. Edits are immediately visible to every member. Split write work into disjoint scopes, record expected write scopes on shared tasks, and use task dependencies when work must be ordered. Write-scope overlap is advisory, not a lock.\n\n\
Use the names returned by subagent, subagent_fork, or list_agents as owner when assigning or filtering shared tasks. The root can reassign tasks to itself or any continuable descendant; other agents claim ready tasks themselves. Shared-task workflow is list, get, claim with the current revision, perform the work, then complete. Task readiness never starts an owner. The root agent must wait for required teammates before giving the final answer.\n\n\
Task changes do not end wait_agent calls, add inbox messages, or start idle agents. Use send_message when another agent needs to act on a task.";

/// Reject removed legacy `tool-agent-team` config keys (`tool-agent-team/src/index.ts:100-104`).
pub fn reject_removed_tool_config_keys(keys: &[&str]) -> Result<(), TeamError> {
    for &key in keys {
        if REMOVED_TEAM_TOOL_CONFIG_KEYS.contains(&key) {
            return Err(TeamError::new(
                TeamErrorCode::TeamInvalidConfig,
                "empty tool-agent-team configuration",
                format!("tool-agent-team: {key} is no longer supported; create teammates with a subagent tool"),
                "harness-team::tools::reject_removed_tool_config_keys (upstream: packages/team/tool-agent-team/src/index.ts:100-104)",
                "remove legacy teammate provider keys from tool-agent-team config",
            ));
        }
    }
    Ok(())
}

/// Model-facing task view where `ownerId`/`ownerName` collapse into `owner`
/// (`tool-agent-team/src/index.ts:78, 105-106`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NamedTaskView {
    pub id: TeamTaskId,
    pub revision: u64,
    pub subject: String,
    pub description: String,
    pub status: TeamTaskStatus,
    pub owner: Option<String>,
    pub blocked_by: Vec<TeamTaskId>,
    pub write_scopes: Vec<String>,
    pub ready: bool,
    pub write_scope_warnings: Vec<String>,
}

/// Project a [`TeamTaskView`] to a model-facing [`NamedTaskView`] (`tool-agent-team/src/index.ts:105-106`).
pub fn with_owner_name(view: &TeamTaskView) -> NamedTaskView {
    let owner = view.owner_id.as_ref().map(|id| {
        view.owner_name
            .clone()
            .unwrap_or_else(|| id.as_str().to_owned())
    });
    NamedTaskView {
        id: view.id.clone(),
        revision: view.revision,
        subject: view.subject.clone(),
        description: view.description.clone(),
        status: view.status,
        owner,
        blocked_by: view.blocked_by.clone(),
        write_scopes: view.write_scopes.clone(),
        ready: view.ready,
        write_scope_warnings: view.write_scope_warnings.clone(),
    }
}

/// Filter & pagination parameters for `team_task_list` (`tool-agent-team/src/index.ts:163-198`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TeamTaskListFilter {
    pub status: Option<TeamTaskStatus>,
    pub owner: Option<SessionId>,
    pub unowned: Option<bool>,
    pub ready: Option<bool>,
    pub cursor: usize,
    pub limit: usize,
}

impl Default for TeamTaskListFilter {
    fn default() -> Self {
        Self {
            status: None,
            owner: None,
            unowned: None,
            ready: None,
            cursor: 0,
            limit: DEFAULT_TASK_LIST_LIMIT,
        }
    }
}

/// Validate raw `team_task_list` pagination & mutual-exclusion rules (`tool-agent-team/src/index.ts:178-183`).
pub fn validate_task_list_filter(
    status: Option<TeamTaskStatus>,
    owner: Option<SessionId>,
    unowned: Option<bool>,
    ready: Option<bool>,
    raw_cursor: Option<i64>,
    raw_limit: Option<i64>,
) -> Result<TeamTaskListFilter, ToolFailure> {
    if status == Some(TeamTaskStatus::Deleted) {
        return Err(args_err("status filter must be one of pending, in_progress, completed"));
    }
    let cursor = raw_cursor.unwrap_or(0);
    if cursor < 0 {
        return Err(args_err("cursor must be a non-negative safe integer"));
    }
    let limit = raw_limit.unwrap_or(DEFAULT_TASK_LIST_LIMIT as i64);
    if !(1..=MAX_TASK_LIST_LIMIT as i64).contains(&limit) {
        return Err(args_err("limit must be an integer from 1 through 100"));
    }
    if owner.is_some() && unowned.is_some() {
        return Err(args_err("owner and unowned filters cannot be combined"));
    }
    Ok(TeamTaskListFilter {
        status,
        owner,
        unowned,
        ready,
        cursor: cursor as usize,
        limit: limit as usize,
    })
}

/// Paginated `team_task_list` result (`tool-agent-team/src/index.ts:53-60, 193-197`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TeamTaskListOutput {
    pub tasks: Vec<NamedTaskView>,
    pub next_cursor: Option<usize>,
}

/// Apply `filter` and pagination to a list of [`TeamTaskView`] rows (`tool-agent-team/src/index.ts:187-197`).
pub fn filter_and_paginate_tasks(
    all: &[TeamTaskView],
    filter: &TeamTaskListFilter,
) -> TeamTaskListOutput {
    let filtered: Vec<&TeamTaskView> = all
        .iter()
        .filter(|t| {
            filter.status.is_none_or(|s| t.status == s)
                && filter.owner.as_ref().is_none_or(|o| t.owner_id.as_ref() == Some(o))
                && filter.unowned.is_none_or(|u| t.owner_id.is_none() == u)
                && filter.ready.is_none_or(|r| t.ready == r)
        })
        .collect();
    let start = filter.cursor.min(filtered.len());
    let end = start.saturating_add(filter.limit).min(filtered.len());
    let tasks = filtered[start..end]
        .iter()
        .map(|v| with_owner_name(v))
        .collect();
    let next_cursor = if end < filtered.len() { Some(end) } else { None };
    TeamTaskListOutput { tasks, next_cursor }
}

// ---------------------------------------------------------------------------
// Pure-std compact JSON rendering (`tool-agent-team/src/index.ts:69-75`)
// ---------------------------------------------------------------------------

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn json_string_array<I, S>(items: I) -> String
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let parts: Vec<String> = items.into_iter().map(|s| json_escape(s.as_ref())).collect();
    format!("[{}]", parts.join(","))
}

/// Render one [`NamedTaskView`] as compact JSON matching `TASK_VIEW_SCHEMA`
/// (`tool-agent-team/src/index.ts:38-51, 74`).
pub fn render_named_task_view_json(view: &NamedTaskView) -> String {
    let mut fields = vec![
        format!("\"id\":{}", json_escape(view.id.as_str())),
        format!("\"revision\":{}", view.revision),
        format!("\"subject\":{}", json_escape(&view.subject)),
        format!("\"description\":{}", json_escape(&view.description)),
        format!("\"status\":{}", json_escape(view.status.as_str())),
    ];
    if let Some(ref owner) = view.owner {
        fields.push(format!("\"owner\":{}", json_escape(owner)));
    }
    fields.push(format!(
        "\"blockedBy\":{}",
        json_string_array(view.blocked_by.iter().map(TeamTaskId::as_str))
    ));
    fields.push(format!(
        "\"writeScopes\":{}",
        json_string_array(view.write_scopes.iter().map(String::as_str))
    ));
    fields.push(format!("\"ready\":{}", view.ready));
    fields.push(format!(
        "\"writeScopeWarnings\":{}",
        json_string_array(view.write_scope_warnings.iter().map(String::as_str))
    ));
    format!("{{{}}}", fields.join(","))
}

/// Render [`TeamTaskListOutput`] as compact JSON matching `TASK_LIST_VALUE_SCHEMA`
/// (`tool-agent-team/src/index.ts:53-60, 74`).
pub fn render_task_list_output_json(out: &TeamTaskListOutput) -> String {
    let tasks_json: Vec<String> = out.tasks.iter().map(render_named_task_view_json).collect();
    match out.next_cursor {
        Some(cursor) => format!(
            "{{\"tasks\":[{}],\"nextCursor\":{cursor}}}",
            tasks_json.join(",")
        ),
        None => format!("{{\"tasks\":[{}]}}", tasks_json.join(",")),
    }
}

// ---------------------------------------------------------------------------
// harness-core ToolDefinition builders (declared_caps = [] by default)
// ---------------------------------------------------------------------------

/// Shared context for `team_task_*` tools wired into `harness-core::ToolsService`.
///
/// # Capabilities (`declared_caps`)
/// All four Team task-board tools (`team_task_create`, `team_task_list`, `team_task_get`,
/// `team_task_update`) default to `declared_caps = []` (Blood Invariant #2) because they operate
/// purely on the Lead's in-memory task journal and optional subagent name lookup with zero ambient
/// filesystem, network, or subprocess side effects.
#[derive(Clone)]
pub struct TeamToolContext {
    pub board: Arc<TeamTaskBoard>,
    pub caller: TeamCaller,
    pub subagents: Option<Arc<SubagentRuntime>>,
    pub declared_caps: Vec<Cap>,
}

impl TeamToolContext {
    pub fn new(board: Arc<TeamTaskBoard>, caller: TeamCaller) -> Self {
        Self {
            board,
            caller,
            subagents: None,
            declared_caps: Vec::new(),
        }
    }

    pub fn with_subagents(mut self, runtime: Arc<SubagentRuntime>) -> Self {
        self.subagents = Some(runtime);
        self
    }

    pub fn with_declared_caps(mut self, caps: impl IntoIterator<Item = Cap>) -> Self {
        self.declared_caps = caps.into_iter().collect();
        self
    }

    fn resolve_owner_name(&self, raw: &str) -> Result<SessionId, ToolFailure> {
        if let Some(ref rt) = self.subagents {
            rt.resolve_name(&self.caller.id, raw).map_err(|e| {
                let code = e.as_str();
                ToolFailure::with_info(e.found, ToolErrorInfo::new("SubagentError", code))
            })
        } else {
            SessionId::new(raw.to_owned()).map_err(|_| args_err("owner must be a non-empty string"))
        }
    }
}

fn args_err(msg: &str) -> ToolFailure {
    ToolFailure::with_info(msg, ToolErrorInfo::new("ToolArgsError", "INVALID_ARGS"))
}

fn team_err_to_failure(err: TeamError) -> ToolFailure {
    let code = err.as_str();
    ToolFailure::with_info(err.found, ToolErrorInfo::new("TeamError", code))
}

fn parse_csv_list(raw: &str) -> Vec<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }
    trimmed
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect()
}

fn parse_bool_str(raw: &str, field: &str) -> Result<bool, ToolFailure> {
    match raw.trim() {
        "true" => Ok(true),
        "false" => Ok(false),
        _ => Err(args_err(&format!("{field} must be true or false"))),
    }
}

/// Build the `team_task_create` [`ToolDefinition`] (`tool-agent-team/src/index.ts:132-156`).
pub fn team_task_create_tool(ctx: TeamToolContext) -> ToolDefinition {
    let caps = ctx.declared_caps.clone();
    let def = ToolDefinition::new(
        "team_task_create",
        "Create one unowned pending task on the shared Team task board.",
        move |req: &ToolExecutionRequest| {
            let map = require_map(&req.arguments)?;
            let subject = map
                .get("subject")
                .cloned()
                .ok_or_else(|| args_err("subject is required"))?;
            let description = map
                .get("description")
                .cloned()
                .ok_or_else(|| args_err("description is required"))?;
            let blocked_by: Vec<TeamTaskId> = match map.get("blocked_by") {
                None => Vec::new(),
                Some(raw) => parse_csv_list(raw)
                    .into_iter()
                    .map(TeamTaskId::new)
                    .collect::<Result<Vec<_>, _>>()
                    .map_err(team_err_to_failure)?,
            };
            let write_scopes = map
                .get("write_scopes")
                .map(|s| parse_csv_list(s))
                .unwrap_or_default();

            let view = ctx
                .board
                .create(
                    &ctx.caller,
                    CreateTeamTaskRequest {
                        subject,
                        description,
                        blocked_by,
                        write_scopes,
                    },
                )
                .map_err(team_err_to_failure)?;
            Ok(ToolExecutionSuccess::text(render_named_task_view_json(
                &with_owner_name(&view),
            )))
        },
    );
    apply_caps(def, caps)
}

/// Build the `team_task_list` [`ToolDefinition`] (`tool-agent-team/src/index.ts:158-199`).
pub fn team_task_list_tool(ctx: TeamToolContext) -> ToolDefinition {
    let caps = ctx.declared_caps.clone();
    let def = ToolDefinition::new(
        "team_task_list",
        "List shared tasks, including readiness, owner, revision, blockers, and write-scope warnings.",
        move |req: &ToolExecutionRequest| {
            let map = require_map(&req.arguments)?;
            let status = match map.get("status").map(String::as_str).filter(|s| !s.is_empty()) {
                None => None,
                Some(raw) => Some(TeamTaskStatus::parse(raw).ok_or_else(|| {
                    args_err("status must be one of pending, in_progress, completed")
                })?),
            };
            let owner = match map.get("owner").map(String::as_str).filter(|s| !s.is_empty()) {
                None => None,
                Some(raw) => Some(ctx.resolve_owner_name(raw)?),
            };
            let unowned = match map.get("unowned") {
                None => None,
                Some(raw) => Some(parse_bool_str(raw, "unowned")?),
            };
            let ready = match map.get("ready") {
                None => None,
                Some(raw) => Some(parse_bool_str(raw, "ready")?),
            };
            let cursor = match map.get("cursor") {
                None => None,
                Some(raw) => Some(
                    raw.parse::<i64>()
                        .map_err(|_| args_err("cursor must be a non-negative safe integer"))?,
                ),
            };
            let limit = match map.get("limit") {
                None => None,
                Some(raw) => Some(
                    raw.parse::<i64>()
                        .map_err(|_| args_err("limit must be an integer from 1 through 100"))?,
                ),
            };

            let filter = validate_task_list_filter(status, owner, unowned, ready, cursor, limit)?;
            let all = ctx.board.list().map_err(team_err_to_failure)?;
            let out = filter_and_paginate_tasks(&all, &filter);
            Ok(ToolExecutionSuccess::text(render_task_list_output_json(
                &out,
            )))
        },
    );
    apply_caps(def, caps)
}

/// Build the `team_task_get` [`ToolDefinition`] (`tool-agent-team/src/index.ts:201-218`).
pub fn team_task_get_tool(ctx: TeamToolContext) -> ToolDefinition {
    let caps = ctx.declared_caps.clone();
    let def = ToolDefinition::new(
        "team_task_get",
        "Read the complete latest value of one shared task before changing or executing it.",
        move |req: &ToolExecutionRequest| {
            let map = require_map(&req.arguments)?;
            let raw_id = map
                .get("task_id")
                .map(String::as_str)
                .filter(|s| !s.trim().is_empty())
                .ok_or_else(|| args_err("task_id is required"))?;
            let task_id = TeamTaskId::new(raw_id).map_err(team_err_to_failure)?;
            let view = ctx.board.get(&task_id).map_err(team_err_to_failure)?;
            Ok(ToolExecutionSuccess::text(render_named_task_view_json(
                &with_owner_name(&view),
            )))
        },
    );
    apply_caps(def, caps)
}

/// Build the `team_task_update` [`ToolDefinition`] (`tool-agent-team/src/index.ts:220-256`).
pub fn team_task_update_tool(ctx: TeamToolContext) -> ToolDefinition {
    let caps = ctx.declared_caps.clone();
    let def = ToolDefinition::new(
        "team_task_update",
        "Compare-and-set a shared task action using the latest revision from team_task_get or team_task_list.",
        move |req: &ToolExecutionRequest| {
            let map = require_map(&req.arguments)?;
            let raw_id = map
                .get("task_id")
                .map(String::as_str)
                .filter(|s| !s.trim().is_empty())
                .ok_or_else(|| args_err("task_id is required"))?;
            let task_id = TeamTaskId::new(raw_id).map_err(team_err_to_failure)?;

            let expected_revision = map
                .get("expected_revision")
                .ok_or_else(|| args_err("expected_revision is required"))?
                .parse::<u64>()
                .map_err(|_| args_err("expected_revision must be a positive integer"))?;

            let action_raw = map
                .get("action")
                .map(String::as_str)
                .ok_or_else(|| args_err("action is required"))?;
            let action = TeamTaskAction::parse(action_raw).ok_or_else(|| {
                args_err("action must be one of claim, release, edit, set_dependencies, complete, reopen, reassign, delete")
            })?;

            let subject = map.get("subject").cloned();
            let description = map.get("description").cloned();
            let blocked_by = match map.get("blocked_by") {
                None => None,
                Some(raw) => Some(
                    parse_csv_list(raw)
                        .into_iter()
                        .map(TeamTaskId::new)
                        .collect::<Result<Vec<_>, _>>()
                        .map_err(team_err_to_failure)?,
                ),
            };
            let write_scopes = map.get("write_scopes").map(|s| parse_csv_list(s));
            let owner = match map.get("owner").map(String::as_str).filter(|s| !s.is_empty()) {
                None => None,
                Some(raw) => Some(ctx.resolve_owner_name(raw)?),
            };

            let view = ctx
                .board
                .update(
                    &ctx.caller,
                    UpdateTeamTaskRequest {
                        task_id,
                        expected_revision,
                        action,
                        subject,
                        description,
                        blocked_by,
                        write_scopes,
                        owner,
                    },
                )
                .map_err(team_err_to_failure)?;
            Ok(ToolExecutionSuccess::text(render_named_task_view_json(
                &with_owner_name(&view),
            )))
        },
    );
    apply_caps(def, caps)
}

fn require_map(input: &ToolInput) -> Result<&std::collections::BTreeMap<String, String>, ToolFailure> {
    input
        .as_map()
        .ok_or_else(|| args_err("team task tools expect structured key-value map arguments"))
}

fn apply_caps(def: ToolDefinition, caps: Vec<Cap>) -> ToolDefinition {
    if caps.is_empty() {
        def
    } else {
        def.with_declared_caps(caps)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::task_board::StaticAssigneeResolver;
    use crate::types::TeamConfig;
    use harness_caps::{CapabilityGate, Grant};
    use harness_core::{MemoryToolSink, ToolLogSink, ToolRegistry, ToolsService};
    use harness_types::ToolCallId;

    #[test]
    fn team_tools_validate_args_paginate_and_render_compact_json_via_harness_core() {
        assert_eq!(
            reject_removed_tool_config_keys(&["freshProvider"]).unwrap_err().code,
            TeamErrorCode::TeamInvalidConfig
        );

        let root_id = SessionId::new("lead-root").unwrap();
        let board = Arc::new(
            TeamTaskBoard::new(
                root_id.clone(),
                TeamConfig {
                    default_enabled: true,
                    max_tasks: 16,
                },
                Arc::new(StaticAssigneeResolver::new()),
            )
            .unwrap(),
        );
        let ctx = TeamToolContext::new(Arc::clone(&board), TeamCaller::lead(root_id));
        let create_t = team_task_create_tool(ctx.clone());
        let list_t = team_task_list_tool(ctx.clone());
        let get_t = team_task_get_tool(ctx.clone());
        let update_t = team_task_update_tool(ctx);

        // Default declared_caps = []
        assert!(create_t.declared_caps().is_empty());
        assert!(list_t.declared_caps().is_empty());
        assert!(get_t.declared_caps().is_empty());
        assert!(update_t.declared_caps().is_empty());

        let sink = Arc::new(MemoryToolSink::new());
        let svc = ToolsService::new(Arc::clone(&sink) as Arc<dyn ToolLogSink>);
        let _d1 = svc.register(create_t).unwrap();
        let _d2 = svc.register(list_t).unwrap();
        let _d3 = svc.register(get_t).unwrap();
        let _d4 = svc.register(update_t).unwrap();

        let gate = CapabilityGate::from_grants("test", [Grant::direct([])]);

        // Create two tasks
        let r1 = svc
            .dispatch(
                &ToolExecutionRequest::new(
                    ToolCallId::new("t1").unwrap(),
                    "team_task_create",
                    ToolInput::map([
                        ("subject", "Task One"),
                        ("description", "Do \"step 1\""),
                        ("write_scopes", "crates/a, crates/b"),
                    ]),
                ),
                &gate,
            )
            .unwrap();
        assert!(r1.is_success());
        assert!(r1.content()[0].contains(r#""id":"task-1""#));
        assert!(r1.content()[0].contains(r#""description":"Do \"step 1\"""#));

        let r2 = svc
            .dispatch(
                &ToolExecutionRequest::new(
                    ToolCallId::new("t2").unwrap(),
                    "team_task_create",
                    ToolInput::map([
                        ("subject", "Task Two"),
                        ("description", "Depends on task-1"),
                        ("blocked_by", "task-1"),
                    ]),
                ),
                &gate,
            )
            .unwrap();
        assert!(r2.is_success());
        assert!(r2.content()[0].contains(r#""ready":false"#));

        // Invalid combined owner + unowned filter rejected
        let bad_list = svc
            .dispatch(
                &ToolExecutionRequest::new(
                    ToolCallId::new("t3").unwrap(),
                    "team_task_list",
                    ToolInput::map([("owner", "lead"), ("unowned", "true")]),
                ),
                &gate,
            )
            .unwrap();
        assert!(bad_list.is_error());

        // Pagination limit=1 returns nextCursor=1
        let page1 = svc
            .dispatch(
                &ToolExecutionRequest::new(
                    ToolCallId::new("t4").unwrap(),
                    "team_task_list",
                    ToolInput::map([("cursor", "0"), ("limit", "1")]),
                ),
                &gate,
            )
            .unwrap();
        assert!(page1.is_success());
        assert!(page1.content()[0].contains(r#""nextCursor":1"#));

        // Claim task-1 via team_task_update, then read via team_task_get
        let upd = svc
            .dispatch(
                &ToolExecutionRequest::new(
                    ToolCallId::new("t5").unwrap(),
                    "team_task_update",
                    ToolInput::map([
                        ("task_id", "task-1"),
                        ("expected_revision", "1"),
                        ("action", "claim"),
                    ]),
                ),
                &gate,
            )
            .unwrap();
        assert!(upd.is_success());
        assert!(upd.content()[0].contains(r#""owner":"lead""#));
        assert!(upd.content()[0].contains(r#""revision":2"#));

        let got = svc
            .dispatch(
                &ToolExecutionRequest::new(
                    ToolCallId::new("t6").unwrap(),
                    "team_task_get",
                    ToolInput::map([("task_id", "task-1")]),
                ),
                &gate,
            )
            .unwrap();
        assert_eq!(got.content(), upd.content());
    }
}
