//! Shared Team task board: limits, authorization, CAS transitions, and assignee resolution.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/team/agent-team/src/task-board.ts:1-286` (`TeamTaskBoard`,
//!     `create`, `get`, `list`, `update`, `resolveAssignee`, `dependencies`, `writeScopes`)
//!   - `upstream/dsh/packages/team/agent-team/src/index.ts:50-166` (`TeamService`, `isEnabled`,
//!     `setEnabled`, `createTask`, `getTask`, `listTasks`, `updateTask`)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/effects.txt:5-23` & `AGENTS.md` §4 Invariant #3 (pure in-memory board
//!     over [`TeamJournal`] + injected [`AssigneeResolver`]; zero ambient I/O)
//!   - `AGENTS.md` §4 Invariant #1 (every mutation commits through append-only [`TeamJournal`])
//!   - `AGENTS.md` §4 Invariant #4 (mutations use explicit consuming `TeamTransaction::commit`)

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};

use harness_subagent::{SubagentListEntry, SubagentRuntime};
use harness_types::SessionId;

use crate::error::{TeamError, TeamErrorCode};
use crate::journal::{InMemoryDurability, TeamDurabilityHook, TeamJournal};
use crate::projection::TeamProjectionState;
use crate::task_graph::assert_task_graph_candidate;
use crate::task_view::{project_task_view, task_ready};
use crate::types::{
    CreateTeamTaskRequest, TeamConfig, TeamEvent, TeamProjection, TeamTaskAction, TeamTaskId,
    TeamTaskSnapshot, TeamTaskStatus, TeamTaskView, UpdateTeamTaskRequest,
};
use crate::validation::{
    required_text, write_scope, MAX_TASK_DESCRIPTION_CHARS, MAX_TASK_SUBJECT_CHARS,
};

/// Authenticated live caller invoking a Team task-board operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TeamCaller {
    pub id: SessionId,
    /// Model-facing agent path/name (`"lead"` for root, `"reviewer"` for named child, or `None` if unnamed).
    pub name: Option<String>,
    pub is_lead: bool,
}

impl TeamCaller {
    /// Construct the Team Lead caller (`name = Some("lead")`, `is_lead = true`).
    pub fn lead(root_id: SessionId) -> Self {
        Self {
            id: root_id,
            name: Some(harness_subagent::ROOT_AGENT_NAME.to_owned()),
            is_lead: true,
        }
    }

    /// Construct a teammate caller.
    pub fn teammate(id: SessionId, name: Option<String>) -> Self {
        Self {
            id,
            name,
            is_lead: false,
        }
    }
}

/// Resolves whether a target `SessionId` is a valid assignee (root or continuable descendant)
/// (`task-board.ts:238-244`).
pub trait AssigneeResolver: Send + Sync {
    fn resolve_assignee(
        &self,
        root_id: &SessionId,
        target_id: &SessionId,
    ) -> Result<(SessionId, Option<String>), TeamError>;
}

/// Pure static assignee roster (for unit tests without a [`SubagentRuntime`]).
#[derive(Debug, Default)]
pub struct StaticAssigneeResolver {
    members: BTreeMap<SessionId, Option<String>>,
}

impl StaticAssigneeResolver {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn add_member(&mut self, id: SessionId, name: Option<String>) {
        self.members.insert(id, name);
    }
}

impl AssigneeResolver for StaticAssigneeResolver {
    fn resolve_assignee(
        &self,
        root_id: &SessionId,
        target_id: &SessionId,
    ) -> Result<(SessionId, Option<String>), TeamError> {
        if target_id == root_id {
            return Ok((
                target_id.clone(),
                Some(harness_subagent::ROOT_AGENT_NAME.to_owned()),
            ));
        }
        if let Some(name) = self.members.get(target_id) {
            return Ok((target_id.clone(), name.clone()));
        }
        Err(TeamError::new(
            TeamErrorCode::TeamMemberNotFound,
            "root or continuable descendant of this task board's root",
            format!("agent \"{target_id}\" is not a continuable descendant of this task board's root"),
            "harness-team::task_board::StaticAssigneeResolver::resolve_assignee (upstream: packages/team/agent-team/src/task-board.ts:238-244)",
            "assign to `lead` or a continuable descendant returned by list_agents",
        ))
    }
}

/// Assignee resolver backed directly by [`SubagentRuntime`] (`task-board.ts:238-244`).
#[derive(Debug)]
pub struct SubagentAssigneeResolver {
    runtime: Arc<SubagentRuntime>,
}

impl SubagentAssigneeResolver {
    pub fn new(runtime: Arc<SubagentRuntime>) -> Self {
        Self { runtime }
    }
}

impl AssigneeResolver for SubagentAssigneeResolver {
    fn resolve_assignee(
        &self,
        root_id: &SessionId,
        target_id: &SessionId,
    ) -> Result<(SessionId, Option<String>), TeamError> {
        let location =
            "harness-team::task_board::SubagentAssigneeResolver::resolve_assignee (upstream: packages/team/agent-team/src/task-board.ts:238-244)";
        if target_id == root_id {
            let self_name = self
                .runtime
                .names_of(root_id)
                .map(|n| n.self_name)
                .unwrap_or_else(|_| harness_subagent::ROOT_AGENT_NAME.to_owned());
            return Ok((target_id.clone(), Some(self_name)));
        }
        let descendants = self.runtime.list_descendants(root_id).map_err(|e| {
            TeamError::new(
                TeamErrorCode::TeamMemberNotFound,
                "readable subagent descendant tree",
                e.found,
                location,
                "verify the subagent runtime root is live",
            )
        })?;
        for row in descendants {
            if let SubagentListEntry::Child { id, mode, .. } = row.entry {
                if mode.is_continuable() && &id == target_id {
                    return Ok((id, row.path));
                }
            }
        }
        Err(TeamError::new(
            TeamErrorCode::TeamMemberNotFound,
            "root or continuable descendant of this task board's root",
            format!("agent \"{target_id}\" is not a continuable descendant of this task board's root"),
            location,
            "assign to `lead` or a continuable descendant returned by list_agents",
        ))
    }
}

/// Thread-safe shared Team task board backed by an append-only [`TeamJournal`]
/// (`task-board.ts` + `agent-team/src/index.ts`).
///
/// # Lock Ordering
/// `self.resolver` callbacks MUST NEVER be invoked while holding `self.journal` lock.
/// Callers validate membership or resolve assignees outside the journal mutex, then
/// acquire/re-acquire `self.journal` and re-verify revision/readiness invariants before commit.
pub struct TeamTaskBoard {
    root_id: SessionId,
    config: TeamConfig,
    journal: Mutex<TeamJournal>,
    resolver: Arc<dyn AssigneeResolver>,
}

impl std::fmt::Debug for TeamTaskBoard {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TeamTaskBoard")
            .field("config", &self.config)
            .finish()
    }
}

impl TeamTaskBoard {
    /// Construct a new task board rooted at `root_id`.
    pub fn new(
        root_id: SessionId,
        config: TeamConfig,
        resolver: Arc<dyn AssigneeResolver>,
    ) -> Result<Self, TeamError> {
        Self::with_durability(root_id, config, resolver, Arc::new(InMemoryDurability))
    }

    /// Construct a new task board with a custom [`TeamDurabilityHook`].
    pub fn with_durability(
        root_id: SessionId,
        config: TeamConfig,
        resolver: Arc<dyn AssigneeResolver>,
        durability: Arc<dyn TeamDurabilityHook>,
    ) -> Result<Self, TeamError> {
        config.validate()?;
        let mut journal = TeamJournal::with_durability(root_id.clone(), 0, durability);
        if config.default_enabled {
            let mut tx = journal.begin_transaction();
            tx.stage_mode(true);
            tx.commit()?;
        }
        Ok(Self {
            root_id,
            config,
            journal: Mutex::new(journal),
            resolver,
        })
    }

    /// Whether Team mode is currently enabled (`index.ts:95-98`).
    pub fn is_enabled(&self) -> Result<bool, TeamError> {
        let g = self.lock_journal()?;
        Ok(g.raw_projection_state().enabled == Some(true))
    }

    /// Save the root Session's Team mode (`index.ts:112-117`); Lead-only.
    pub fn set_enabled(&self, caller: &TeamCaller, enabled: bool) -> Result<(), TeamError> {
        let mut g = self.lock_journal()?;
        if !caller.is_lead || &caller.id != g.root_id() {
            return Err(TeamError::new(
                TeamErrorCode::TeamLeadRequired,
                "root Team Lead session",
                "change Team mode from the root Session",
                "harness-team::task_board::TeamTaskBoard::set_enabled (upstream: packages/team/agent-team/src/index.ts:112-117)",
                "invoke set_enabled from the root Lead agent",
            ));
        }
        let mut tx = g.begin_transaction();
        tx.stage_mode(enabled);
        tx.commit()
    }

    /// Create one unowned pending task at revision 1 (`task-board.ts:55-82`, `index.ts:126-128`).
    ///
    /// Caller membership is validated against `self.resolver` OUTSIDE `self.journal` lock so
    /// non-member or spoofed-lead callers are rejected fail-closed without risking lock inversion.
    pub fn create(
        &self,
        caller: &TeamCaller,
        request: CreateTeamTaskRequest,
    ) -> Result<TeamTaskView, TeamError> {
        let location =
            "harness-team::task_board::TeamTaskBoard::create (upstream: packages/team/agent-team/src/task-board.ts:55-82)";
        if caller.is_lead && caller.id != self.root_id {
            return Err(TeamError::new(
                TeamErrorCode::TeamTaskUnauthorized,
                format!("root Team Lead \"{}\"", self.root_id),
                format!(
                    "caller \"{}\" claimed Lead role for foreign Team root \"{}\"",
                    caller.id, self.root_id
                ),
                location,
                "create tasks only from the Team Lead or a continuable descendant of this root",
            ));
        }
        self.resolver
            .resolve_assignee(&self.root_id, &caller.id)
            .map_err(|_| {
                TeamError::new(
                    TeamErrorCode::TeamTaskUnauthorized,
                    format!("Team member belonging to root \"{}\"", self.root_id),
                    format!(
                        "caller \"{}\" is not a member of Team root \"{}\"",
                        caller.id, self.root_id
                    ),
                    location,
                    "create tasks only from the Team Lead or a continuable descendant of this root",
                )
            })?;
        let mut g = self.lock_journal()?;
        let (task, pre_tasks) = {
            let state = require_enabled_state(&g)?;
            let active = state
                .tasks
                .iter()
                .filter(|t| t.status != TeamTaskStatus::Deleted)
                .count();
            if active >= self.config.max_tasks {
                return Err(TeamError::new(
                    TeamErrorCode::TeamTaskLimit,
                    format!("active tasks < max_tasks ({})", self.config.max_tasks),
                    format!("Team task limit {} reached", self.config.max_tasks),
                    location,
                    "complete or delete obsolete tasks before creating new ones",
                ));
            }
            let id = TeamTaskId::new(format!("task-{}", state.next_task_number))?;
            if state.tasks.iter().any(|t| t.id == id) {
                return Err(TeamError::new(
                    TeamErrorCode::TeamTaskLimit,
                    "unused task id",
                    "Team task id space exhausted",
                    location,
                    "start a new Team session",
                ));
            }
            let blocked_by = validate_dependencies(&request.blocked_by, state, None)?;
            let write_scopes = normalize_write_scopes(&request.write_scopes)?;
            let task = TeamTaskSnapshot {
                id,
                revision: 1,
                subject: required_text(&request.subject, "subject", MAX_TASK_SUBJECT_CHARS)?,
                description: required_text(
                    &request.description,
                    "description",
                    MAX_TASK_DESCRIPTION_CHARS,
                )?,
                status: TeamTaskStatus::Pending,
                owner_id: None,
                owner_name: None,
                blocked_by,
                write_scopes,
            };
            assert_task_graph_candidate(&state.tasks, &task)?;
            (task, state.tasks.clone())
        };
        let mut tx = g.begin_transaction();
        tx.stage_task(task.clone());
        tx.commit()?;
        Ok(project_task_view(&pre_tasks, &task))
    }

    /// Read one task by id, including deleted tombstones (`task-board.ts:90-95`).
    pub fn get(&self, id: &TeamTaskId) -> Result<TeamTaskView, TeamError> {
        let g = self.lock_journal()?;
        let state = require_enabled_state(&g)?;
        let task = state.tasks.iter().find(|t| &t.id == id).ok_or_else(|| {
            TeamError::new(
                TeamErrorCode::TeamTaskNotFound,
                format!("existing team task \"{id}\""),
                format!("team task \"{id}\" not found"),
                "harness-team::task_board::TeamTaskBoard::get (upstream: packages/team/agent-team/src/task-board.ts:90-95)",
                "use team_task_list to inspect valid task ids",
            )
        })?;
        Ok(project_task_view(&state.tasks, task))
    }

    /// List all non-deleted tasks in numeric creation order (`task-board.ts:102-107`).
    pub fn list(&self) -> Result<Vec<TeamTaskView>, TeamError> {
        let g = self.lock_journal()?;
        let state = require_enabled_state(&g)?;
        Ok(state
            .tasks
            .iter()
            .filter(|t| t.status != TeamTaskStatus::Deleted)
            .map(|t| project_task_view(&state.tasks, t))
            .collect())
    }

    /// Compare-and-set one authorized task state transition (`task-board.ts:118-235`).
    ///
    /// For `TeamTaskAction::Reassign` with an explicit target owner, assignee resolution via
    /// `self.resolver` runs OUTSIDE `self.journal` lock after preflight checks; the journal lock
    /// is then re-acquired and `expected_revision` + readiness invariants are re-verified before
    /// committing so concurrent/reentrant mutations cannot race or deadlock.
    pub fn update(
        &self,
        caller: &TeamCaller,
        request: UpdateTeamTaskRequest,
    ) -> Result<TeamTaskView, TeamError> {
        let location =
            "harness-team::task_board::TeamTaskBoard::update (upstream: packages/team/agent-team/src/task-board.ts:118-235)";

        // Phase 1 (optional, Reassign with Some(target)): preflight under brief lock, then resolve
        // assignee OUTSIDE `self.journal` lock.
        let resolved_reassign_owner: Option<(SessionId, Option<String>)> =
            if request.action == TeamTaskAction::Reassign {
                if let Some(ref target_id) = request.owner {
                    {
                        let g = self.lock_journal()?;
                        let state = require_enabled_state(&g)?;
                        let current = state
                            .tasks
                            .iter()
                            .find(|t| t.id == request.task_id)
                            .ok_or_else(|| {
                                TeamError::new(
                                    TeamErrorCode::TeamTaskNotFound,
                                    format!("existing team task \"{}\"", request.task_id),
                                    format!("team task \"{}\" not found", request.task_id),
                                    location,
                                    "check task_id with team_task_list",
                                )
                            })?;
                        if current.revision != request.expected_revision {
                            return Err(TeamError::new(
                                TeamErrorCode::TeamTaskStaleRevision,
                                format!("expected_revision == {}", current.revision),
                                format!(
                                    "stale team task \"{}\" revision {}; current revision is {}",
                                    current.id, request.expected_revision, current.revision
                                ),
                                location,
                                "read the latest task revision via team_task_get and retry",
                            ));
                        }
                        if current.status == TeamTaskStatus::Deleted {
                            return Err(TeamError::new(
                                TeamErrorCode::TeamTaskDeleted,
                                "non-deleted team task",
                                format!("team task \"{}\" is deleted", current.id),
                                location,
                                "deleted tasks are immutable tombstones",
                            ));
                        }
                        let is_lead = caller.is_lead && caller.id == self.root_id;
                        if !is_lead {
                            return Err(TeamError::new(
                                TeamErrorCode::TeamLeadRequired,
                                "Team Lead caller for reassign",
                                "only the Team Lead can reassign tasks",
                                location,
                                "have teammates claim tasks themselves or ask the Team Lead to reassign",
                            ));
                        }
                        if !matches!(
                            current.status,
                            TeamTaskStatus::Pending | TeamTaskStatus::InProgress
                        ) {
                            return Err(TeamError::new(
                                TeamErrorCode::TeamTaskInvalidTransition,
                                "pending or in_progress status for reassign",
                                "only a pending or in-progress task can be reassigned",
                                location,
                                "reopen a completed task before reassigning",
                            ));
                        }
                        if !task_ready(&state.tasks, current) {
                            return Err(TeamError::new(
                                TeamErrorCode::TeamTaskBlocked,
                                "ready task with completed blockers",
                                format!("team task \"{}\" is blocked", current.id),
                                location,
                                "complete blockers before assigning an active owner",
                            ));
                        }
                    }
                    // Journal mutex is dropped here before invoking external resolver callback.
                    Some(self.resolver.resolve_assignee(&self.root_id, target_id)?)
                } else {
                    None
                }
            } else {
                None
            };

        let mut g = self.lock_journal()?;
        let root_id = self.root_id.clone();
        let (next_task, pre_tasks) = {
            let state = require_enabled_state(&g)?;
            let current = state
                .tasks
                .iter()
                .find(|t| t.id == request.task_id)
                .ok_or_else(|| {
                    TeamError::new(
                        TeamErrorCode::TeamTaskNotFound,
                        format!("existing team task \"{}\"", request.task_id),
                        format!("team task \"{}\" not found", request.task_id),
                        location,
                        "check task_id with team_task_list",
                    )
                })?;

            if current.revision != request.expected_revision {
                return Err(TeamError::new(
                    TeamErrorCode::TeamTaskStaleRevision,
                    format!("expected_revision == {}", current.revision),
                    format!(
                        "stale team task \"{}\" revision {}; current revision is {}",
                        current.id, request.expected_revision, current.revision
                    ),
                    location,
                    "read the latest task revision via team_task_get and retry",
                ));
            }
            if current.status == TeamTaskStatus::Deleted {
                return Err(TeamError::new(
                    TeamErrorCode::TeamTaskDeleted,
                    "non-deleted team task",
                    format!("team task \"{}\" is deleted", current.id),
                    location,
                    "deleted tasks are immutable tombstones",
                ));
            }

            let is_lead = caller.is_lead && caller.id == root_id;
            let is_owner = current.owner_id.as_ref() == Some(&caller.id);
            let authorize_owner = || -> Result<(), TeamError> {
                if !is_lead && !is_owner {
                    return Err(TeamError::new(
                        TeamErrorCode::TeamTaskUnauthorized,
                        "task owner or Team Lead",
                        "task mutation requires its owner or Team Lead",
                        location,
                        "claim the task first or ask the owner / Team Lead",
                    ));
                }
                Ok(())
            };

            let mut next = current.clone();
            match request.action {
                TeamTaskAction::Claim => {
                    if current.owner_id.is_some() && !is_owner {
                        return Err(TeamError::new(
                            TeamErrorCode::TeamTaskAlreadyClaimed,
                            "unowned task or task owned by caller",
                            format!("team task \"{}\" is owned by another member", current.id),
                            location,
                            "choose another ready unowned task or coordinate with the owner",
                        ));
                    }
                    if current.status != TeamTaskStatus::Pending {
                        return Err(TeamError::new(
                            TeamErrorCode::TeamTaskBlocked,
                            "pending task status for claim",
                            format!(
                                "team task \"{}\" is {}; claim requires pending",
                                current.id, current.status
                            ),
                            location,
                            "claim only pending tasks",
                        ));
                    }
                    if !task_ready(&state.tasks, current) {
                        return Err(TeamError::new(
                            TeamErrorCode::TeamTaskBlocked,
                            "all blocker tasks completed",
                            format!(
                                "team task \"{}\" has unfinished dependencies; complete them before claiming",
                                current.id
                            ),
                            location,
                            "wait for or complete all tasks in `blocked_by` first",
                        ));
                    }
                    next.status = TeamTaskStatus::InProgress;
                    next.owner_id = Some(caller.id.clone());
                    next.owner_name = caller
                        .name
                        .as_deref()
                        .filter(|n| *n != caller.id.as_str())
                        .map(str::to_owned);
                }
                TeamTaskAction::Release => {
                    authorize_owner()?;
                    if current.status != TeamTaskStatus::InProgress {
                        return Err(TeamError::new(
                            TeamErrorCode::TeamTaskInvalidTransition,
                            "in_progress task status for release",
                            "only an in-progress task can be released",
                            location,
                            "release only tasks that are currently in_progress",
                        ));
                    }
                    next.status = TeamTaskStatus::Pending;
                    next.owner_id = None;
                    next.owner_name = None;
                }
                TeamTaskAction::Edit => {
                    authorize_owner()?;
                    if request.subject.is_none()
                        && request.description.is_none()
                        && request.write_scopes.is_none()
                    {
                        return Err(TeamError::new(
                            TeamErrorCode::TeamInvalidArgument,
                            "at least one of subject, description, or write_scopes",
                            "task edit requires subject, description, or write_scopes",
                            location,
                            "provide subject, description, or write_scopes to edit",
                        ));
                    }
                    if let Some(ref subj) = request.subject {
                        next.subject = required_text(subj, "subject", MAX_TASK_SUBJECT_CHARS)?;
                    }
                    if let Some(ref desc) = request.description {
                        next.description =
                            required_text(desc, "description", MAX_TASK_DESCRIPTION_CHARS)?;
                    }
                    if let Some(ref scopes) = request.write_scopes {
                        next.write_scopes = normalize_write_scopes(scopes)?;
                    }
                }
                TeamTaskAction::SetDependencies => {
                    authorize_owner()?;
                    let Some(ref blockers) = request.blocked_by else {
                        return Err(TeamError::new(
                            TeamErrorCode::TeamInvalidArgument,
                            "`blocked_by` list for set_dependencies",
                            "set_dependencies requires blocked_by",
                            location,
                            "supply `blocked_by` (use [] to clear dependencies)",
                        ));
                    };
                    next.blocked_by = validate_dependencies(blockers, state, Some(&current.id))?;
                }
                TeamTaskAction::Complete => {
                    authorize_owner()?;
                    if current.status != TeamTaskStatus::InProgress {
                        return Err(TeamError::new(
                            TeamErrorCode::TeamTaskInvalidTransition,
                            "in_progress task status for complete",
                            "only an in-progress task can complete",
                            location,
                            "claim the task into in_progress before completing",
                        ));
                    }
                    next.status = TeamTaskStatus::Completed;
                }
                TeamTaskAction::Reopen => {
                    authorize_owner()?;
                    if current.status != TeamTaskStatus::Completed {
                        return Err(TeamError::new(
                            TeamErrorCode::TeamTaskInvalidTransition,
                            "completed task status for reopen",
                            "only a completed task can reopen",
                            location,
                            "reopen only completed tasks",
                        ));
                    }
                    next.status = TeamTaskStatus::Pending;
                    next.owner_id = None;
                    next.owner_name = None;
                }
                TeamTaskAction::Reassign => {
                    if !is_lead {
                        return Err(TeamError::new(
                            TeamErrorCode::TeamLeadRequired,
                            "Team Lead caller for reassign",
                            "only the Team Lead can reassign tasks",
                            location,
                            "have teammates claim tasks themselves or ask the Team Lead to reassign",
                        ));
                    }
                    if !matches!(
                        current.status,
                        TeamTaskStatus::Pending | TeamTaskStatus::InProgress
                    ) {
                        return Err(TeamError::new(
                            TeamErrorCode::TeamTaskInvalidTransition,
                            "pending or in_progress status for reassign",
                            "only a pending or in-progress task can be reassigned",
                            location,
                            "reopen a completed task before reassigning",
                        ));
                    }
                    match &request.owner {
                        None => {
                            next.status = TeamTaskStatus::Pending;
                            next.owner_id = None;
                            next.owner_name = None;
                        }
                        Some(_target_id) => {
                            if !task_ready(&state.tasks, current) {
                                return Err(TeamError::new(
                                    TeamErrorCode::TeamTaskBlocked,
                                    "ready task with completed blockers",
                                    format!("team task \"{}\" is blocked", current.id),
                                    location,
                                    "complete blockers before assigning an active owner",
                                ));
                            }
                            let (owner_id, owner_name) = resolved_reassign_owner
                                .clone()
                                .expect("reassign target resolved outside journal lock");
                            next.status = TeamTaskStatus::InProgress;
                            next.owner_id = Some(owner_id);
                            next.owner_name = owner_name;
                        }
                    }
                }
                TeamTaskAction::Delete => {
                    authorize_owner()?;
                    if let Some(dependent) = state.tasks.iter().find(|t| {
                        t.status != TeamTaskStatus::Deleted
                            && t.id != current.id
                            && t.blocked_by.contains(&current.id)
                    }) {
                        return Err(TeamError::new(
                            TeamErrorCode::TeamTaskHasDependents,
                            "no active tasks blocked by deleted task",
                            format!(
                                "team task \"{}\" still blocks \"{}\"",
                                current.id, dependent.id
                            ),
                            location,
                            "remove this task from dependents' `blocked_by` before deleting",
                        ));
                    }
                    next.status = TeamTaskStatus::Deleted;
                }
            }

            next.revision = current.revision.checked_add(1).ok_or_else(|| {
                TeamError::new(
                    TeamErrorCode::TeamTaskLimit,
                    "task revision within u64::MAX",
                    "task revision overflow",
                    location,
                    "create a new task",
                )
            })?;
            assert_task_graph_candidate(&state.tasks, &next)?;
            (next, state.tasks.clone())
        };

        let mut tx = g.begin_transaction();
        tx.stage_task(next_task.clone());
        tx.commit()?;
        Ok(project_task_view(&pre_tasks, &next_task))
    }

    /// Snapshot append-only event log.
    pub fn events(&self) -> Result<Vec<TeamEvent>, TeamError> {
        Ok(self.lock_journal()?.events().to_vec())
    }

    /// Snapshot current durable projection view.
    pub fn projection_view(&self) -> Result<TeamProjection, TeamError> {
        Ok(self.lock_journal()?.projection_view())
    }

    /// Replay the append-only journal from scratch to verify projection consistency.
    pub fn replay_projection_state(&self) -> Result<TeamProjectionState, TeamError> {
        Ok(self.lock_journal()?.replay())
    }

    /// Snapshot the incremental projection state.
    pub fn incremental_projection_state(&self) -> Result<TeamProjectionState, TeamError> {
        Ok(self.lock_journal()?.raw_projection_state().clone())
    }

    fn lock_journal(&self) -> Result<std::sync::MutexGuard<'_, TeamJournal>, TeamError> {
        self.journal.lock().map_err(|_| {
            TeamError::new(
                TeamErrorCode::TeamStateCorrupt,
                "unpoisoned TeamJournal mutex",
                "TeamJournal mutex poisoned",
                "harness-team::task_board::TeamTaskBoard::lock_journal",
                "reconstruct TeamTaskBoard from persisted events",
            )
        })
    }
}

fn require_enabled_state(journal: &TeamJournal) -> Result<&TeamProjectionState, TeamError> {
    let state = journal.state()?;
    if state.enabled != Some(true) {
        return Err(TeamError::new(
            TeamErrorCode::TeamDisabled,
            "Agent Teams enabled for this Session",
            "enable Agent Teams for this Session before using the task board",
            "harness-team::task_board::require_enabled_state (upstream: packages/team/agent-team/src/task-board.ts:41-45)",
            "call set_enabled(lead, true) before mutating or querying tasks",
        ));
    }
    Ok(state)
}

fn validate_dependencies(
    values: &[TeamTaskId],
    state: &TeamProjectionState,
    self_id: Option<&TeamTaskId>,
) -> Result<Vec<TeamTaskId>, TeamError> {
    let location =
        "harness-team::task_board::validate_dependencies (upstream: packages/team/agent-team/src/task-board.ts:247-265)";
    let mut seen = BTreeSet::new();
    let mut result = Vec::with_capacity(values.len());
    for id in values {
        if self_id == Some(id) {
            return Err(TeamError::new(
                TeamErrorCode::TeamTaskDependencyCycle,
                "blocker distinct from task itself",
                "a team task cannot block itself",
                location,
                "remove the task's own id from `blocked_by`",
            ));
        }
        if !seen.insert(id) {
            return Err(TeamError::new(
                TeamErrorCode::TeamInvalidArgument,
                "unique blocker ids",
                format!("duplicate blocker \"{id}\""),
                location,
                "deduplicate `blocked_by`",
            ));
        }
        let exists = state
            .tasks
            .iter()
            .any(|c| &c.id == id && c.status != TeamTaskStatus::Deleted);
        if !exists {
            return Err(TeamError::new(
                TeamErrorCode::TeamTaskNotFound,
                format!("existing non-deleted blocker task \"{id}\""),
                format!("blocker task \"{id}\" not found"),
                location,
                "create blocker tasks before referencing them in `blocked_by`",
            ));
        }
        result.push(id.clone());
    }
    Ok(result)
}

fn normalize_write_scopes(values: &[String]) -> Result<Vec<String>, TeamError> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::with_capacity(values.len());
    for raw in values {
        let norm = write_scope(raw)?;
        if seen.insert(norm.clone()) {
            out.push(norm);
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn task_board_full_lifecycle_cas_authorization_and_replay_consistency() {
        let root_id = SessionId::new("lead-root").unwrap();
        let worker_id = SessionId::new("worker-1").unwrap();
        let other_id = SessionId::new("worker-2").unwrap();

        let mut resolver = StaticAssigneeResolver::new();
        resolver.add_member(worker_id.clone(), Some("worker".to_owned()));
        resolver.add_member(other_id.clone(), Some("other".to_owned()));

        let board = TeamTaskBoard::new(
            root_id.clone(),
            TeamConfig {
                default_enabled: false,
                max_tasks: 10,
            },
            Arc::new(resolver),
        )
        .unwrap();

        let lead = TeamCaller::lead(root_id.clone());
        let worker = TeamCaller::teammate(worker_id.clone(), Some("worker".to_owned()));
        let other = TeamCaller::teammate(other_id.clone(), Some("other".to_owned()));

        // Disabled until Lead enables
        assert_eq!(
            board.list().unwrap_err().code,
            TeamErrorCode::TeamDisabled
        );
        // Non-lead cannot toggle mode
        assert_eq!(
            board.set_enabled(&worker, true).unwrap_err().code,
            TeamErrorCode::TeamLeadRequired
        );
        board.set_enabled(&lead, true).unwrap();

        // Create t1 and t2 (blocked by t1)
        let t1 = board
            .create(
                &lead,
                CreateTeamTaskRequest {
                    subject: "Design API".to_owned(),
                    description: "Draft module types".to_owned(),
                    blocked_by: Vec::new(),
                    write_scopes: vec!["crates/harness-team/src".to_owned()],
                },
            )
            .unwrap();
        assert_eq!(t1.id.as_str(), "task-1");
        assert_eq!(t1.revision, 1);
        assert!(t1.ready);

        let t2 = board
            .create(
                &lead,
                CreateTeamTaskRequest {
                    subject: "Implement tools".to_owned(),
                    description: "Add task tools".to_owned(),
                    blocked_by: vec![t1.id.clone()],
                    write_scopes: vec!["crates/harness-team/src/tools.rs".to_owned()],
                },
            )
            .unwrap();
        assert!(!t2.ready);

        // Claiming blocked t2 fails closed
        assert_eq!(
            board
                .update(
                    &worker,
                    UpdateTeamTaskRequest {
                        task_id: t2.id.clone(),
                        expected_revision: 1,
                        action: TeamTaskAction::Claim,
                        subject: None,
                        description: None,
                        blocked_by: None,
                        write_scopes: None,
                        owner: None,
                    }
                )
                .unwrap_err()
                .code,
            TeamErrorCode::TeamTaskBlocked
        );

        // Claiming t1 succeeds (rev -> 2)
        let t1_claimed = board
            .update(
                &worker,
                UpdateTeamTaskRequest {
                    task_id: t1.id.clone(),
                    expected_revision: 1,
                    action: TeamTaskAction::Claim,
                    subject: None,
                    description: None,
                    blocked_by: None,
                    write_scopes: None,
                    owner: None,
                },
            )
            .unwrap();
        assert_eq!(t1_claimed.revision, 2);
        assert_eq!(t1_claimed.status, TeamTaskStatus::InProgress);
        assert_eq!(t1_claimed.owner_name.as_deref(), Some("worker"));

        // Stale revision rejected
        assert_eq!(
            board
                .update(
                    &worker,
                    UpdateTeamTaskRequest {
                        task_id: t1.id.clone(),
                        expected_revision: 1,
                        action: TeamTaskAction::Complete,
                        subject: None,
                        description: None,
                        blocked_by: None,
                        write_scopes: None,
                        owner: None,
                    }
                )
                .unwrap_err()
                .code,
            TeamErrorCode::TeamTaskStaleRevision
        );

        // Unauthorized non-owner cannot complete t1
        assert_eq!(
            board
                .update(
                    &other,
                    UpdateTeamTaskRequest {
                        task_id: t1.id.clone(),
                        expected_revision: 2,
                        action: TeamTaskAction::Complete,
                        subject: None,
                        description: None,
                        blocked_by: None,
                        write_scopes: None,
                        owner: None,
                    }
                )
                .unwrap_err()
                .code,
            TeamErrorCode::TeamTaskUnauthorized
        );

        // Adding cyclic dependency t1 -> t2 fails closed
        assert_eq!(
            board
                .update(
                    &lead,
                    UpdateTeamTaskRequest {
                        task_id: t1.id.clone(),
                        expected_revision: 2,
                        action: TeamTaskAction::SetDependencies,
                        subject: None,
                        description: None,
                        blocked_by: Some(vec![t2.id.clone()]),
                        write_scopes: None,
                        owner: None,
                    }
                )
                .unwrap_err()
                .code,
            TeamErrorCode::TeamTaskDependencyCycle
        );

        // Deleting t1 while t2 depends on it fails closed
        assert_eq!(
            board
                .update(
                    &lead,
                    UpdateTeamTaskRequest {
                        task_id: t1.id.clone(),
                        expected_revision: 2,
                        action: TeamTaskAction::Delete,
                        subject: None,
                        description: None,
                        blocked_by: None,
                        write_scopes: None,
                        owner: None,
                    }
                )
                .unwrap_err()
                .code,
            TeamErrorCode::TeamTaskHasDependents
        );

        // Complete t1 unlocks t2
        let t1_done = board
            .update(
                &worker,
                UpdateTeamTaskRequest {
                    task_id: t1.id.clone(),
                    expected_revision: 2,
                    action: TeamTaskAction::Complete,
                    subject: None,
                    description: None,
                    blocked_by: None,
                    write_scopes: None,
                    owner: None,
                },
            )
            .unwrap();
        assert_eq!(t1_done.status, TeamTaskStatus::Completed);
        assert!(board.get(&t2.id).unwrap().ready);

        // Lead reassigns t2 to other
        let t2_reassigned = board
            .update(
                &lead,
                UpdateTeamTaskRequest {
                    task_id: t2.id.clone(),
                    expected_revision: 1,
                    action: TeamTaskAction::Reassign,
                    subject: None,
                    description: None,
                    blocked_by: None,
                    write_scopes: None,
                    owner: Some(other_id),
                },
            )
            .unwrap();
        assert_eq!(t2_reassigned.owner_name.as_deref(), Some("other"));
        assert_eq!(t2_reassigned.status, TeamTaskStatus::InProgress);

        // Release, delete t2, confirm get returns tombstone while list omits deleted
        let t2_rel = board
            .update(
                &other,
                UpdateTeamTaskRequest {
                    task_id: t2.id.clone(),
                    expected_revision: 2,
                    action: TeamTaskAction::Release,
                    subject: None,
                    description: None,
                    blocked_by: None,
                    write_scopes: None,
                    owner: None,
                },
            )
            .unwrap();
        assert_eq!(t2_rel.status, TeamTaskStatus::Pending);
        assert!(t2_rel.owner_id.is_none());

        board
            .update(
                &lead,
                UpdateTeamTaskRequest {
                    task_id: t2.id.clone(),
                    expected_revision: 3,
                    action: TeamTaskAction::Delete,
                    subject: None,
                    description: None,
                    blocked_by: None,
                    write_scopes: None,
                    owner: None,
                },
            )
            .unwrap();
        assert_eq!(board.get(&t2.id).unwrap().status, TeamTaskStatus::Deleted);
        assert_eq!(board.list().unwrap().len(), 1);

        // Incremental projection matches full append-only replay exactly (Invariant #1)
        assert_eq!(
            board.incremental_projection_state().unwrap(),
            board.replay_projection_state().unwrap()
        );
    }

    #[test]
    fn a4_create_rejects_non_member_and_allows_valid_teammate() {
        let root_id = SessionId::new("lead-a4").unwrap();
        let member_id = SessionId::new("member-1").unwrap();
        let outsider_id = SessionId::new("outsider-1").unwrap();

        let mut resolver = StaticAssigneeResolver::new();
        resolver.add_member(member_id.clone(), Some("worker".to_owned()));
        let board = TeamTaskBoard::new(
            root_id.clone(),
            TeamConfig {
                default_enabled: true,
                max_tasks: 8,
            },
            Arc::new(resolver),
        )
        .unwrap();

        // Non-member teammate rejected
        let outsider = TeamCaller::teammate(outsider_id.clone(), Some("outsider".to_owned()));
        let err = board
            .create(
                &outsider,
                CreateTeamTaskRequest {
                    subject: "unauthorized".to_owned(),
                    description: "should fail".to_owned(),
                    blocked_by: Vec::new(),
                    write_scopes: Vec::new(),
                },
            )
            .unwrap_err();
        assert_eq!(err.code, TeamErrorCode::TeamTaskUnauthorized);

        // Spoofed lead with foreign SessionId rejected
        let spoofed_lead = TeamCaller::lead(outsider_id);
        assert_eq!(
            board
                .create(
                    &spoofed_lead,
                    CreateTeamTaskRequest {
                        subject: "spoof".to_owned(),
                        description: "should fail".to_owned(),
                        blocked_by: Vec::new(),
                        write_scopes: Vec::new(),
                    },
                )
                .unwrap_err()
                .code,
            TeamErrorCode::TeamTaskUnauthorized
        );

        // Valid member succeeds
        let member = TeamCaller::teammate(member_id, Some("worker".to_owned()));
        let created = board
            .create(
                &member,
                CreateTeamTaskRequest {
                    subject: "valid".to_owned(),
                    description: "allowed".to_owned(),
                    blocked_by: Vec::new(),
                    write_scopes: Vec::new(),
                },
            )
            .unwrap();
        assert_eq!(created.id.as_str(), "task-1");
    }

    struct ReentrantResolver {
        board_slot: Mutex<Option<Arc<TeamTaskBoard>>>,
        mutate_during_resolve: bool,
        worker_id: SessionId,
    }

    impl AssigneeResolver for ReentrantResolver {
        fn resolve_assignee(
            &self,
            root_id: &SessionId,
            target_id: &SessionId,
        ) -> Result<(SessionId, Option<String>), TeamError> {
            if target_id == root_id {
                return Ok((
                    target_id.clone(),
                    Some(harness_subagent::ROOT_AGENT_NAME.to_owned()),
                ));
            }
            if target_id == &self.worker_id {
                // Reentrantly read (and optionally mutate) the board while resolving:
                // would deadlock immediately if `TeamTaskBoard::update` held `self.journal` lock.
                let board = self.board_slot.lock().unwrap().clone();
                if let Some(b) = board {
                    let list = b.list()?;
                    if self.mutate_during_resolve && !list.is_empty() {
                        let task_id = list[0].id.clone();
                        let rev = list[0].revision;
                        let worker_caller =
                            TeamCaller::teammate(self.worker_id.clone(), Some("w".to_owned()));
                        let _ = b.update(
                            &worker_caller,
                            UpdateTeamTaskRequest {
                                task_id,
                                expected_revision: rev,
                                action: TeamTaskAction::Claim,
                                subject: None,
                                description: None,
                                blocked_by: None,
                                write_scopes: None,
                                owner: None,
                            },
                        )?;
                    }
                }
                return Ok((target_id.clone(), Some("w".to_owned())));
            }
            Err(TeamError::new(
                TeamErrorCode::TeamMemberNotFound,
                "known member",
                format!("unknown {target_id}"),
                "test::ReentrantResolver",
                "use worker_id",
            ))
        }
    }

    #[test]
    fn a4_update_resolves_outside_journal_lock_and_rechecks_revision() {
        use std::sync::mpsc;
        use std::time::Duration;

        let (tx, rx) = mpsc::channel();
        let handle = std::thread::spawn(move || {
            let root_id = SessionId::new("lead-reent").unwrap();
            let worker_id = SessionId::new("worker-reent").unwrap();
            let lead = TeamCaller::lead(root_id.clone());

            // Case 1: reentrant read during resolve_assignee succeeds without deadlock
            let resolver_read = Arc::new(ReentrantResolver {
                board_slot: Mutex::new(None),
                mutate_during_resolve: false,
                worker_id: worker_id.clone(),
            });
            let board1 = Arc::new(
                TeamTaskBoard::new(
                    root_id.clone(),
                    TeamConfig {
                        default_enabled: true,
                        max_tasks: 8,
                    },
                    Arc::clone(&resolver_read) as Arc<dyn AssigneeResolver>,
                )
                .unwrap(),
            );
            *resolver_read.board_slot.lock().unwrap() = Some(Arc::clone(&board1));
            let t1 = board1
                .create(
                    &lead,
                    CreateTeamTaskRequest {
                        subject: "s1".to_owned(),
                        description: "d1".to_owned(),
                        blocked_by: Vec::new(),
                        write_scopes: Vec::new(),
                    },
                )
                .unwrap();
            let reassigned = board1
                .update(
                    &lead,
                    UpdateTeamTaskRequest {
                        task_id: t1.id,
                        expected_revision: 1,
                        action: TeamTaskAction::Reassign,
                        subject: None,
                        description: None,
                        blocked_by: None,
                        write_scopes: None,
                        owner: Some(worker_id.clone()),
                    },
                )
                .unwrap();
            assert_eq!(reassigned.revision, 2);
            assert_eq!(reassigned.owner_id, Some(worker_id.clone()));

            // Case 2: concurrent/interleaved mutation bumps revision during resolve_assignee;
            // outer update MUST fail closed with TeamTaskStaleRevision on re-check!
            let resolver_race = Arc::new(ReentrantResolver {
                board_slot: Mutex::new(None),
                mutate_during_resolve: true,
                worker_id: worker_id.clone(),
            });
            let board2 = Arc::new(
                TeamTaskBoard::new(
                    root_id,
                    TeamConfig {
                        default_enabled: true,
                        max_tasks: 8,
                    },
                    Arc::clone(&resolver_race) as Arc<dyn AssigneeResolver>,
                )
                .unwrap(),
            );
            *resolver_race.board_slot.lock().unwrap() = Some(Arc::clone(&board2));
            let t2 = board2
                .create(
                    &lead,
                    CreateTeamTaskRequest {
                        subject: "s2".to_owned(),
                        description: "d2".to_owned(),
                        blocked_by: Vec::new(),
                        write_scopes: Vec::new(),
                    },
                )
                .unwrap();
            let err = board2
                .update(
                    &lead,
                    UpdateTeamTaskRequest {
                        task_id: t2.id.clone(),
                        expected_revision: 1,
                        action: TeamTaskAction::Reassign,
                        subject: None,
                        description: None,
                        blocked_by: None,
                        write_scopes: None,
                        owner: Some(worker_id),
                    },
                )
                .unwrap_err();
            assert_eq!(err.code, TeamErrorCode::TeamTaskStaleRevision);
            assert_eq!(board2.get(&t2.id).unwrap().revision, 2);

            tx.send(()).unwrap();
        });

        rx.recv_timeout(Duration::from_secs(5))
            .expect("reentrant resolver test timed out (possible deadlock)");
        handle.join().unwrap();
    }
}
