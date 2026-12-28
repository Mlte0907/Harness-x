//! Incremental append-only Team state projection and deterministic event replay.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/team/agent-team/src/projection.ts:1-214` (`TeamState`,
//!     `TeamProjectionState`, `emptyTeamState`, `applyProjectionEvent`, `applyTask`,
//!     `teamProjectionView`, `teamProjectionDefinition`)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `AGENTS.md` §4 Invariant #1 (append-only log as single source of truth; incremental fold
//!     and full event replay produce byte-for-byte identical state)

use harness_types::SessionId;

use crate::task_graph::assert_task_graph_candidate;
use crate::task_view::project_task_view;
use crate::types::{
    TeamEvent, TeamId, TeamProjection, TeamTaskSnapshot, TeamTaskStatus, TEAM_EVENT_VERSION,
};

/// Checkpoint-safe durable state for the Team owned by one root Session (`projection.ts:53-79`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TeamProjectionState {
    pub inherited_event_count: u64,
    /// Saved selection; `None` until an explicit `team/mode` event or historical task.
    pub enabled: Option<bool>,
    pub id: TeamId,
    pub tasks: Vec<TeamTaskSnapshot>,
    pub next_task_number: u64,
    pub failure: Option<String>,
}

/// Construct empty state for one Team identity (`projection.ts:67-74`).
pub fn empty_team_state(root_id: &SessionId, inherited_event_count: u64) -> TeamProjectionState {
    TeamProjectionState {
        inherited_event_count,
        enabled: None,
        id: TeamId::from_session(root_id),
        tasks: Vec::new(),
        next_task_number: 1,
        failure: None,
    }
}

/// Fold one session event incrementally into [`TeamProjectionState`] (`projection.ts:101-116`).
///
/// - `team/mode` events below `inherited_event_count` are ignored; valid `team/mode` events
///   update `enabled` even if a prior task failure was recorded (`projection.ts:103-106, 179`).
/// - `team/task` events for another `team_id` are ignored; unsupported versions, non-contiguous
///   revisions, `owner_name` without `owner_id`, or graph violations latch `failure` while
///   retaining the last valid task list.
pub fn apply_projection_event(
    state: &TeamProjectionState,
    event: &TeamEvent,
) -> TeamProjectionState {
    match event {
        TeamEvent::Mode { seq, enabled } => {
            if *seq < state.inherited_event_count {
                return state.clone();
            }
            let mut next = state.clone();
            next.enabled = Some(*enabled);
            next
        }
        TeamEvent::Task {
            version,
            team_id,
            task,
            ..
        } => {
            if state.failure.is_some() || team_id != &state.id {
                return state.clone();
            }
            if *version != TEAM_EVENT_VERSION {
                let mut failed = state.clone();
                failed.failure = Some(format!("unsupported Agent Teams event version {version}"));
                return failed;
            }
            match apply_task(state, task) {
                Ok(next) => next,
                Err(msg) => {
                    let mut failed = state.clone();
                    failed.failure = Some(msg);
                    failed
                }
            }
        }
        TeamEvent::Other { .. } => state.clone(),
    }
}

fn parse_numeric_task_id(id: &str) -> Option<u64> {
    let suffix = id.strip_prefix("task-")?;
    if suffix.is_empty() || !suffix.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    suffix.parse::<u64>().ok()
}

fn apply_task(
    state: &TeamProjectionState,
    task: &TeamTaskSnapshot,
) -> Result<TeamProjectionState, String> {
    if task.revision < 1 {
        return Err(format!("team task \"{}\" revision must be >= 1", task.id));
    }
    if task.owner_name.is_some() && task.owner_id.is_none() {
        return Err("task ownerName requires ownerId".to_owned());
    }
    if let Some(ref name) = task.owner_name {
        if name.is_empty() {
            return Err("task ownerName must be non-empty".to_owned());
        }
    }

    let existing_idx = state.tasks.iter().position(|c| c.id == task.id);
    match existing_idx {
        None => {
            if task.revision != 1 {
                return Err(format!("team task \"{}\" must begin at revision 1", task.id));
            }
        }
        Some(idx) => {
            let prior = &state.tasks[idx];
            if prior.revision.checked_add(1) != Some(task.revision) {
                return Err(format!("team task \"{}\" revision is not contiguous", task.id));
            }
        }
    }

    assert_task_graph_candidate(&state.tasks, task).map_err(|e| e.found)?;

    let mut next_tasks = state.tasks.clone();
    match existing_idx {
        None => next_tasks.push(task.clone()),
        Some(idx) => next_tasks[idx] = task.clone(),
    }

    let mut next_task_number = state.next_task_number;
    if let Some(num) = parse_numeric_task_id(task.id.as_str()) {
        let candidate_next = num.saturating_add(1);
        if candidate_next > next_task_number {
            next_task_number = candidate_next;
        }
    }

    Ok(TeamProjectionState {
        inherited_event_count: state.inherited_event_count,
        enabled: state.enabled.or(Some(true)),
        id: state.id.clone(),
        tasks: next_tasks,
        next_task_number,
        failure: None,
    })
}

/// Replay a complete append-only event stream from scratch (`projection.ts:207-214`).
pub fn replay_team_events(
    root_id: &SessionId,
    inherited_event_count: u64,
    events: &[TeamEvent],
) -> TeamProjectionState {
    events.iter().fold(
        empty_team_state(root_id, inherited_event_count),
        |acc, ev| apply_projection_event(&acc, ev),
    )
}

/// Build the durable client [`TeamProjection`] view (non-deleted tasks + mode + failure)
/// (`projection.ts:171-197`).
pub fn team_projection_view(state: &TeamProjectionState) -> TeamProjection {
    TeamProjection {
        enabled: state.enabled == Some(true),
        tasks: state
            .tasks
            .iter()
            .filter(|t| t.status != TeamTaskStatus::Deleted)
            .map(|t| project_task_view(&state.tasks, t))
            .collect(),
        failure: state.failure.clone(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::TeamTaskId;

    #[test]
    fn projection_ignores_inherited_mode_other_team_and_latches_corrupt_task_failure() {
        let root = SessionId::new("root-1").unwrap();
        let other_team = TeamId::new("other-root").unwrap();
        let own_team = TeamId::from_session(&root);

        let t1 = TeamTaskSnapshot {
            id: TeamTaskId::new("task-1").unwrap(),
            revision: 1,
            subject: "init".to_owned(),
            description: "setup".to_owned(),
            status: TeamTaskStatus::Pending,
            owner_id: None,
            owner_name: None,
            blocked_by: Vec::new(),
            write_scopes: vec!["src".to_owned()],
        };
        let t_bad_rev = TeamTaskSnapshot {
            id: TeamTaskId::new("task-1").unwrap(),
            revision: 3, // gap!
            ..t1.clone()
        };

        let events = vec![
            // Inherited mode event below inherited_event_count=2 is ignored
            TeamEvent::Mode { seq: 1, enabled: true },
            // Foreign team event is ignored
            TeamEvent::Task {
                seq: 2,
                version: 2,
                team_id: other_team,
                task: t1.clone(),
            },
            // Own valid task enables implicit mode & advances next_task_number to 2
            TeamEvent::Task {
                seq: 3,
                version: 2,
                team_id: own_team.clone(),
                task: t1.clone(),
            },
            // Non-contiguous revision latches failure while keeping task-1 intact
            TeamEvent::Task {
                seq: 4,
                version: 2,
                team_id: own_team,
                task: t_bad_rev,
            },
            // Subsequent mode toggle still applies after task failure (`projection.ts:179`)
            TeamEvent::Mode { seq: 5, enabled: false },
        ];

        let state = replay_team_events(&root, 2, &events);
        assert_eq!(state.tasks.len(), 1);
        assert_eq!(state.tasks[0].revision, 1);
        assert_eq!(state.next_task_number, 2);
        assert!(state.failure.as_deref().unwrap().contains("not contiguous"));
        assert_eq!(state.enabled, Some(false));

        let view = team_projection_view(&state);
        assert!(!view.enabled);
        assert_eq!(view.tasks.len(), 1);
        assert!(view.failure.is_some());
    }
}
