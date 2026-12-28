//! Complete DAG dependency validation and cycle detection for Team task snapshots.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/team/agent-team/src/task-graph.ts:1-69` (`TeamTaskGraphViolation`,
//!     `TeamTaskGraphError`, `assertTaskGraphCandidate`)
//!   - `upstream/dsh/packages/team/agent-team/src/task-board.ts:24-28` (`TASK_GRAPH_ERROR_CODES`)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/style.txt:36-46` (closed [`TeamTaskGraphViolation`] enum; deterministic
//!     `BTreeMap`/`BTreeSet` DFS traversal)

use std::collections::{BTreeMap, BTreeSet};

use crate::error::{TeamError, TeamErrorCode};
use crate::types::{TeamTaskId, TeamTaskSnapshot, TeamTaskStatus};

/// Task dependency relation rejected by the shared graph validator (`task-graph.ts:6`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TeamTaskGraphViolation {
    Missing,
    Duplicate,
    Cycle,
}

impl TeamTaskGraphViolation {
    /// Map graph violation onto stable command error code (`task-board.ts:24-28`).
    pub const fn to_error_code(self) -> TeamErrorCode {
        match self {
            Self::Missing => TeamErrorCode::TeamTaskNotFound,
            Self::Duplicate => TeamErrorCode::TeamInvalidArgument,
            Self::Cycle => TeamErrorCode::TeamTaskDependencyCycle,
        }
    }
}

/// Validate the complete active task graph after replacing one candidate snapshot
/// (`task-graph.ts:27-69`).
///
/// Rejects:
/// - self-referential blockers (`Cycle` -> `TEAM_TASK_DEPENDENCY_CYCLE`)
/// - duplicate blockers on any active task (`Duplicate` -> `TEAM_INVALID_ARGUMENT`)
/// - missing or deleted blockers (`Missing` -> `TEAM_TASK_NOT_FOUND`)
/// - any directed cycle across active tasks (`Cycle` -> `TEAM_TASK_DEPENDENCY_CYCLE`)
pub fn assert_task_graph_candidate(
    current: &[TeamTaskSnapshot],
    candidate: &TeamTaskSnapshot,
) -> Result<(), TeamError> {
    let location =
        "harness-team::task_graph::assert_task_graph_candidate (upstream: packages/team/agent-team/src/task-graph.ts:27-69)";

    let mut tasks: BTreeMap<&TeamTaskId, &TeamTaskSnapshot> =
        current.iter().map(|t| (&t.id, t)).collect();
    tasks.insert(&candidate.id, candidate);

    for task in tasks.values() {
        if task.status == TeamTaskStatus::Deleted {
            continue;
        }
        let mut seen = BTreeSet::new();
        for blocker_id in &task.blocked_by {
            if blocker_id == &task.id {
                return Err(TeamError::new(
                    TeamTaskGraphViolation::Cycle.to_error_code(),
                    "acyclic task dependency graph",
                    format!("team task \"{}\" cannot block itself", task.id),
                    location,
                    "remove the self-reference from `blocked_by`",
                ));
            }
            if !seen.insert(blocker_id) {
                return Err(TeamError::new(
                    TeamTaskGraphViolation::Duplicate.to_error_code(),
                    "deduplicated `blocked_by` list",
                    format!("team task \"{}\" repeats blocker \"{blocker_id}\"", task.id),
                    location,
                    "deduplicate blocker task ids",
                ));
            }
            let blocker = tasks.get(blocker_id);
            if blocker.is_none_or(|b| b.status == TeamTaskStatus::Deleted) {
                return Err(TeamError::new(
                    TeamTaskGraphViolation::Missing.to_error_code(),
                    format!("existing non-deleted blocker task \"{blocker_id}\""),
                    format!(
                        "blocker task \"{blocker_id}\" for \"{}\" is missing or deleted",
                        task.id
                    ),
                    location,
                    "reference only existing non-deleted task ids in `blocked_by`",
                ));
            }
        }
    }

    let mut visiting: BTreeSet<&TeamTaskId> = BTreeSet::new();
    let mut visited: BTreeSet<&TeamTaskId> = BTreeSet::new();
    for id in tasks.keys().copied() {
        visit_dfs(id, &tasks, &mut visiting, &mut visited, location)?;
    }
    Ok(())
}

fn visit_dfs<'a>(
    id: &'a TeamTaskId,
    tasks: &BTreeMap<&'a TeamTaskId, &'a TeamTaskSnapshot>,
    visiting: &mut BTreeSet<&'a TeamTaskId>,
    visited: &mut BTreeSet<&'a TeamTaskId>,
    location: &'static str,
) -> Result<(), TeamError> {
    if visiting.contains(id) {
        return Err(TeamError::new(
            TeamTaskGraphViolation::Cycle.to_error_code(),
            "acyclic task dependency graph",
            format!("task dependency cycle includes \"{id}\""),
            location,
            "break the dependency cycle before updating `blocked_by`",
        ));
    }
    if visited.contains(id) {
        return Ok(());
    }
    let Some(task) = tasks.get(id) else {
        return Ok(());
    };
    if task.status == TeamTaskStatus::Deleted {
        return Ok(());
    }
    visiting.insert(id);
    for blocker_id in &task.blocked_by {
        visit_dfs(blocker_id, tasks, visiting, visited, location)?;
    }
    visiting.remove(id);
    visited.insert(id);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_task(id: &str, status: TeamTaskStatus, blocked_by: &[&str]) -> TeamTaskSnapshot {
        TeamTaskSnapshot {
            id: TeamTaskId::new(id).unwrap(),
            revision: 1,
            subject: id.to_owned(),
            description: id.to_owned(),
            status,
            owner_id: None,
            owner_name: None,
            blocked_by: blocked_by
                .iter()
                .map(|b| TeamTaskId::new(*b).unwrap())
                .collect(),
            write_scopes: Vec::new(),
        }
    }

    #[test]
    fn graph_validator_detects_self_cycle_multi_hop_cycle_missing_and_duplicate() {
        let t1 = mk_task("task-1", TeamTaskStatus::Pending, &[]);
        let t2 = mk_task("task-2", TeamTaskStatus::Pending, &["task-1"]);
        let t3 = mk_task("task-3", TeamTaskStatus::Pending, &["task-2"]);
        assert!(assert_task_graph_candidate(&[t1.clone(), t2.clone()], &t3).is_ok());

        // 3-node cycle: task-1 blocked by task-3
        let cyclic_t1 = mk_task("task-1", TeamTaskStatus::Pending, &["task-3"]);
        assert_eq!(
            assert_task_graph_candidate(&[t1.clone(), t2.clone(), t3.clone()], &cyclic_t1)
                .unwrap_err()
                .code,
            TeamErrorCode::TeamTaskDependencyCycle
        );

        // Self-block
        let self_block = mk_task("task-1", TeamTaskStatus::Pending, &["task-1"]);
        assert_eq!(
            assert_task_graph_candidate(&[t1.clone()], &self_block)
                .unwrap_err()
                .code,
            TeamErrorCode::TeamTaskDependencyCycle
        );

        // Duplicate blocker
        let dup = mk_task("task-2", TeamTaskStatus::Pending, &["task-1", "task-1"]);
        assert_eq!(
            assert_task_graph_candidate(&[t1.clone()], &dup).unwrap_err().code,
            TeamErrorCode::TeamInvalidArgument
        );

        // Missing blocker
        let missing = mk_task("task-2", TeamTaskStatus::Pending, &["task-99"]);
        assert_eq!(
            assert_task_graph_candidate(&[t1], &missing).unwrap_err().code,
            TeamErrorCode::TeamTaskNotFound
        );
    }
}
