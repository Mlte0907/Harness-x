//! Pure task-view derivation: readiness and advisory write-scope overlap warnings.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/team/agent-team/src/task-view.ts:1-59` (`scopesOverlap`, `taskReady`,
//!     `projectTaskView`)

use std::collections::BTreeSet;

use crate::types::{TeamTaskSnapshot, TeamTaskStatus, TeamTaskView};

/// Whether two normalized file or directory prefixes overlap on path components (`task-view.ts:12-14`).
pub fn scopes_overlap(left: &str, right: &str) -> bool {
    left == right
        || left
            .strip_prefix(right)
            .is_some_and(|rest| rest.starts_with('/'))
        || right
            .strip_prefix(left)
            .is_some_and(|rest| rest.starts_with('/'))
}

/// Whether every current blocker of `task` has status [`TeamTaskStatus::Completed`]
/// (`task-view.ts:22-24`).
pub fn task_ready(tasks: &[TeamTaskSnapshot], task: &TeamTaskSnapshot) -> bool {
    task.blocked_by.iter().all(|blocker_id| {
        tasks
            .iter()
            .find(|candidate| &candidate.id == blocker_id)
            .is_some_and(|b| b.status == TeamTaskStatus::Completed)
    })
}

/// Return all currently ready (`pending` + all blockers `completed`) tasks in board order.
pub fn ready_tasks(tasks: &[TeamTaskSnapshot]) -> Vec<&TeamTaskSnapshot> {
    tasks
        .iter()
        .filter(|t| t.status == TeamTaskStatus::Pending && task_ready(tasks, t))
        .collect()
}

/// Derive one runtime-enriched [`TeamTaskView`] with readiness and advisory write-scope warnings
/// (`task-view.ts:36-59`).
///
/// Only `pending` and `in_progress` tasks emit warnings about overlapping `in_progress` sibling tasks.
pub fn project_task_view(tasks: &[TeamTaskSnapshot], task: &TeamTaskSnapshot) -> TeamTaskView {
    let mut warnings = BTreeSet::new();
    if matches!(
        task.status,
        TeamTaskStatus::Pending | TeamTaskStatus::InProgress
    ) {
        for other in tasks {
            if other.id == task.id || other.status != TeamTaskStatus::InProgress {
                continue;
            }
            let overlaps = task.write_scopes.iter().any(|left| {
                other
                    .write_scopes
                    .iter()
                    .any(|right| scopes_overlap(left, right))
            });
            if overlaps {
                warnings.insert(format!("write scopes overlap with {}", other.id));
            }
        }
    }
    TeamTaskView {
        id: task.id.clone(),
        revision: task.revision,
        subject: task.subject.clone(),
        description: task.description.clone(),
        status: task.status,
        blocked_by: task.blocked_by.clone(),
        write_scopes: task.write_scopes.clone(),
        owner_id: task.owner_id.clone(),
        owner_name: task.owner_name.clone(),
        ready: task.status == TeamTaskStatus::Pending && task_ready(tasks, task),
        write_scope_warnings: warnings.into_iter().collect(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::TeamTaskId;

    #[test]
    fn scope_overlap_and_task_readiness_view_match_upstream() {
        assert!(scopes_overlap("crates/a", "crates/a"));
        assert!(scopes_overlap("crates/a", "crates/a/src"));
        assert!(scopes_overlap("crates/a/src/lib.rs", "crates/a"));
        assert!(!scopes_overlap("crates/a", "crates/ab"));

        let t1 = TeamTaskSnapshot {
            id: TeamTaskId::new("task-1").unwrap(),
            revision: 2,
            subject: "first".to_owned(),
            description: "first".to_owned(),
            status: TeamTaskStatus::InProgress,
            owner_id: None,
            owner_name: None,
            blocked_by: Vec::new(),
            write_scopes: vec!["crates/harness-team".to_owned()],
        };
        let t2 = TeamTaskSnapshot {
            id: TeamTaskId::new("task-2").unwrap(),
            revision: 1,
            subject: "second".to_owned(),
            description: "second".to_owned(),
            status: TeamTaskStatus::Pending,
            owner_id: None,
            owner_name: None,
            blocked_by: vec![TeamTaskId::new("task-1").unwrap()],
            write_scopes: vec!["crates/harness-team/src/lib.rs".to_owned()],
        };
        let t3 = TeamTaskSnapshot {
            id: TeamTaskId::new("task-3").unwrap(),
            revision: 1,
            subject: "third".to_owned(),
            description: "third".to_owned(),
            status: TeamTaskStatus::Pending,
            owner_id: None,
            owner_name: None,
            blocked_by: Vec::new(),
            write_scopes: vec!["crates/other".to_owned()],
        };
        let all = [t1.clone(), t2.clone(), t3.clone()];

        let v2 = project_task_view(&all, &t2);
        assert!(!v2.ready);
        assert_eq!(v2.write_scope_warnings, vec!["write scopes overlap with task-1"]);

        let v3 = project_task_view(&all, &t3);
        assert!(v3.ready);
        assert!(v3.write_scope_warnings.is_empty());

        assert_eq!(ready_tasks(&all).len(), 1);
        assert_eq!(ready_tasks(&all)[0].id.as_str(), "task-3");
    }
}
