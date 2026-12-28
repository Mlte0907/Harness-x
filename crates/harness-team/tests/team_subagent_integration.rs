//! Integration tests wiring `harness-team` with `harness-subagent` (`SubagentAssigneeResolver`),
//! verifying continuable vs external assignee resolution, concurrent CAS contention with timeout
//! guard, and append-only journal replay consistency.

use std::sync::{mpsc, Arc};
use std::time::Duration;

use harness_subagent::{
    ResolvedSubagentStartRequest, SubagentActivationSpec, SubagentCapabilities,
    SubagentDeliveryPolicy, SubagentError, SubagentProvider, SubagentResult, SubagentRunHandle,
    SubagentRuntime, SubagentRuntimeConfig,
};
use harness_team::{
    replay_team_events, team_projection_view, CreateTeamTaskRequest, SubagentAssigneeResolver,
    TeamCaller, TeamConfig, TeamErrorCode, TeamTaskAction, TeamTaskBoard, TeamTaskStatus,
    UpdateTeamTaskRequest,
};
use harness_types::SessionId;

struct LocalSpawnProvider;

impl SubagentProvider for LocalSpawnProvider {
    fn name(&self) -> &str {
        "spawn"
    }
    fn capabilities(&self) -> SubagentCapabilities {
        SubagentCapabilities {
            agent_options: true,
            agent_preset: true,
            depth_limit: true,
        }
    }
    fn inherits_parent_context(&self) -> bool {
        false
    }
    fn continuable(&self) -> bool {
        true
    }
}

struct ExtRun(SessionId);

impl SubagentRunHandle for ExtRun {
    fn id(&self) -> &SessionId {
        &self.0
    }
    fn result(&self) -> Result<SubagentResult, SubagentError> {
        Ok(SubagentResult::completed(vec!["ok".to_owned()]))
    }
    fn dispose(&self) -> Result<(), SubagentError> {
        Ok(())
    }
}

struct ExtProvider;

impl SubagentProvider for ExtProvider {
    fn name(&self) -> &str {
        "ext"
    }
    fn capabilities(&self) -> SubagentCapabilities {
        SubagentCapabilities::default()
    }
    fn inherits_parent_context(&self) -> bool {
        false
    }
    fn start(
        &self,
        _req: &ResolvedSubagentStartRequest,
    ) -> Result<Box<dyn SubagentRunHandle>, SubagentError> {
        Ok(Box::new(ExtRun(SessionId::new("ext-child-1").unwrap())))
    }
}

#[test]
fn team_reassign_resolves_continuable_subagent_and_rejects_external_child() {
    let rt = SubagentRuntime::new(SubagentRuntimeConfig::default()).unwrap();
    let root_id = SessionId::new("lead-session").unwrap();
    rt.register_root(root_id.clone(), "/repo", None).unwrap();
    let _r1 = rt.register_provider(Arc::new(LocalSpawnProvider)).unwrap();
    let _r2 = rt.register_provider(Arc::new(ExtProvider)).unwrap();

    let local_child = rt
        .start_activation(SubagentActivationSpec {
            provider: "spawn".to_owned(),
            label: "backend work".to_owned(),
            name: Some("backend".to_owned()),
            child_id: None,
            delivery: SubagentDeliveryPolicy::Parent,
            cwd: None,
            agent_preset: None,
            prompt: vec!["implement api".to_owned()],
            parent_id: root_id.clone(),
            agent_options: None,
            max_depth: None,
        })
        .unwrap();

    let ext_child = rt
        .start_activation(SubagentActivationSpec {
            provider: "ext".to_owned(),
            label: "external run".to_owned(),
            name: Some("runner".to_owned()),
            child_id: None,
            delivery: SubagentDeliveryPolicy::Parent,
            cwd: None,
            agent_preset: None,
            prompt: vec!["lint".to_owned()],
            parent_id: root_id.clone(),
            agent_options: None,
            max_depth: None,
        })
        .unwrap();

    let board = TeamTaskBoard::new(
        root_id.clone(),
        TeamConfig {
            default_enabled: true,
            max_tasks: 32,
        },
        Arc::new(SubagentAssigneeResolver::new(Arc::clone(&rt))),
    )
    .unwrap();
    let lead = TeamCaller::lead(root_id.clone());

    let task = board
        .create(
            &lead,
            CreateTeamTaskRequest {
                subject: "Build endpoint".to_owned(),
                description: "Add /health".to_owned(),
                blocked_by: Vec::new(),
                write_scopes: vec!["src/api".to_owned()],
            },
        )
        .unwrap();

    // External child cannot be assigned a task (`TEAM_MEMBER_NOT_FOUND`)
    let ext_err = board
        .update(
            &lead,
            UpdateTeamTaskRequest {
                task_id: task.id.clone(),
                expected_revision: 1,
                action: TeamTaskAction::Reassign,
                subject: None,
                description: None,
                blocked_by: None,
                write_scopes: None,
                owner: Some(ext_child.child_id().clone()),
            },
        )
        .unwrap_err();
    assert_eq!(ext_err.code, TeamErrorCode::TeamMemberNotFound);

    // Continuable child resolves with its slash path ("backend")
    let assigned = board
        .update(
            &lead,
            UpdateTeamTaskRequest {
                task_id: task.id.clone(),
                expected_revision: 1,
                action: TeamTaskAction::Reassign,
                subject: None,
                description: None,
                blocked_by: None,
                write_scopes: None,
                owner: Some(local_child.child_id().clone()),
            },
        )
        .unwrap();
    assert_eq!(assigned.owner_name.as_deref(), Some("backend"));
    assert_eq!(assigned.status, TeamTaskStatus::InProgress);

    // Clean up activations and verify replay matches incremental projection
    let _ = local_child.dispose();
    let _ = ext_child.dispose();
    let events = board.events().unwrap();
    let replayed = replay_team_events(&root_id, 0, &events);
    assert_eq!(replayed, board.incremental_projection_state().unwrap());
    assert_eq!(
        team_projection_view(&replayed),
        board.projection_view().unwrap()
    );
}

#[test]
fn concurrent_cas_claims_allow_exact_single_winner_with_timeout_guard() {
    let root_id = SessionId::new("lead-cas").unwrap();
    let board = Arc::new(
        TeamTaskBoard::new(
            root_id.clone(),
            TeamConfig {
                default_enabled: true,
                max_tasks: 16,
            },
            Arc::new(harness_team::StaticAssigneeResolver::new()),
        )
        .unwrap(),
    );
    let lead = TeamCaller::lead(root_id.clone());
    let task = board
        .create(
            &lead,
            CreateTeamTaskRequest {
                subject: "Contended task".to_owned(),
                description: "Only one worker may claim".to_owned(),
                blocked_by: Vec::new(),
                write_scopes: Vec::new(),
            },
        )
        .unwrap();

    let (tx, rx) = mpsc::channel();
    let mut handles = Vec::new();
    for i in 1..=6 {
        let board_c = Arc::clone(&board);
        let task_id = task.id.clone();
        let tx_c = tx.clone();
        handles.push(std::thread::spawn(move || {
            let caller = TeamCaller::teammate(
                SessionId::new(format!("w-{i}")).unwrap(),
                Some(format!("worker-{i}")),
            );
            let res = board_c.update(
                &caller,
                UpdateTeamTaskRequest {
                    task_id,
                    expected_revision: 1,
                    action: TeamTaskAction::Claim,
                    subject: None,
                    description: None,
                    blocked_by: None,
                    write_scopes: None,
                    owner: None,
                },
            );
            let _ = tx_c.send(res);
        }));
    }
    drop(tx);

    let mut wins = 0usize;
    let mut stale = 0usize;
    for _ in 0..6 {
        let item = rx
            .recv_timeout(Duration::from_secs(5))
            .expect("CAS worker must finish within 5s timeout guard");
        match item {
            Ok(v) => {
                assert_eq!(v.revision, 2);
                wins += 1;
            }
            Err(e) if e.code == TeamErrorCode::TeamTaskStaleRevision => stale += 1,
            Err(e) => panic!("unexpected error: {e}"),
        }
    }
    for h in handles {
        h.join().expect("CAS thread must not panic");
    }

    assert_eq!(wins, 1);
    assert_eq!(stale, 5);
    assert_eq!(
        board.incremental_projection_state().unwrap(),
        board.replay_projection_state().unwrap()
    );
}
