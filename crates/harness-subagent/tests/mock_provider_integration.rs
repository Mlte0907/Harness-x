//! Integration tests for `harness-subagent` with mock providers, rollback, and bounded-timeout
//! concurrent activation stress.

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{mpsc, Arc};
use std::time::Duration;

use harness_subagent::{
    ResolvedSubagentStartRequest, SubagentActivationSpec, SubagentCapabilities, SubagentCapacity,
    SubagentDeliveryPolicy, SubagentError, SubagentErrorCode, SubagentLifecycleEvent,
    SubagentProvider, SubagentResult, SubagentRunHandle, SubagentRuntime, SubagentRuntimeConfig,
    SubagentStopReason,
};
use harness_types::SessionId;

struct FailingStartProvider;

impl SubagentProvider for FailingStartProvider {
    fn name(&self) -> &str {
        "flaky-ext"
    }
    fn capabilities(&self) -> SubagentCapabilities {
        SubagentCapabilities::default()
    }
    fn inherits_parent_context(&self) -> bool {
        false
    }
    fn start(
        &self,
        _request: &ResolvedSubagentStartRequest,
    ) -> Result<Box<dyn SubagentRunHandle>, SubagentError> {
        Err(SubagentError::new(
            SubagentErrorCode::ActivationTeardownFailed,
            "successful mock provider start",
            "simulated startup failure",
            "tests::FailingStartProvider::start",
            "retry with healthy provider",
        ))
    }
}

struct MockHandle {
    id: SessionId,
    fail_dispose: bool,
    disposed: Arc<AtomicBool>,
}

impl SubagentRunHandle for MockHandle {
    fn id(&self) -> &SessionId {
        &self.id
    }
    fn result(&self) -> Result<SubagentResult, SubagentError> {
        Ok(SubagentResult::completed(vec!["mock ok".to_owned()]))
    }
    fn dispose(&self) -> Result<(), SubagentError> {
        self.disposed.store(true, Ordering::SeqCst);
        if self.fail_dispose {
            return Err(SubagentError::new(
                SubagentErrorCode::ActivationTeardownFailed,
                "clean dispose",
                "mock teardown error",
                "tests::MockHandle::dispose",
                "retry teardown",
            ));
        }
        Ok(())
    }
}

struct CountingExternalProvider {
    counter: AtomicUsize,
    fail_dispose: bool,
    disposed: Arc<AtomicBool>,
}

impl SubagentProvider for CountingExternalProvider {
    fn name(&self) -> &str {
        "counting-ext"
    }
    fn capabilities(&self) -> SubagentCapabilities {
        SubagentCapabilities::default()
    }
    fn inherits_parent_context(&self) -> bool {
        false
    }
    fn start(
        &self,
        _request: &ResolvedSubagentStartRequest,
    ) -> Result<Box<dyn SubagentRunHandle>, SubagentError> {
        let idx = self.counter.fetch_add(1, Ordering::SeqCst) + 1;
        Ok(Box::new(MockHandle {
            id: SessionId::new(format!("ext-child-{idx}")).unwrap(),
            fail_dispose: self.fail_dispose,
            disposed: Arc::clone(&self.disposed),
        }))
    }
}

#[test]
fn failed_provider_start_rolls_back_capacity_slot_and_name_reservation() {
    let rt = SubagentRuntime::new(SubagentRuntimeConfig {
        max_depth: 2,
        max_active_subagents: 1,
    })
    .unwrap();
    let root = SessionId::new("root-rb").unwrap();
    rt.register_root(root.clone(), "/ws", None).unwrap();
    let _reg1 = rt.register_provider(Arc::new(FailingStartProvider)).unwrap();
    let disposed = Arc::new(AtomicBool::new(false));
    let _reg2 = rt
        .register_provider(Arc::new(CountingExternalProvider {
            counter: AtomicUsize::new(0),
            fail_dispose: true,
            disposed: Arc::clone(&disposed),
        }))
        .unwrap();

    // Failing start must NOT leak capacity slot or sibling name "worker"
    let err = rt
        .start_activation(SubagentActivationSpec {
            provider: "flaky-ext".to_owned(),
            label: "flaky".to_owned(),
            name: Some("worker".to_owned()),
            child_id: None,
            delivery: SubagentDeliveryPolicy::Parent,
            cwd: None,
            agent_preset: None,
            prompt: vec!["try".to_owned()],
            parent_id: root.clone(),
            agent_options: None,
            max_depth: None,
        })
        .unwrap_err();
    assert_eq!(err.code, SubagentErrorCode::ActivationTeardownFailed);
    assert_eq!(
        rt.capacity_of(&root).unwrap(),
        SubagentCapacity {
            running: 0,
            limit: 1
        }
    );

    // Same name "worker" and sole capacity slot are immediately reusable
    let act = rt
        .start_activation(SubagentActivationSpec {
            provider: "counting-ext".to_owned(),
            label: "healthy".to_owned(),
            name: Some("worker".to_owned()),
            child_id: None,
            delivery: SubagentDeliveryPolicy::Parent,
            cwd: None,
            agent_preset: None,
            prompt: vec!["go".to_owned()],
            parent_id: root.clone(),
            agent_options: None,
            max_depth: None,
        })
        .unwrap();
    assert_eq!(act.name(), "worker");

    // Teardown failure still releases capacity slot and emits subagent/end with stop_reason=Error
    let teardown_err = act.dispose().unwrap_err();
    assert_eq!(teardown_err.code, SubagentErrorCode::ActivationTeardownFailed);
    assert!(disposed.load(Ordering::SeqCst));
    assert_eq!(rt.capacity_of(&root).unwrap().running, 0);
    let end_events: Vec<_> = rt
        .lifecycle()
        .events()
        .into_iter()
        .filter_map(|e| match e {
            SubagentLifecycleEvent::End(info) => Some(info),
            _ => None,
        })
        .collect();
    assert_eq!(end_events.len(), 1);
    assert_eq!(end_events[0].stop_reason, SubagentStopReason::Error);
}

#[test]
fn concurrent_starts_respect_capacity_and_unique_auto_names_with_timeout_guard() {
    let rt = SubagentRuntime::new(SubagentRuntimeConfig {
        max_depth: 1,
        max_active_subagents: 3,
    })
    .unwrap();
    let root = SessionId::new("root-conc").unwrap();
    rt.register_root(root.clone(), "/ws", None).unwrap();
    let disposed = Arc::new(AtomicBool::new(false));
    let _reg = rt
        .register_provider(Arc::new(CountingExternalProvider {
            counter: AtomicUsize::new(0),
            fail_dispose: false,
            disposed,
        }))
        .unwrap();

    let (tx, rx) = mpsc::channel();
    let mut handles = Vec::new();
    for _ in 0..6 {
        let rt_c = Arc::clone(&rt);
        let root_c = root.clone();
        let tx_c = tx.clone();
        handles.push(std::thread::spawn(move || {
            let res = rt_c.start_activation(SubagentActivationSpec {
                provider: "counting-ext".to_owned(),
                label: "parallel".to_owned(),
                name: None,
                child_id: None,
                delivery: SubagentDeliveryPolicy::Parent,
                cwd: None,
                agent_preset: None,
                prompt: vec!["work".to_owned()],
                parent_id: root_c,
                agent_options: None,
                max_depth: None,
            });
            let _ = tx_c.send(res);
        }));
    }
    drop(tx);

    let mut started = Vec::new();
    let mut limit_errors = 0usize;
    for _ in 0..6 {
        let item = rx
            .recv_timeout(Duration::from_secs(5))
            .expect("concurrent worker must complete within 5s timeout guard");
        match item {
            Ok(act) => started.push(act),
            Err(e) if e.code == SubagentErrorCode::ActivationLimitReached => limit_errors += 1,
            Err(e) => panic!("unexpected error: {e}"),
        }
    }
    for h in handles {
        h.join().expect("worker thread must not panic");
    }

    assert_eq!(started.len(), 3);
    assert_eq!(limit_errors, 3);
    let mut names: Vec<String> = started.iter().map(|a| a.name().to_owned()).collect();
    names.sort();
    assert_eq!(names, vec!["agent-1", "agent-2", "agent-3"]);

    for act in started {
        let res = act.dispose().unwrap();
        assert_eq!(res.output, vec!["mock ok"]);
    }
    assert_eq!(rt.capacity_of(&root).unwrap().running, 0);
}
