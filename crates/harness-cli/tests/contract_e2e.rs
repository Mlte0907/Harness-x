//! End-to-end contract verification suite (`M1-010`, plan §7) exercising the full HarnessX P0
//! spine: `AgentPresetRegistry` -> M1-001 `Loader::plan` -> `ToolsService` -> `ApprovalService` /
//! `CapabilityGate` -> `AgentLoop` (`MockProvider`) -> `ActiveSession` / `AppendOnlyLog` (`SimHost`).
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/preset/agent-preset-registry/src/index.ts` (preset selection & broken exclusion)
//!   - `upstream/dsh/packages/core/tools/src/pipeline.ts` (tool interception & approval outcomes)
//!   - `upstream/dsh/packages/interaction/user-approval/src/{index,types}.ts` (1:1 `asked`/`decided` pairs, `allowed-once` non-persistence, fail-closed `unavailable`)
//!   - `upstream/dsh/packages/core/agent-loop/src/agent.ts` (turn/step loop & `is_error` tool_result feedback)
//!   - `upstream/dsh/packages/boot/cmdline/src/index.ts` (`AppReady` never fires on failed boot)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/testing.txt:23-29` (deterministic in-memory replay over `SimHost`)
//!   - `docs/blood-design.md` §1–§6 & `AGENTS.md` §4 Invariants #1–#4
//! - **Own design (`own-design`)**:
//!   - Rust-side scripted contract suite verifying the P0 spine end-to-end with zero external
//!     dependencies and zero real filesystem/network I/O (cross-process Node DSH rc1 diffing is
//!     deferred; recorded in `docs/tasks/M1-batch4.yaml` `known_differences` and
//!     `docs/m1-acceptance.md`).

use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use harness_caps::{
    AnswererReply, ApprovalAnswerer, ApprovalAuditEvent, ApprovalLogSink, ApprovalOutcome,
    ApprovalPolicy, ApprovalService, Cap, CapabilityGate, FnApprovalAnswerer, FsCap,
    MemoryApprovalSink, SimHost,
};
use harness_cli::{
    run_headless, AppExit, AppReady, HeadlessBootOutcome, HeadlessRunConfig, HeadlessRunReport,
};
use harness_cordis::{
    AgentPresetRegistry, AgentPresetRegistryConfig, Inject, PresetDefinition, PresetEntryRow,
    PresetValue, ERR_PRESET_INVALID,
};
use harness_core::{
    AgentLogEntry, AgentLoop, AgentLoopConfig, FnAgentSink, MemoryToolSink, PreToolDecision,
    ToolDefinition, ToolDispatchOutcome, ToolErrorInfo, ToolExecutionSuccess, ToolGuardDenial,
    ToolLogSink, ToolRegistry, ToolsService, APPROVAL_REJECTED, APPROVAL_UNAVAILABLE,
};
use harness_llm::{
    CallConfig, CompletionRequest, CompletionResponse, ContentBlock, LlmError, LlmProvider,
    MockProvider, Role,
};
use harness_log::{ActiveSession, AppendOnlyLog, JsonlLog, MemoryLog, SessionEvent};
use harness_types::{ErrorCode, HarnessError, SafePath, SessionId, ToolCallId};

fn build_standard_registry() -> AgentPresetRegistry {
    let reg = AgentPresetRegistry::new(AgentPresetRegistryConfig::new().with_default("standard"));
    let _d1 = reg
        .register(
            PresetDefinition::new(
                "standard",
                [
                    PresetEntryRow::new("harness-agent")
                        .with_id("agent")
                        .with_inject(Inject::empty().require("llm").require("tools")),
                    PresetEntryRow::new("harness-tools")
                        .with_id("tools")
                        .with_provide(["tools"])
                        .with_inject(Inject::empty().require("llm")),
                    PresetEntryRow::new("harness-llm")
                        .with_id("llm")
                        .with_provide(["llm"]),
                ],
            )
            .with_name("Standard")
            .with_description("P0 coding spine preset")
            .with_order(1),
        )
        .unwrap();
    let _d2 = reg
        .register(
            PresetDefinition::with_raw_plugins(
                "broken",
                PresetValue::rows([PresetEntryRow::new("")]),
            )
            .with_name("Broken")
            .with_order(2),
        )
        .unwrap();
    reg
}

fn run_contract_script_over_jsonl(
    sim: Arc<SimHost>,
    log_path: SafePath,
) -> (HeadlessRunReport, Arc<MockProvider>, Arc<AtomicUsize>, CapabilityGate) {
    let registry = build_standard_registry();

    let mock = Arc::new(
        MockProvider::new("mock-deepseek")
            .with_model("deepseek-chat-mock")
            // Step 1: unauthorized write_file -> Rejected -> is_error=true feedback
            .with_tool_calls(
                Some("Step 1: attempting write_file"),
                vec![(
                    ToolCallId::new("call-1").unwrap(),
                    "write_file".to_owned(),
                    "step1".to_owned(),
                )],
            )
            // Step 2: unauthorized write_file -> AllowedOnce -> succeeds once
            .with_tool_calls(
                Some("Step 2: retrying write_file"),
                vec![(
                    ToolCallId::new("call-2").unwrap(),
                    "write_file".to_owned(),
                    "step2".to_owned(),
                )],
            )
            // Step 3: unauthorized write_file again -> Unavailable (proves AllowedOnce NOT reused!)
            .with_tool_calls(
                Some("Step 3: attempting write_file again"),
                vec![(
                    ToolCallId::new("call-3").unwrap(),
                    "write_file".to_owned(),
                    "step3".to_owned(),
                )],
            )
            // Step 4: pure tool `echo` (caps=[]) -> succeeds directly without approval
            .with_tool_calls(
                Some("Step 4: calling pure echo"),
                vec![(
                    ToolCallId::new("call-4").unwrap(),
                    "echo".to_owned(),
                    "ok".to_owned(),
                )],
            )
            // Step 5: final assistant summary
            .with_text("All steps settled cleanly."),
    );

    let write_runs = Arc::new(AtomicUsize::new(0));
    let write_runs_c = Arc::clone(&write_runs);
    let tools = vec![
        ToolDefinition::new("echo", "Pure echo tool (caps=[])", |r| {
            Ok(ToolExecutionSuccess::text(format!(
                "echo:{}",
                r.arguments.to_log_string()
            )))
        }),
        ToolDefinition::new("write_file", "Write file (requires Cap::Fs)", move |r| {
            write_runs_c.fetch_add(1, Ordering::SeqCst);
            Ok(ToolExecutionSuccess::text(format!(
                "wrote:{}",
                r.arguments.to_log_string()
            )))
        })
        .with_declared_caps([Cap::Fs]),
    ];

    let answers = Arc::new(Mutex::new(VecDeque::from([
        Ok(AnswererReply::Outcome(ApprovalOutcome::Rejected)),
        Ok(AnswererReply::Outcome(ApprovalOutcome::AllowedOnce)),
        Ok(AnswererReply::Outcome(ApprovalOutcome::Unavailable)),
    ])));
    let answers_c = Arc::clone(&answers);
    let answerer: Arc<dyn ApprovalAnswerer> = Arc::new(FnApprovalAnswerer::new(move |_| {
        answers_c
            .lock()
            .unwrap()
            .pop_front()
            .unwrap_or(Ok(AnswererReply::Delegate))
    }));

    let gate = CapabilityGate::deny_all("contract-agent");
    let log = JsonlLog::open(Arc::clone(&sim), log_path).unwrap();

    let outcome = run_headless(HeadlessRunConfig {
        argv: vec!["--profile".to_owned(), "standard".to_owned()],
        session_id: SessionId::new("contract-sess-1").unwrap(),
        prompt: "Execute scripted tool sequence".to_owned(),
        system_prompt: Some("Contract test system prompt".to_owned()),
        host: Arc::clone(&sim),
        log,
        clock: Arc::clone(&sim),
        preset_registry: registry,
        provider: Arc::clone(&mock) as Arc<dyn LlmProvider>,
        call_config: CallConfig::new("mock-deepseek", "deepseek-chat-mock"),
        gate: gate.clone(),
        tools,
        approval: Some((ApprovalPolicy::Ask, vec![answerer])),
        ready: None,
        exit: None,
        max_turns: 8,
    })
    .unwrap();

    let HeadlessBootOutcome::Completed(report) = outcome else {
        panic!("expected Completed headless run");
    };
    (report, mock, write_runs, gate)
}

#[test]
fn e2e_contract_full_pipeline_preset_loader_tools_approval_and_session_log() {
    let sim = Arc::new(SimHost::new(1_700_000_000_000));
    let log_path = SafePath::new("sessions/contract-e2e.jsonl").unwrap();

    let (report, mock, write_runs, gate) =
        run_contract_script_over_jsonl(Arc::clone(&sim), log_path);

    // 1. Preset selection & topological Loader::plan order.
    assert_eq!(report.preset_id, "standard");
    assert_eq!(report.mount_plan, vec!["llm", "tools", "agent"]);
    assert_eq!(report.turn_outcome.steps, 5);
    assert_eq!(report.turn_outcome.final_text, "All steps settled cleanly.");

    // 2. Unauthorized tool intercepted; allowed-once ran EXACTLY once and did NOT grant permanently.
    assert_eq!(write_runs.load(Ordering::SeqCst), 1);
    assert!(
        gate.granted_caps().is_empty(),
        "allowed-once must never persist a permanent Grant"
    );

    // 3. Approval audit events: strict 1:1 asked/decided pairs for calls 1..3; `echo` never asked.
    assert_eq!(report.approval_events.len(), 6);
    let expected_outcomes = [
        ("approval-req-1", "call-1", ApprovalOutcome::Rejected),
        ("approval-req-2", "call-2", ApprovalOutcome::AllowedOnce),
        ("approval-req-3", "call-3", ApprovalOutcome::Unavailable),
    ];
    for (idx, (req_id, call_id, outcome)) in expected_outcomes.iter().enumerate() {
        let asked = &report.approval_events[idx * 2];
        let decided = &report.approval_events[idx * 2 + 1];
        assert!(matches!(
            asked,
            ApprovalAuditEvent::Asked { id, tool_name, call_id: Some(cid), .. }
                if id.as_str() == *req_id && tool_name == "write_file" && cid.as_str() == *call_id
        ));
        assert!(matches!(
            decided,
            ApprovalAuditEvent::Decided { id, outcome: o }
                if id.as_str() == *req_id && o == outcome
        ));
    }

    // 4. Tool dispatch records match exact interception/success sequence.
    assert_eq!(report.tool_records.len(), 4);
    assert!(matches!(
        &report.tool_records[0].outcome,
        ToolDispatchOutcome::Intercepted { code, .. } if code == APPROVAL_REJECTED
    ));
    assert!(matches!(
        &report.tool_records[1].outcome,
        ToolDispatchOutcome::Succeeded(s) if s.value == "wrote:step2"
    ));
    assert!(matches!(
        &report.tool_records[2].outcome,
        ToolDispatchOutcome::Intercepted { code, .. } if code == APPROVAL_UNAVAILABLE
    ));
    assert!(matches!(
        &report.tool_records[3].outcome,
        ToolDispatchOutcome::Succeeded(s) if s.value == "echo:ok"
    ));

    // 5. Model-visible tool results fed back into subsequent provider requests match is_error contract.
    let requests = mock.recorded_requests();
    assert_eq!(requests.len(), 5);
    let last_tool_results: Vec<(String, bool, String)> = requests[4]
        .messages
        .iter()
        .flat_map(|m| m.content.iter())
        .filter_map(|b| match b {
            ContentBlock::ToolResult {
                tool_call_id,
                content,
                is_error,
            } => Some((tool_call_id.as_str().to_owned(), *is_error, content.clone())),
            _ => None,
        })
        .collect();
    assert_eq!(last_tool_results.len(), 4);
    assert_eq!(last_tool_results[0].0, "call-1");
    assert!(last_tool_results[0].1, "rejected call must feed back is_error=true");
    assert!(last_tool_results[0].2.contains("rejected"));

    assert_eq!(last_tool_results[1].0, "call-2");
    assert!(!last_tool_results[1].1, "allowed-once call must feed back is_error=false");
    assert_eq!(last_tool_results[1].2, "wrote:step2");

    assert_eq!(last_tool_results[2].0, "call-3");
    assert!(last_tool_results[2].1, "third call without approval must feed back is_error=true");
    assert!(last_tool_results[2].2.contains("no approval answerer"));

    assert_eq!(last_tool_results[3].0, "call-4");
    assert!(!last_tool_results[3].1, "pure tool echo must succeed with is_error=false");
    assert_eq!(last_tool_results[3].2, "echo:ok");

    // 6. Session log events have contiguous monotonic seq 0..N and exact event type sequence.
    for (idx, ev) in report.session_events.iter().enumerate() {
        assert_eq!(ev.seq(), idx as u64, "session log seq must be contiguous");
    }
    let event_types: Vec<&str> = report
        .session_events
        .iter()
        .map(SessionEvent::event_type)
        .collect();
    assert_eq!(
        event_types,
        vec![
            "session/started",
            "message/appended",   // system
            "message/appended",   // user
            "message/appended",   // assistant step 1 (tool_use call-1)
            "approval/recorded",  // call-1 rejected
            "tool/call",          // call-1 intercepted
            "message/appended",   // tool_result call-1 (is_error=true)
            "message/appended",   // assistant step 2 (tool_use call-2)
            "approval/recorded",  // call-2 allowed-once
            "tool/call",          // call-2 succeeded
            "message/appended",   // tool_result call-2 (is_error=false)
            "message/appended",   // assistant step 3 (tool_use call-3)
            "approval/recorded",  // call-3 unavailable
            "tool/call",          // call-3 intercepted
            "message/appended",   // tool_result call-3 (is_error=true)
            "message/appended",   // assistant step 4 (tool_use call-4)
            "tool/call",          // call-4 echo succeeded (no approval)
            "message/appended",   // tool_result call-4 (is_error=false)
            "message/appended",   // assistant step 5 (final text)
            "session/closed",
        ]
    );
}

#[test]
fn e2e_contract_unauthorized_without_approval_seam_intercepts_and_feeds_is_error() {
    let registry = build_standard_registry();
    let executed = Arc::new(AtomicBool::new(false));
    let executed_c = Arc::clone(&executed);
    let tools = vec![ToolDefinition::new("write_file", "Needs Cap::Fs", move |_| {
        executed_c.store(true, Ordering::SeqCst);
        Ok(ToolExecutionSuccess::text("must not run"))
    })
    .with_declared_caps([Cap::Fs])];

    let mock = Arc::new(
        MockProvider::new("mock")
            .with_tool_calls(
                None,
                vec![(
                    ToolCallId::new("c-deny").unwrap(),
                    "write_file".to_owned(),
                    "secret.txt".to_owned(),
                )],
            )
            .with_text("Observed denial."),
    );

    let outcome = run_headless(HeadlessRunConfig {
        argv: vec![],
        session_id: SessionId::new("sess-deny-only").unwrap(),
        prompt: "write without approval seam".to_owned(),
        system_prompt: None,
        host: Arc::new(SimHost::new(500)),
        log: MemoryLog::new(),
        clock: SimHost::new(500),
        preset_registry: registry,
        provider: Arc::clone(&mock) as Arc<dyn LlmProvider>,
        call_config: CallConfig::new("mock", "mock-model"),
        gate: CapabilityGate::deny_all("agent"),
        tools,
        approval: None,
        ready: None,
        exit: None,
        max_turns: 4,
    })
    .unwrap();

    assert!(!executed.load(Ordering::SeqCst), "unauthorized tool body must never execute");
    let HeadlessBootOutcome::Completed(report) = outcome else {
        panic!("expected Completed");
    };
    assert_eq!(report.tool_records.len(), 1);
    assert!(matches!(
        &report.tool_records[0].outcome,
        ToolDispatchOutcome::Intercepted { code, .. } if code == "CAPABILITY_DENIED"
    ));

    let reqs = mock.recorded_requests();
    assert_eq!(reqs.len(), 2);
    let tr = reqs[1]
        .messages
        .iter()
        .find(|m| m.role == Role::Tool)
        .expect("is_error tool_result fed back to model");
    assert!(matches!(
        tr.content.first(),
        Some(ContentBlock::ToolResult { tool_call_id, content, is_error: true })
            if tool_call_id.as_str() == "c-deny" && content.contains("CAPABILITY_DENIED")
    ));
}

#[test]
fn e2e_contract_broken_preset_is_visible_in_roster_but_unselectable() {
    let registry = build_standard_registry();
    let roster = registry.roster();
    let broken_row = roster
        .presets
        .iter()
        .find(|r| r.id == "broken")
        .expect("broken preset must remain visible in roster");
    assert!(!broken_row.is_default);
    assert!(broken_row.broken.is_some());

    let ready = AppReady::new();
    let ready_fired = Arc::new(AtomicBool::new(false));
    let ready_fired_c = Arc::clone(&ready_fired);
    let _disp = ready.on_ready(move || ready_fired_c.store(true, Ordering::SeqCst));
    let exit = AppExit::new();
    let mock = Arc::new(MockProvider::new("mock").with_text("must never run"));

    let err = run_headless(HeadlessRunConfig {
        argv: vec!["--profile".to_owned(), "broken".to_owned()],
        session_id: SessionId::new("sess-broken").unwrap(),
        prompt: "hi".to_owned(),
        system_prompt: None,
        host: Arc::new(SimHost::new(0)),
        log: MemoryLog::new(),
        clock: SimHost::new(0),
        preset_registry: registry,
        provider: Arc::clone(&mock) as Arc<dyn LlmProvider>,
        call_config: CallConfig::new("mock", "mock-model"),
        gate: CapabilityGate::deny_all("agent"),
        tools: vec![],
        approval: None,
        ready: Some(ready.clone()),
        exit: Some(exit.clone()),
        max_turns: 4,
    })
    .unwrap_err();

    assert_eq!(err.code, ErrorCode::InvalidInput);
    assert!(err.found.contains(ERR_PRESET_INVALID));
    assert!(ready.is_failed());
    assert!(!ready_fired.load(Ordering::SeqCst));
    assert_eq!(exit.requested_codes(), vec![1]);
    assert!(mock.recorded_requests().is_empty());
}

/// Custom `LlmProvider` wrapper that inspects the live `ActiveSession` append-only log inside
/// `complete()` BEFORE returning, asserting Invariant #1: every model-visible message in
/// `request.messages` was already committed to the session log prior to model visibility.
struct InvariantOneCheckingProvider {
    inner: Arc<MockProvider>,
    session: Arc<Mutex<Option<ActiveSession<MemoryLog, SimHost>>>>,
    checks_passed: AtomicUsize,
}

impl LlmProvider for InvariantOneCheckingProvider {
    fn provider_id(&self) -> &str {
        self.inner.provider_id()
    }

    fn complete(&self, request: &CompletionRequest) -> Result<CompletionResponse, LlmError> {
        let logged_message_ids: Vec<String> = {
            let guard = self.session.lock().unwrap();
            let active = guard.as_ref().expect("ActiveSession open during model call");
            active
                .log()
                .replay()
                .unwrap()
                .into_iter()
                .filter_map(|ev| match ev {
                    SessionEvent::MessageAppended { message_id, .. } => {
                        Some(message_id.into_inner())
                    }
                    _ => None,
                })
                .collect()
        };

        // Every single message entering the model MUST already be durably logged in order!
        let request_ids: Vec<String> = request
            .messages
            .iter()
            .map(|m| m.id.as_str().to_owned())
            .collect();
        assert_eq!(
            logged_message_ids, request_ids,
            "Invariant #1 violated: model saw messages not yet committed to append-only SessionLog"
        );
        self.checks_passed.fetch_add(1, Ordering::SeqCst);
        self.inner.complete(request)
    }
}

#[test]
fn e2e_contract_invariant1_log_committed_before_model_sees_context() {
    let clock = SimHost::new(10_000);
    let session = Arc::new(Mutex::new(Some(
        ActiveSession::start(
            SessionId::new("sess-inv1").unwrap(),
            MemoryLog::new(),
            clock,
        )
        .unwrap(),
    )));

    let session_for_sink = Arc::clone(&session);
    let agent_sink = Arc::new(FnAgentSink::new(move |entry| {
        if let AgentLogEntry::MessageCommitted { message, .. } = entry {
            let mut guard = session_for_sink.lock().unwrap();
            let active = guard.as_mut().unwrap();
            active.append_message(message.id.clone(), message.role.as_str(), "logged")?;
        }
        Ok(())
    }));

    let tool_sink = Arc::new(MemoryToolSink::new());
    let tools = ToolsService::new(tool_sink);
    tools
        .register(
            ToolDefinition::new("restricted", "Needs Fs", |_| {
                Ok(ToolExecutionSuccess::text("nope"))
            })
            .with_declared_caps([Cap::Fs]),
        )
        .unwrap();

    let inner_mock = Arc::new(
        MockProvider::new("mock")
            .with_tool_calls(
                Some("Calling restricted tool"),
                vec![(
                    ToolCallId::new("c1").unwrap(),
                    "restricted".to_owned(),
                    "x".to_owned(),
                )],
            )
            .with_text("Recovered after denial"),
    );

    let checking_provider = Arc::new(InvariantOneCheckingProvider {
        inner: Arc::clone(&inner_mock),
        session: Arc::clone(&session),
        checks_passed: AtomicUsize::new(0),
    });

    let cfg = AgentLoopConfig::new(CallConfig::new("mock", "mock-model"))
        .with_system_prompt("System prompt")
        .with_max_turns(4);
    let mut agent = AgentLoop::new(
        cfg,
        Arc::clone(&checking_provider) as Arc<dyn LlmProvider>,
        tools,
        agent_sink,
    )
    .unwrap();

    let gate = CapabilityGate::deny_all("agent");
    let outcome = agent.run_text_turn("User request", &gate).unwrap();
    assert_eq!(outcome.final_text, "Recovered after denial");
    assert_eq!(
        checking_provider.checks_passed.load(Ordering::SeqCst),
        2,
        "both model calls must have passed Invariant #1 log-before-model-visibility check"
    );

    let _summary = agent.close();
    let closed = session.lock().unwrap().take().unwrap().finish().unwrap();
    assert!(closed.replay().unwrap().len() >= 6);

    // Also verify fail-closed: if the log sink fails before a user message commits, the model
    // provider is NEVER invoked.
    let failing_sink = Arc::new(FnAgentSink::new(|entry| {
        if matches!(entry, AgentLogEntry::MessageCommitted { .. }) {
            return Err(HarnessError::new(
                ErrorCode::IoError,
                "append-only log writable",
                "simulated log write failure",
                "test::inv1::failing_sink",
                "restore log backend",
            ));
        }
        Ok(())
    }));
    let uncalled_mock = Arc::new(MockProvider::new("mock").with_text("must not be called"));
    let mut failing_loop = AgentLoop::new(
        AgentLoopConfig::new(CallConfig::new("mock", "mock-model")),
        Arc::clone(&uncalled_mock) as Arc<dyn LlmProvider>,
        ToolsService::new(Arc::new(MemoryToolSink::new())),
        failing_sink,
    )
    .unwrap();
    let err = failing_loop.run_text_turn("hello", &gate).unwrap_err();
    assert_eq!(err.code, ErrorCode::IoError);
    assert!(
        uncalled_mock.recorded_requests().is_empty(),
        "model must NEVER see an unlogged message"
    );
    let _ = failing_loop.close();
}

#[test]
fn e2e_contract_deterministic_replay_two_runs_byte_identical() {
    let path1 = SafePath::new("sessions/run1.jsonl").unwrap();
    let path2 = SafePath::new("sessions/run2.jsonl").unwrap();
    let sim1 = Arc::new(SimHost::new(1_700_000_000_000));
    let sim2 = Arc::new(SimHost::new(1_700_000_000_000));

    let (report1, _, _, _) = run_contract_script_over_jsonl(Arc::clone(&sim1), path1.clone());
    let (report2, _, _, _) = run_contract_script_over_jsonl(Arc::clone(&sim2), path2.clone());

    assert_eq!(report1.preset_id, report2.preset_id);
    assert_eq!(report1.mount_plan, report2.mount_plan);
    assert_eq!(report1.turn_outcome, report2.turn_outcome);
    assert_eq!(report1.loop_summary, report2.loop_summary);
    assert_eq!(report1.approval_events, report2.approval_events);
    assert_eq!(report1.tool_records, report2.tool_records);
    assert_eq!(report1.agent_entries, report2.agent_entries);
    assert_eq!(report1.session_events, report2.session_events);
    assert_eq!(report1.render_summary(), report2.render_summary());

    // Persisted JSONL bytes on SimHost must also match byte-for-byte!
    let jsonl1 = sim1.read_to_string(&path1).unwrap();
    let jsonl2 = sim2.read_to_string(&path2).unwrap();
    assert!(!jsonl1.is_empty());
    assert_eq!(jsonl1, jsonl2, "persisted JSONL logs must be byte-for-byte identical");
}

#[test]
fn e2e_contract_static_deny_and_guard_precede_approval_in_agent_loop() {
    let approval_sink = Arc::new(MemoryApprovalSink::new());
    let answerer_calls = Arc::new(AtomicUsize::new(0));
    let answerer_calls_c = Arc::clone(&answerer_calls);
    let approval = Arc::new(
        ApprovalService::new(Arc::clone(&approval_sink) as Arc<dyn ApprovalLogSink>)
            .with_answerer(Arc::new(FnApprovalAnswerer::new(move |_| {
                answerer_calls_c.fetch_add(1, Ordering::SeqCst);
                Ok(AnswererReply::Outcome(ApprovalOutcome::AllowedOnce))
            }))),
    );

    let tool_sink = Arc::new(MemoryToolSink::new());
    let tools = ToolsService::new(Arc::clone(&tool_sink) as Arc<dyn ToolLogSink>)
        .with_approval(approval);
    tools
        .register(
            ToolDefinition::new("danger_op", "Needs Process cap", |_| {
                Ok(ToolExecutionSuccess::text("executed"))
            })
            .with_declared_caps([Cap::Process]),
        )
        .unwrap();
    let _pre = tools.add_pre_hook(|r| {
        if r.arguments.as_text() == Some("pre-blocked") {
            PreToolDecision::deny_with_info(
                "blocked statically",
                ToolErrorInfo::new("PolicyError", "STATIC_DENY"),
            )
        } else {
            PreToolDecision::Allow
        }
    });
    let _guard = tools.guard(|r| {
        if r.arguments.as_text() == Some("guard-blocked") {
            Some(ToolGuardDenial::with_info(
                "blocked by guard",
                ToolErrorInfo::new("GuardError", "GUARD_DENY"),
            ))
        } else {
            None
        }
    });

    let mock = Arc::new(
        MockProvider::new("mock")
            .with_tool_calls(
                None,
                vec![
                    (
                        ToolCallId::new("c1").unwrap(),
                        "danger_op".to_owned(),
                        "pre-blocked".to_owned(),
                    ),
                    (
                        ToolCallId::new("c2").unwrap(),
                        "danger_op".to_owned(),
                        "guard-blocked".to_owned(),
                    ),
                ],
            )
            .with_text("Both blocked without prompting."),
    );

    let mut agent = AgentLoop::new(
        AgentLoopConfig::new(CallConfig::new("mock", "mock-model")),
        Arc::clone(&mock) as Arc<dyn LlmProvider>,
        tools,
        Arc::new(harness_core::MemoryAgentSink::new()),
    )
    .unwrap();

    let gate = CapabilityGate::deny_all("agent");
    let out = agent.run_text_turn("run blocked ops", &gate).unwrap();
    assert_eq!(out.final_text, "Both blocked without prompting.");
    assert_eq!(
        answerer_calls.load(Ordering::SeqCst),
        0,
        "approval answerer must NOT be called when static Deny or ToolGuard rejects"
    );
    assert!(approval_sink.is_empty());
    assert_eq!(tool_sink.len(), 2);
    let _ = agent.close();
}
