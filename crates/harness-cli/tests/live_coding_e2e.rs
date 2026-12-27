//! End-to-end tests (`M1.5-003`) driving a real temporary workspace directory via `LiveHost`,
//! capability-declared coding tools (`fs_read`, `fs_write`, `fs_edit`, `shell`), `AgentLoop`
//! (`MockProvider`), `JsonlLog`, and `CapabilityGate` / `ApprovalService`.
//!
//! Verifies:
//! 1. Real temp-dir coding workflow: unauthorized `fs_write` intercepted (file NOT created) ->
//!    authorized `fs_write` -> `fs_edit` -> `fs_read` -> `shell` verification on disk.
//! 2. Invariant #1: every model-visible message is durably logged to `JsonlLog` BEFORE the model
//!    sees it.
//! 3. Path escape (`../`, `/abs/path`) and symlink escape (symlink file & symlink dir pointing
//!    outside workspace) are rejected without touching external files.
//! 4. Unauthorized tool body never executes when `CapabilityGate` denies `Cap::Fs` / `Cap::Process`.
//! 5. `shell` enforces execution timeout and output truncation.

use std::collections::VecDeque;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use harness_caps::{
    AnswererReply, ApprovalAnswerer, ApprovalOutcome, ApprovalPolicy, Cap, CapabilityGate,
    FnApprovalAnswerer, FsCap, Grant, LiveHost,
};
use harness_cli::{
    coding_tools, run_headless, CodingToolsConfig, HeadlessBootOutcome, HeadlessRunConfig,
};
use harness_cordis::{
    AgentPresetRegistry, AgentPresetRegistryConfig, Inject, PresetDefinition, PresetEntryRow,
};
use harness_core::{
    AgentLogEntry, AgentLoop, AgentLoopConfig, FnAgentSink, MemoryToolSink, ToolDispatchOutcome,
    ToolExecutionRequest, ToolInput, ToolRegistry, ToolsService,
};
use harness_llm::{
    CallConfig, CompletionRequest, CompletionResponse, LlmError, LlmProvider, MockProvider,
};
use harness_log::{ActiveSession, AppendOnlyLog, JsonlLog, SessionEvent};
use harness_types::{ErrorCode, SafePath, SessionId, ToolCallId};

struct TempWorkspace {
    dir: PathBuf,
}

impl TempWorkspace {
    fn new(tag: &str) -> Self {
        let unique = format!(
            "harnessx-e2e-{}-{}-{}",
            tag,
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let dir = std::env::temp_dir().join(unique);
        fs::create_dir_all(&dir).unwrap();
        Self { dir }
    }
}

impl Drop for TempWorkspace {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn build_registry() -> AgentPresetRegistry {
    let reg = AgentPresetRegistry::new(AgentPresetRegistryConfig::new().with_default("coding"));
    let _d = reg
        .register(PresetDefinition::new(
            "coding",
            [
                PresetEntryRow::new("llm").with_id("llm").with_provide(["llm"]),
                PresetEntryRow::new("tools")
                    .with_id("tools")
                    .with_provide(["tools"])
                    .with_inject(Inject::empty().require("llm")),
                PresetEntryRow::new("agent")
                    .with_id("agent")
                    .with_inject(Inject::empty().require("llm").require("tools")),
            ],
        ))
        .unwrap();
    reg
}

#[test]
fn e2e_live_host_mock_provider_writes_edits_reads_and_verifies_via_shell() {
    let ws = TempWorkspace::new("coding-task");
    let live = Arc::new(
        LiveHost::with_host_grants(&ws.dir, [Cap::Fs, Cap::Clock, Cap::Process]).unwrap(),
    );

    // Agent gate starts deny-all (Invariant #2); first write is rejected, then subsequent coding
    // calls are approved one-shot via ApprovalService without mutating `gate`.
    let mock = Arc::new(
        MockProvider::new("mock-coding")
            .with_model("mock-coder")
            // Step 1: unauthorized write -> Rejected (file MUST NOT be created on disk)
            .with_tool_calls(
                Some("Attempting initial write"),
                vec![(
                    ToolCallId::new("c1").unwrap(),
                    "fs_write".to_owned(),
                    r#"{"path":"src/hello.txt","content":"blocked"}"#.to_owned(),
                )],
            )
            // Step 2: authorized write -> creates src/hello.txt on real disk
            .with_tool_calls(
                Some("Writing src/hello.txt"),
                vec![(
                    ToolCallId::new("c2").unwrap(),
                    "fs_write".to_owned(),
                    r#"{"path":"src/hello.txt","content":"hello world\n"}"#.to_owned(),
                )],
            )
            // Step 3: fs_edit updates "world" -> "harnessx"
            .with_tool_calls(
                Some("Editing src/hello.txt"),
                vec![(
                    ToolCallId::new("c3").unwrap(),
                    "fs_edit".to_owned(),
                    r#"{"path":"src/hello.txt","old_text":"world","new_text":"harnessx"}"#
                        .to_owned(),
                )],
            )
            // Step 4: fs_read verifies updated content
            .with_tool_calls(
                Some("Reading back src/hello.txt"),
                vec![(
                    ToolCallId::new("c4").unwrap(),
                    "fs_read".to_owned(),
                    r#"{"path":"src/hello.txt"}"#.to_owned(),
                )],
            )
            // Step 5: shell verifies file on disk via real OS process
            .with_tool_calls(
                Some("Verifying via shell"),
                vec![(
                    ToolCallId::new("c5").unwrap(),
                    "shell".to_owned(),
                    r#"{"command":"cat src/hello.txt"}"#.to_owned(),
                )],
            )
            // Step 6: final answer
            .with_text("Verified src/hello.txt contains hello harnessx."),
    );

    let answers = Arc::new(Mutex::new(VecDeque::from([
        Ok(AnswererReply::Outcome(ApprovalOutcome::Rejected)),
        Ok(AnswererReply::Outcome(ApprovalOutcome::AllowedOnce)),
        Ok(AnswererReply::Outcome(ApprovalOutcome::AllowedOnce)),
        Ok(AnswererReply::Outcome(ApprovalOutcome::AllowedOnce)),
        Ok(AnswererReply::Outcome(ApprovalOutcome::AllowedOnce)),
    ])));
    let answers_c = Arc::clone(&answers);
    let answerer: Arc<dyn ApprovalAnswerer> = Arc::new(FnApprovalAnswerer::new(move |_| {
        answers_c
            .lock()
            .unwrap()
            .pop_front()
            .unwrap_or(Ok(AnswererReply::Outcome(ApprovalOutcome::Unavailable)))
    }));

    let log_path = SafePath::new("sessions/live-coding.jsonl").unwrap();
    let log = JsonlLog::open(Arc::clone(&live), log_path.clone()).unwrap();
    let agent_gate = CapabilityGate::deny_all("coding-agent");

    let outcome = run_headless(HeadlessRunConfig {
        argv: vec!["--profile".to_owned(), "coding".to_owned()],
        session_id: SessionId::new("live-sess-1").unwrap(),
        prompt: "Create, edit, read, and shell-verify src/hello.txt".to_owned(),
        system_prompt: Some("LiveHost coding test".to_owned()),
        host: Arc::clone(&live),
        log,
        clock: Arc::clone(&live),
        preset_registry: build_registry(),
        provider: Arc::clone(&mock) as Arc<dyn LlmProvider>,
        call_config: CallConfig::new("mock-coding", "mock-coder"),
        gate: agent_gate.clone(),
        tools: coding_tools(Arc::clone(&live), CodingToolsConfig::default()),
        approval: Some((ApprovalPolicy::Ask, vec![answerer])),
        ready: None,
        exit: None,
        max_turns: 10,
    })
    .unwrap();

    let HeadlessBootOutcome::Completed(report) = outcome else {
        panic!("expected Completed");
    };

    assert_eq!(
        report.turn_outcome.final_text,
        "Verified src/hello.txt contains hello harnessx."
    );
    assert!(agent_gate.granted_caps().is_empty(), "AllowedOnce must never persist Grants");

    // Verify real file on disk matches final edited content.
    assert_eq!(
        fs::read_to_string(ws.dir.join("src/hello.txt")).unwrap(),
        "hello harnessx\n"
    );

    // Verify real JSONL session log was written to disk and replays cleanly.
    let raw_jsonl = live.read_to_string(&log_path).unwrap();
    assert!(!raw_jsonl.is_empty());
    assert_eq!(report.tool_records.len(), 5);
    assert!(matches!(
        &report.tool_records[0].outcome,
        ToolDispatchOutcome::Intercepted { code, .. } if code == "APPROVAL_REJECTED"
    ));
    assert!(matches!(
        &report.tool_records[1].outcome,
        ToolDispatchOutcome::Succeeded(_)
    ));
    assert!(matches!(
        &report.tool_records[2].outcome,
        ToolDispatchOutcome::Succeeded(_)
    ));
    assert!(matches!(
        &report.tool_records[3].outcome,
        ToolDispatchOutcome::Succeeded(s) if s.value == "hello harnessx\n"
    ));
    assert!(matches!(
        &report.tool_records[4].outcome,
        ToolDispatchOutcome::Succeeded(s) if s.value.contains("exit_code=0") && s.value.contains("hello harnessx")
    ));
}

#[test]
fn e2e_live_host_invariant1_jsonl_committed_on_disk_before_model_sees_messages() {
    let ws = TempWorkspace::new("inv1-disk");
    let live = Arc::new(
        LiveHost::with_host_grants(&ws.dir, [Cap::Fs, Cap::Clock, Cap::Process]).unwrap(),
    );
    let log_path = SafePath::new("sessions/inv1.jsonl").unwrap();
    let log = JsonlLog::open(Arc::clone(&live), log_path).unwrap();
    let session = Arc::new(Mutex::new(Some(
        ActiveSession::start(SessionId::new("inv1-live").unwrap(), log, Arc::clone(&live)).unwrap(),
    )));

    struct DiskLogCheckingProvider {
        inner: Arc<MockProvider>,
        session: Arc<Mutex<Option<ActiveSession<JsonlLog<Arc<LiveHost>>, Arc<LiveHost>>>>>,
        checks: AtomicUsize,
    }

    impl LlmProvider for DiskLogCheckingProvider {
        fn provider_id(&self) -> &str {
            self.inner.provider_id()
        }

        fn complete(&self, request: &CompletionRequest) -> Result<CompletionResponse, LlmError> {
            let logged_ids: Vec<String> = {
                let guard = self.session.lock().unwrap();
                guard
                    .as_ref()
                    .unwrap()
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
            let seen_ids: Vec<String> = request
                .messages
                .iter()
                .map(|m| m.id.as_str().to_owned())
                .collect();
            assert_eq!(
                logged_ids, seen_ids,
                "Invariant #1 violated: model saw unlogged messages"
            );
            self.checks.fetch_add(1, Ordering::SeqCst);
            self.inner.complete(request)
        }
    }

    let session_sink = Arc::clone(&session);
    let agent_sink = Arc::new(FnAgentSink::new(move |entry| {
        if let AgentLogEntry::MessageCommitted { message, .. } = entry {
            session_sink
                .lock()
                .unwrap()
                .as_mut()
                .unwrap()
                .append_message(message.id.clone(), message.role.as_str(), "persisted")?;
        }
        Ok(())
    }));

    let tools = ToolsService::new(Arc::new(MemoryToolSink::new()));
    for t in coding_tools(Arc::clone(&live), CodingToolsConfig::default()) {
        let _ = tools.register(t).unwrap();
    }

    let inner_mock = Arc::new(
        MockProvider::new("mock")
            .with_tool_calls(
                None,
                vec![(
                    ToolCallId::new("c1").unwrap(),
                    "fs_write".to_owned(),
                    r#"{"path":"out.txt","content":"ok"}"#.to_owned(),
                )],
            )
            .with_text("done"),
    );
    let provider = Arc::new(DiskLogCheckingProvider {
        inner: inner_mock,
        session: Arc::clone(&session),
        checks: AtomicUsize::new(0),
    });

    let gate = CapabilityGate::from_grants("agent", [Grant::direct([Cap::Fs])]);
    let mut agent = AgentLoop::new(
        AgentLoopConfig::new(CallConfig::new("mock", "mock-model")),
        Arc::clone(&provider) as Arc<dyn LlmProvider>,
        tools,
        agent_sink,
    )
    .unwrap();
    let out = agent.run_text_turn("write out.txt", &gate).unwrap();
    assert_eq!(out.final_text, "done");
    assert_eq!(provider.checks.load(Ordering::SeqCst), 2);
    assert_eq!(fs::read_to_string(ws.dir.join("out.txt")).unwrap(), "ok");

    let _ = agent.close();
    let closed = session.lock().unwrap().take().unwrap().finish().unwrap();
    assert!(closed.replay().unwrap().len() >= 5);
}

#[test]
fn coding_tools_reject_unauthorized_calls_path_escapes_and_symlinks() {
    let ws = TempWorkspace::new("security");
    let outside = TempWorkspace::new("security-outside");
    let outside_secret = outside.dir.join("outside.txt");
    fs::write(&outside_secret, "do-not-touch").unwrap();

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        symlink(&outside_secret, ws.dir.join("escape_link.txt")).unwrap();
        symlink(&outside.dir, ws.dir.join("escape_dir")).unwrap();
    }

    let live = Arc::new(
        LiveHost::with_host_grants(&ws.dir, [Cap::Fs, Cap::Clock, Cap::Process]).unwrap(),
    );
    let tools = ToolsService::new(Arc::new(MemoryToolSink::new()));
    for t in coding_tools(Arc::clone(&live), CodingToolsConfig::default()) {
        let _ = tools.register(t).unwrap();
    }

    // 1. Unauthorized dispatch (caps=[]) intercepts BEFORE body runs: file never created, shell never runs.
    let deny_gate = CapabilityGate::deny_all("untrusted");
    let deny_write = tools
        .dispatch(
            &ToolExecutionRequest::new(
                ToolCallId::new("u1").unwrap(),
                "fs_write",
                ToolInput::map([("path", "should_not_exist.txt"), ("content", "nope")]),
            ),
            &deny_gate,
        )
        .unwrap_err();
    assert_eq!(deny_write.code, ErrorCode::CapabilityDenied);
    assert!(!ws.dir.join("should_not_exist.txt").exists());

    let deny_shell = tools
        .dispatch(
            &ToolExecutionRequest::new(
                ToolCallId::new("u2").unwrap(),
                "shell",
                ToolInput::map([("command", "touch should_not_exist_shell.txt")]),
            ),
            &deny_gate,
        )
        .unwrap_err();
    assert_eq!(deny_shell.code, ErrorCode::CapabilityDenied);
    assert!(!ws.dir.join("should_not_exist_shell.txt").exists());

    // 2. With Cap::Fs + Cap::Process granted, path traversal and absolute paths are STILL rejected!
    let granted = CapabilityGate::from_grants("trusted", [Grant::direct([Cap::Fs, Cap::Process])]);
    for bad_path in [
        "../outside.txt",
        "a/../../outside.txt",
        "/etc/passwd",
        "./C:/Windows/System32",
    ] {
        let res = tools
            .dispatch(
                &ToolExecutionRequest::new(
                    ToolCallId::new("esc-r").unwrap(),
                    "fs_read",
                    ToolInput::map([("path", bad_path)]),
                ),
                &granted,
            )
            .unwrap();
        assert!(res.is_error(), "expected path escape rejection for {bad_path}");
        assert_eq!(
            res.as_failure().unwrap().error.info.as_ref().unwrap().code,
            "INVALID_PATH"
        );

        let wres = tools
            .dispatch(
                &ToolExecutionRequest::new(
                    ToolCallId::new("esc-w").unwrap(),
                    "fs_write",
                    ToolInput::map([("path", bad_path), ("content", "bad")]),
                ),
                &granted,
            )
            .unwrap();
        assert!(wres.is_error(), "expected write escape rejection for {bad_path}");
    }

    // 3. Symlink file and symlink directory escapes are rejected by LiveHost.
    #[cfg(unix)]
    {
        for link_path in ["escape_link.txt", "escape_dir/outside.txt"] {
            let r = tools
                .dispatch(
                    &ToolExecutionRequest::new(
                        ToolCallId::new("sym-r").unwrap(),
                        "fs_read",
                        ToolInput::map([("path", link_path)]),
                    ),
                    &granted,
                )
                .unwrap();
            assert!(r.is_error(), "expected symlink read rejection for {link_path}");
            assert_eq!(
                r.as_failure().unwrap().error.info.as_ref().unwrap().code,
                "INVALID_PATH"
            );

            let w = tools
                .dispatch(
                    &ToolExecutionRequest::new(
                        ToolCallId::new("sym-w").unwrap(),
                        "fs_write",
                        ToolInput::map([("path", link_path), ("content", "tamper")]),
                    ),
                    &granted,
                )
                .unwrap();
            assert!(w.is_error(), "expected symlink write rejection for {link_path}");
        }
        assert_eq!(fs::read_to_string(&outside_secret).unwrap(), "do-not-touch");
    }

    // 4. Shell timeout and output truncation enforced end-to-end through the tool.
    #[cfg(unix)]
    {
        let trunc = tools
            .dispatch(
                &ToolExecutionRequest::new(
                    ToolCallId::new("sh-trunc").unwrap(),
                    "shell",
                    ToolInput::map([
                        ("command", "printf 'abcdefghijklmnopqrstuvwxyz0123456789'"),
                        ("max_output_bytes", "16"),
                    ]),
                ),
                &granted,
            )
            .unwrap();
        assert!(trunc.is_success());
        assert!(trunc.as_success().unwrap().value.contains("...[truncated]"));

        let timeout = tools
            .dispatch(
                &ToolExecutionRequest::new(
                    ToolCallId::new("sh-timeout").unwrap(),
                    "shell",
                    ToolInput::map([("command", "exec sleep 5"), ("timeout_ms", "80")]),
                ),
                &granted,
            )
            .unwrap();
        assert!(timeout.is_error());
        assert!(timeout
            .as_failure()
            .unwrap()
            .error
            .message
            .contains("timed out"));
    }
}
