//! Agent loop driver, inbox, and audit sink enforcing Invariants #1–#4 with zero direct I/O.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/core/agent-loop/src/agent.ts` (`ReactLoopAgent`)
//!   - `upstream/dsh/packages/core/agent-loop/src/index.ts` (`AgentLoop`)
//!   - `upstream/dsh/packages/core/agent-loop/src/inbox.ts` (`ReactLoopInbox`)
//!   - `upstream/dsh/packages/core/agent/src/types.ts` (`InboxTarget`, `InboxState`)
//!   - `upstream/dsh/packages/core/agent/src/runtime-types.ts` (`AgentStatus`, `concludesTurn`)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `docs/blood-design.md` §1–§4; `AGENTS.md` §4 Invariants #1–#4

pub mod driver;
pub mod inbox;
pub mod sink;

pub use driver::{
    AgentLoop, AgentLoopConfig, AgentLoopSummary, AgentStatus, TurnOutcome, DEFAULT_MAX_TURNS,
};
pub use inbox::{AgentInbox, InboxHandle, InboxTarget};
pub use sink::{AgentLogEntry, AgentLogSink, FnAgentSink, MemoryAgentSink, TurnEndReason};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tools::{
        MemoryToolSink, PreToolDecision, ToolDefinition, ToolDispatchOutcome, ToolExecutionSuccess,
        ToolLogSink, ToolRegistry, ToolsService,
    };
    use harness_caps::{Cap, CapabilityGate, Grant};
    use harness_llm::{
        CallConfig, CompletionRequest, CompletionResponse, LlmError, LlmFailureCode, LlmProvider,
        Message, MockProvider, Role,
    };
    use harness_types::{ErrorCode, HarnessError, MessageId, ToolCallId};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    /// Wrapper provider that asserts Invariant #1 AT THE EXACT MOMENT `complete()` is called:
    /// every message passed to the provider must already be present in `MemoryAgentSink`.
    struct LoggedBeforeProvider {
        inner: Arc<MockProvider>,
        sink: Arc<MemoryAgentSink>,
    }

    impl LlmProvider for LoggedBeforeProvider {
        fn provider_id(&self) -> &str {
            self.inner.provider_id()
        }

        fn complete(&self, request: &CompletionRequest) -> Result<CompletionResponse, LlmError> {
            let logged = self.sink.committed_messages();
            for msg in &request.messages {
                assert!(
                    logged.iter().any(|m| m.id == msg.id),
                    "Invariant #1 violated: message `{}` sent to provider before being logged to sink!",
                    msg.id
                );
            }
            self.inner.complete(request)
        }
    }

    fn base_config() -> AgentLoopConfig {
        AgentLoopConfig::new(CallConfig::new("mock", "mock-model"))
            .with_system_prompt("You are a helpful test agent.")
            .with_max_turns(6)
    }

    #[test]
    fn plain_text_turn_completes_in_one_step_and_logs_before_provider() {
        let agent_sink = Arc::new(MemoryAgentSink::new());
        let tool_sink = Arc::new(MemoryToolSink::new());
        let mock = Arc::new(MockProvider::new("mock").with_text("Hello, HarnessX!"));
        let provider: Arc<dyn LlmProvider> = Arc::new(LoggedBeforeProvider {
            inner: Arc::clone(&mock),
            sink: Arc::clone(&agent_sink),
        });
        let tools = ToolsService::new(tool_sink);

        let mut agent = AgentLoop::new(
            base_config(),
            provider,
            tools,
            Arc::clone(&agent_sink) as Arc<dyn AgentLogSink>,
        )
        .unwrap();

        let gate = CapabilityGate::deny_all("agent");
        let outcome = agent.run_text_turn("Hi!", &gate).unwrap();

        assert_eq!(outcome.turn, 1);
        assert_eq!(outcome.steps, 1);
        assert_eq!(outcome.final_text, "Hello, HarnessX!");
        assert_eq!(outcome.reason, TurnEndReason::Completed);
        assert!(!outcome.concluded_by_tool);
        assert_eq!(agent.status(), AgentStatus::Idle);
        assert_eq!(mock.recorded_requests().len(), 1);

        // Verify system + user + assistant messages were all logged in order.
        let committed = agent_sink.committed_messages();
        assert_eq!(committed.len(), 3);
        assert_eq!(committed[0].role, Role::System);
        assert_eq!(committed[1].role, Role::User);
        assert_eq!(committed[1].extract_text(), "Hi!");
        assert_eq!(committed[2].role, Role::Assistant);
        assert_eq!(committed[2].extract_text(), "Hello, HarnessX!");

        let summary = agent.close();
        assert_eq!(summary.turns_run, 1);
        assert_eq!(summary.history.len(), 3);
        assert_eq!(summary.pending_inbox, 0);
    }

    #[test]
    fn multi_step_tool_call_loop_executes_dispatches_and_feeds_results_back() {
        let agent_sink = Arc::new(MemoryAgentSink::new());
        let tool_sink = Arc::new(MemoryToolSink::new());
        let tools = ToolsService::new(Arc::clone(&tool_sink) as Arc<dyn ToolLogSink>);
        tools
            .register(ToolDefinition::new("add", "Add two numbers", |req| {
                Ok(ToolExecutionSuccess::text(format!(
                    "sum({}) = 42",
                    req.arguments.to_log_string()
                )))
            }))
            .unwrap();

        let call_id = ToolCallId::new("call-add-1").unwrap();
        let mock = Arc::new(
            MockProvider::new("mock")
                .with_tool_calls(
                    Some("Calling add..."),
                    vec![(call_id.clone(), "add".into(), "{\"a\":20,\"b\":22}".into())],
                )
                .with_text("The answer is 42."),
        );
        let provider: Arc<dyn LlmProvider> = Arc::new(LoggedBeforeProvider {
            inner: Arc::clone(&mock),
            sink: Arc::clone(&agent_sink),
        });

        let mut agent = AgentLoop::new(
            base_config(),
            provider,
            tools,
            Arc::clone(&agent_sink) as Arc<dyn AgentLogSink>,
        )
        .unwrap();

        let gate = CapabilityGate::deny_all("agent");
        let outcome = agent.run_text_turn("What is 20 + 22?", &gate).unwrap();

        assert_eq!(outcome.steps, 2);
        assert_eq!(outcome.final_text, "The answer is 42.");
        assert_eq!(outcome.reason, TurnEndReason::Completed);
        assert_eq!(tool_sink.len(), 1);

        // Second request received the tool result message fed back from step 1.
        let reqs = mock.recorded_requests();
        assert_eq!(reqs.len(), 2);
        let last_msg_in_req2 = reqs[1].messages.last().unwrap();
        assert_eq!(last_msg_in_req2.role, Role::Tool);
        assert_eq!(last_msg_in_req2.tool_call_id, Some(call_id));
        assert!(!last_msg_in_req2.is_error);

        let _ = agent.close();
    }

    #[test]
    fn unauthorized_tool_interception_is_logged_and_fed_back_to_model() {
        let agent_sink = Arc::new(MemoryAgentSink::new());
        let tool_sink = Arc::new(MemoryToolSink::new());
        let tools = ToolsService::new(Arc::clone(&tool_sink) as Arc<dyn ToolLogSink>);
        let ran = Arc::new(AtomicUsize::new(0));
        let ran_c = Arc::clone(&ran);

        tools
            .register(
                ToolDefinition::new("write_disk", "Write file", move |_| {
                    ran_c.fetch_add(1, Ordering::SeqCst);
                    Ok(ToolExecutionSuccess::text("should not run"))
                })
                .with_declared_caps([Cap::Fs]),
            )
            .unwrap();

        let call_id = ToolCallId::new("call-unauth").unwrap();
        let mock = Arc::new(
            MockProvider::new("mock")
                .with_tool_calls(
                    None,
                    vec![(call_id.clone(), "write_disk".into(), "secret.txt".into())],
                )
                .with_text("Understood, I lack Fs capability to write files."),
        );
        let provider: Arc<dyn LlmProvider> = Arc::new(LoggedBeforeProvider {
            inner: Arc::clone(&mock),
            sink: Arc::clone(&agent_sink),
        });

        let mut agent = AgentLoop::new(
            base_config(),
            provider,
            tools,
            Arc::clone(&agent_sink) as Arc<dyn AgentLogSink>,
        )
        .unwrap();

        // Deny-all gate blocks Cap::Fs!
        let gate = CapabilityGate::deny_all("untrusted-agent");
        let outcome = agent.run_text_turn("Write secret.txt", &gate).unwrap();

        // Tool body NEVER ran.
        assert_eq!(ran.load(Ordering::SeqCst), 0);
        // Tool sink recorded CAPABILITY_DENIED interception (M1-002).
        let tool_records = tool_sink.records();
        assert_eq!(tool_records.len(), 1);
        assert!(matches!(
            &tool_records[0].outcome,
            ToolDispatchOutcome::Intercepted { code, .. } if code == "CAPABILITY_DENIED"
        ));

        // Agent loop fed the intercepted error back to the model as a tool error result AND
        // logged it to AgentLogSink BEFORE step 2 ran (verified by LoggedBeforeProvider!).
        let reqs = mock.recorded_requests();
        assert_eq!(reqs.len(), 2);
        let tool_feedback = reqs[1].messages.last().unwrap();
        assert_eq!(tool_feedback.role, Role::Tool);
        assert!(tool_feedback.is_error);
        assert_eq!(tool_feedback.tool_call_id, Some(call_id));
        match &tool_feedback.content[0] {
            harness_llm::ContentBlock::ToolResult { content, is_error, .. } => {
                assert!(*is_error);
                assert!(content.contains("CAPABILITY_DENIED"));
            }
            other => panic!("expected ToolResult block, got {other:?}"),
        }
        assert_eq!(
            outcome.final_text,
            "Understood, I lack Fs capability to write files."
        );

        let _ = agent.close();
    }

    #[test]
    fn concludes_turn_tool_terminates_turn_without_extra_llm_call() {
        let agent_sink = Arc::new(MemoryAgentSink::new());
        let tool_sink = Arc::new(MemoryToolSink::new());
        let tools = ToolsService::new(tool_sink);
        tools
            .register(
                ToolDefinition::new("final_answer", "Conclude turn immediately", |req| {
                    Ok(ToolExecutionSuccess::text(format!(
                        "FINAL: {}",
                        req.arguments.to_log_string()
                    ))
                    .concluding_turn())
                })
                .with_declared_caps([Cap::Clock]),
            )
            .unwrap();

        let mock = Arc::new(MockProvider::new("mock").with_tool_calls(
            None,
            vec![(
                ToolCallId::new("call-fin").unwrap(),
                "final_answer".into(),
                "mission accomplished".into(),
            )],
        ));
        let provider: Arc<dyn LlmProvider> = Arc::new(LoggedBeforeProvider {
            inner: Arc::clone(&mock),
            sink: Arc::clone(&agent_sink),
        });

        let mut agent = AgentLoop::new(
            base_config(),
            provider,
            tools,
            Arc::clone(&agent_sink) as Arc<dyn AgentLogSink>,
        )
        .unwrap();

        let gate = CapabilityGate::from_grants("agent", [Grant::direct([Cap::Clock])]);
        let outcome = agent.run_text_turn("Finish up", &gate).unwrap();

        assert!(outcome.concluded_by_tool);
        assert_eq!(outcome.steps, 1);
        assert_eq!(outcome.reason, TurnEndReason::Completed);
        assert_eq!(outcome.final_text, "FINAL: mission accomplished");
        assert_eq!(
            outcome.concluding_tool_output.as_deref(),
            Some("FINAL: mission accomplished")
        );
        // No second LLM call was made after concludes_turn!
        assert_eq!(mock.recorded_requests().len(), 1);
        let _ = agent.close();
    }

    #[test]
    fn max_turns_limit_halts_infinite_tool_loop_with_structured_error() {
        let agent_sink = Arc::new(MemoryAgentSink::new());
        let tool_sink = Arc::new(MemoryToolSink::new());
        let tools = ToolsService::new(tool_sink);
        tools
            .register(ToolDefinition::new("loop_tool", "Repeats", |_| {
                Ok(ToolExecutionSuccess::text("again"))
            }))
            .unwrap();

        let mock = Arc::new(MockProvider::new("mock"));
        for i in 1..=5 {
            mock.push_tool_calls(
                None,
                vec![(
                    ToolCallId::new(format!("call-{i}")).unwrap(),
                    "loop_tool".into(),
                    "{}".into(),
                )],
            );
        }

        let config = base_config().with_max_turns(2);
        let mut agent = AgentLoop::new(
            config,
            mock,
            tools,
            Arc::clone(&agent_sink) as Arc<dyn AgentLogSink>,
        )
        .unwrap();

        let gate = CapabilityGate::deny_all("agent");
        let err = agent.run_text_turn("Keep looping", &gate).unwrap_err();
        assert_eq!(err.code, ErrorCode::InvalidState);
        assert!(err.found.contains("max_turns=2"), "found={}", err.found);
        assert_eq!(agent.status(), AgentStatus::Idle);
        assert!(agent_sink.entries().iter().any(|e| matches!(
            e,
            AgentLogEntry::TurnEnded {
                reason: TurnEndReason::MaxTurnsExceeded { limit: 2 },
                ..
            }
        )));
        let _ = agent.close();
    }

    #[test]
    fn provider_error_propagates_structurally_without_being_swallowed() {
        let agent_sink = Arc::new(MemoryAgentSink::new());
        let tool_sink = Arc::new(MemoryToolSink::new());
        let tools = ToolsService::new(tool_sink);

        let mock = Arc::new(MockProvider::new("mock").with_error(
            LlmError::new(
                LlmFailureCode::RateLimit,
                "upstream 429 Bearer sk-secret1234567890",
                "test::provider",
                "retry with backoff",
            )
            .with_status(429),
        ));

        let mut agent = AgentLoop::new(
            base_config(),
            mock,
            tools,
            Arc::clone(&agent_sink) as Arc<dyn AgentLogSink>,
        )
        .unwrap();

        let gate = CapabilityGate::deny_all("agent");
        let err = agent.run_text_turn("hello", &gate).unwrap_err();
        assert_eq!(err.code, ErrorCode::IoError);
        assert!(err.found.contains("RATE_LIMIT"));
        assert!(!err.to_string().contains("secret1234567890"));
        assert_eq!(agent.status(), AgentStatus::Idle);
        assert!(agent_sink.entries().iter().any(|e| matches!(
            e,
            AgentLogEntry::TurnEnded {
                reason: TurnEndReason::Error { code, .. },
                ..
            } if code == "RATE_LIMIT"
        )));
        let _ = agent.close();
    }

    #[test]
    fn inbox_queues_steering_and_followups_while_busy_without_dropping() {
        let agent_sink = Arc::new(MemoryAgentSink::new());
        let tool_sink = Arc::new(MemoryToolSink::new());
        let tools = ToolsService::new(tool_sink);

        // Pre-hook Ask also verifies policy failure feeds back cleanly if needed; here we register
        // a tool that enqueues BOTH a next-step steer AND a next-turn followup while busy!
        let mock = Arc::new(
            MockProvider::new("mock")
                .with_tool_calls(
                    None,
                    vec![(
                        ToolCallId::new("call-busy").unwrap(),
                        "busy_tool".into(),
                        "work".into(),
                    )],
                )
                .with_text("Turn 1 finished with steering")
                .with_text("Turn 2 answered followup"),
        );

        let provider: Arc<dyn LlmProvider> = Arc::new(LoggedBeforeProvider {
            inner: Arc::clone(&mock),
            sink: Arc::clone(&agent_sink),
        });

        let mut agent = AgentLoop::new(
            base_config(),
            provider,
            tools.clone(),
            Arc::clone(&agent_sink) as Arc<dyn AgentLogSink>,
        )
        .unwrap();

        let inbox_handle = agent.inbox();
        let status_handle = Arc::clone(&agent.status);
        tools
            .register(ToolDefinition::new("busy_tool", "Simulate busy work", move |_| {
                // Confirm loop status is Running while tool executes!
                assert_eq!(*status_handle.lock().unwrap(), AgentStatus::Running);
                // Enqueue next-step steering AND next-turn follow-up while busy.
                inbox_handle
                    .steer(Message::user(
                        MessageId::new("busy-steer-1").unwrap(),
                        "Urgent steer during turn 1",
                    ))
                    .unwrap();
                inbox_handle
                    .followup(Message::user(
                        MessageId::new("busy-followup-1").unwrap(),
                        "Queued followup for turn 2",
                    ))
                    .unwrap();
                Ok(ToolExecutionSuccess::text("tool-done"))
            }))
            .unwrap();

        // Also test duplicate MessageId rejection in inbox.
        agent
            .followup(Message::user(
                MessageId::new("turn-1-msg").unwrap(),
                "Start turn 1",
            ))
            .unwrap();
        let dup_err = agent
            .followup(Message::user(
                MessageId::new("turn-1-msg").unwrap(),
                "Duplicate",
            ))
            .unwrap_err();
        assert_eq!(dup_err.code, ErrorCode::InvalidInput);

        // Also check pre-hook Deny path doesn't interfere with non-denied tools.
        let _pre = tools.add_pre_hook(|_| PreToolDecision::Allow);

        let gate = CapabilityGate::deny_all("agent");
        let outcomes = agent.run_all_pending(&gate).unwrap();
        assert_eq!(outcomes.len(), 2);

        // Turn 1 ran 2 steps and saw the steering message in step 2!
        assert_eq!(outcomes[0].turn, 1);
        assert_eq!(outcomes[0].steps, 2);
        assert_eq!(outcomes[0].final_text, "Turn 1 finished with steering");

        // Turn 2 ran the queued follow-up without dropping it!
        assert_eq!(outcomes[1].turn, 2);
        assert_eq!(outcomes[1].steps, 1);
        assert_eq!(outcomes[1].final_text, "Turn 2 answered followup");

        let reqs = mock.recorded_requests();
        assert_eq!(reqs.len(), 3);
        assert!(reqs[1]
            .messages
            .iter()
            .any(|m| m.extract_text() == "Urgent steer during turn 1"));
        assert!(reqs[2]
            .messages
            .iter()
            .any(|m| m.extract_text() == "Queued followup for turn 2"));

        let summary = agent.close();
        assert_eq!(summary.turns_run, 2);
        assert_eq!(summary.pending_inbox, 0);
    }

    #[test]
    fn inbox_clear_drains_next_step_before_next_turn_and_agent_sink_failure_is_fail_closed() {
        let mut inbox = AgentInbox::new();
        inbox
            .followup(Message::user(MessageId::new("t1").unwrap(), "turn1"))
            .unwrap();
        inbox
            .steer(Message::user(MessageId::new("s1").unwrap(), "step1"))
            .unwrap();
        let cleared = inbox.clear();
        assert_eq!(cleared.len(), 2);
        assert_eq!(cleared[0].id.as_str(), "s1");
        assert_eq!(cleared[1].id.as_str(), "t1");
        assert!(!inbox.has_pending());

        // Failing AgentLogSink prevents provider call (Invariant #1 fail-closed).
        let failing_sink = Arc::new(FnAgentSink::new(|entry| {
            if matches!(entry, AgentLogEntry::MessageCommitted { .. }) {
                Err(HarnessError::new(
                    ErrorCode::IoError,
                    "session log writable",
                    "simulated agent log write failure",
                    "test::agent_sink_fail",
                    "fix log backend",
                ))
            } else {
                Ok(())
            }
        }));
        let mock = Arc::new(MockProvider::new("mock").with_text("should never be called"));
        let tools = ToolsService::new(Arc::new(MemoryToolSink::new()));
        let mut agent =
            AgentLoop::new(base_config(), Arc::clone(&mock) as Arc<dyn LlmProvider>, tools, failing_sink)
                .unwrap();

        let gate = CapabilityGate::deny_all("agent");
        let err = agent.run_text_turn("hello", &gate).unwrap_err();
        assert_eq!(err.code, ErrorCode::IoError);
        assert_eq!(
            mock.recorded_requests().len(),
            0,
            "provider must NOT be invoked when sink fails to log message (Invariant #1)"
        );
        let _ = agent.close();
    }

    #[test]
    fn a3_tool_sink_capability_denied_aborts_turn_instead_of_feeding_tool_result() {
        use crate::tools::FnToolSink;

        // Simulate a ToolLogSink backed by a denied FsCap/ClockCap log that returns
        // ErrorCode::CapabilityDenied! AgentLoop MUST distinguish this from a tool-gate denial
        // and abort the turn without feeding back a tool_result or invoking step 2.
        for (tool_caps, label) in [
            (vec![], "authorized tool with denied tool sink"),
            (vec![Cap::Fs], "unauthorized tool with denied tool sink"),
        ] {
            let agent_sink = Arc::new(MemoryAgentSink::new());
            let denied_tool_sink = Arc::new(FnToolSink::new(|_| {
                Err(HarnessError::new(
                    ErrorCode::CapabilityDenied,
                    "FsCap granted to session log sink",
                    "tool audit sink denied Cap::Fs",
                    "test::a3::tool_sink",
                    "grant Cap::Fs to audit log sink",
                ))
            }));
            let tools = ToolsService::new(denied_tool_sink);
            tools
                .register(
                    ToolDefinition::new("probe", "Probe tool", |_| {
                        Ok(ToolExecutionSuccess::text("ran"))
                    })
                    .with_declared_caps(tool_caps),
                )
                .unwrap();

            let mock = Arc::new(
                MockProvider::new("mock")
                    .with_tool_calls(
                        None,
                        vec![(
                            ToolCallId::new("call-a3").unwrap(),
                            "probe".into(),
                            "{}".into(),
                        )],
                    )
                    .with_text("step 2 must NEVER run"),
            );
            let mut agent = AgentLoop::new(
                base_config(),
                Arc::clone(&mock) as Arc<dyn LlmProvider>,
                tools,
                Arc::clone(&agent_sink) as Arc<dyn AgentLogSink>,
            )
            .unwrap();

            let gate = CapabilityGate::deny_all("agent");
            let err = agent.run_text_turn("run probe", &gate).unwrap_err();
            assert_eq!(err.code, ErrorCode::CapabilityDenied, "{label}");
            assert!(
                err.found.contains("tool audit sink denied Cap::Fs"),
                "{label}: found={}",
                err.found
            );
            // Step 2 MUST NOT run and NO tool_result message may be committed!
            assert_eq!(mock.recorded_requests().len(), 1, "{label}");
            assert!(
                !agent_sink
                    .committed_messages()
                    .iter()
                    .any(|m| m.role == Role::Tool),
                "{label}: sink failure must not produce a model-visible tool_result"
            );
            let _ = agent.close();
        }
    }

    #[test]
    fn m1_007_agent_loop_approval_seam_one_shot_and_fail_closed_tool_result_feedback() {
        use crate::tools::{APPROVAL_REJECTED, APPROVAL_UNAVAILABLE};
        use harness_caps::{
            AnswererReply, ApprovalLogSink, ApprovalOutcome, ApprovalService, FnApprovalAnswerer,
            MemoryApprovalSink,
        };
        use std::collections::VecDeque;
        use std::sync::Mutex;

        let agent_sink = Arc::new(MemoryAgentSink::new());
        let tool_sink = Arc::new(MemoryToolSink::new());
        let approval_sink = Arc::new(MemoryApprovalSink::new());

        let answers = Arc::new(Mutex::new(VecDeque::from([
            Ok(AnswererReply::Outcome(ApprovalOutcome::AllowedOnce)),
            Ok(AnswererReply::Outcome(ApprovalOutcome::Rejected)),
            Ok(AnswererReply::Delegate), // falls through to Unavailable
        ])));
        let answers_c = Arc::clone(&answers);
        let approval = Arc::new(
            ApprovalService::new(Arc::clone(&approval_sink) as Arc<dyn ApprovalLogSink>)
                .with_answerer(Arc::new(FnApprovalAnswerer::new(move |_| {
                    answers_c
                        .lock()
                        .unwrap()
                        .pop_front()
                        .unwrap_or(Ok(AnswererReply::Delegate))
                }))),
        );

        let tools = ToolsService::new(Arc::clone(&tool_sink) as Arc<dyn ToolLogSink>)
            .with_approval(approval);
        let runs = Arc::new(AtomicUsize::new(0));
        let runs_c = Arc::clone(&runs);
        tools
            .register(
                ToolDefinition::new("write_file", "Write file", move |r| {
                    runs_c.fetch_add(1, Ordering::SeqCst);
                    Ok(ToolExecutionSuccess::text(format!(
                        "ok:{}",
                        r.arguments.to_log_string()
                    )))
                })
                .with_declared_caps([Cap::Fs]),
            )
            .unwrap();

        let mock = Arc::new(
            MockProvider::new("mock")
                .with_tool_calls(
                    None,
                    vec![
                        (ToolCallId::new("c1").unwrap(), "write_file".into(), "f1".into()),
                        (ToolCallId::new("c2").unwrap(), "write_file".into(), "f2".into()),
                        (ToolCallId::new("c3").unwrap(), "write_file".into(), "f3".into()),
                    ],
                )
                .with_text("Only f1 succeeded; f2 was rejected and f3 was unavailable."),
        );
        let provider: Arc<dyn LlmProvider> = Arc::new(LoggedBeforeProvider {
            inner: Arc::clone(&mock),
            sink: Arc::clone(&agent_sink),
        });

        let mut agent = AgentLoop::new(
            base_config(),
            provider,
            tools,
            Arc::clone(&agent_sink) as Arc<dyn AgentLogSink>,
        )
        .unwrap();

        let gate = CapabilityGate::deny_all("agent");
        let outcome = agent.run_text_turn("Write three files", &gate).unwrap();
        assert_eq!(outcome.steps, 2);
        // Only the first call ran (`allowed-once` did NOT persist to c2 or c3!).
        assert_eq!(runs.load(Ordering::SeqCst), 1);
        assert!(gate.granted_caps().is_empty());

        // Inspect tool_result messages fed back to step 2.
        let reqs = mock.recorded_requests();
        let tool_msgs: Vec<&Message> = reqs[1]
            .messages
            .iter()
            .filter(|m| m.role == Role::Tool)
            .collect();
        assert_eq!(tool_msgs.len(), 3);
        assert!(!tool_msgs[0].is_error);
        assert!(tool_msgs[1].is_error);
        assert!(tool_msgs[2].is_error);

        // Tool sink recorded 1 succeeded + 2 intercepted (REJECTED + UNAVAILABLE).
        let recs = tool_sink.records();
        assert_eq!(recs.len(), 3);
        assert!(matches!(&recs[0].outcome, ToolDispatchOutcome::Succeeded(_)));
        assert!(matches!(
            &recs[1].outcome,
            ToolDispatchOutcome::Intercepted { code, .. } if code == APPROVAL_REJECTED
        ));
        assert!(matches!(
            &recs[2].outcome,
            ToolDispatchOutcome::Intercepted { code, .. } if code == APPROVAL_UNAVAILABLE
        ));
        // Approval sink recorded 3 asked/decided pairs (6 events).
        assert_eq!(approval_sink.len(), 6);

        let _ = agent.close();
    }
}
