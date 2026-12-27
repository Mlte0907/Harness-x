//! Deterministic headless boot composition layer (`own-design`) wiring `harness-cordis`
//! (`AgentPresetRegistry` + `Loader::plan`), `harness-core` (`ToolsService` + `AgentLoop`),
//! `harness-caps` (`ApprovalService` + `CapabilityGate` + `SimHost`), `harness-llm`
//! (`LlmProvider` / `MockProvider`), and `harness-log` (`ActiveSession` + `AppendOnlyLog`).
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/boot/cmdline/src/index.ts:69-74,132-168` (`provideCmdline`,
//!     `AppReady` commit only after successful startup, terminal help/version skipping boot)
//!   - `upstream/dsh/packages/boot/app-boot/src/index.ts:1357-1423` (two-stage boot discipline:
//!     host preparation -> composition planning -> startup commit, fail-loud disposal on error)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/effects.txt:5-23` (zero ambient I/O: all host caps, clocks, logs,
//!     providers, and approval answerers are injected)
//!   - `upstream/blood-guide/packages.txt:15-30` (default `CapabilityGate::deny_all`, explicit
//!     one-shot approval without writing permanent `Grant`)
//!   - `upstream/blood-guide/ownership.txt:39-48` (`AgentLoop::close(self)` + `ActiveSession::finish(self)`
//!     / `abort(self)` explicit consumption, Invariant #4)
//!   - `docs/blood-design.md` §1–§4, §6 & `AGENTS.md` §4 Invariants #1–#4
//! - **Own design (`own-design`)**:
//!   - Pure-std synchronous headless composition helper bridging M1 crates into a runnable offline
//!     pipeline without Node ESM imports, disk `cordis.yml` YAML parsing, or network LLM HTTP calls
//!     (real providers, `LiveHost`, and filesystem/shell tools are deferred per M1-009 scope).

use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use harness_caps::{
    AnswererReply, ApprovalAnswerer, ApprovalAuditEvent, ApprovalLogSink, ApprovalOutcome,
    ApprovalPolicy, ApprovalService, Cap, CapabilityGate, ClockCap, FnApprovalAnswerer,
    FnApprovalSink, HostCaps, LiveHost, MemoryApprovalSink, SimHost,
};
use harness_cordis::{
    AgentPresetRegistry, AgentPresetRegistryConfig, Context, Inject, PresetDefinition,
    PresetEntryRow,
};
use harness_core::{
    AgentLogEntry, AgentLogSink, AgentLoop, AgentLoopConfig, AgentLoopSummary, FnAgentSink,
    FnToolSink, MemoryAgentSink, MemoryToolSink, ToolDefinition, ToolDispatchOutcome,
    ToolDispatchRecord, ToolExecutionSuccess, ToolLogSink, ToolRegistry, ToolsService, TurnOutcome,
};
use harness_llm::{CallConfig, LlmProvider, MockProvider};
use harness_log::{ActiveSession, AppendOnlyLog, JsonlLog, MemoryLog, SessionEvent};
use harness_settings::EnvLookup;
use harness_types::{ErrorCode, HarnessError, SafePath, SessionId, ToolCallId};

use crate::cmdline::{provide_cmdline, AppExit, AppReady, CmdlineHost};
use crate::config_wiring::{
    builtin_default_preset, load_and_compose_disk_config, render_default_config_dump,
    ComposedDiskConfig, DiskConfigHost, MemoryDiskConfigHost,
};
use crate::contract_diff::run_cordis_contract_scenario;
use crate::launcher::{split_launcher_args, LauncherInvocation, LauncherParseResult};
use crate::provider_wiring::{resolve_cli_provider, CliProviderResolution};
use crate::smoke::{
    guard_public_endpoint_opt_in, resolve_smoke_provider, run_smoke_session, SmokeSessionConfig,
};
use crate::tools::{coding_tools, CodingToolsConfig};

/// Inputs for one deterministic headless boot & execution (`own-design`).
pub struct HeadlessRunConfig<H, L, C>
where
    H: HostCaps + 'static,
    L: AppendOnlyLog + Send + 'static,
    C: ClockCap + 'static,
{
    /// Raw CLI arguments (excluding argv[0]) split via [`split_launcher_args`].
    pub argv: Vec<String>,
    /// Session identifier stamped onto `ActiveSession` and `AgentLoopConfig`.
    pub session_id: SessionId,
    /// User prompt fed into the first agent turn.
    pub prompt: String,
    /// Optional system prompt admitted before the first model call.
    pub system_prompt: Option<String>,
    /// Injected host capabilities (`SimHost` in tests/demo; never direct `std::fs`/`Command`).
    pub host: Arc<H>,
    /// Injected append-only session log backend.
    pub log: L,
    /// Injected virtual or controlled clock for session log timestamps.
    pub clock: C,
    /// Declarative preset registry (selecting `--profile <name>` or effective default).
    pub preset_registry: AgentPresetRegistry,
    /// Injected LLM provider (`MockProvider` in M1 offline runs).
    pub provider: Arc<dyn LlmProvider>,
    /// Model call configuration (must never hold raw secrets).
    pub call_config: CallConfig,
    /// Capability gate governing tool execution (defaults to `CapabilityGate::deny_all`).
    pub gate: CapabilityGate,
    /// Registered tools to mount into `ToolsService`.
    pub tools: Vec<ToolDefinition>,
    /// Optional interactive approval policy + answerers attached to `ToolsService`.
    pub approval: Option<(ApprovalPolicy, Vec<Arc<dyn ApprovalAnswerer>>)>,
    /// Optional launcher-owned [`AppReady`] signal (commits ONLY after preset + loader plan +
    /// session start succeed; calls `fail()` on terminal help/version or startup error).
    pub ready: Option<AppReady>,
    /// Optional launcher-owned [`AppExit`] recorder.
    pub exit: Option<AppExit>,
    /// Maximum steps per turn (`AgentLoopConfig::max_turns`).
    pub max_turns: u32,
}

/// Complete structured report produced by a non-terminal headless run (`own-design`).
#[derive(Debug, Clone)]
pub struct HeadlessRunReport {
    /// Selected preset id.
    pub preset_id: String,
    /// Deterministic topological mount plan returned by M1-001 `Loader::plan`.
    pub mount_plan: Vec<String>,
    /// Verbatim inner arguments after launcher flags.
    pub inner_args: Vec<String>,
    /// Turn outcome produced by `AgentLoop`.
    pub turn_outcome: TurnOutcome,
    /// Summary returned by consuming `AgentLoop::close(self)`.
    pub loop_summary: AgentLoopSummary,
    /// Complete append-only session event sequence replayed from `ClosedSession::replay()`.
    pub session_events: Vec<SessionEvent>,
    /// Paired `approval/asked` + `approval/decided` audit events observed during this run.
    pub approval_events: Vec<ApprovalAuditEvent>,
    /// Tool dispatch audit records observed during this run.
    pub tool_records: Vec<ToolDispatchRecord>,
    /// Agent-loop lifecycle and message entries observed during this run.
    pub agent_entries: Vec<AgentLogEntry>,
    /// Bounded exit code (`0` on success).
    pub exit_code: i32,
}

impl HeadlessRunReport {
    /// Render a deterministic human/agent-readable summary of the headless run and its append-only
    /// session event sequence (zero I/O; caller decides whether/where to print).
    pub fn render_summary(&self) -> String {
        let mut lines = Vec::new();
        lines.push(format!("preset: {}", self.preset_id));
        lines.push(format!("loader_plan: [{}]", self.mount_plan.join(", ")));
        lines.push(format!(
            "turns: {} steps: {} final_text: {}",
            self.loop_summary.turns_run, self.turn_outcome.steps, self.turn_outcome.final_text
        ));
        lines.push(format!("tool_records: {}", self.tool_records.len()));
        for rec in &self.tool_records {
            let outcome = match &rec.outcome {
                ToolDispatchOutcome::Succeeded(s) => format!("succeeded({})", s.value),
                ToolDispatchOutcome::Failed(f) => format!("failed({})", f.error.message),
                ToolDispatchOutcome::Intercepted { code, .. } => format!("intercepted({code})"),
            };
            lines.push(format!(
                "  tool[{}]: {} -> {}",
                rec.call_id, rec.tool_name, outcome
            ));
        }
        lines.push(format!("approval_events: {}", self.approval_events.len()));
        for ev in &self.approval_events {
            match ev {
                ApprovalAuditEvent::Asked { id, tool_name, .. } => {
                    lines.push(format!("  approval/asked[{}]: {}", id, tool_name));
                }
                ApprovalAuditEvent::Decided { id, outcome } => {
                    lines.push(format!("  approval/decided[{}]: {}", id, outcome));
                }
            }
        }
        lines.push(format!("session_events: {}", self.session_events.len()));
        for ev in &self.session_events {
            let detail = match ev {
                SessionEvent::SessionStarted { session_id, .. } => {
                    format!("session_id={session_id}")
                }
                SessionEvent::MessageAppended {
                    message_id,
                    role,
                    content,
                    ..
                } => format!("id={message_id} role={role} content={content:?}"),
                SessionEvent::ToolCallRecorded {
                    call_id,
                    tool_name,
                    arguments,
                    ..
                } => format!("call_id={call_id} tool={tool_name} args={arguments:?}"),
                SessionEvent::ApprovalRecorded {
                    call_id,
                    tool_name,
                    outcome,
                    ..
                } => format!("call_id={call_id:?} tool={tool_name} outcome={outcome}"),
                SessionEvent::SessionClosed { session_id, .. } => {
                    format!("session_id={session_id}")
                }
                SessionEvent::SessionAborted {
                    session_id, reason, ..
                } => format!("session_id={session_id} reason={reason:?}"),
            };
            lines.push(format!(
                "  seq={} type={} {}",
                ev.seq(),
                ev.event_type(),
                detail
            ));
        }
        lines.join("\n")
    }
}

/// Outcome of [`run_headless`]: either a terminal CLI short-circuit (`--help`/`--version`) or a
/// completed headless run report.
#[derive(Debug, Clone)]
pub enum HeadlessBootOutcome {
    /// Terminal `--help` or `--version` outcome (exit `0`; startup never committed; action never ran).
    Terminal { exit_code: i32, output: String },
    /// Full headless run completed and finalized cleanly.
    Completed(HeadlessRunReport),
}

/// Execute one deterministic headless boot & agent-loop run (`own-design`, zero direct I/O).
///
/// Pipeline:
/// 1. Parse launcher flags (`split_launcher_args`). Terminal help/version or parse errors mark
///    `AppReady::fail()`, record `AppExit`, and return without running preset/loader/agent work.
/// 2. Construct root `Context::root_with_host(host)` and provide `CmdlineArgs` / `AppExit` /
///    `AppReady` via [`provide_cmdline`].
/// 3. Select the requested `--profile` (or effective default) from `preset_registry` and compute
///    its topological mount plan via M1-001 `Loader::plan`.
/// 4. Start `ActiveSession` (`harness-log`) and wire `AgentLogSink`, `ToolLogSink`, and
///    `ApprovalLogSink` into the shared append-only log (Invariant #1).
/// 5. Register tools, attach optional `ApprovalService`, commit `AppReady::commit()`, and run
///    `AgentLoop` against the injected `LlmProvider` and `CapabilityGate` (Invariant #2).
/// 6. Explicitly consume `AgentLoop::close(self)` and `ActiveSession::finish(self)` (or `abort`
///    on failure) per Invariant #4, returning the replayed event log and audit records.
pub fn run_headless<H, L, C>(
    config: HeadlessRunConfig<H, L, C>,
) -> Result<HeadlessBootOutcome, HarnessError>
where
    H: HostCaps + 'static,
    L: AppendOnlyLog + Send + 'static,
    C: ClockCap + 'static,
{
    let exit = config.exit.unwrap_or_default();
    let ready = config.ready.unwrap_or_default();

    let invocation: LauncherInvocation = match split_launcher_args(&config.argv) {
        Ok(LauncherParseResult::Help(text)) => {
            ready.fail();
            exit.request(0);
            return Ok(HeadlessBootOutcome::Terminal {
                exit_code: 0,
                output: text,
            });
        }
        Ok(LauncherParseResult::Version(text)) => {
            ready.fail();
            exit.request(0);
            return Ok(HeadlessBootOutcome::Terminal {
                exit_code: 0,
                output: text,
            });
        }
        Ok(LauncherParseResult::Invocation(inv)) => inv,
        Err(err) => {
            ready.fail();
            exit.request(1);
            return Err(err);
        }
    };

    // Host preparation: root Cordis context with injected HostCaps + launcher services.
    let ctx = Context::root_with_host(config.host, config.gate.clone());
    let cmdline_host =
        CmdlineHost::new(invocation.inner_args.get().to_vec(), exit.clone()).with_ready(ready.clone());
    let cmdline_disps = provide_cmdline(&ctx, cmdline_host)?;

    // Preset selection & M1-001 Loader topological planning (before committing AppReady).
    let preset_def = match config
        .preset_registry
        .select_definition(invocation.options.profile.as_deref())
    {
        Ok(def) => def,
        Err(err) => {
            ready.fail();
            exit.request(1);
            dispose_all(cmdline_disps);
            return Err(err);
        }
    };
    let mount_plan = match config
        .preset_registry
        .plan(Some(&preset_def.id), ctx.clone())
    {
        Ok(plan) => plan,
        Err(err) => {
            ready.fail();
            exit.request(1);
            dispose_all(cmdline_disps);
            return Err(err);
        }
    };

    // Start append-only ActiveSession (Invariant #1 & #4).
    let session = match ActiveSession::start(config.session_id.clone(), config.log, config.clock) {
        Ok(s) => Arc::new(Mutex::new(Some(s))),
        Err(err) => {
            ready.fail();
            exit.request(1);
            dispose_all(cmdline_disps);
            return Err(err);
        }
    };

    // Bridge AgentLogSink, ToolLogSink, and ApprovalLogSink into both in-memory inspection
    // buffers AND the single append-only ActiveSession.
    let agent_mem = Arc::new(MemoryAgentSink::new());
    let tool_mem = Arc::new(MemoryToolSink::new());
    let approval_mem = Arc::new(MemoryApprovalSink::new());

    let session_for_agent = Arc::clone(&session);
    let agent_mem_c = Arc::clone(&agent_mem);
    let agent_sink: Arc<dyn AgentLogSink> = Arc::new(FnAgentSink::new(move |entry| {
        agent_mem_c.record(entry)?;
        if let AgentLogEntry::MessageCommitted { message, .. } = entry {
            let mut guard = session_for_agent
                .lock()
                .expect("headless session mutex poisoned");
            let active = guard.as_mut().ok_or_else(|| {
                HarnessError::new(
                    ErrorCode::SessionClosed,
                    "active session while committing agent message",
                    "session already closed",
                    "harness-cli::boot::run_headless",
                    "keep ActiveSession open until AgentLoop completes",
                )
            })?;
            active.append_message(
                message.id.clone(),
                message.role.as_str(),
                format_message_for_session_log(message),
            )?;
        }
        Ok(())
    }));

    let session_for_tool = Arc::clone(&session);
    let tool_mem_c = Arc::clone(&tool_mem);
    let tool_sink: Arc<dyn ToolLogSink> = Arc::new(FnToolSink::new(move |rec| {
        tool_mem_c.record(rec)?;
        let mut guard = session_for_tool
            .lock()
            .expect("headless session mutex poisoned");
        let active = guard.as_mut().ok_or_else(|| {
            HarnessError::new(
                ErrorCode::SessionClosed,
                "active session while committing tool record",
                "session already closed",
                "harness-cli::boot::run_headless",
                "keep ActiveSession open until ToolsService finishes",
            )
        })?;
        active.record_tool_call(
            rec.call_id.clone(),
            rec.tool_name.clone(),
            rec.arguments.to_log_string(),
        )?;
        Ok(())
    }));

    let mut tools_service = ToolsService::new(tool_sink);
    if let Some((policy, answerers)) = config.approval {
        let session_for_approval = Arc::clone(&session);
        let approval_mem_c = Arc::clone(&approval_mem);
        let asked_meta: Arc<Mutex<std::collections::BTreeMap<String, (String, Option<ToolCallId>, Option<String>)>>> =
            Arc::new(Mutex::new(std::collections::BTreeMap::new()));
        let asked_meta_c = Arc::clone(&asked_meta);

        let approval_sink: Arc<dyn ApprovalLogSink> =
            Arc::new(FnApprovalSink::new(move |ev| {
                approval_mem_c.record(ev)?;
                match ev {
                    ApprovalAuditEvent::Asked {
                        id,
                        tool_name,
                        call_id,
                        reason,
                    } => {
                        asked_meta_c.lock().expect("asked_meta poisoned").insert(
                            id.as_str().to_owned(),
                            (tool_name.clone(), call_id.clone(), reason.clone()),
                        );
                    }
                    ApprovalAuditEvent::Decided { id, outcome } => {
                        let (tool_name, call_id, reason) = asked_meta_c
                            .lock()
                            .expect("asked_meta poisoned")
                            .remove(id.as_str())
                            .unwrap_or_else(|| ("unknown".to_owned(), None, None));
                        let mut guard = session_for_approval
                            .lock()
                            .expect("headless session mutex poisoned");
                        let active = guard.as_mut().ok_or_else(|| {
                            HarnessError::new(
                                ErrorCode::SessionClosed,
                                "active session while committing approval decision",
                                "session already closed",
                                "harness-cli::boot::run_headless",
                                "keep ActiveSession open until ApprovalService finishes",
                            )
                        })?;
                        active.record_approval(call_id, tool_name, *outcome, reason)?;
                    }
                }
                Ok(())
            }));

        let approval_service = ApprovalService::new(approval_sink).with_policy(policy);
        for answerer in answerers {
            approval_service.add_answerer(answerer);
        }
        tools_service = tools_service.with_approval(Arc::new(approval_service));
    }

    let mut tool_disps = Vec::with_capacity(config.tools.len());
    for tool in config.tools {
        match tools_service.register(tool) {
            Ok(d) => tool_disps.push(d),
            Err(err) => {
                ready.fail();
                exit.request(1);
                abort_session_if_open(&session, format!("tool registration failed: {err}"));
                dispose_all(tool_disps);
                dispose_all(cmdline_disps);
                return Err(err);
            }
        }
    }

    let mut loop_cfg = AgentLoopConfig::new(config.call_config)
        .with_max_turns(config.max_turns)
        .with_session_id(config.session_id);
    if let Some(sys) = config.system_prompt {
        loop_cfg = loop_cfg.with_system_prompt(sys);
    }

    let mut agent_loop = match AgentLoop::new(loop_cfg, config.provider, tools_service, agent_sink) {
        Ok(al) => al,
        Err(err) => {
            ready.fail();
            exit.request(1);
            abort_session_if_open(&session, format!("agent loop init failed: {err}"));
            dispose_all(tool_disps);
            dispose_all(cmdline_disps);
            return Err(err);
        }
    };

    // Startup preparation, preset validation, loader planning, and session opening all succeeded!
    ready.commit();

    let turn_outcome = match agent_loop.run_text_turn(config.prompt, &config.gate) {
        Ok(outcome) => outcome,
        Err(err) => {
            let _summary = agent_loop.close();
            abort_session_if_open(&session, format!("turn failed: {}", err.code));
            exit.request(1);
            dispose_all(tool_disps);
            dispose_all(cmdline_disps);
            return Err(err);
        }
    };

    // Explicit consumption of AgentLoop & ActiveSession (Invariant #4).
    let loop_summary = agent_loop.close();
    let active_session = session
        .lock()
        .expect("headless session mutex poisoned")
        .take()
        .expect("ActiveSession still open at finish");
    let closed_session = active_session.finish()?;
    let session_events = closed_session.replay()?;

    dispose_all(tool_disps);
    dispose_all(cmdline_disps);

    Ok(HeadlessBootOutcome::Completed(HeadlessRunReport {
        preset_id: preset_def.id,
        mount_plan,
        inner_args: invocation.inner_args.get().to_vec(),
        turn_outcome,
        loop_summary,
        session_events,
        approval_events: approval_mem.events(),
        tool_records: tool_mem.records(),
        agent_entries: agent_mem.entries(),
        exit_code: 0,
    }))
}

/// Output of [`run_demo`], ready for the thin `harnessx` binary entrypoint to print and exit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DemoRunOutput {
    /// Exit code (`0` for success/help/version).
    pub exit_code: i32,
    /// Structured stdout text to print.
    pub stdout: String,
}

/// Pure offline deterministic demo invoked by `harnessx` (`own-design`, zero direct I/O).
///
/// - `--help` / `-h` -> returns structured help text with `exit_code = 0`.
/// - `--version` / `-V` -> returns structured version text with `exit_code = 0`.
/// - Unknown launcher flags or unrecognized inner arguments -> returns structured `HarnessError`
///   (caller prints to stderr and exits non-zero).
/// - No arguments (or valid `--profile default`) -> runs a deterministic offline `MockProvider`
///   demo exercising preset selection -> `Loader::plan` -> unauthorized tool interception ->
///   one-shot `AllowedOnce` approval -> append-only `SessionLog` summary.
pub fn run_demo<S: AsRef<str>>(argv: &[S]) -> Result<DemoRunOutput, HarnessError> {
    // Reject unrecognized inner arguments cleanly before booting the demo so `harnessx bogus`
    // exits non-zero with a structured HarnessError instead of silently ignoring unknown args.
    match split_launcher_args(argv)? {
        LauncherParseResult::Help(text) => {
            return Ok(DemoRunOutput {
                exit_code: 0,
                stdout: text,
            });
        }
        LauncherParseResult::Version(text) => {
            return Ok(DemoRunOutput {
                exit_code: 0,
                stdout: text,
            });
        }
        LauncherParseResult::Invocation(inv) => {
            if !inv.inner_args.is_empty() {
                return Err(HarnessError::new(
                    ErrorCode::InvalidInput,
                    "no unknown positional arguments (or `--help` / `--version` / `--profile <name>`)",
                    format!("unexpected inner arguments: {:?}", inv.inner_args.get()),
                    "harness-cli::boot::run_demo",
                    "run `harnessx` with no arguments for the deterministic demo, or pass `--help`",
                ));
            }
        }
    }

    let registry = AgentPresetRegistry::new(AgentPresetRegistryConfig::new().with_default("default"));
    let _preset_disp = registry.register(
        PresetDefinition::new(
            "default",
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
        .with_name("Default Offline Demo")
        .with_description("Deterministic MockProvider P0 spine demo preset")
        .with_order(1),
    )?;

    let mock = Arc::new(
        MockProvider::new("mock-deepseek")
            .with_model("mock-chat")
            .with_tool_calls(
                Some("Attempting write_note (expecting rejection first)."),
                vec![(
                    ToolCallId::new("demo-call-1").expect("valid id"),
                    "write_note".to_owned(),
                    "draft-1".to_owned(),
                )],
            )
            .with_tool_calls(
                Some("Retrying write_note with user one-shot approval."),
                vec![(
                    ToolCallId::new("demo-call-2").expect("valid id"),
                    "write_note".to_owned(),
                    "draft-2".to_owned(),
                )],
            )
            .with_text("Demo completed: first unauthorized call intercepted, second allowed once."),
    );

    let scripted_outcomes = Arc::new(Mutex::new(VecDeque::from([
        Ok(AnswererReply::Outcome(ApprovalOutcome::Rejected)),
        Ok(AnswererReply::Outcome(ApprovalOutcome::AllowedOnce)),
    ])));
    let scripted_c = Arc::clone(&scripted_outcomes);
    let answerer: Arc<dyn ApprovalAnswerer> = Arc::new(FnApprovalAnswerer::new(move |_| {
        scripted_c
            .lock()
            .expect("demo answerer mutex poisoned")
            .pop_front()
            .unwrap_or(Ok(AnswererReply::Outcome(ApprovalOutcome::Unavailable)))
    }));

    let tools = vec![
        ToolDefinition::new("echo", "Pure echo tool (caps=[])", |r| {
            Ok(ToolExecutionSuccess::text(format!(
                "echo:{}",
                r.arguments.to_log_string()
            )))
        }),
        ToolDefinition::new("write_note", "Write a note (requires Cap::Fs)", |r| {
            Ok(ToolExecutionSuccess::text(format!(
                "wrote:{}",
                r.arguments.to_log_string()
            )))
        })
        .with_declared_caps([Cap::Fs]),
    ];

    let sim = Arc::new(SimHost::new(1_700_000_000_000));
    let clock = SimHost::new(1_700_000_000_000);
    let argv_owned: Vec<String> = argv.iter().map(|s| s.as_ref().to_owned()).collect();

    let outcome = run_headless(HeadlessRunConfig {
        argv: argv_owned,
        session_id: SessionId::new("demo-session-1").expect("valid id"),
        prompt: "Run deterministic HarnessX P0 demo".to_owned(),
        system_prompt: Some("You are HarnessX offline demo.".to_owned()),
        host: sim,
        log: MemoryLog::new(),
        clock,
        preset_registry: registry,
        provider: mock,
        call_config: CallConfig::new("mock-deepseek", "mock-chat"),
        gate: CapabilityGate::deny_all("demo-agent"),
        tools,
        approval: Some((ApprovalPolicy::Ask, vec![answerer])),
        ready: None,
        exit: None,
        max_turns: 8,
    })?;

    match outcome {
        HeadlessBootOutcome::Terminal { exit_code, output } => Ok(DemoRunOutput {
            exit_code,
            stdout: output,
        }),
        HeadlessBootOutcome::Completed(report) => Ok(DemoRunOutput {
            exit_code: report.exit_code,
            stdout: report.render_summary(),
        }),
    }
}

/// Top-level CLI execution dispatching terminal flags, `--contract-diff`, `--config`/`--patch`
/// disk configuration wiring, `--dump-config`, `--smoke-live`, offline `MockProvider` demo, or
/// fail-closed loopback `MessagesProvider` assembly over an injected [`EnvLookup`] (without disk
/// host; `--config`/`--patch` fail closed against an empty [`MemoryDiskConfigHost`]).
pub fn run_cli_with_env<S: AsRef<str>>(
    argv: &[S],
    env_lookup: Arc<dyn EnvLookup>,
) -> Result<DemoRunOutput, HarnessError> {
    run_cli_with_host(argv, env_lookup, Arc::new(MemoryDiskConfigHost::new()))
}

/// Top-level CLI execution over injected [`EnvLookup`] and [`DiskConfigHost`] (`M1.5-008` +
/// `M1.5-009`, zero direct `std::env`/`std::fs` in library code).
///
/// Policy:
/// - `--help` / `-h` and `--version` / `-V` ALWAYS exit 0 regardless of env or disk config.
/// - `--contract-diff` executes the canonical pure `harness-cordis` scenario and outputs JSONL.
/// - Unknown flags or unexpected positional args ALWAYS return structured `ErrorCode::InvalidInput`.
/// - `--config <path>` and/or `--patch <path>` are strictly fail-closed via `harness-config` +
///   `Loader::plan` (never silently fall back to built-in memory presets).
/// - `--dump-config` outputs a deterministic, secret-free summary of the effective composed config.
/// - `--smoke-live` requires complete `HARNESSX_LLM_*` env + exported API key (fail-closed with
///   owner guidance), executes a bounded smoke turn, and prints a strictly redacted report.
/// - Default invocation without `--smoke-live` NEVER sends requests to non-loopback public
///   endpoints; with no live env vars and no disk flags it preserves the exact M1 offline demo.
pub fn run_cli_with_host<S: AsRef<str>>(
    argv: &[S],
    env_lookup: Arc<dyn EnvLookup>,
    config_host: Arc<dyn DiskConfigHost>,
) -> Result<DemoRunOutput, HarnessError> {
    let invocation = match split_launcher_args(argv)? {
        LauncherParseResult::Help(text) => {
            return Ok(DemoRunOutput {
                exit_code: 0,
                stdout: text,
            });
        }
        LauncherParseResult::Version(text) => {
            return Ok(DemoRunOutput {
                exit_code: 0,
                stdout: text,
            });
        }
        LauncherParseResult::Invocation(inv) => inv,
    };

    if !invocation.inner_args.is_empty() {
        return Err(HarnessError::new(
            ErrorCode::InvalidInput,
            "no unknown positional arguments (or `--help` / `--version` / `--contract-diff` / `--config <path>` / `--patch <path>` / `--dump-config` / `--smoke-live` / `--profile <name>`)",
            format!("unexpected inner arguments: {:?}", invocation.inner_args.get()),
            "harness-cli::boot::run_cli_with_host",
            "run `harnessx` with no arguments, `--config <path>`, `--dump-config`, `--contract-diff`, `--smoke-live`, or `--help`",
        ));
    }

    if invocation.options.contract_diff {
        let lines = run_cordis_contract_scenario()?;
        return Ok(DemoRunOutput {
            exit_code: 0,
            stdout: lines.join("\n"),
        });
    }

    // Fail-closed disk configuration loading whenever `--config` or `--patch` is specified.
    let has_disk_config =
        invocation.options.config.is_some() || !invocation.options.patches.is_empty();
    let composed_disk: Option<ComposedDiskConfig> = if has_disk_config {
        Some(load_and_compose_disk_config(
            invocation.options.config.as_deref(),
            &invocation.options.patches,
            invocation.options.profile.as_deref(),
            config_host.as_ref(),
        )?)
    } else {
        None
    };

    if invocation.options.dump_config {
        let dump = match &composed_disk {
            Some(composed) => composed.render_dump(),
            None => render_default_config_dump(invocation.options.profile.as_deref())?,
        };
        return Ok(DemoRunOutput {
            exit_code: 0,
            stdout: dump,
        });
    }

    // Explicitly gated `--smoke-live` entrypoint (M1.5-009): strict env preflight + redacted report.
    if invocation.options.smoke_live {
        let assembled = resolve_smoke_provider(env_lookup)?;
        let (registry, preset_disps, selected_profile) =
            build_cli_preset_registry(composed_disk.as_ref(), invocation.options.profile.as_deref())?;
        let headless_argv = vec!["--profile".to_owned(), selected_profile];

        let smoke_res = if let Some(ws_raw) = invocation.options.workspace.as_deref() {
            let live = open_live_workspace(ws_raw, config_host.as_ref())?;
            let log_path = SafePath::new("sessions/smoke.jsonl")?;
            let log = JsonlLog::open(Arc::clone(&live), log_path)?;
            let tools = coding_tools(Arc::clone(&live), CodingToolsConfig::default());
            run_smoke_session(SmokeSessionConfig {
                argv: headless_argv,
                session_id: SessionId::new("smoke-session-1").expect("valid id"),
                prompt: "Run HarnessX bounded live smoke check.".to_owned(),
                system_prompt: Some("You are HarnessX smoke verification.".to_owned()),
                host: Arc::clone(&live),
                log,
                clock: live,
                preset_registry: registry,
                assembled,
                gate: CapabilityGate::deny_all("smoke-agent"),
                tools,
                approval: None,
                max_turns: 4,
            })
        } else {
            let sim = Arc::new(SimHost::new(1_700_000_000_000));
            run_smoke_session(SmokeSessionConfig {
                argv: headless_argv,
                session_id: SessionId::new("smoke-session-1").expect("valid id"),
                prompt: "Reply with a short readiness confirmation for HarnessX smoke check."
                    .to_owned(),
                system_prompt: Some("You are HarnessX smoke verification.".to_owned()),
                host: Arc::clone(&sim),
                log: MemoryLog::new(),
                clock: sim,
                preset_registry: registry,
                assembled,
                gate: CapabilityGate::deny_all("smoke-agent"),
                tools: default_demo_tools(),
                approval: None,
                max_turns: 4,
            })
        };

        dispose_all(preset_disps);
        let (smoke_report, _) = smoke_res?;
        return Ok(DemoRunOutput {
            exit_code: 0,
            stdout: smoke_report.render_redacted(),
        });
    }

    match resolve_cli_provider(env_lookup)? {
        CliProviderResolution::OfflineDemo => {
            if let Some(composed) = composed_disk {
                run_offline_demo_with_composed(composed)
            } else {
                run_demo(argv)
            }
        }
        CliProviderResolution::Live(assembled) => {
            // Default CLI invocations (without `--smoke-live`) MUST NEVER contact public remote
            // endpoints even if live env vars happen to be exported in the shell.
            guard_public_endpoint_opt_in(&assembled, false)?;

            let (registry, preset_disps, selected_profile) = build_cli_preset_registry(
                composed_disk.as_ref(),
                invocation.options.profile.as_deref(),
            )?;
            let headless_argv = vec!["--profile".to_owned(), selected_profile];

            let outcome = if let Some(ws_raw) = invocation.options.workspace.as_deref() {
                let live = open_live_workspace(ws_raw, config_host.as_ref())?;
                let log_path = SafePath::new("sessions/live.jsonl")?;
                let log = JsonlLog::open(Arc::clone(&live), log_path)?;
                let tools = coding_tools(Arc::clone(&live), CodingToolsConfig::default());
                run_headless(HeadlessRunConfig {
                    argv: headless_argv,
                    session_id: SessionId::new("live-session-1").expect("valid id"),
                    prompt: "Hello from HarnessX CLI.".to_owned(),
                    system_prompt: Some("You are HarnessX.".to_owned()),
                    host: Arc::clone(&live),
                    log,
                    clock: live,
                    preset_registry: registry,
                    provider: assembled.into_llm_provider(),
                    call_config: assembled.call_config().clone(),
                    gate: CapabilityGate::deny_all("live-agent"),
                    tools,
                    approval: None,
                    ready: None,
                    exit: None,
                    max_turns: 8,
                })
            } else {
                let sim = Arc::new(SimHost::new(1_700_000_000_000));
                let clock = SimHost::new(1_700_000_000_000);
                run_headless(HeadlessRunConfig {
                    argv: headless_argv,
                    session_id: SessionId::new("live-session-1").expect("valid id"),
                    prompt: "Hello from HarnessX CLI.".to_owned(),
                    system_prompt: Some("You are HarnessX.".to_owned()),
                    host: sim,
                    log: MemoryLog::new(),
                    clock,
                    preset_registry: registry,
                    provider: assembled.into_llm_provider(),
                    call_config: assembled.call_config().clone(),
                    gate: CapabilityGate::deny_all("live-agent"),
                    tools: default_demo_tools(),
                    approval: None,
                    ready: None,
                    exit: None,
                    max_turns: 8,
                })
            };

            dispose_all(preset_disps);
            match outcome? {
                HeadlessBootOutcome::Terminal { exit_code, output } => Ok(DemoRunOutput {
                    exit_code,
                    stdout: output,
                }),
                HeadlessBootOutcome::Completed(report) => Ok(DemoRunOutput {
                    exit_code: report.exit_code,
                    stdout: report.render_summary(),
                }),
            }
        }
    }
}

fn default_demo_tools() -> Vec<ToolDefinition> {
    vec![
        ToolDefinition::new("echo", "Pure echo tool (caps=[])", |r| {
            Ok(ToolExecutionSuccess::text(format!(
                "echo:{}",
                r.arguments.to_log_string()
            )))
        }),
        ToolDefinition::new("write_note", "Write a note (requires Cap::Fs)", |r| {
            Ok(ToolExecutionSuccess::text(format!(
                "wrote:{}",
                r.arguments.to_log_string()
            )))
        })
        .with_declared_caps([Cap::Fs]),
    ]
}

fn build_cli_preset_registry(
    composed_disk: Option<&ComposedDiskConfig>,
    requested_profile: Option<&str>,
) -> Result<(AgentPresetRegistry, Vec<harness_cordis::Disposable>, String), HarnessError> {
    if let Some(composed) = composed_disk {
        let (registry, disps) = composed.build_registry()?;
        return Ok((registry, disps, composed.selected_preset.id.clone()));
    }
    let registry = AgentPresetRegistry::new(AgentPresetRegistryConfig::new().with_default("default"));
    let disp = registry.register(builtin_default_preset())?;
    let selected = requested_profile.unwrap_or("default").to_owned();
    Ok((registry, vec![disp], selected))
}

fn open_live_workspace(
    ws_raw: &str,
    config_host: &dyn DiskConfigHost,
) -> Result<Arc<LiveHost>, HarnessError> {
    let trimmed = ws_raw.trim();
    let path = Path::new(trimmed);
    let resolved: PathBuf = if path.is_absolute() {
        path.to_path_buf()
    } else if let Some(base) = config_host.base_dir() {
        base.join(path)
    } else {
        return Err(HarnessError::new(
            ErrorCode::InvalidPath,
            "absolute `--workspace` path or host base directory",
            format!("cannot resolve relative `--workspace` `{trimmed}` without host base_dir"),
            "harness-cli::boot::open_live_workspace",
            "pass an absolute directory path to `--workspace` or run via `LiveDiskConfigHost`",
        ));
    };
    let live = LiveHost::with_host_grants(&resolved, [Cap::Fs, Cap::Clock, Cap::Process])?;
    Ok(Arc::new(live))
}

fn run_offline_demo_with_composed(
    composed: ComposedDiskConfig,
) -> Result<DemoRunOutput, HarnessError> {
    let (registry, preset_disps) = composed.build_registry()?;
    let mock = Arc::new(
        MockProvider::new("mock-deepseek")
            .with_model("mock-chat")
            .with_tool_calls(
                Some("Attempting write_note (expecting rejection first)."),
                vec![(
                    ToolCallId::new("demo-call-1").expect("valid id"),
                    "write_note".to_owned(),
                    "draft-1".to_owned(),
                )],
            )
            .with_tool_calls(
                Some("Retrying write_note with user one-shot approval."),
                vec![(
                    ToolCallId::new("demo-call-2").expect("valid id"),
                    "write_note".to_owned(),
                    "draft-2".to_owned(),
                )],
            )
            .with_text("Demo completed: first unauthorized call intercepted, second allowed once."),
    );

    let scripted_outcomes = Arc::new(Mutex::new(VecDeque::from([
        Ok(AnswererReply::Outcome(ApprovalOutcome::Rejected)),
        Ok(AnswererReply::Outcome(ApprovalOutcome::AllowedOnce)),
    ])));
    let scripted_c = Arc::clone(&scripted_outcomes);
    let answerer: Arc<dyn ApprovalAnswerer> = Arc::new(FnApprovalAnswerer::new(move |_| {
        scripted_c
            .lock()
            .expect("demo answerer mutex poisoned")
            .pop_front()
            .unwrap_or(Ok(AnswererReply::Outcome(ApprovalOutcome::Unavailable)))
    }));

    let sim = Arc::new(SimHost::new(1_700_000_000_000));
    let clock = SimHost::new(1_700_000_000_000);
    let outcome = run_headless(HeadlessRunConfig {
        argv: vec!["--profile".to_owned(), composed.selected_preset.id.clone()],
        session_id: SessionId::new("demo-session-1").expect("valid id"),
        prompt: "Run deterministic HarnessX P0 demo".to_owned(),
        system_prompt: Some("You are HarnessX offline demo.".to_owned()),
        host: sim,
        log: MemoryLog::new(),
        clock,
        preset_registry: registry,
        provider: mock,
        call_config: CallConfig::new("mock-deepseek", "mock-chat"),
        gate: CapabilityGate::deny_all("demo-agent"),
        tools: default_demo_tools(),
        approval: Some((ApprovalPolicy::Ask, vec![answerer])),
        ready: None,
        exit: None,
        max_turns: 8,
    });
    dispose_all(preset_disps);
    match outcome? {
        HeadlessBootOutcome::Terminal { exit_code, output } => Ok(DemoRunOutput {
            exit_code,
            stdout: output,
        }),
        HeadlessBootOutcome::Completed(report) => Ok(DemoRunOutput {
            exit_code: report.exit_code,
            stdout: report.render_summary(),
        }),
    }
}

fn format_message_for_session_log(message: &harness_llm::Message) -> String {
    use harness_llm::ContentBlock;
    let parts: Vec<String> = message
        .content
        .iter()
        .map(|block| match block {
            ContentBlock::Text { text } => text.clone(),
            ContentBlock::Reasoning { text } => format!("[reasoning]{text}"),
            ContentBlock::ToolUse {
                id,
                name,
                arguments,
            } => format!("[tool_use id={id} name={name} args={arguments}]"),
            ContentBlock::ToolResult {
                tool_call_id,
                content,
                is_error,
            } => format!(
                "[tool_result call_id={tool_call_id} is_error={is_error} content={content}]"
            ),
        })
        .collect();
    parts.join("\n")
}

fn abort_session_if_open<L: AppendOnlyLog, C: ClockCap>(
    session: &Arc<Mutex<Option<ActiveSession<L, C>>>>,
    reason: String,
) {
    if let Ok(mut guard) = session.lock() {
        if let Some(active) = guard.take() {
            let _ = active.abort(reason);
        }
    }
}

fn dispose_all(disposables: Vec<harness_cordis::Disposable>) {
    for d in disposables {
        let _ = d.dispose();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    #[test]
    fn headless_boot_enforces_interception_and_one_shot_approval_and_commits_ready() {
        let registry =
            AgentPresetRegistry::new(AgentPresetRegistryConfig::new().with_default("std"));
        let _p = registry
            .register(PresetDefinition::new(
                "std",
                [
                    PresetEntryRow::new("agent")
                        .with_id("agent")
                        .with_inject(Inject::empty().require("llm")),
                    PresetEntryRow::new("llm")
                        .with_id("llm")
                        .with_provide(["llm"]),
                ],
            ))
            .unwrap();

        let body_runs = Arc::new(AtomicUsize::new(0));
        let body_runs_c = Arc::clone(&body_runs);
        let tools = vec![ToolDefinition::new("fs_write", "Requires Cap::Fs", move |r| {
            body_runs_c.fetch_add(1, Ordering::SeqCst);
            Ok(ToolExecutionSuccess::text(format!(
                "saved:{}",
                r.arguments.to_log_string()
            )))
        })
        .with_declared_caps([Cap::Fs])];

        let mock = Arc::new(
            MockProvider::new("mock")
                .with_tool_calls(
                    None,
                    vec![(
                        ToolCallId::new("c1").unwrap(),
                        "fs_write".to_owned(),
                        "a".to_owned(),
                    )],
                )
                .with_tool_calls(
                    None,
                    vec![(
                        ToolCallId::new("c2").unwrap(),
                        "fs_write".to_owned(),
                        "b".to_owned(),
                    )],
                )
                .with_tool_calls(
                    None,
                    vec![(
                        ToolCallId::new("c3").unwrap(),
                        "fs_write".to_owned(),
                        "c".to_owned(),
                    )],
                )
                .with_text("done"),
        );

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

        let ready = AppReady::new();
        let ready_fired = Arc::new(AtomicBool::new(false));
        let ready_fired_c = Arc::clone(&ready_fired);
        let _rdisp = ready.on_ready(move || ready_fired_c.store(true, Ordering::SeqCst));

        let gate = CapabilityGate::deny_all("headless-agent");
        let outcome = run_headless(HeadlessRunConfig {
            argv: vec!["--profile".to_owned(), "std".to_owned()],
            session_id: SessionId::new("sess-boot-1").unwrap(),
            prompt: "try three writes".to_owned(),
            system_prompt: None,
            host: Arc::new(SimHost::new(1000)),
            log: MemoryLog::new(),
            clock: SimHost::new(1000),
            preset_registry: registry,
            provider: Arc::clone(&mock) as Arc<dyn LlmProvider>,
            call_config: CallConfig::new("mock", "mock-model"),
            gate: gate.clone(),
            tools,
            approval: Some((ApprovalPolicy::Ask, vec![answerer])),
            ready: Some(ready.clone()),
            exit: None,
            max_turns: 8,
        })
        .unwrap();

        assert!(ready.is_committed());
        assert!(ready_fired.load(Ordering::SeqCst));
        assert_eq!(body_runs.load(Ordering::SeqCst), 1, "only allowed-once ran");
        assert!(gate.granted_caps().is_empty(), "no permanent Grant written");

        let HeadlessBootOutcome::Completed(report) = outcome else {
            panic!("expected Completed");
        };
        assert_eq!(report.preset_id, "std");
        assert_eq!(report.mount_plan, vec!["llm", "agent"]);
        assert_eq!(report.turn_outcome.final_text, "done");
        assert_eq!(report.approval_events.len(), 6);
        assert_eq!(report.tool_records.len(), 3);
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
            ToolDispatchOutcome::Intercepted { code, .. } if code == "APPROVAL_UNAVAILABLE"
        ));
        assert!(matches!(
            report.session_events.first(),
            Some(SessionEvent::SessionStarted { seq: 0, .. })
        ));
        assert!(matches!(
            report.session_events.last(),
            Some(SessionEvent::SessionClosed { .. })
        ));
    }

    #[test]
    fn headless_boot_help_and_error_never_commit_app_ready_or_invoke_provider() {
        let ready = AppReady::new();
        let fired = Arc::new(AtomicBool::new(false));
        let fired_c = Arc::clone(&fired);
        let _d = ready.on_ready(move || fired_c.store(true, Ordering::SeqCst));

        let mock = Arc::new(MockProvider::new("mock").with_text("should not run"));
        let exit = AppExit::new();

        let out = run_headless(HeadlessRunConfig {
            argv: vec!["--help".to_owned()],
            session_id: SessionId::new("sess-help").unwrap(),
            prompt: "ignored".to_owned(),
            system_prompt: None,
            host: Arc::new(SimHost::new(0)),
            log: MemoryLog::new(),
            clock: SimHost::new(0),
            preset_registry: AgentPresetRegistry::default(),
            provider: Arc::clone(&mock) as Arc<dyn LlmProvider>,
            call_config: CallConfig::new("mock", "mock-model"),
            gate: CapabilityGate::deny_all("agent"),
            tools: vec![],
            approval: None,
            ready: Some(ready.clone()),
            exit: Some(exit.clone()),
            max_turns: 4,
        })
        .unwrap();

        assert!(matches!(out, HeadlessBootOutcome::Terminal { exit_code: 0, .. }));
        assert!(ready.is_failed());
        assert!(!fired.load(Ordering::SeqCst));
        assert_eq!(exit.requested_codes(), vec![0]);
        assert!(mock.recorded_requests().is_empty());
    }

    #[test]
    fn run_demo_is_deterministic_and_handles_help_version_and_unknown_args() {
        let help = run_demo(&["--help"]).unwrap();
        assert_eq!(help.exit_code, 0);
        assert!(help.stdout.contains("USAGE:"));

        let ver = run_demo(&["--version"]).unwrap();
        assert_eq!(ver.exit_code, 0);
        assert!(ver.stdout.contains("0.4.0rc1"));

        let unk = run_demo(&["--does-not-exist"]).unwrap_err();
        assert_eq!(unk.code, ErrorCode::InvalidInput);

        let extra = run_demo(&["unexpected-subcommand"]).unwrap_err();
        assert_eq!(extra.code, ErrorCode::InvalidInput);

        let run1 = run_demo(&[] as &[&str]).unwrap();
        let run2 = run_demo(&[] as &[&str]).unwrap();
        assert_eq!(run1.exit_code, 0);
        assert_eq!(run1, run2, "demo output must be byte-for-byte deterministic");
        assert!(run1.stdout.contains("loader_plan: [llm, tools, agent]"));
        assert!(run1.stdout.contains("intercepted(APPROVAL_REJECTED)"));
        assert!(run1.stdout.contains("succeeded(wrote:draft-2)"));
    }

    #[test]
    fn run_cli_with_env_preserves_m1_defaults_supports_contract_diff_and_fails_closed_on_bad_env() {
        use harness_settings::MemoryEnvLookup;

        let empty_env = Arc::new(MemoryEnvLookup::new("empty"));
        let demo_default = run_cli_with_env(&[] as &[&str], empty_env.clone()).unwrap();
        assert_eq!(demo_default, run_demo(&[] as &[&str]).unwrap());

        let diff_out = run_cli_with_env(&["--contract-diff"], empty_env.clone()).unwrap();
        assert_eq!(diff_out.exit_code, 0);
        assert_eq!(diff_out.stdout.lines().count(), 45);
        assert!(diff_out.stdout.contains(r#"{"step":"mount","plugin":"plugin-a"}"#));
        assert!(diff_out.stdout.contains(r#"{"step":"missing_dep_access","service":"missing_svc","rejected":true}"#));

        // Partial env still lets --help / --version exit 0, and rejects unknown args.
        let partial_env = Arc::new(
            MemoryEnvLookup::new("partial")
                .with_var(crate::provider_wiring::ENV_LLM_MODEL, "deepseek-flash"),
        );
        assert_eq!(
            run_cli_with_env(&["--help"], partial_env.clone()).unwrap().exit_code,
            0
        );
        assert_eq!(
            run_cli_with_env(&["--version"], partial_env.clone()).unwrap().exit_code,
            0
        );
        assert_eq!(
            run_cli_with_env(&["--bogus"], partial_env.clone()).unwrap_err().code,
            ErrorCode::InvalidInput
        );

        // Partial env on default invocation MUST fail closed (no silent fallback to mock).
        let err = run_cli_with_env(&[] as &[&str], partial_env).unwrap_err();
        assert_eq!(err.code, ErrorCode::InvalidInput);
        assert!(err.found.contains("partial live LLM env config"));

        // Missing API key env var on live invocation MUST fail closed without making network calls.
        let missing_key_env = Arc::new(
            MemoryEnvLookup::new("missing-key")
                .with_var(
                    crate::provider_wiring::ENV_LLM_BASE_URL,
                    "https://api.deepseek.com/anthropic",
                )
                .with_var(crate::provider_wiring::ENV_LLM_MODEL, "deepseek-flash")
                .with_var(crate::provider_wiring::ENV_LLM_API_KEY_ENV, "UNSET_KEY_VAR"),
        );
        let err_key = run_cli_with_env(&[] as &[&str], missing_key_env).unwrap_err();
        assert_eq!(err_key.code, ErrorCode::NotFound);
        assert!(err_key.found.contains("UNSET_KEY_VAR"));
    }
}
