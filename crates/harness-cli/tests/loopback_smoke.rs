//! Loopback smoke integration tests (`M1.5-009`):
//! - Zero external/paid network requests: every HTTP call targets an ephemeral local `127.0.0.1:0`
//!   `TcpListener` mock speaking the Messages API SSE protocol.
//! - Real temporary workspace directory with `cordis.yml` + `cordis.patch.yml` loaded from disk,
//!   real `LiveHost` coding tools (`fs_write`, `fs_read`, `shell`), real `JsonlLog` on disk, and
//!   real `harness-transport::MessagesProvider` wired via env.
//! - Wire-level Invariant #1 check: on EVERY HTTP request arriving at the mock server, asserts the
//!   model-visible messages are ALREADY persisted in `sessions/smoke.jsonl` on disk BEFORE the
//!   model replies.
//! - Invariant #2 check: unauthorized `fs_write` intercepted (does NOT touch disk), `AllowedOnce`
//!   never writes permanent `Grant`, and default CLI invocations without `--smoke-live` refuse
//!   non-loopback public endpoints.
//! - Redaction check: smoke stdout/stderr contains ONLY host/model/status/elapsed_ms/event counts
//!   and ZERO plaintext secret.

use std::collections::{BTreeMap, VecDeque};
use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use harness_caps::{
    AnswererReply, ApprovalAnswerer, ApprovalOutcome, ApprovalPolicy, Cap, CapabilityGate,
    FnApprovalAnswerer, LiveHost,
};
use harness_cli::{
    coding_tools, load_and_compose_disk_config, resolve_smoke_provider, run_smoke_session,
    CodingToolsConfig, LiveDiskConfigHost, SmokeMode, SmokeSessionConfig, ENV_LLM_API_KEY_ENV,
    ENV_LLM_BASE_URL, ENV_LLM_MODEL,
};
use harness_core::ToolDispatchOutcome;
use harness_log::{JsonlLog, SessionEvent};
use harness_settings::MemoryEnvLookup;
use harness_types::{SafePath, SessionId};

const HARNESSX_BIN: &str = env!("CARGO_BIN_EXE_harnessx");

struct TempWorkspace {
    dir: PathBuf,
}

impl TempWorkspace {
    fn new(tag: &str) -> Self {
        let unique = format!(
            "harnessx-smoke-{}-{}-{}",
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

    fn write(&self, rel: &str, content: &str) -> PathBuf {
        let full = self.dir.join(rel);
        if let Some(parent) = full.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(&full, content).unwrap();
        full
    }
}

impl Drop for TempWorkspace {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

struct CapturedRequest {
    method: String,
    path: String,
    headers: BTreeMap<String, String>,
    body: String,
}

fn read_http_request(stream: &mut TcpStream) -> CapturedRequest {
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("set read timeout");
    let mut raw = Vec::new();
    let mut buf = [0u8; 4096];
    let header_end = loop {
        let n = stream.read(&mut buf).expect("read request headers");
        assert!(n > 0, "unexpected EOF reading HTTP request");
        raw.extend_from_slice(&buf[..n]);
        if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
    };

    let head = std::str::from_utf8(&raw[..header_end - 4]).expect("UTF-8 HTTP head");
    let mut lines = head.split("\r\n");
    let request_line = lines.next().expect("request line");
    let mut parts = request_line.split_whitespace();
    let method = parts.next().expect("method").to_owned();
    let path = parts.next().expect("path").to_owned();

    let mut headers = BTreeMap::new();
    let mut content_length: usize = 0;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim().to_owned();
            if key == "content-length" {
                content_length = val.parse().expect("valid content-length");
            }
            headers.insert(key, val);
        }
    }

    let mut body = raw[header_end..].to_vec();
    while body.len() < content_length {
        let n = stream.read(&mut buf).expect("read request body");
        assert!(n > 0, "unexpected EOF reading HTTP body");
        body.extend_from_slice(&buf[..n]);
    }
    body.truncate(content_length);

    CapturedRequest {
        method,
        path,
        headers,
        body: String::from_utf8(body).expect("UTF-8 HTTP body"),
    }
}

fn sse_tool_use_response(msg_id: &str, tool_id: &str, tool_name: &str, input_json: &str) -> String {
    let escaped_json = input_json.replace('\\', "\\\\").replace('"', "\\\"");
    format!(
        "HTTP/1.1 200 OK\r\n\
         Content-Type: text/event-stream\r\n\
         x-ds-request-id: req-{msg_id}\r\n\
         Connection: close\r\n\r\n\
         event: message_start\n\
         data: {{\"type\":\"message_start\",\"message\":{{\"id\":\"{msg_id}\",\"usage\":{{\"input_tokens\":50,\"output_tokens\":1}}}}}}\n\n\
         event: content_block_start\n\
         data: {{\"type\":\"content_block_start\",\"index\":0,\"content_block\":{{\"type\":\"tool_use\",\"id\":\"{tool_id}\",\"name\":\"{tool_name}\",\"input\":{{}}}}}}\n\n\
         event: content_block_delta\n\
         data: {{\"type\":\"content_block_delta\",\"index\":0,\"delta\":{{\"type\":\"input_json_delta\",\"partial_json\":\"{escaped_json}\"}}}}\n\n\
         event: content_block_stop\n\
         data: {{\"type\":\"content_block_stop\",\"index\":0}}\n\n\
         event: message_delta\n\
         data: {{\"type\":\"message_delta\",\"delta\":{{\"stop_reason\":\"tool_use\"}},\"usage\":{{\"output_tokens\":15}}}}\n\n\
         event: message_stop\n\
         data: {{\"type\":\"message_stop\"}}\n\n"
    )
}

fn sse_text_response(msg_id: &str, text: &str) -> String {
    let escaped = text.replace('\\', "\\\\").replace('"', "\\\"");
    format!(
        "HTTP/1.1 200 OK\r\n\
         Content-Type: text/event-stream\r\n\
         x-ds-request-id: req-{msg_id}\r\n\
         Connection: close\r\n\r\n\
         event: message_start\n\
         data: {{\"type\":\"message_start\",\"message\":{{\"id\":\"{msg_id}\",\"usage\":{{\"input_tokens\":60,\"output_tokens\":1}}}}}}\n\n\
         event: content_block_start\n\
         data: {{\"type\":\"content_block_start\",\"index\":0,\"content_block\":{{\"type\":\"text\",\"text\":\"\"}}}}\n\n\
         event: content_block_delta\n\
         data: {{\"type\":\"content_block_delta\",\"index\":0,\"delta\":{{\"type\":\"text_delta\",\"text\":\"{escaped}\"}}}}\n\n\
         event: content_block_stop\n\
         data: {{\"type\":\"content_block_stop\",\"index\":0}}\n\n\
         event: message_delta\n\
         data: {{\"type\":\"message_delta\",\"delta\":{{\"stop_reason\":\"end_turn\"}},\"usage\":{{\"output_tokens\":20}}}}\n\n\
         event: message_stop\n\
         data: {{\"type\":\"message_stop\"}}\n\n"
    )
}

/// Parse `jsonl_path` on disk via `SessionEvent::from_json_line` and count persisted
/// `MessageAppended` events (strict structural check for Invariant #1).
fn count_persisted_messages(jsonl_path: &PathBuf) -> usize {
    let Ok(raw) = fs::read_to_string(jsonl_path) else {
        return 0;
    };
    raw.lines()
        .filter(|line| !line.trim().is_empty())
        .filter(|line| {
            matches!(
                SessionEvent::from_json_line(line),
                Ok(SessionEvent::MessageAppended { .. })
            )
        })
        .count()
}

fn spawn_scripted_messages_server(
    expected_key: String,
    jsonl_log_path: PathBuf,
    responses: Vec<String>,
) -> (SocketAddr, thread::JoinHandle<Vec<CapturedRequest>>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
    let addr = listener.local_addr().expect("local addr");
    let handle = thread::spawn(move || {
        let mut captured_all = Vec::with_capacity(responses.len());
        for (turn_idx, resp) in responses.into_iter().enumerate() {
            let (mut stream, _) = listener.accept().expect("accept loopback connection");
            let req = read_http_request(&mut stream);

            // Verify wire contract on every request.
            assert_eq!(req.method, "POST");
            assert_eq!(req.path, "/v1/messages");
            assert_eq!(
                req.headers.get("x-api-key").map(String::as_str),
                Some(expected_key.as_str())
            );

            // Wire-level Invariant #1 check: every model-visible message must ALREADY be
            // committed to the append-only JSONL log on disk BEFORE the server replies!
            let persisted_msg_count = count_persisted_messages(&jsonl_log_path);
            let min_expected_msgs = 1 + turn_idx * 2;
            assert!(
                persisted_msg_count >= min_expected_msgs,
                "Invariant #1 violation on turn {turn_idx}: expected >= {min_expected_msgs} persisted messages on disk before model reply, found {persisted_msg_count}"
            );

            stream.write_all(resp.as_bytes()).expect("write SSE");
            stream.flush().expect("flush SSE");
            captured_all.push(req);
        }
        captured_all
    });
    (addr, handle)
}

#[test]
fn loopback_smoke_disk_config_messages_provider_coding_task_enforces_invariants_1_and_2() {
    let ws = TempWorkspace::new("coding-loopback");
    let synthetic_key = "sk-loopback-smoke-secret-never-leak-11223344";

    // Write real disk cordis.yml + cordis.patch.yml inside workspace.
    ws.write(
        "cordis.yml",
        r#"
- id: llm
  name: '@deepseek-ai/dsh-llm'
  provide: [llm]
- id: tools
  name: '@deepseek-ai/dsh-tools'
  provide: [tools]
  inject: [llm]
  disabled: true
- id: agent
  name: '@deepseek-ai/dsh-agent'
  inject: [llm, tools]
"#,
    );
    ws.write(
        "cordis.patch.yml",
        r#"
- id: tools
  disabled: false
"#,
    );

    let jsonl_disk_path = ws.dir.join("sessions/smoke.jsonl");
    let (addr, server) = spawn_scripted_messages_server(
        synthetic_key.to_owned(),
        jsonl_disk_path.clone(),
        vec![
            // Turn 1: unauthorized fs_write -> Rejected (file MUST NOT be created)
            sse_tool_use_response(
                "msg_1",
                "toolu_1",
                "fs_write",
                r#"{"path":"artifacts/hello.txt","content":"blocked"}"#,
            ),
            // Turn 2: authorized fs_write -> AllowedOnce -> writes real file on disk
            sse_tool_use_response(
                "msg_2",
                "toolu_2",
                "fs_write",
                r#"{"path":"artifacts/hello.txt","content":"hello from loopback smoke\n"}"#,
            ),
            // Turn 3: authorized fs_read -> reads file back from disk
            sse_tool_use_response(
                "msg_3",
                "toolu_3",
                "fs_read",
                r#"{"path":"artifacts/hello.txt"}"#,
            ),
            // Turn 4: authorized shell -> verifies artifact via OS command
            sse_tool_use_response(
                "msg_4",
                "toolu_4",
                "shell",
                r#"{"command":"cat artifacts/hello.txt"}"#,
            ),
            // Turn 5: final text (deliberately mentions synthetic key to prove smoke output redaction!)
            sse_text_response(
                "msg_5",
                &format!("Loopback coding task done; echoed={synthetic_key}"),
            ),
        ],
    );

    // 1. Load & validate disk cordis.yml + cordis.patch.yml through LiveDiskConfigHost (LiveHost FsCap).
    let config_host = LiveDiskConfigHost::new(ws.dir.clone());
    let composed = load_and_compose_disk_config(
        Some("cordis.yml"),
        &["cordis.patch.yml".to_owned()],
        None,
        &config_host,
    )
    .unwrap();
    assert_eq!(composed.mount_plan, vec!["llm", "tools", "agent"]);
    let (registry, preset_disps) = composed.build_registry().unwrap();

    // 2. Assemble MessagesProvider via env preflight pointing to loopback TcpListener.
    let env = Arc::new(
        MemoryEnvLookup::new("loopback-smoke")
            .with_var(ENV_LLM_BASE_URL, format!("http://{addr}"))
            .with_var(ENV_LLM_MODEL, "deepseek-chat")
            .with_var(ENV_LLM_API_KEY_ENV, "LOOPBACK_SMOKE_KEY")
            .with_var("LOOPBACK_SMOKE_KEY", synthetic_key),
    );
    let assembled = resolve_smoke_provider(env).unwrap();

    // 3. Real LiveHost + JsonlLog on disk + CapabilityGate::deny_all + scripted ApprovalService.
    let live = Arc::new(
        LiveHost::with_host_grants(&ws.dir, [Cap::Fs, Cap::Clock, Cap::Process]).unwrap(),
    );
    let log = JsonlLog::open(Arc::clone(&live), SafePath::new("sessions/smoke.jsonl").unwrap())
        .unwrap();
    let agent_gate = CapabilityGate::deny_all("loopback-smoke-agent");

    let answers = Arc::new(Mutex::new(VecDeque::from([
        Ok(AnswererReply::Outcome(ApprovalOutcome::Rejected)),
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

    let (smoke_report, run_report) = run_smoke_session(SmokeSessionConfig {
        argv: vec!["--profile".to_owned(), composed.selected_preset.id.clone()],
        session_id: SessionId::new("loopback-smoke-sess-1").unwrap(),
        prompt: "Write, read, and shell-verify artifacts/hello.txt".to_owned(),
        system_prompt: Some("HarnessX loopback coding smoke".to_owned()),
        host: Arc::clone(&live),
        log,
        clock: Arc::clone(&live),
        preset_registry: registry,
        assembled,
        gate: agent_gate.clone(),
        tools: coding_tools(Arc::clone(&live), CodingToolsConfig::default()),
        approval: Some((ApprovalPolicy::Ask, vec![answerer])),
        max_turns: 8,
    })
    .unwrap();

    for d in preset_disps {
        let _ = d.dispose();
    }

    let captured = server.join().expect("loopback server finished cleanly");
    assert_eq!(captured.len(), 5);
    // Turn 4 request body must include tool_result from fs_read containing file text.
    assert!(captured[3].body.contains("hello from loopback smoke"));
    // Turn 5 request body must include shell stdout exit_code=0.
    assert!(captured[4].body.contains("exit_code=0"));

    // Assert real artifact persisted on disk and gate stayed deny-all (AllowedOnce is one-shot).
    assert_eq!(
        fs::read_to_string(ws.dir.join("artifacts/hello.txt")).unwrap(),
        "hello from loopback smoke\n"
    );
    assert!(agent_gate.granted_caps().is_empty());

    // Assert tool interception + execution sequence.
    assert_eq!(run_report.tool_records.len(), 4);
    assert!(matches!(
        &run_report.tool_records[0].outcome,
        ToolDispatchOutcome::Intercepted { code, .. } if code == "APPROVAL_REJECTED"
    ));
    assert!(matches!(
        &run_report.tool_records[1].outcome,
        ToolDispatchOutcome::Succeeded(_)
    ));
    assert!(matches!(
        &run_report.tool_records[2].outcome,
        ToolDispatchOutcome::Succeeded(s) if s.value == "hello from loopback smoke\n"
    ));
    assert!(matches!(
        &run_report.tool_records[3].outcome,
        ToolDispatchOutcome::Succeeded(s) if s.value.contains("exit_code=0") && s.value.contains("hello from loopback smoke")
    ));

    // Assert append-only JSONL log on disk has all events.
    let persisted_lines = fs::read_to_string(&jsonl_disk_path).unwrap();
    assert!(persisted_lines.lines().count() >= 10);

    // Assert smoke output metadata & ZERO secret plaintext even though model echoed it!
    assert_eq!(smoke_report.mode, SmokeMode::Loopback);
    assert_eq!(smoke_report.http_status, 200);
    assert_eq!(smoke_report.model, "deepseek-chat");
    assert_eq!(smoke_report.tool_records, 4);
    assert_eq!(smoke_report.approval_events, 8);
    let rendered = smoke_report.render_redacted();
    assert!(rendered.contains(&format!("endpoint_host: {addr}")));
    assert!(rendered.contains("model: deepseek-chat"));
    assert!(rendered.contains("http_status: 200"));
    assert!(rendered.contains("elapsed_ms:"));
    assert!(rendered.contains("loader_plan: [llm, tools, agent]"));
    assert!(
        !rendered.contains(synthetic_key) && !rendered.contains("11223344"),
        "smoke report leaked secret plaintext:\n{rendered}"
    );
}

#[test]
fn harnessx_binary_smoke_live_loopback_end_to_end_with_disk_config_and_workspace() {
    let ws = TempWorkspace::new("bin-loopback");
    let synthetic_key = "sk-bin-loopback-secret-77889900";

    ws.write(
        "cordis.yml",
        r#"
- id: llm
  name: '@deepseek-ai/dsh-llm'
  provide: [llm]
- id: tools
  name: '@deepseek-ai/dsh-tools'
  provide: [tools]
  inject: [llm]
  disabled: true
- id: agent
  name: '@deepseek-ai/dsh-agent'
  inject: [llm, tools]
"#,
    );
    ws.write("override.patch.yml", "- id: tools\n  disabled: false\n");

    let jsonl_disk_path = ws.dir.join("sessions/smoke.jsonl");
    let (addr, server) = spawn_scripted_messages_server(
        synthetic_key.to_owned(),
        jsonl_disk_path.clone(),
        vec![
            // Turn 1: model tries unauthorized fs_write -> binary's deny-all gate MUST block it!
            sse_tool_use_response(
                "bin_msg_1",
                "bin_tool_1",
                "fs_write",
                r#"{"path":"blocked.txt","content":"should-not-exist"}"#,
            ),
            // Turn 2: model returns final text
            sse_text_response("bin_msg_2", &format!("done {synthetic_key}")),
        ],
    );

    let output = Command::new(HARNESSX_BIN)
        .args([
            "--smoke-live",
            "--config",
            "cordis.yml",
            "--patch",
            "override.patch.yml",
            "--workspace",
            ws.dir.to_str().unwrap(),
        ])
        .current_dir(&ws.dir)
        .env_remove("DEEPSEEK_BASE_URL")
        .env_remove("HARNESSX_LLM_PROVIDER_ID")
        .env(ENV_LLM_BASE_URL, format!("http://{addr}"))
        .env(ENV_LLM_MODEL, "deepseek-chat")
        .env(ENV_LLM_API_KEY_ENV, "BIN_SMOKE_KEY")
        .env("BIN_SMOKE_KEY", synthetic_key)
        .output()
        .expect("spawn harnessx binary");

    let captured = server.join().expect("server joined");
    assert_eq!(captured.len(), 2);

    assert!(
        output.status.success(),
        "expected exit 0, stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);

    // Unauthorized fs_write MUST NOT have created blocked.txt on disk (Invariant #2).
    assert!(!ws.dir.join("blocked.txt").exists());
    // Session log MUST have been persisted on disk (Invariant #1).
    assert!(jsonl_disk_path.exists());

    // Output contains redacted metadata only, zero secret plaintext.
    assert!(stdout.contains("smoke_mode: loopback"));
    assert!(stdout.contains(&format!("endpoint_host: {addr}")));
    assert!(stdout.contains("model: deepseek-chat"));
    assert!(stdout.contains("http_status: 200"));
    assert!(stdout.contains("elapsed_ms:"));
    assert!(stdout.contains("loader_plan: [llm, tools, agent]"));
    assert!(stdout.contains("tool_records: 1"));
    assert!(!stdout.contains(synthetic_key) && !stdout.contains("77889900"));
    assert!(!stderr.contains(synthetic_key) && !stderr.contains("77889900"));
}

#[test]
fn harnessx_binary_smoke_live_fails_closed_without_env_or_key_and_default_refuses_public_url() {
    // 1. `--smoke-live` with no env vars -> fail-closed with owner guidance
    let no_env = Command::new(HARNESSX_BIN)
        .args(["--smoke-live"])
        .env_remove(ENV_LLM_BASE_URL)
        .env_remove("DEEPSEEK_BASE_URL")
        .env_remove(ENV_LLM_MODEL)
        .env_remove(ENV_LLM_API_KEY_ENV)
        .env_remove("HARNESSX_LLM_PROVIDER_ID")
        .output()
        .expect("spawn harnessx");
    assert!(!no_env.status.success());
    let err1 = String::from_utf8_lossy(&no_env.stderr);
    assert!(err1.contains("INVALID_INPUT"));
    assert!(err1.contains("docs/smoke-runbook.md"));

    // 2. `--smoke-live` with public endpoint but missing exported key -> fail-closed, zero network
    let no_key = Command::new(HARNESSX_BIN)
        .args(["--smoke-live"])
        .env(ENV_LLM_BASE_URL, "https://api.deepseek.com/anthropic")
        .env(ENV_LLM_MODEL, "deepseek-chat")
        .env(ENV_LLM_API_KEY_ENV, "HARNESSX_DEFINITELY_UNSET_KEY_999")
        .env_remove("HARNESSX_DEFINITELY_UNSET_KEY_999")
        .output()
        .expect("spawn harnessx");
    assert!(!no_key.status.success());
    let err2 = String::from_utf8_lossy(&no_key.stderr);
    assert!(err2.contains("NOT_FOUND"));
    assert!(err2.contains("HARNESSX_DEFINITELY_UNSET_KEY_999"));

    // 3. Default invocation WITHOUT `--smoke-live` pointing at a public HTTPS endpoint -> REFUSED!
    let secret = "sk-public-never-sent-66554433";
    let blocked_public = Command::new(HARNESSX_BIN)
        .env(ENV_LLM_BASE_URL, "https://api.deepseek.com/anthropic")
        .env(ENV_LLM_MODEL, "deepseek-chat")
        .env(ENV_LLM_API_KEY_ENV, "PUBLIC_TEST_KEY")
        .env("PUBLIC_TEST_KEY", secret)
        .output()
        .expect("spawn harnessx");
    assert!(!blocked_public.status.success());
    let err3 = String::from_utf8_lossy(&blocked_public.stderr);
    assert!(err3.contains("CAPABILITY_DENIED"));
    assert!(err3.contains("--smoke-live"));
    assert!(!err3.contains(secret) && !err3.contains("66554433"));
}
