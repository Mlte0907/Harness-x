//! Local mock-server integration tests for `harness-mcp` stdio JSON-RPC 2.0 client.
//!
//! Uses zero-external-dependency `/bin/sh` mock MCP servers written into isolated temporary
//! directories (no network access, no real credentials, explicit timeout guards on every test).

#![cfg(unix)]

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use harness_caps::Cap;
use harness_mcp::{
    McpContentBlock, McpErrorKind, McpLocalErrorCode, McpToolErrorCode, ServerRequestDisposition,
    StdioClientOptions, StdioConfig, StdioConfigInput, StdioMcpClient,
    NOTIFICATION_TOOLS_LIST_CHANGED,
};
use harness_settings::SettingValue;
use harness_types::ErrorCode;

static DIR_COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(tag: &str) -> Self {
        let seq = DIR_COUNTER.fetch_add(1, Ordering::Relaxed) + 1;
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "harness-mcp-test-{tag}-{}-{seq}-{nanos:x}",
            std::process::id()
        ));
        fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }

    fn write_script(&self, name: &str, body: &str) -> PathBuf {
        let script = self.path.join(name);
        {
            let mut file = OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .open(&script)
                .expect("create mock script");
            file.write_all(body.as_bytes()).expect("write mock script");
            file.sync_all().expect("sync mock script");
        }
        let mut perms = fs::metadata(&script).unwrap().permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&script, perms).expect("chmod +x mock script");
        script
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn config_for_script(server_name: &str, script: &Path) -> StdioConfig {
    let mut input = StdioConfigInput::new(server_name, script.to_str().unwrap());
    input.tool_call_timeout_ms = Some(3_000);
    input.startup_timeout_ms = Some(3_000);
    input.close_timeout_ms = Some(2_000);
    StdioConfig::resolve(input).expect("resolve valid stdio config")
}

#[cfg(target_os = "linux")]
fn assert_pid_reaped(pid: u32) {
    let proc_path = PathBuf::from(format!("/proc/{pid}"));
    // Allow brief kernel cleanup after waitpid returns.
    for _ in 0..20 {
        if !proc_path.exists() {
            return;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    panic!("expected child pid {pid} to be terminated and reaped, but /proc/{pid} still exists");
}

#[cfg(not(target_os = "linux"))]
fn assert_pid_reaped(_pid: u32) {}

#[test]
fn handshake_ping_list_call_and_close_reaps_child() {
    let tmp = TempDirGuard::new("lifecycle");
    let transcript = tmp.path.join("transcript.jsonl");
    let script = tmp.write_script(
        "mock_server.sh",
        &format!(
            r#"#!/bin/sh
TRANSCRIPT="{}"
printf 'mock-server-stderr-ready\n' >&2
while IFS= read -r line; do
  printf '%s\n' "$line" >> "$TRANSCRIPT"
  case "$line" in
    *'"method":"initialize"'*)
      printf '%s\n' '{{"jsonrpc":"2.0","id":1,"result":{{"protocolVersion":"2025-03-26","capabilities":{{"tools":{{}}}},"serverInfo":{{"name":"mock-stdio","version":"1.0.0"}},"instructions":"Use carefully.  "}}}}'
      ;;
    *'"method":"notifications/initialized"'*)
      ;;
    *'"method":"ping"'*)
      id=$(printf '%s' "$line" | sed -n 's/.*"id":\([0-9][0-9]*\).*/\1/p')
      printf '{{"jsonrpc":"2.0","id":%s,"result":{{}}}}\n' "$id"
      ;;
    *'"method":"tools/list"'*'"cursor":"page-2"'*)
      id=$(printf '%s' "$line" | sed -n 's/.*"id":\([0-9][0-9]*\).*/\1/p')
      printf '{{"jsonrpc":"2.0","id":%s,"result":{{"tools":[{{"name":"fs.read/item","description":"Read item","inputSchema":{{"type":"object","properties":{{"path":{{"type":"string"}}}}}}}}]}}}}\n' "$id"
      ;;
    *'"method":"tools/list"'*)
      id=$(printf '%s' "$line" | sed -n 's/.*"id":\([0-9][0-9]*\).*/\1/p')
      printf '{{"jsonrpc":"2.0","id":%s,"result":{{"tools":[{{"name":"echo","description":"Echo text","inputSchema":{{"type":"object","properties":{{"msg":{{"type":"string"}}}}}}}}],"nextCursor":"page-2"}}}}\n' "$id"
      ;;
    *'"method":"tools/call"'*'"name":"echo"'*)
      id=$(printf '%s' "$line" | sed -n 's/.*"id":\([0-9][0-9]*\).*/\1/p')
      printf '{{"jsonrpc":"2.0","id":%s,"result":{{"content":[{{"type":"text","text":"hello world"}},{{"type":"image","mimeType":"image/png","data":"AAAA"}},{{"type":"resource_link","name":"doc","uri":"file:///doc.md"}}],"structuredContent":{{"ok":true}}}}}}\n' "$id"
      ;;
    *'"method":"tools/call"'*'"name":"fail_tool"'*)
      id=$(printf '%s' "$line" | sed -n 's/.*"id":\([0-9][0-9]*\).*/\1/p')
      printf '{{"jsonrpc":"2.0","id":%s,"result":{{"isError":true,"content":[{{"type":"text","text":"sensitive-tool-output-text"}}]}}}}\n' "$id"
      ;;
  esac
done
"#,
            transcript.display()
        ),
    );

    let cfg = config_for_script("mock_srv", &script);
    let mut client = StdioMcpClient::connect(cfg).expect("connect handshake");
    let pid = client.child_pid();

    assert_eq!(client.protocol_version(), "2025-03-26");
    assert_eq!(client.server_info().name, "mock-stdio");
    assert_eq!(client.server_info().version, "1.0.0");
    assert!(client.server_capabilities().has_tools());
    assert!(!client.server_capabilities().has_resources());
    assert_eq!(
        client.instructions(),
        "### MCP server: mock_srv\n\nUse carefully."
    );
    assert_eq!(client.last_request_id(), 1);

    // Ping (id = 2)
    client.ping(Some(2_000)).expect("ping succeeds");
    assert_eq!(client.last_request_id(), 2);

    // Paginated tools/list (ids = 3, 4)
    let tools = client.list_tools(Some(2_000)).expect("list_tools succeeds");
    assert_eq!(client.last_request_id(), 4);
    assert_eq!(tools.len(), 2);
    assert_eq!(tools[0].raw_name, "echo");
    assert_eq!(tools[0].public_name, "mcp__mock_srv__echo");
    assert!(tools[0].declared_caps.is_empty());
    assert!(tools[0].input_schema.as_object().is_some());
    for cap in Cap::ALL {
        assert_eq!(
            tools[0].capability_gate().check(cap).unwrap_err().code,
            ErrorCode::CapabilityDenied
        );
    }

    assert_eq!(tools[1].raw_name, "fs.read/item");
    assert!(tools[1].public_name.starts_with("mcp__mock_srv__fs_read_item_"));
    assert!(tools[1].declared_caps.is_empty());

    // Successful tools/call with text + image + resource_link + structuredContent (id = 5)
    let call_args = SettingValue::object([("msg", SettingValue::String("hi".to_owned()))]);
    let res = client
        .call_tool("echo", call_args, Some(2_000))
        .expect("call_tool echo");
    assert!(!res.is_error);
    assert!(res.check_tool_error().is_ok());
    assert_eq!(res.content.len(), 3);
    assert!(matches!(res.content[0], McpContentBlock::Text { .. }));
    assert!(matches!(res.content[1], McpContentBlock::Image { .. }));
    assert!(matches!(res.content[2], McpContentBlock::ResourceLink { .. }));
    assert_eq!(
        res.structured_content
            .as_ref()
            .and_then(|v| v.get_path(&["ok"]))
            .and_then(SettingValue::as_bool),
        Some(true)
    );
    let projected = res.extract_text();
    assert!(projected.contains("hello world"));
    assert!(projected.contains("[image unavailable: image/png;"));
    assert!(projected.contains("Resource link: doc (file:///doc.md)"));

    // isError=true tools/call (id = 6)
    let err_res = client
        .call_tool("fail_tool", SettingValue::empty_object(), Some(2_000))
        .expect("call_tool returns McpCallToolResult with is_error");
    assert!(err_res.is_error);
    let tool_err = err_res.check_tool_error().unwrap_err();
    assert_eq!(tool_err.mcp_code(), "MCP_TOOL_ERROR");
    assert!(!tool_err.to_string().contains("sensitive-tool-output-text"));

    // Stderr was drained cleanly without deadlocking or leaking into stdout
    assert!(client.stderr_bytes() > 0);

    // Explicit close(self) terminates and reaps child
    let close_result = client.close();
    assert!(close_result.close_confirmed);
    assert_eq!(close_result.cleanup_error, None);
    assert_pid_reaped(pid);

    // Verify exact handshake wire frames in transcript
    let raw_transcript = fs::read_to_string(&transcript).expect("read transcript");
    let lines: Vec<&str> = raw_transcript.lines().collect();
    assert!(lines.len() >= 2);
    assert!(lines[0].contains("\"method\":\"initialize\""));
    assert!(lines[0].contains("\"name\":\"dsh-mcp-client\""));
    assert!(lines[0].contains("\"version\":\"0.0.1\""));
    assert!(lines[0].contains("\"capabilities\":{}"));
    assert!(lines[0].contains("\"protocolVersion\":\"2025-03-26\""));
    assert!(lines[1].contains("\"method\":\"notifications/initialized\""));
    assert!(!lines[1].contains("\"id\""));
}

#[test]
fn notifications_and_server_requests_handled_without_breaking_correlation() {
    let tmp = TempDirGuard::new("notif-srvreq");
    let replies_file = tmp.path.join("client_replies.jsonl");
    let script = tmp.write_script(
        "mock_bidirectional.sh",
        &format!(
            r#"#!/bin/sh
REPLIES="{}"
while IFS= read -r line; do
  case "$line" in
    *'"method":"initialize"'*)
      printf '%s\n' '{{"jsonrpc":"2.0","id":1,"result":{{"protocolVersion":"2025-03-26","capabilities":{{"tools":{{}}}},"serverInfo":{{"name":"bidir","version":"0.1.0"}}}}}}'
      ;;
    *'"method":"notifications/initialized"'*)
      ;;
    *'"method":"tools/list"'*)
      id=$(printf '%s' "$line" | sed -n 's/.*"id":\([0-9][0-9]*\).*/\1/p')
      # Emit two notifications before responding
      printf '%s\n' '{{"jsonrpc":"2.0","method":"notifications/tools/list_changed"}}'
      printf '%s\n' '{{"jsonrpc":"2.0","method":"notifications/custom","params":{{"seq":1}}}}'
      # Send server->client ping request and capture client reply
      printf '%s\n' '{{"jsonrpc":"2.0","id":"srv-ping-1","method":"ping"}}'
      IFS= read -r ping_reply
      printf '%s\n' "$ping_reply" >> "$REPLIES"
      # Send unknown server->client request and capture client -32601 error reply
      printf '%s\n' '{{"jsonrpc":"2.0","id":42,"method":"roots/list","params":{{}}}}'
      IFS= read -r unknown_reply
      printf '%s\n' "$unknown_reply" >> "$REPLIES"
      # Finally send the real tools/list response matching client request id
      printf '{{"jsonrpc":"2.0","id":%s,"result":{{"tools":[{{"name":"ping_ok","inputSchema":{{"type":"object"}}}}]}}}}\n' "$id"
      ;;
  esac
done
"#,
            replies_file.display()
        ),
    );

    let cfg = config_for_script("bidir", &script);
    let mut client = StdioMcpClient::connect(cfg).expect("connect bidir");

    let seen_methods = Arc::new(Mutex::new(Vec::<String>::new()));
    let seen_clone = Arc::clone(&seen_methods);
    client.set_notification_handler(Some(Box::new(move |notif| {
        seen_clone.lock().unwrap().push(notif.method.clone());
    })));

    let tools = client
        .list_tools(Some(3_000))
        .expect("list_tools succeeds across notifications and server requests");
    assert_eq!(tools.len(), 1);
    assert_eq!(tools[0].raw_name, "ping_ok");

    assert!(client.take_tools_list_changed());
    assert!(!client.take_tools_list_changed());

    let buffered = client.drain_notifications();
    assert_eq!(buffered.len(), 2);
    assert_eq!(buffered[0].method, NOTIFICATION_TOOLS_LIST_CHANGED);
    assert_eq!(buffered[1].method, "notifications/custom");
    assert_eq!(
        *seen_methods.lock().unwrap(),
        vec![
            NOTIFICATION_TOOLS_LIST_CHANGED.to_owned(),
            "notifications/custom".to_owned()
        ]
    );

    assert_eq!(client.server_requests().len(), 2);
    assert_eq!(client.server_requests()[0].method, "ping");
    assert_eq!(
        client.server_requests()[0].disposition,
        ServerRequestDisposition::RepliedEmptyResult
    );
    assert_eq!(client.server_requests()[1].method, "roots/list");
    assert_eq!(
        client.server_requests()[1].disposition,
        ServerRequestDisposition::RejectedMethodNotFound
    );

    let close_res = client.close();
    assert!(close_res.close_confirmed);

    let replies = fs::read_to_string(&replies_file).expect("read captured replies");
    let reply_lines: Vec<&str> = replies.lines().collect();
    assert_eq!(reply_lines.len(), 2);
    assert!(reply_lines[0].contains("\"id\":\"srv-ping-1\""));
    assert!(reply_lines[0].contains("\"result\":{}"));
    assert!(reply_lines[1].contains("\"id\":42"));
    assert!(reply_lines[1].contains("\"code\":-32601"));
}

#[test]
fn request_timeout_maps_to_mcp_timeout_and_close_kills_hung_child() {
    let tmp = TempDirGuard::new("timeout");
    let script = tmp.write_script(
        "mock_hang.sh",
        r#"#!/bin/sh
while IFS= read -r line; do
  case "$line" in
    *'"method":"initialize"'*)
      printf '%s\n' '{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-03-26","capabilities":{"tools":{}},"serverInfo":{"name":"hang","version":"0.1.0"}}}'
      ;;
    *'"method":"tools/call"'*)
      exec sleep 30
      ;;
  esac
done
"#,
    );

    let mut input = StdioConfigInput::new("hang_srv", script.to_str().unwrap());
    input.startup_timeout_ms = Some(2_000);
    input.tool_call_timeout_ms = Some(150);
    input.close_timeout_ms = Some(1_000);
    let cfg = StdioConfig::resolve(input).unwrap();

    let mut client = StdioMcpClient::connect(cfg).expect("connect hang server");
    let pid = client.child_pid();

    let start = Instant::now();
    let err = client
        .call_tool("slow", SettingValue::empty_object(), Some(120))
        .unwrap_err();
    let elapsed = start.elapsed();

    assert_eq!(err.kind, McpErrorKind::Local(McpLocalErrorCode::McpTimeout));
    assert_eq!(err.mcp_code(), "MCP_TIMEOUT");
    assert!(
        elapsed < Duration::from_secs(2),
        "timeout took too long: {elapsed:?}"
    );

    let close_start = Instant::now();
    let close_res = client.close();
    let close_elapsed = close_start.elapsed();
    assert!(close_res.close_confirmed);
    assert_eq!(close_res.cleanup_error, None);
    assert!(
        close_elapsed < Duration::from_secs(2),
        "close took too long: {close_elapsed:?}"
    );
    assert_pid_reaped(pid);
}

#[test]
fn malformed_handshake_and_frames_fail_closed_without_leaking_payloads() {
    let tmp = TempDirGuard::new("malformed");

    // 1. Non-JSON during initialize fails closed without leaking text
    let non_json = tmp.write_script(
        "non_json.sh",
        r#"#!/bin/sh
IFS= read -r _line
printf 'not-json-banner-private-payload-marker\n'
exec sleep 30
"#,
    );
    let err = StdioMcpClient::connect(config_for_script("bad1", &non_json))
        .err()
        .expect("non-JSON handshake must fail");
    assert_eq!(
        err.kind,
        McpErrorKind::Tool(McpToolErrorCode::McpInvalidResult)
    );
    assert_eq!(err.code, ErrorCode::SerializationError);
    assert!(!err.to_string().contains("private-payload-marker"));

    // 2. Missing serverInfo during initialize fails closed
    let missing_info = tmp.write_script(
        "missing_info.sh",
        r#"#!/bin/sh
IFS= read -r _line
printf '%s\n' '{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-03-26","capabilities":{}}}'
"#,
    );
    let err = StdioMcpClient::connect(config_for_script("bad2", &missing_info))
        .err()
        .expect("missing serverInfo must fail");
    assert_eq!(err.mcp_code(), "MCP_INVALID_RESULT");

    // 3. Structural response errors after handshake:
    //    - id=2: result + error simultaneous
    //    - id=3: mismatched unknown id=9999
    //    - id=4: remote JSON-RPC error (raw message must not leak)
    //    - id=5: oversized line exceeding max_frame_bytes
    let post_init = tmp.write_script(
        "post_init_bad.sh",
        r#"#!/bin/sh
while IFS= read -r line; do
  case "$line" in
    *'"method":"initialize"'*)
      printf '%s\n' '{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-03-26","capabilities":{},"serverInfo":{"name":"bad","version":"0.1.0"}}}'
      ;;
    *'"id":2,'*)
      printf '%s\n' '{"jsonrpc":"2.0","id":2,"result":{},"error":{"code":-32603,"message":"both"}}'
      ;;
    *'"id":3,'*)
      printf '%s\n' '{"jsonrpc":"2.0","id":9999,"result":{}}'
      ;;
    *'"id":4,'*)
      printf '%s\n' '{"jsonrpc":"2.0","id":4,"error":{"code":-32001,"message":"raw-server-error-detail-do-not-leak"}}'
      ;;
    *'"id":5,'*)
      printf '{"jsonrpc":"2.0","id":5,"result":{"pad":"%0250d"}}\n' 0
      ;;
  esac
done
"#,
    );

    let mut opts = StdioClientOptions::default();
    opts.max_frame_bytes = 160;
    let mut client = StdioMcpClient::connect_with_options(config_for_script("bad3", &post_init), opts)
        .expect("handshake ok");

    // id=2 -> result + error both present
    let err = client.ping(Some(2_000)).unwrap_err();
    assert_eq!(err.mcp_code(), "MCP_INVALID_RESULT");
    assert!(err.found.contains("both `result` and `error`"));

    // id=3 -> unmatched response id=9999 fails immediately
    let t0 = Instant::now();
    let err = client.ping(Some(2_000)).unwrap_err();
    assert!(t0.elapsed() < Duration::from_secs(1));
    assert_eq!(err.mcp_code(), "MCP_INVALID_RESULT");
    assert!(err.found.contains("unmatched id int(9999)"));

    // id=4 -> JSON-RPC error response preserves numeric code without leaking server message
    let err = client.ping(Some(2_000)).unwrap_err();
    assert_eq!(
        err.kind,
        McpErrorKind::JsonRpcError {
            jsonrpc_code: -32001
        }
    );
    assert!(!err.to_string().contains("raw-server-error-detail-do-not-leak"));

    // id=5 -> oversized frame (> 128 bytes) fails closed
    let err = client.ping(Some(2_000)).unwrap_err();
    assert_eq!(err.mcp_code(), "MCP_INVALID_RESULT");
    assert!(err.found.contains("max_frame_bytes"));

    let close_res = client.close();
    assert!(close_res.close_confirmed);
}

#[test]
fn instructions_over_budget_fails_closed_and_reaps_child() {
    let tmp = TempDirGuard::new("instr-limit");
    let script = tmp.write_script(
        "big_instr.sh",
        r#"#!/bin/sh
IFS= read -r _line
printf '%s\n' '{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-03-26","capabilities":{},"serverInfo":{"name":"big","version":"1.0"},"instructions":"0123456789012345678901234567890123456789"}}'
exec sleep 30
"#,
    );

    let mut input = StdioConfigInput::new("big_srv", script.to_str().unwrap());
    input.startup_timeout_ms = Some(2_000);
    input.close_timeout_ms = Some(1_000);
    input.max_instruction_bytes = Some(32);
    let cfg = StdioConfig::resolve(input).unwrap();

    let err = StdioMcpClient::connect(cfg)
        .err()
        .expect("instructions exceeding budget must fail");
    assert_eq!(
        err.kind,
        McpErrorKind::Local(McpLocalErrorCode::McpInstructionsTooLarge)
    );
    assert_eq!(err.mcp_code(), "MCP_INSTRUCTIONS_TOO_LARGE");
}

#[test]
fn explicit_env_forwarded_and_drop_fallback_is_non_blocking() {
    let tmp = TempDirGuard::new("env-drop");
    let script = tmp.write_script(
        "env_echo.sh",
        r#"#!/bin/sh
while IFS= read -r line; do
  case "$line" in
    *'"method":"initialize"'*)
      printf '%s\n' '{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-03-26","capabilities":{"tools":{}},"serverInfo":{"name":"env","version":"0.1.0"}}}'
      ;;
    *'"method":"tools/call"'*'"name":"env_check"'*)
      id=$(printf '%s' "$line" | sed -n 's/.*"id":\([0-9][0-9]*\).*/\1/p')
      printf '{"jsonrpc":"2.0","id":%s,"result":{"content":[{"type":"text","text":"marker=%s"}]}}\n' "$id" "$HARNESS_MCP_TEST_MARKER"
      ;;
    *'"method":"tools/call"'*'"name":"block_forever"'*)
      exec sleep 30
      ;;
  esac
done
"#,
    );

    let mut input = StdioConfigInput::new("env_srv", script.to_str().unwrap());
    let mut extra_env = BTreeMap::new();
    extra_env.insert("HARNESS_MCP_TEST_MARKER".to_owned(), "ok-forwarded".to_owned());
    input.env = Some(extra_env);
    input.startup_timeout_ms = Some(2_000);
    input.tool_call_timeout_ms = Some(2_000);
    input.close_timeout_ms = Some(1_000);
    let cfg = StdioConfig::resolve(input).unwrap();

    let mut client = StdioMcpClient::connect(cfg).expect("connect env server");
    let res = client
        .call_tool("env_check", SettingValue::empty_object(), Some(2_000))
        .expect("env_check call");
    assert_eq!(res.extract_text(), "marker=ok-forwarded");

    // Trigger hung server and verify Drop fallback returns immediately without hanging.
    let _ = client.call_tool("block_forever", SettingValue::empty_object(), Some(80));
    let drop_start = Instant::now();
    drop(client);
    assert!(
        drop_start.elapsed() < Duration::from_millis(300),
        "Drop fallback must be non-blocking, took {:?}",
        drop_start.elapsed()
    );
}

#[test]
fn duplicate_tools_rejected_and_late_timed_out_response_discarded() {
    let tmp = TempDirGuard::new("dup-late");
    let script = tmp.write_script(
        "dup_and_late.sh",
        r#"#!/bin/sh
while IFS= read -r line; do
  case "$line" in
    *'"method":"initialize"'*)
      printf '%s\n' '{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-03-26","capabilities":{},"serverInfo":{"name":"dup","version":"0.1.0"}}}'
      ;;
    *'"method":"tools/list"'*)
      id=$(printf '%s' "$line" | sed -n 's/.*"id":\([0-9][0-9]*\).*/\1/p')
      printf '{"jsonrpc":"2.0","id":%s,"result":{"tools":[{"name":"dup","inputSchema":{"type":"object"}},{"name":"dup","inputSchema":{"type":"object"}}]}}\n' "$id"
      ;;
    *'"method":"tools/call"'*'"name":"late"'*)
      id=$(printf '%s' "$line" | sed -n 's/.*"id":\([0-9][0-9]*\).*/\1/p')
      sleep 0.15
      printf '{"jsonrpc":"2.0","id":%s,"result":{"content":[{"type":"text","text":"late-reply"}]}}\n' "$id"
      ;;
    *'"method":"ping"'*)
      id=$(printf '%s' "$line" | sed -n 's/.*"id":\([0-9][0-9]*\).*/\1/p')
      printf '{"jsonrpc":"2.0","id":%s,"result":{}}\n' "$id"
      ;;
  esac
done
"#,
    );

    let mut client = StdioMcpClient::connect(config_for_script("dup_srv", &script))
        .expect("connect dup server");

    // Server did not advertise `tools` capability -> list_tools_if_advertised returns empty without RPC
    let adv = client
        .list_tools_if_advertised(Some(1_000))
        .expect("list_tools_if_advertised returns empty");
    assert!(adv.is_empty());
    assert_eq!(client.last_request_id(), 1);

    // Explicit list_tools detects duplicate tool name fail-closed
    let err = client.list_tools(Some(2_000)).unwrap_err();
    assert_eq!(
        err.kind,
        McpErrorKind::Local(McpLocalErrorCode::McpToolRegistrationFailed)
    );
    assert_eq!(err.mcp_code(), "MCP_TOOL_REGISTRATION_FAILED");

    // Request id=3 times out at 40ms; server replies after 150ms
    let err = client
        .call_tool("late", SettingValue::empty_object(), Some(40))
        .unwrap_err();
    assert_eq!(err.mcp_code(), "MCP_TIMEOUT");

    // Subsequent ping (id=4) discards the late reply for timed-out id=3 and succeeds
    client
        .ping(Some(2_000))
        .expect("ping succeeds after discarding late timed-out response");

    let close_res = client.close();
    assert!(close_res.close_confirmed);
    assert_eq!(close_res.cleanup_error, None);
}

#[test]
fn advisory_a2_bounded_channel_close_never_blocks_under_notification_flood() {
    let tmp = TempDirGuard::new("a2-flood-close");
    // Server replies to initialize, then immediately floods 200 notifications (well above
    // transport_channel_capacity=4) while client never drains rx before calling close().
    let script = tmp.write_script(
        "flood_server.sh",
        r#"#!/bin/sh
IFS= read -r _init
printf '%s\n' '{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-03-26","capabilities":{},"serverInfo":{"name":"flood","version":"0.1.0"}}}'
IFS= read -r _inited
i=0
while [ "$i" -lt 200 ]; do
  printf '{"jsonrpc":"2.0","method":"notifications/noise","params":{"n":%d}}\n' "$i"
  i=$((i + 1))
done
exec sleep 30
"#,
    );

    let mut opts = StdioClientOptions::default();
    opts.transport_channel_capacity = 4;
    let client = StdioMcpClient::connect_with_options(config_for_script("flood_srv", &script), opts)
        .expect("connect flood server");
    let pid = client.child_pid();

    // Give the child a moment to saturate the capacity-4 sync_channel so the stdout reader thread
    // blocks in SyncSender::send().
    std::thread::sleep(Duration::from_millis(80));

    let start = Instant::now();
    let close_res = client.close();
    let elapsed = start.elapsed();

    assert!(close_res.close_confirmed, "child must be reaped");
    assert_eq!(
        close_res.cleanup_error, None,
        "close must unblock backpressured stdout reader cleanly"
    );
    assert!(
        elapsed < Duration::from_secs(1),
        "close must not block waiting for full close_timeout_ms, took {elapsed:?}"
    );
    assert_pid_reaped(pid);
}

#[test]
fn advisory_a2_bounded_notifications_and_server_requests_evict_oldest_preserving_rpc() {
    let tmp = TempDirGuard::new("a2-bounded-buffers");
    let script = tmp.write_script(
        "burst_and_reqs.sh",
        r#"#!/bin/sh
while IFS= read -r line; do
  case "$line" in
    *'"method":"initialize"'*)
      printf '%s\n' '{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-03-26","capabilities":{},"serverInfo":{"name":"bounded","version":"0.1.0"}}}'
      ;;
    *'"method":"notifications/initialized"'*)
      ;;
    *'"method":"ping"'*)
      id=$(printf '%s' "$line" | sed -n 's/.*"id":\([0-9][0-9]*\).*/\1/p')
      # Emit 12 notifications (> transport_channel_capacity=4 and > max_notification_buffer=5)
      i=1
      while [ "$i" -le 12 ]; do
        printf '{"jsonrpc":"2.0","method":"notifications/n%d"}\n' "$i"
        i=$((i + 1))
      done
      # Emit 6 server->client requests (> max_server_request_buffer=3)
      j=1
      while [ "$j" -le 6 ]; do
        printf '{"jsonrpc":"2.0","id":%d,"method":"ping"}\n' $((100 + j))
        IFS= read -r _reply
        j=$((j + 1))
      done
      printf '{"jsonrpc":"2.0","id":%s,"result":{}}\n' "$id"
      ;;
  esac
done
"#,
    );

    let mut opts = StdioClientOptions::default();
    opts.transport_channel_capacity = 4;
    opts.max_notification_buffer = 5;
    opts.max_server_request_buffer = 3;
    let mut client =
        StdioMcpClient::connect_with_options(config_for_script("bounded_srv", &script), opts)
            .expect("connect bounded server");

    client
        .ping(Some(3_000))
        .expect("ping succeeds under bounded channel + bounded buffers");

    // Notifications bounded to 5 (newest 8..=12 retained, 7 dropped).
    assert_eq!(client.notifications().len(), 5);
    assert_eq!(client.dropped_notification_count(), 7);
    assert_eq!(client.notifications()[0].method, "notifications/n8");
    assert_eq!(client.notifications()[4].method, "notifications/n12");

    // Server requests bounded to 3 (newest ids 104..=106 retained, 3 dropped).
    assert_eq!(client.server_requests().len(), 3);
    assert_eq!(client.dropped_server_request_count(), 3);
    let drained = client.drain_server_requests();
    assert_eq!(drained.len(), 3);
    assert!(client.server_requests().is_empty());
    assert_eq!(drained[0].id.safe_summary(), "int(104)");
    assert_eq!(drained[2].id.safe_summary(), "int(106)");

    let close_res = client.close();
    assert!(close_res.close_confirmed);
    assert_eq!(close_res.cleanup_error, None);
}

