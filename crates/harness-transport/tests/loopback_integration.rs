//! Local loopback (`127.0.0.1`) integration tests for `harness-transport`.
//!
//! Zero real external network requests are ever made; every test uses an ephemeral local
//! `TcpListener` bound to `127.0.0.1:0` and synthetic non-secret test tokens.

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{mpsc, Arc};
use std::thread;
use std::time::Duration;

use harness_llm::{
    CallConfig, CompletionRequest, ContentBlock, LlmFailureCode, LlmProvider, Message, StopReason,
    ToolSpec,
};
use harness_settings::MemoryEnvLookup;
use harness_transport::{validate_base_url, MessagesConfig, MessagesProvider};
use harness_types::{MessageId, SessionId, ToolCallId};
use serde_json::Value;

#[derive(Debug)]
struct CapturedRequest {
    method: String,
    path: String,
    headers: BTreeMap<String, String>,
    body: Vec<u8>,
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
        body,
    }
}

fn spawn_one_shot_server<F>(handler: F) -> (SocketAddr, thread::JoinHandle<CapturedRequest>)
where
    F: FnOnce(&mut TcpStream, &CapturedRequest) + Send + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
    let addr = listener.local_addr().expect("local addr");
    let handle = thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept loopback connection");
        let captured = read_http_request(&mut stream);
        handler(&mut stream, &captured);
        let _ = stream.flush();
        captured
    });
    (addr, handle)
}

fn sample_request() -> CompletionRequest {
    CompletionRequest::new(
        CallConfig::new("deepseek", "deepseek-chat")
            .with_max_tokens(512)
            .with_temperature(0.25)
            .with_stop(["END_TURN"]),
        vec![
            Message::user(MessageId::new("u1").unwrap(), "inspect Cargo.toml"),
            Message::assistant(
                MessageId::new("a1").unwrap(),
                vec![ContentBlock::tool_use(
                    ToolCallId::new("call_prev").unwrap(),
                    "fs_read",
                    r#"{"path":"Cargo.toml"}"#,
                )],
                "deepseek",
                "deepseek-chat",
            ),
            Message::tool_result(
                MessageId::new("t1").unwrap(),
                ToolCallId::new("call_prev").unwrap(),
                "[workspace]",
                false,
            ),
        ],
    )
    .with_system("You are a precise coding harness.")
    .with_tools(vec![ToolSpec::new("fs_read", "Read a workspace file")
        .with_parameters_json(
            r#"{"type":"object","properties":{"path":{"type":"string"}},"required":["path"]}"#,
        )])
    .with_session_id(SessionId::new("sess-loopback-1").unwrap())
}

#[test]
fn loopback_verifies_headers_body_and_assembles_sse_text_and_tool_use() {
    let test_key = "sk-test-loopback-key-1234567890";
    let (addr, server) = spawn_one_shot_server(|stream, _req| {
        let sse_chunks = [
            concat!(
                "HTTP/1.1 200 OK\r\n",
                "Content-Type: text/event-stream\r\n",
                "x-ds-request-id: req-loop-001\r\n",
                "x-ds-trace-id: trace-loop-001\r\n",
                "Connection: close\r\n",
                "\r\n",
                ": keepalive comment\n\n",
                "event: message_start\n",
                "data: {\"type\":\"message_start\",\"message\":{\"id\":\"msg_loop_1\",\"usage\":{\"input_tokens\":100,\"output_tokens\":1,\"cache_read_input_tokens\":25}}}\n\n",
                "event: content_block_start\n",
                "data: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"text\",\"text\":\"\"}}\n\n",
            ),
            concat!(
                "event: content_block_delta\n",
                "data: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"Checking \"}}\n\n",
                "event: content_block_delta\n",
                "data: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"你好 🚀\"}}\n\n",
                "event: content_block_stop\n",
                "data: {\"type\":\"content_block_stop\",\"index\":0}\n\n",
            ),
            concat!(
                "event: content_block_start\n",
                "data: {\"type\":\"content_block_start\",\"index\":1,\"content_block\":{\"type\":\"tool_use\",\"id\":\"toolu_42\",\"name\":\"fs_read\",\"input\":{}}}\n\n",
                "event: content_block_delta\n",
                "data: {\"type\":\"content_block_delta\",\"index\":1,\"delta\":{\"type\":\"input_json_delta\",\"partial_json\":\"{\\\"path\\\":\\\"README\"}}\n\n",
                "event: content_block_delta\n",
                "data: {\"type\":\"content_block_delta\",\"index\":1,\"delta\":{\"type\":\"input_json_delta\",\"partial_json\":\".md\\\"}\"}}\n\n",
                "event: content_block_stop\n",
                "data: {\"type\":\"content_block_stop\",\"index\":1}\n\n",
                "event: message_delta\n",
                "data: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"tool_use\"},\"usage\":{\"output_tokens\":30}}\n\n",
                "event: message_stop\n",
                "data: {\"type\":\"message_stop\"}\n\n",
            ),
        ];
        for chunk in sse_chunks {
            stream.write_all(chunk.as_bytes()).expect("write sse chunk");
            stream.flush().expect("flush sse chunk");
        }
    });

    let cfg = MessagesConfig::new(format!("http://{addr}/anthropic"), "TEST_DEEPSEEK_KEY")
        .unwrap()
        .with_provider_id("deepseek")
        .unwrap();
    let env = Arc::new(MemoryEnvLookup::new("test").with_var("TEST_DEEPSEEK_KEY", test_key));
    let provider = MessagesProvider::with_env_lookup(cfg, env);

    // Debug output must never expose plaintext key.
    let dbg_str = format!("{provider:?}");
    assert!(dbg_str.contains("TEST_DEEPSEEK_KEY"));
    assert!(!dbg_str.contains(test_key));

    assert_eq!(provider.provider_id(), "deepseek");
    let resp = provider.complete(&sample_request()).unwrap();

    // Assert assembled CompletionResponse.
    assert_eq!(resp.message.id.as_str(), "msg_loop_1");
    assert_eq!(resp.message.text(), "Checking 你好 🚀");
    assert_eq!(resp.stop_reason, StopReason::ToolCalls);
    let tools = resp.message.tool_uses();
    assert_eq!(tools.len(), 1);
    assert_eq!(tools[0].0.as_str(), "toolu_42");
    assert_eq!(tools[0].1, "fs_read");
    assert_eq!(tools[0].2, r#"{"path":"README.md"}"#);
    let usage = resp.usage.unwrap();
    assert_eq!(usage.input_tokens, 100);
    assert_eq!(usage.output_tokens, 30);
    assert_eq!(usage.cache_read_tokens, Some(25));
    assert_eq!(usage.total_tokens, Some(155));

    // Assert captured HTTP request method, path, headers, and serialized JSON body.
    let captured = server.join().expect("server thread");
    assert_eq!(captured.method, "POST");
    assert_eq!(captured.path, "/anthropic/v1/messages");
    assert_eq!(
        captured.headers.get("content-type").map(String::as_str),
        Some("application/json")
    );
    assert_eq!(
        captured.headers.get("accept").map(String::as_str),
        Some("text/event-stream")
    );
    assert_eq!(
        captured
            .headers
            .get("anthropic-version")
            .map(String::as_str),
        Some("2023-06-01")
    );
    assert_eq!(
        captured.headers.get("x-api-key").map(String::as_str),
        Some(test_key)
    );
    assert_eq!(
        captured
            .headers
            .get("x-deepseek-harness-session-id")
            .map(String::as_str),
        Some("sess-loopback-1")
    );

    let json: Value = serde_json::from_slice(&captured.body).expect("valid JSON body");
    assert_eq!(json["model"], "deepseek-chat");
    assert_eq!(json["stream"], true);
    assert_eq!(json["max_tokens"], 512);
    assert_eq!(json["temperature"], 0.25);
    assert_eq!(json["stop_sequences"], serde_json::json!(["END_TURN"]));
    assert_eq!(json["system"], "You are a precise coding harness.");
    assert_eq!(json["tools"][0]["name"], "fs_read");
    assert_eq!(json["messages"][0]["role"], "user");
    assert_eq!(json["messages"][1]["role"], "assistant");
    assert_eq!(json["messages"][1]["content"][0]["type"], "tool_use");
    assert_eq!(json["messages"][2]["role"], "user");
    assert_eq!(json["messages"][2]["content"][0]["type"], "tool_result");
    assert_eq!(json["messages"][2]["content"][0]["tool_use_id"], "call_prev");
}

#[test]
fn loopback_classifies_429_401_and_non_json_502_without_leaking_key() {
    let secret = "opaque_secret_token_never_leak_777";

    // Case 1: 429 RateLimit + Retry-After + echoed key.
    let (addr_429, srv_429) = spawn_one_shot_server(move |stream, _req| {
        let body = format!(
            "{{\"error\":{{\"type\":\"rate_limit_error\",\"message\":\"slow down for {secret} and sk-live-9876543210\"}}}}"
        );
        let resp = format!(
            "HTTP/1.1 429 Too Many Requests\r\n\
             Content-Type: application/json\r\n\
             Retry-After: 5\r\n\
             x-ds-request-id: req-429\r\n\
             x-ds-trace-id: trace-429\r\n\
             Content-Length: {}\r\n\
             Connection: close\r\n\r\n{}",
            body.len(),
            body
        );
        stream.write_all(resp.as_bytes()).unwrap();
    });

    let cfg_429 = MessagesConfig::new(format!("http://{addr_429}/v1"), "KEY_429").unwrap();
    let p_429 = MessagesProvider::with_env_lookup(
        cfg_429,
        Arc::new(MemoryEnvLookup::new("test").with_var("KEY_429", secret)),
    );
    let err_429 = p_429.complete(&sample_request()).unwrap_err();
    let cap_429 = srv_429.join().unwrap();
    // Verify `/v1` was not duplicated into `/v1/v1/messages`.
    assert_eq!(cap_429.path, "/v1/messages");
    assert_eq!(err_429.code, LlmFailureCode::RateLimit);
    assert_eq!(err_429.status, Some(429));
    assert_eq!(err_429.provider_retry_after_ms, Some(5_000));
    assert_eq!(err_429.request_id.as_deref(), Some("req-429"));
    assert_eq!(err_429.trace_id.as_deref(), Some("trace-429"));
    assert!(!err_429.message.contains(secret));
    assert!(!err_429.message.contains("9876543210"));
    assert!(!format!("{err_429:?}").contains(secret));
    assert!(!err_429.to_harness_error().to_string().contains(secret));

    // Case 2: 401 Auth echoing x-api-key header.
    let (addr_401, srv_401) = spawn_one_shot_server(move |stream, _req| {
        let body = format!(
            "{{\"error\":{{\"type\":\"authentication_error\",\"message\":\"bad x-api-key: {secret}\"}}}}"
        );
        let resp = format!(
            "HTTP/1.1 401 Unauthorized\r\n\
             Content-Type: application/json\r\n\
             Content-Length: {}\r\n\
             Connection: close\r\n\r\n{}",
            body.len(),
            body
        );
        stream.write_all(resp.as_bytes()).unwrap();
    });
    let cfg_401 = MessagesConfig::new(format!("http://{addr_401}"), "KEY_401").unwrap();
    let p_401 = MessagesProvider::with_env_lookup(
        cfg_401,
        Arc::new(MemoryEnvLookup::new("test").with_var("KEY_401", secret)),
    );
    let err_401 = p_401.complete(&sample_request()).unwrap_err();
    srv_401.join().unwrap();
    assert_eq!(err_401.code, LlmFailureCode::Auth);
    assert_eq!(err_401.status, Some(401));
    assert!(!err_401.message.contains(secret));
    assert!(!format!("{err_401}").contains(secret));

    // Case 3: 502 non-JSON HTML gateway body -> status authoritative, redacted + truncated.
    let (addr_502, srv_502) = spawn_one_shot_server(move |stream, _req| {
        let body = format!("<html>Bad Gateway {secret} {}</html>", "A".repeat(2048));
        let resp = format!(
            "HTTP/1.1 502 Bad Gateway\r\n\
             Content-Type: text/html\r\n\
             Content-Length: {}\r\n\
             Connection: close\r\n\r\n{}",
            body.len(),
            body
        );
        stream.write_all(resp.as_bytes()).unwrap();
    });
    let cfg_502 = MessagesConfig::new(format!("http://{addr_502}"), "KEY_502").unwrap();
    let p_502 = MessagesProvider::with_env_lookup(
        cfg_502,
        Arc::new(MemoryEnvLookup::new("test").with_var("KEY_502", secret)),
    );
    let err_502 = p_502.complete(&sample_request()).unwrap_err();
    srv_502.join().unwrap();
    assert_eq!(err_502.code, LlmFailureCode::Server);
    assert_eq!(err_502.status, Some(502));
    assert!(!err_502.message.contains(secret));
    assert!(err_502.message.ends_with("...[truncated]"));
}

#[test]
fn loopback_rejects_redirect_without_following() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_srv = Arc::clone(&hits);

    let srv = thread::spawn(move || {
        listener.set_nonblocking(false).unwrap();
        let (mut stream, _) = listener.accept().unwrap();
        hits_srv.fetch_add(1, Ordering::SeqCst);
        let _ = read_http_request(&mut stream);
        let resp = format!(
            "HTTP/1.1 302 Found\r\n\
             Location: http://{addr}/other\r\n\
             Content-Length: 0\r\n\
             Connection: close\r\n\r\n"
        );
        stream.write_all(resp.as_bytes()).unwrap();
    });

    let cfg = MessagesConfig::new(format!("http://{addr}"), "KEY_REDIR").unwrap();
    let provider = MessagesProvider::with_env_lookup(
        cfg,
        Arc::new(MemoryEnvLookup::new("test").with_var("KEY_REDIR", "sk-redir-test-12345678")),
    );
    let err = provider.complete(&sample_request()).unwrap_err();
    srv.join().unwrap();

    assert_eq!(err.code, LlmFailureCode::Transport);
    assert_eq!(err.status, Some(302));
    assert_eq!(hits.load(Ordering::SeqCst), 1);
}

#[test]
fn missing_or_invalid_env_key_and_unsupported_reasoning_fail_before_network() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let addr = listener.local_addr().unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_srv = Arc::clone(&hits);
    let (stop_tx, stop_rx) = mpsc::channel::<()>();

    let srv = thread::spawn(move || {
        while stop_rx.try_recv().is_err() {
            if let Ok((_stream, _)) = listener.accept() {
                hits_srv.fetch_add(1, Ordering::SeqCst);
            }
            thread::sleep(Duration::from_millis(5));
        }
    });

    // 1. Default ProcessEnvLookup with guaranteed-unset env var name -> MissingCredential, 0 hits.
    let cfg_missing = MessagesConfig::new(
        format!("http://{addr}"),
        "HARNESS_TRANSPORT_DEFINITELY_UNSET_KEY_XYZ_42",
    )
    .unwrap();
    let p_missing = MessagesProvider::new(cfg_missing);
    let err_missing = p_missing.complete(&sample_request()).unwrap_err();
    assert_eq!(err_missing.code, LlmFailureCode::MissingCredential);

    // 2. Whitespace-only env var -> MissingCredential, 0 hits.
    let cfg_empty = MessagesConfig::new(format!("http://{addr}"), "EMPTY_KEY").unwrap();
    let p_empty = MessagesProvider::with_env_lookup(
        cfg_empty,
        Arc::new(MemoryEnvLookup::new("test").with_var("EMPTY_KEY", "   ")),
    );
    assert_eq!(
        p_empty.complete(&sample_request()).unwrap_err().code,
        LlmFailureCode::MissingCredential
    );

    // 3. Illegal characters in env var -> InvalidCredential, 0 hits, no secret echo.
    let bad_secret = "bad key with spaces";
    let cfg_bad = MessagesConfig::new(format!("http://{addr}"), "BAD_KEY").unwrap();
    let p_bad = MessagesProvider::with_env_lookup(
        cfg_bad,
        Arc::new(MemoryEnvLookup::new("test").with_var("BAD_KEY", bad_secret)),
    );
    let err_bad = p_bad.complete(&sample_request()).unwrap_err();
    assert_eq!(err_bad.code, LlmFailureCode::InvalidCredential);
    assert!(!err_bad.message.contains(bad_secret));

    // 4. Unsupported Reasoning block -> UnsupportedContent, 0 hits.
    let cfg_ok = MessagesConfig::new(format!("http://{addr}"), "OK_KEY").unwrap();
    let p_ok = MessagesProvider::with_env_lookup(
        cfg_ok,
        Arc::new(MemoryEnvLookup::new("test").with_var("OK_KEY", "sk-ok-key-1234567890")),
    );
    let reasoning_req = CompletionRequest::new(
        CallConfig::new("deepseek", "deepseek-chat"),
        vec![
            Message::user(MessageId::new("u1").unwrap(), "hi"),
            Message::assistant(
                MessageId::new("a1").unwrap(),
                vec![ContentBlock::reasoning("hidden chain")],
                "deepseek",
                "deepseek-chat",
            ),
        ],
    );
    assert_eq!(
        p_ok.complete(&reasoning_req).unwrap_err().code,
        LlmFailureCode::UnsupportedContent
    );

    let _ = stop_tx.send(());
    srv.join().unwrap();
    assert_eq!(
        hits.load(Ordering::SeqCst),
        0,
        "fail-closed credential and serialization checks must never touch the network"
    );
}

#[test]
fn loopback_enforces_response_size_limit_in_band_error_and_read_timeout() {
    let secret = "sk-stream-limit-secret-999999";

    // 1. Oversized SSE response exceeds max_response_bytes -> InvalidResponse.
    let (addr_big, srv_big) = spawn_one_shot_server(|stream, _req| {
        let payload = "x".repeat(4096);
        let sse = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n\
             event: message_start\ndata: {{\"type\":\"message_start\",\"message\":{{\"usage\":{{\"input_tokens\":1,\"output_tokens\":0}}}}}}\n\n\
             event: content_block_start\ndata: {{\"type\":\"content_block_start\",\"index\":0,\"content_block\":{{\"type\":\"text\",\"text\":\"{payload}\"}}}}\n\n"
        );
        let _ = stream.write_all(sse.as_bytes());
    });
    let cfg_big = MessagesConfig::new(format!("http://{addr_big}"), "KEY_BIG")
        .unwrap()
        .with_max_response_bytes(512)
        .unwrap();
    let p_big = MessagesProvider::with_env_lookup(
        cfg_big,
        Arc::new(MemoryEnvLookup::new("test").with_var("KEY_BIG", secret)),
    );
    assert_eq!(
        p_big.complete(&sample_request()).unwrap_err().code,
        LlmFailureCode::InvalidResponse
    );
    srv_big.join().unwrap();

    // 2. In-band SSE error event -> classified & redacted with request_id.
    let (addr_err, srv_err) = spawn_one_shot_server(move |stream, _req| {
        let sse = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nx-ds-request-id: req-inband\r\nConnection: close\r\n\r\n\
             event: error\ndata: {{\"type\":\"error\",\"error\":{{\"type\":\"rate_limit_error\",\"message\":\"throttled {secret}\"}}}}\n\n"
        );
        stream.write_all(sse.as_bytes()).unwrap();
    });
    let cfg_err = MessagesConfig::new(format!("http://{addr_err}"), "KEY_ERR").unwrap();
    let p_err = MessagesProvider::with_env_lookup(
        cfg_err,
        Arc::new(MemoryEnvLookup::new("test").with_var("KEY_ERR", secret)),
    );
    let inband_err = p_err.complete(&sample_request()).unwrap_err();
    srv_err.join().unwrap();
    assert_eq!(inband_err.code, LlmFailureCode::RateLimit);
    assert_eq!(inband_err.request_id.as_deref(), Some("req-inband"));
    assert!(!inband_err.message.contains(secret));

    // 3. Stalled server triggers read timeout -> Timeout.
    let (addr_slow, srv_slow) = spawn_one_shot_server(|stream, _req| {
        let _ = stream.write_all(
            b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n\r\n\
              event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"usage\":{\"input_tokens\":1,\"output_tokens\":0}}}\n\n",
        );
        let _ = stream.flush();
        thread::sleep(Duration::from_millis(450));
    });
    let cfg_slow = MessagesConfig::new(format!("http://{addr_slow}"), "KEY_SLOW")
        .unwrap()
        .with_timeouts(
            Duration::from_secs(2),
            Duration::from_millis(120),
            Duration::from_secs(2),
        )
        .unwrap();
    let p_slow = MessagesProvider::with_env_lookup(
        cfg_slow,
        Arc::new(MemoryEnvLookup::new("test").with_var("KEY_SLOW", secret)),
    );
    let timeout_err = p_slow.complete(&sample_request()).unwrap_err();
    srv_slow.join().unwrap();
    assert_eq!(timeout_err.code, LlmFailureCode::Timeout);
}

#[test]
fn base_url_policy_rejects_invalid_and_remote_plaintext_endpoints() {
    assert!(validate_base_url("https://api.deepseek.com/anthropic").is_ok());
    assert!(validate_base_url("http://127.0.0.1:8080").is_ok());
    assert!(validate_base_url("http://localhost:8080/v1").is_ok());
    assert!(validate_base_url("http://[::1]:8080").is_ok());

    for invalid in [
        "http://api.deepseek.com/anthropic",
        "https://user:pass@api.deepseek.com/anthropic",
        "https://api.deepseek.com/anthropic?foo=bar",
        "https://api.deepseek.com/anthropic#section",
        "ftp://127.0.0.1:21",
    ] {
        assert_eq!(
            MessagesConfig::new(invalid, "DEEPSEEK_API_KEY")
                .unwrap_err()
                .code,
            LlmFailureCode::InvalidConfig,
            "expected rejection for {invalid}"
        );
    }
}
