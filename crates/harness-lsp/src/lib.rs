//! `harness-lsp` — Pure-`std` DeepSeek LSP seam, `Content-Length` framing, protocol translation,
//! and model-facing `lsp` tool argument validation & result rendering.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/lsp/lsp/src/brand.ts:1-21` (`LspProviderId`)
//!   - `upstream/dsh/packages/lsp/lsp/src/types.ts:1-130` (`LspOperation`, `LspPosition`,
//!     `LspRange`, `LspQueryRequest`, `LspProviderQuery`, `LspLocation`, `LspHover`,
//!     `LspQueryResult`)
//!   - `upstream/dsh/packages/lsp/lsp/src/index.ts:1-163` (`LspError`, `finalExtension`,
//!     `EXTENSION_PATTERN`, `normalizeExtension`, atomic provider registration & routing)
//!   - `upstream/dsh/packages/lsp/lsp-stdio/src/protocol.ts:1-75` (`WireServerCapabilities`,
//!     `WireTextDocumentSyncKind`, `WireTextDocumentSyncOptions`, `WireProviderCapability`)
//!   - `upstream/dsh/packages/lsp/lsp-stdio/src/framing.ts:1-116` (`encodeMessage`,
//!     `MessageDecoder`, `parseContentLength`, `HEADER_SEPARATOR`, `MAX_HEADER_BYTES`)
//!   - `upstream/dsh/packages/lsp/lsp-stdio/src/translate.ts:1-257` (`requestMethod`,
//!     `supportsOperation`, `supportsTransientOpen`, `negotiatePositionEncoding`,
//!     `initializeCapabilities`, `normalizeLocations`, `normalizeHover`)
//!   - `upstream/dsh/packages/lsp/lsp-stdio/src/instance.ts:116-124,183-196,238-263,331-349`
//!     (pure request/initialize payload builders & server-request policy classification)
//!   - `upstream/dsh/packages/lsp/lsp-stdio/src/index.ts:32-36,199-222` (local server default
//!     bounds & config validation)
//!   - `upstream/dsh/packages/lsp/tool-lsp/src/index.ts:43-69,103-112,169-189,235-245`
//!     (`DEFAULT_LSP_TOOL_TIMEOUT_MS`, `LSP_PROMPT_TEXT`, `Config`, `LSP_WORKSPACE_REQUIRED`)
//!   - `upstream/dsh/packages/core/system-prompt/src/index.ts:213` (`SECTION_ORDERS.TOOL_LSP = 2200`)
//!   - `upstream/dsh/packages/lsp/tool-lsp/src/render.ts:1-193` (`LSP_OPERATIONS`,
//!     `DEFAULT_MAX_LOCATIONS`, `DEFAULT_MAX_RESULT_CHARS`, `parseLspArgs`, `formatLocations`,
//!     `formatHover`, `boundResult`, `renderUri`, `presentLspCall`)
//!   - Tests mirrored: `lsp/tests/lsp.spec.ts`, `lsp-stdio/tests/framing.spec.ts`,
//!     `lsp-stdio/tests/translate.spec.ts`, `tool-lsp/tests/render.spec.ts`,
//!     `tool-lsp/tests/tool-lsp.spec.ts`.
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/packages.txt:15-30` & `AGENTS.md` §4 Invariant #2
//!     (`declared_caps() -> vec![]`: pure logic declares zero host capabilities)
//!   - `upstream/blood-guide/style.txt:36-46` (closed enums `LspErrorCode`, `LspOperation`,
//!     `LspQueryResult`, `WireProviderCapability`, `WireTextDocumentSync`, `ServerRequestAction`)
//!   - `upstream/blood-guide/effects.txt:5-23` & `AGENTS.md` §4 Invariant #3 (pure `std`, zero
//!     filesystem/network/process/env/clock/Cordis I/O; content and wire frames are caller-injected)
//!   - `upstream/blood-guide/ownership.txt:39-48` (`#[must_use]` `LspRegistrationToken` for
//!     explicit generation-checked release)
//!   - `upstream/blood-guide/traps.txt:19-28` (JSON recursion depth cap, URI path depth cap,
//!     checked arithmetic, UTF-8 scalar-safe truncation, DoS caps on header/message/frame/result
//!     counts; zero panics on all public APIs)
//!   - `AGENTS.md` §6 (structured five-field `LspError`; paths, URIs, source text, hover bodies,
//!     and raw headers are redacted from `Debug` and error messages)
//! - **Known Differences & Deferred (`docs/tasks/M2-batch19.yaml`)**:
//!   - `lsp-stdio` subprocess/connection/instance/host/abort live wiring
//!     (`lsp-stdio/src/{abort,connection,host,instance,index}.ts`) and Cordis `ctx.lsp` /
//!     `ctx.tools` / `ctx.systemPrompt` live registration are deferred to the host-wiring batch
//!     (reusing `harness-exec`).
//!   - `parse_content_length` additionally rejects duplicate `Content-Length` headers in one frame
//!     as fail-closed smuggling protection, and `bound_result` bounds by Unicode scalar count so
//!     multi-byte UTF-8 inputs never split a character.

#![forbid(unsafe_code)]

use harness_caps::Cap;

pub mod error;
pub mod framing;
pub mod json;
pub mod protocol;
pub mod seam;
pub mod tool;
pub mod translate;

pub use error::{LspError, LspErrorCode, LSP_ERROR_CODES};
pub use framing::{
    encode_message, encode_message_with_limit, encode_raw_frame, parse_content_length,
    MessageDecoder, DEFAULT_MAX_MESSAGE_BYTES, HEADER_SEPARATOR, MAX_ALLOWED_MESSAGE_BYTES,
    MAX_DECODER_BUFFER_BYTES, MAX_FRAMES_PER_PUSH, MAX_HEADER_BYTES,
};
pub use json::{encode_json, parse_json, LspJson, MAX_JSON_BYTES, MAX_JSON_DEPTH, MAX_JSON_NODES};
pub use protocol::{
    LspLocalServerLimits, WireProviderCapability, WireServerCapabilities, WireTextDocumentSync,
    WireTextDocumentSyncKind, WireTextDocumentSyncOptions, DEFAULT_KILL_GRACE_MS,
    DEFAULT_MAX_DOCUMENT_BYTES, DEFAULT_MAX_STDERR_BYTES, DEFAULT_SHUTDOWN_TIMEOUT_MS,
    MAX_ALLOWED_LOCAL_BYTES, MAX_TIMER_DELAY_MS,
};
pub use seam::{
    final_extension, normalize_extension, LspHover, LspLocation, LspOperation, LspPosition,
    LspProviderId, LspProviderQuery, LspProviderRegistration, LspProviderRegistry,
    LspQueryRequest, LspQueryResult, LspRange, LspRegistrationToken, LspRouteSelection,
    LSP_OPERATIONS, MAX_EXTENSIONS_PER_PROVIDER, MAX_EXTENSION_BYTES, MAX_LANGUAGE_ID_BYTES,
    MAX_PATH_BYTES, MAX_PROVIDERS, MAX_PROVIDER_ID_BYTES, MAX_URI_BYTES,
};
pub use tool::{
    bound_result, format_hover, format_locations, parse_lsp_args, parse_lsp_args_json,
    present_lsp_call, render_query_result, render_uri, require_workspace_root, LspCallLocation,
    LspCallView, LspToolArgs, LspToolInput, ToolLspConfig, DEFAULT_LSP_TOOL_TIMEOUT_MS,
    DEFAULT_MAX_LOCATIONS, DEFAULT_MAX_RESULT_CHARS, LSP_PROMPT_RETIREMENT, LSP_PROMPT_TEXT,
    MAX_CONFIGURED_LOCATIONS, MAX_CONFIGURED_RESULT_CHARS, MAX_URI_PATH_SEGMENTS,
    TOOL_INJECT_SERVICES, TOOL_NAME, TOOL_PLUGIN_NAME, TOOL_PROMPT_SECTION_NAME,
    TOOL_PROMPT_SECTION_ORDER, TOOL_PROMPT_SECTION_ORDER_NAME,
};
pub use translate::{
    build_initialize_params, build_query_params, classify_server_request, initialize_capabilities,
    negotiate_position_encoding, normalize_hover, normalize_locations, normalize_operation_result,
    request_method, supports_operation, supports_transient_open, ServerRequestAction,
    LIFECYCLE_NOOP_METHODS, MAX_HOVER_CONTENTS_BYTES, MAX_HOVER_PARTS, MAX_LOCATIONS_PER_RESULT,
};

/// `harness-lsp` pure logic declares zero host capabilities
/// (`AGENTS.md` §4 Invariant #2: deny-by-default).
pub fn declared_caps() -> Vec<Cap> {
    Vec::new()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn range(sl: u64, sc: u64, el: u64, ec: u64) -> LspRange {
        LspRange {
            start: LspPosition {
                line: sl,
                character: sc,
            },
            end: LspPosition {
                line: el,
                character: ec,
            },
        }
    }

    fn loc(uri: &str, line: u64, character: u64) -> LspLocation {
        LspLocation {
            uri: uri.to_owned(),
            range: range(line, character, line, character.saturating_add(1)),
        }
    }

    fn frame(body: &str) -> Vec<u8> {
        let mut out = format!("Content-Length: {}\r\n\r\n", body.len()).into_bytes();
        out.extend_from_slice(body.as_bytes());
        out
    }

    fn reg(id: &str, mappings: &[(&str, &str)]) -> LspProviderRegistration {
        LspProviderRegistration {
            id: LspProviderId::new(id),
            extension_to_language: mappings
                .iter()
                .map(|(e, l)| ((*e).to_owned(), (*l).to_owned()))
                .collect(),
        }
    }

    #[test]
    fn declared_caps_is_empty_deny_by_default() {
        assert!(declared_caps().is_empty());
    }

    #[test]
    fn error_codes_closed_roundtrip() {
        let codes = [
            LspErrorCode::LspInvalidProvider,
            LspErrorCode::LspConflict,
            LspErrorCode::LspUnavailable,
            LspErrorCode::LspDisposed,
            LspErrorCode::LspUnsupportedOperation,
            LspErrorCode::LspMalformedResponse,
            LspErrorCode::LspProtocolError,
            LspErrorCode::LspMessageTooLarge,
            LspErrorCode::LspUnsupportedEncoding,
            LspErrorCode::LspServerError,
            LspErrorCode::LspServerExited,
            LspErrorCode::LspSpawnFailed,
            LspErrorCode::LspFileOutsideWorkspace,
            LspErrorCode::LspWorkspaceRequired,
            LspErrorCode::InvalidArgs,
            LspErrorCode::LspInvalidConfig,
        ];
        assert_eq!(LSP_ERROR_CODES.len(), codes.len());
        for (variant, wire) in codes.into_iter().zip(LSP_ERROR_CODES.iter()) {
            assert_eq!(variant.as_str(), *wire);
            assert_eq!(variant.to_string(), *wire);
            assert_eq!(LspErrorCode::parse(wire), Some(variant));
        }
        assert_eq!(LspErrorCode::parse("UNKNOWN"), None);
    }

    #[test]
    fn seam_final_extension_matches_upstream_lsp_spec() {
        assert_eq!(final_extension("src/Foo.TS"), ".ts");
        assert_eq!(final_extension("a/b/foo.d.ts"), ".ts");
        assert_eq!(final_extension("C:\\proj\\Main.CS"), ".cs");
        assert_eq!(final_extension("Makefile"), "");
        assert_eq!(final_extension(".bashrc"), "");
        assert_eq!(final_extension("dir.d/file"), "");
        assert_eq!(final_extension(""), "");
        assert_eq!(final_extension("/"), "");
        assert_eq!(final_extension("a/b/.hidden"), "");
    }

    #[test]
    fn seam_registry_atomic_registration_routing_and_release() {
        let mut registry = LspProviderRegistry::new();

        // Register and route, then release via token
        let token = registry
            .register_provider(&reg("ts", &[(".ts", "typescript")]))
            .expect("register ts");
        let route = registry.select("a.ts").expect("select a.ts");
        assert_eq!(route.provider_id, LspProviderId::new("ts"));
        assert_eq!(route.language_id, "typescript");

        let req = LspQueryRequest {
            operation: LspOperation::GoToDefinition,
            file_path: "a.ts".to_owned(),
            position: LspPosition {
                line: 0,
                character: 0,
            },
            workspace_root: "/ws".to_owned(),
        };
        let (pid, pq) = registry.resolve_query(&req).expect("resolve query");
        assert_eq!(pid, LspProviderId::new("ts"));
        assert_eq!(pq.language_id, "typescript");

        assert!(registry.unregister(token.clone()));
        // Double unregister is a safe no-op
        assert!(!registry.unregister(token));
        assert_eq!(
            registry.select("a.ts").err().map(|e| e.code),
            Some(LspErrorCode::LspUnavailable)
        );

        // Normalizes extension without leading dot and uppercase
        let token_norm = registry
            .register_provider(&reg("ts-norm", &[("TS", "typescript")]))
            .expect("register TS");
        assert_eq!(registry.select("a.ts").expect("route").language_id, "typescript");
        assert!(registry.unregister(token_norm));

        // Validation failures (LSP_INVALID_PROVIDER)
        assert_eq!(
            registry
                .register_provider(&reg("  ", &[(".ts", "typescript")]))
                .err()
                .map(|e| e.code),
            Some(LspErrorCode::LspInvalidProvider)
        );
        assert_eq!(
            registry
                .register_provider(&reg("ts", &[]))
                .err()
                .map(|e| e.code),
            Some(LspErrorCode::LspInvalidProvider)
        );
        assert_eq!(
            registry
                .register_provider(&reg("ts", &[(".tar.gz", "archive")]))
                .err()
                .map(|e| e.code),
            Some(LspErrorCode::LspInvalidProvider)
        );
        assert_eq!(
            registry
                .register_provider(&reg("ts", &[(".ts", "  ")]))
                .err()
                .map(|e| e.code),
            Some(LspErrorCode::LspInvalidProvider)
        );
        assert_eq!(
            registry
                .register_provider(&reg("ts", &[(".ts", "typescript"), ("TS", "ts2")]))
                .err()
                .map(|e| e.code),
            Some(LspErrorCode::LspInvalidProvider)
        );

        // Cross-provider conflicts + atomic rollback (LSP_CONFLICT)
        let ts_tok = registry
            .register_provider(&reg("ts", &[(".ts", "typescript")]))
            .expect("register ts");
        assert_eq!(
            registry
                .register_provider(&reg("ts", &[(".tsx", "typescriptreact")]))
                .err()
                .map(|e| e.code),
            Some(LspErrorCode::LspConflict)
        );
        assert_eq!(
            registry
                .register_provider(&reg("py-ts", &[(".py", "python"), (".ts", "x")]))
                .err()
                .map(|e| e.code),
            Some(LspErrorCode::LspConflict)
        );
        // .py must NOT have been published on rollback
        assert_eq!(
            registry.select("a.py").err().map(|e| e.code),
            Some(LspErrorCode::LspUnavailable)
        );
        assert!(!registry.has_provider(&LspProviderId::new("py-ts")));

        // Order-independent selection across two providers
        let py_tok = registry
            .register_provider(&reg("py", &[(".py", "python")]))
            .expect("register py");
        assert_eq!(registry.select("a.py").expect("py").language_id, "python");
        assert_eq!(registry.select("a.ts").expect("ts").language_id, "typescript");

        // Multi-extension release frees id and all routes
        let multi_tok = registry
            .register_provider(&reg("multi", &[(".rs", "rust"), (".toml", "toml")]))
            .expect("register multi");
        assert!(registry.unregister(multi_tok));
        assert_eq!(
            registry.select("lib.rs").err().map(|e| e.code),
            Some(LspErrorCode::LspUnavailable)
        );
        assert_eq!(
            registry.select("Cargo.toml").err().map(|e| e.code),
            Some(LspErrorCode::LspUnavailable)
        );
        // Re-registering same id succeeds after release; stale token cannot kill new generation
        let multi_new = registry
            .register_provider(&reg("multi", &[(".rs", "rust")]))
            .expect("re-register multi");
        assert!(registry.unregister(multi_new));
        assert!(registry.unregister(ts_tok));
        assert!(registry.unregister(py_tok));
        assert_eq!(registry.provider_count(), 0);
        assert_eq!(registry.route_count(), 0);
    }

    #[test]
    fn framing_encode_and_decode_match_upstream_spec() {
        // UTF-8 byte length with multi-byte character 'é' (framing.spec.ts:10-15)
        let msg = LspJson::object([
            ("jsonrpc", LspJson::String("2.0".to_owned())),
            ("method", LspJson::String("x".to_owned())),
            (
                "params",
                LspJson::object([("s", LspJson::String("é".to_owned()))]),
            ),
        ]);
        let encoded = encode_message(&msg).expect("encode");
        let text = std::str::from_utf8(&encoded).expect("utf8");
        let expected_body = "{\"jsonrpc\":\"2.0\",\"method\":\"x\",\"params\":{\"s\":\"é\"}}";
        assert_eq!(
            text,
            format!("Content-Length: {}\r\n\r\n{expected_body}", expected_body.len())
        );

        // Single framed message
        let mut dec = MessageDecoder::new(1_000).expect("decoder");
        let out = dec.push(&frame("{\"id\":1,\"result\":42}")).expect("push");
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].as_object().and_then(|m| m.get("result")), Some(&LspJson::Int(42)));

        // Multiple messages in one chunk
        let mut combined = frame("{\"a\":1}");
        combined.extend_from_slice(&frame("{\"b\":2}"));
        let multi = dec.push(&combined).expect("multi");
        assert_eq!(multi.len(), 2);

        // Split across chunks
        let full = frame("{\"hello\":\"world\"}");
        assert!(dec.push(&full[..10]).expect("part1").is_empty());
        let part2 = dec.push(&full[10..]).expect("part2");
        assert_eq!(part2.len(), 1);
        assert_eq!(
            part2[0].as_object().and_then(|m| m.get("hello")).and_then(LspJson::as_str),
            Some("world")
        );

        // Header split from body
        let body = "{\"x\":1}";
        let header = format!("Content-Length: {}\r\n\r\n", body.len());
        assert!(dec.push(header.as_bytes()).expect("hdr").is_empty());
        assert_eq!(dec.push(body.as_bytes()).expect("body").len(), 1);

        // Case-insensitive header and ignore other headers
        let ci_body = "{\"ok\":true}";
        let ci_chunk = format!(
            "content-length: {}\r\nContent-Type: application/vscode-jsonrpc; charset=utf-8\r\n\r\n{ci_body}",
            ci_body.len()
        );
        let ci_out = dec.push(ci_chunk.as_bytes()).expect("ci");
        assert_eq!(ci_out.len(), 1);
        assert_eq!(ci_out[0].as_object().and_then(|m| m.get("ok")), Some(&LspJson::Bool(true)));
    }

    #[test]
    fn framing_rejects_oversized_malformed_and_deep_frames() {
        // Over message byte limit -> LSP_MESSAGE_TOO_LARGE
        let mut small = MessageDecoder::new(4).expect("small");
        let err = small
            .push(&frame("{\"big\":true}"))
            .expect_err("over limit");
        assert_eq!(err.code, LspErrorCode::LspMessageTooLarge);

        // Missing Content-Length -> LSP_PROTOCOL_ERROR
        let mut dec = MessageDecoder::new(1_000).expect("dec");
        assert_eq!(
            dec.push(b"X: 1\r\n\r\n{}").err().map(|e| e.code),
            Some(LspErrorCode::LspProtocolError)
        );

        // Non-numeric / empty / negative / duplicate Content-Length -> LSP_PROTOCOL_ERROR
        for bad in [
            b"Content-Length: abc\r\n\r\n{}".as_slice(),
            b"Content-Length: \r\n\r\n{}".as_slice(),
            b"Content-Length: -5\r\n\r\n{}".as_slice(),
            b"Content-Length: 2\r\nContent-Length: 2\r\n\r\n{}".as_slice(),
            b"Content-Length: 9999999999999999999999999999999\r\n\r\n{}".as_slice(),
        ] {
            assert_eq!(
                dec.push(bad).err().map(|e| e.code),
                Some(LspErrorCode::LspProtocolError)
            );
        }

        // Unterminated header > MAX_HEADER_BYTES -> LSP_PROTOCOL_ERROR
        let huge_unterminated = vec![b'A'; MAX_HEADER_BYTES + 1];
        assert_eq!(
            dec.push(&huge_unterminated).err().map(|e| e.code),
            Some(LspErrorCode::LspProtocolError)
        );

        // Oversized header WITH terminator -> LSP_PROTOCOL_ERROR
        let huge_terminated = format!(
            "Content-Length: 2\r\nX-Fill: {}\r\n\r\n{{}}",
            "a".repeat(70_000)
        );
        assert_eq!(
            dec.push(huge_terminated.as_bytes()).err().map(|e| e.code),
            Some(LspErrorCode::LspProtocolError)
        );

        // Non-JSON body & invalid UTF-8 body -> LSP_PROTOCOL_ERROR
        assert_eq!(
            dec.push(&frame("not json")).err().map(|e| e.code),
            Some(LspErrorCode::LspProtocolError)
        );
        let mut bad_utf8 = b"Content-Length: 2\r\n\r\n".to_vec();
        bad_utf8.extend_from_slice(&[0xFF, 0xFE]);
        assert_eq!(
            dec.push(&bad_utf8).err().map(|e| e.code),
            Some(LspErrorCode::LspProtocolError)
        );

        // JSON recursion depth > MAX_JSON_DEPTH -> LSP_PROTOCOL_ERROR (never stack-overflows)
        let deep = format!(
            "{}{}",
            "[".repeat(MAX_JSON_DEPTH + 5),
            "]".repeat(MAX_JSON_DEPTH + 5)
        );
        assert_eq!(
            dec.push(&frame(&deep)).err().map(|e| e.code),
            Some(LspErrorCode::LspProtocolError)
        );

        // Decoder config boundaries
        assert_eq!(
            MessageDecoder::new(0).err().map(|e| e.code),
            Some(LspErrorCode::LspInvalidConfig)
        );
        assert_eq!(
            MessageDecoder::new(usize::MAX).err().map(|e| e.code),
            Some(LspErrorCode::LspInvalidConfig)
        );
    }

    #[test]
    fn translate_methods_capabilities_encoding_and_normalization_match_upstream_spec() {
        // requestMethod
        assert_eq!(
            request_method(LspOperation::GoToDefinition),
            "textDocument/definition"
        );
        assert_eq!(
            request_method(LspOperation::FindReferences),
            "textDocument/references"
        );
        assert_eq!(
            request_method(LspOperation::GoToImplementation),
            "textDocument/implementation"
        );
        assert_eq!(request_method(LspOperation::Hover), "textDocument/hover");

        // supportsOperation
        let init_json = parse_json(
            r#"{"capabilities":{"definitionProvider":true,"referencesProvider":{"workDoneProgress":true},"implementationProvider":false}}"#,
        )
        .expect("init json");
        let caps = initialize_capabilities(&init_json).expect("init caps");
        assert!(supports_operation(&caps, LspOperation::GoToDefinition));
        assert!(supports_operation(&caps, LspOperation::FindReferences));
        assert!(!supports_operation(&caps, LspOperation::GoToImplementation));
        assert!(!supports_operation(&caps, LspOperation::Hover));

        // initialize_capabilities rejects non-object / missing capabilities
        assert_eq!(
            initialize_capabilities(&LspJson::Null).err().map(|e| e.code),
            Some(LspErrorCode::LspMalformedResponse)
        );
        assert_eq!(
            initialize_capabilities(&LspJson::object([("capabilities", LspJson::Int(1))]))
                .err()
                .map(|e| e.code),
            Some(LspErrorCode::LspMalformedResponse)
        );

        // supportsTransientOpen
        assert!(supports_transient_open(Some(&WireTextDocumentSync::Kind(
            WireTextDocumentSyncKind::Full
        ))));
        assert!(supports_transient_open(Some(&WireTextDocumentSync::Kind(
            WireTextDocumentSyncKind::Incremental
        ))));
        assert!(!supports_transient_open(Some(&WireTextDocumentSync::Kind(
            WireTextDocumentSyncKind::None
        ))));
        assert!(!supports_transient_open(None));
        assert!(supports_transient_open(Some(&WireTextDocumentSync::Options(
            WireTextDocumentSyncOptions {
                open_close: Some(true),
                change: None
            }
        ))));
        assert!(!supports_transient_open(Some(&WireTextDocumentSync::Options(
            WireTextDocumentSyncOptions {
                open_close: Some(false),
                change: Some(WireTextDocumentSyncKind::Incremental)
            }
        ))));
        // Explicit openClose required; no change-enum fallback
        assert!(!supports_transient_open(Some(&WireTextDocumentSync::Options(
            WireTextDocumentSyncOptions {
                open_close: None,
                change: Some(WireTextDocumentSyncKind::Full)
            }
        ))));
        assert!(!supports_transient_open(Some(&WireTextDocumentSync::Options(
            WireTextDocumentSyncOptions::default()
        ))));

        // negotiatePositionEncoding
        assert_eq!(negotiate_position_encoding(None).expect("default"), "utf-16");
        assert_eq!(
            negotiate_position_encoding(Some("utf-16")).expect("utf-16"),
            "utf-16"
        );
        assert_eq!(
            negotiate_position_encoding(Some("utf-8")).err().map(|e| e.code),
            Some(LspErrorCode::LspUnsupportedEncoding)
        );

        // normalizeLocations
        assert_eq!(
            normalize_locations(Some(&LspJson::Null)).expect("null -> empty"),
            Vec::new()
        );
        assert_eq!(
            normalize_locations(None).err().map(|e| e.code),
            Some(LspErrorCode::LspMalformedResponse)
        );
        let single = parse_json(
            r#"{"uri":"file:///a","range":{"start":{"line":1,"character":2},"end":{"line":1,"character":5}}}"#,
        )
        .expect("single");
        assert_eq!(
            normalize_locations(Some(&single)).expect("single loc"),
            vec![LspLocation {
                uri: "file:///a".to_owned(),
                range: range(1, 2, 1, 5)
            }]
        );
        let link = parse_json(
            r#"[{"targetUri":"file:///c","targetSelectionRange":{"start":{"line":1,"character":2},"end":{"line":1,"character":5}},"targetRange":{"start":{"line":0,"character":0},"end":{"line":9,"character":0}}}]"#,
        )
        .expect("link");
        assert_eq!(
            normalize_locations(Some(&link)).expect("link loc"),
            vec![LspLocation {
                uri: "file:///c".to_owned(),
                range: range(1, 2, 1, 5)
            }]
        );
        for bad_loc_json in [
            "[42]",
            r#"[{"nope":true}]"#,
            r#"[{"uri":"file:///a","range":"nope"}]"#,
            r#"[{"uri":"file:///a","range":{"start":null,"end":null}}]"#,
            r#"[{"uri":"file:///a","range":{"start":{"line":-1,"character":0},"end":{"line":1,"character":5}}}]"#,
            r#"[{"uri":"file:///a","range":{"start":{"line":1,"character":2},"end":{"line":1.5,"character":5}}}]"#,
        ] {
            let parsed = parse_json(bad_loc_json).expect("json");
            assert_eq!(
                normalize_locations(Some(&parsed)).err().map(|e| e.code),
                Some(LspErrorCode::LspMalformedResponse),
                "expected malformed for {bad_loc_json}"
            );
        }

        // normalizeHover
        assert_eq!(normalize_hover(Some(&LspJson::Null)).expect("null"), None);
        assert_eq!(
            normalize_hover(None).err().map(|e| e.code),
            Some(LspErrorCode::LspMalformedResponse)
        );
        let markup = parse_json(
            r##"{"contents":{"kind":"markdown","value":"# H"},"range":{"start":{"line":1,"character":2},"end":{"line":1,"character":5}}}"##,
        )
        .expect("markup");
        assert_eq!(
            normalize_hover(Some(&markup)).expect("markup hover"),
            Some(LspHover {
                contents: "# H".to_owned(),
                range: Some(range(1, 2, 1, 5))
            })
        );
        let plain = parse_json(r#"{"contents":"plain text"}"#).expect("plain");
        assert_eq!(
            normalize_hover(Some(&plain)).expect("plain hover"),
            Some(LspHover {
                contents: "plain text".to_owned(),
                range: None
            })
        );
        let fenced =
            parse_json(r#"{"contents":{"language":"ts","value":"const x = 1"}}"#).expect("fenced");
        assert_eq!(
            normalize_hover(Some(&fenced)).expect("fenced hover"),
            Some(LspHover {
                contents: "```ts\nconst x = 1\n```".to_owned(),
                range: None
            })
        );
        let joined =
            parse_json(r#"{"contents":["a",{"language":"ts","value":"b"}]}"#).expect("joined");
        assert_eq!(
            normalize_hover(Some(&joined)).expect("joined hover"),
            Some(LspHover {
                contents: "a\n\n```ts\nb\n```".to_owned(),
                range: None
            })
        );
        let empty = parse_json(r#"{"contents":{"kind":"plaintext","value":""}}"#).expect("empty");
        assert_eq!(normalize_hover(Some(&empty)).expect("empty -> none"), None);
        for bad_hover in [
            "42",
            r#"{"contents":{"kind":"markdown","value":42}}"#,
            r#"{"contents":{"weird":true}}"#,
            r#"{"contents":42}"#,
            r#"{"contents":["ok",{"language":"ts","value":42}]}"#,
            r#"{"contents":[null]}"#,
            r#"{"range":{"start":{"line":1,"character":2},"end":{"line":1,"character":5}}}"#,
            r#"{"contents":"x","range":{"start":{"line":1}}}"#,
        ] {
            let parsed = parse_json(bad_hover).expect("json");
            assert_eq!(
                normalize_hover(Some(&parsed)).err().map(|e| e.code),
                Some(LspErrorCode::LspMalformedResponse),
                "expected malformed hover for {bad_hover}"
            );
        }

        // build_query_params includes declaration for findReferences only
        let ref_params = build_query_params(
            LspOperation::FindReferences,
            "file:///ws/a.ts",
            LspPosition {
                line: 2,
                character: 4,
            },
        )
        .expect("ref params");
        assert_eq!(
            ref_params
                .as_object()
                .and_then(|o| o.get("context"))
                .and_then(LspJson::as_object)
                .and_then(|c| c.get("includeDeclaration")),
            Some(&LspJson::Bool(true))
        );
        let def_params = build_query_params(
            LspOperation::GoToDefinition,
            "file:///ws/a.ts",
            LspPosition {
                line: 0,
                character: 0,
            },
        )
        .expect("def params");
        assert!(def_params.as_object().and_then(|o| o.get("context")).is_none());

        // build_initialize_params & classify_server_request
        let init_params = build_initialize_params("file:///ws", LspJson::Null).expect("init");
        assert!(init_params.as_object().and_then(|o| o.get("capabilities")).is_some());
        let cfg_params = parse_json(r#"{"items":[{},{}]}"#).expect("cfg");
        assert_eq!(
            classify_server_request("workspace/configuration", Some(&cfg_params)),
            ServerRequestAction::AnswerConfiguration { item_count: 2 }
        );
        for m in LIFECYCLE_NOOP_METHODS {
            assert_eq!(
                classify_server_request(m, None),
                ServerRequestAction::AcknowledgeNoop
            );
        }
        assert_eq!(
            classify_server_request("workspace/applyEdit", None),
            ServerRequestAction::RejectApplyEdit
        );
        assert_eq!(
            classify_server_request("custom/unknown", None),
            ServerRequestAction::RejectUnsupported
        );
    }

    #[test]
    fn tool_args_config_uri_render_and_present_match_upstream_spec() {
        assert_eq!(TOOL_PLUGIN_NAME, "tool-lsp");
        assert_eq!(TOOL_NAME, "lsp");
        assert_eq!(
            TOOL_INJECT_SERVICES,
            ["tools", "lsp", "systemPrompt", "workingDirectory"]
        );
        assert_eq!(TOOL_PROMPT_SECTION_NAME, "tool:lsp");
        assert_eq!(TOOL_PROMPT_SECTION_ORDER_NAME, "TOOL_LSP");
        assert_eq!(TOOL_PROMPT_SECTION_ORDER, 2200);
        assert_eq!(DEFAULT_MAX_LOCATIONS, 100);
        assert_eq!(DEFAULT_MAX_RESULT_CHARS, 16_000);
        assert_eq!(DEFAULT_LSP_TOOL_TIMEOUT_MS, 60_000);

        // Config validation (tool-lsp.spec.ts:103-119)
        assert!(ToolLspConfig::default().validate().is_ok());
        assert_eq!(
            ToolLspConfig {
                max_locations: 0,
                ..ToolLspConfig::default()
            }
            .validate()
            .err()
            .map(|e| e.code),
            Some(LspErrorCode::LspInvalidConfig)
        );
        assert_eq!(
            ToolLspConfig {
                timeout_ms: MAX_TIMER_DELAY_MS + 1,
                ..ToolLspConfig::default()
            }
            .validate()
            .err()
            .map(|e| e.code),
            Some(LspErrorCode::LspInvalidConfig)
        );
        assert!(LspLocalServerLimits::default().validate().is_ok());
        assert_eq!(
            LspLocalServerLimits {
                shutdown_timeout_ms: MAX_TIMER_DELAY_MS + 1,
                ..LspLocalServerLimits::default()
            }
            .validate()
            .err()
            .map(|e| e.code),
            Some(LspErrorCode::LspInvalidConfig)
        );

        // parse_lsp_args for all four operations
        for op in LSP_OPERATIONS {
            let input = parse_lsp_args(&LspToolArgs {
                operation: op.as_str().to_owned(),
                file_path: "a.ts".to_owned(),
                line: 3.0,
                character: 5.0,
            })
            .expect("valid args");
            assert_eq!(input.operation, op);
            assert_eq!(
                input.position,
                LspPosition {
                    line: 2,
                    character: 4
                }
            );
        }

        // Invalid args cases (render.spec.ts:30-43)
        for bad in [
            LspToolArgs {
                operation: "rename".to_owned(),
                file_path: "a.ts".to_owned(),
                line: 1.0,
                character: 1.0,
            },
            LspToolArgs {
                operation: "hover".to_owned(),
                file_path: "   ".to_owned(),
                line: 1.0,
                character: 1.0,
            },
            LspToolArgs {
                operation: "hover".to_owned(),
                file_path: "a.ts".to_owned(),
                line: 0.0,
                character: 1.0,
            },
            LspToolArgs {
                operation: "hover".to_owned(),
                file_path: "a.ts".to_owned(),
                line: 1.0,
                character: 0.0,
            },
            LspToolArgs {
                operation: "hover".to_owned(),
                file_path: "a.ts".to_owned(),
                line: 1.5,
                character: 1.0,
            },
            LspToolArgs {
                operation: "hover".to_owned(),
                file_path: "a.ts".to_owned(),
                line: f64::NAN,
                character: 1.0,
            },
            LspToolArgs {
                operation: "hover".to_owned(),
                file_path: "a.ts".to_owned(),
                line: f64::INFINITY,
                character: 1.0,
            },
        ] {
            assert_eq!(
                parse_lsp_args(&bad).err().map(|e| e.code),
                Some(LspErrorCode::InvalidArgs)
            );
        }

        // parse_lsp_args_json & require_workspace_root
        let raw_json =
            parse_json(r#"{"operation":"hover","file_path":"a.ts","line":2,"character":3}"#)
                .expect("raw args");
        let parsed_json = parse_lsp_args_json(&raw_json).expect("parsed");
        assert_eq!(
            parsed_json.position,
            LspPosition {
                line: 1,
                character: 2
            }
        );
        assert_eq!(
            require_workspace_root(None).err().map(|e| e.code),
            Some(LspErrorCode::LspWorkspaceRequired)
        );
        assert_eq!(
            require_workspace_root(Some("/ws")).expect("ws"),
            "/ws"
        );

        // render_uri — full 23-case parity with render.spec.ts:46-108
        let ws_uri = "file:///home/u/proj";
        assert_eq!(render_uri("file:///home/u/proj/src/a.ts", ws_uri), "src/a.ts");
        assert_eq!(
            render_uri("file:///home/u/other/lib/b.ts", ws_uri),
            "/home/u/other/lib/b.ts"
        );
        assert_eq!(render_uri(ws_uri, ws_uri), ".");
        assert_eq!(
            render_uri("file:///home/u/proj/..generated/a.ts", ws_uri),
            "..generated/a.ts"
        );
        assert_eq!(
            render_uri("file:///C:/WORKSPACE/src/a.ts", "file:///c:/workspace"),
            "src/a.ts"
        );
        assert_eq!(
            render_uri("file:///D:/lib/b.ts", "file:///C:/workspace"),
            "D:/lib/b.ts"
        );
        assert_eq!(
            render_uri(
                "file://server/share/workspace/a.ts",
                "file://server/share/workspace"
            ),
            "a.ts"
        );
        assert_eq!(
            render_uri(
                "file://SERVER/share/workspace/src/A.ts",
                "file://server/Share/Workspace"
            ),
            "src/A.ts"
        );
        assert_eq!(
            render_uri(
                "file://other/share/b.ts",
                "file://server/share/workspace"
            ),
            "//other/share/b.ts"
        );
        assert_eq!(
            render_uri("file:///D:/lib/a.ts", "file://server/share/workspace"),
            "D:/lib/a.ts"
        );
        assert_eq!(render_uri("file:///a.ts", "file://server/"), "/a.ts");
        assert_eq!(render_uri("file:///a.ts", "file:///"), "a.ts");
        assert_eq!(
            render_uri("file:///home/u/proj/dir%5Cname/a.ts", ws_uri),
            "dir\\name/a.ts"
        );
        assert_eq!(render_uri("file://[", ws_uri), "file://[");
        assert_eq!(
            render_uri("file:///a.ts", "https://example.com/workspace"),
            "file:///a.ts"
        );
        assert_eq!(render_uri("file:///a.ts", "file:///bad%ZZ"), "file:///a.ts");
        assert_eq!(
            render_uri("file:///C:/workspace/bad%5Cpath", "file:///C:/workspace"),
            "file:///C:/workspace/bad%5Cpath"
        );
        assert_eq!(
            render_uri("file:///short", "file:///short/deeper"),
            "/short"
        );
        assert_eq!(render_uri("file:///", "file:///C:/workspace"), "/");
        assert_eq!(render_uri("untitled:Untitled-1", ws_uri), "untitled:Untitled-1");
        assert_eq!(
            render_uri("jdt://contents/Foo.class", ws_uri),
            "jdt://contents/Foo.class"
        );
        assert_eq!(render_uri("file:///bad%2Fpath", ws_uri), "file:///bad%2Fpath");
        assert_eq!(render_uri("file:///bad%00path", ws_uri), "file:///bad%00path");

        // format_locations (render.spec.ts:110-141)
        assert_eq!(
            format_locations(&[], ws_uri, DEFAULT_MAX_LOCATIONS, DEFAULT_MAX_RESULT_CHARS),
            "No results."
        );
        let a_uri = "file:///home/u/proj/a.ts";
        let b_uri = "file:///home/u/proj/b.ts";
        assert_eq!(
            format_locations(
                &[loc(a_uri, 0, 0), loc(b_uri, 2, 1), loc(a_uri, 4, 2)],
                ws_uri,
                DEFAULT_MAX_LOCATIONS,
                DEFAULT_MAX_RESULT_CHARS,
            ),
            "a.ts:1:1\na.ts:5:3\nb.ts:3:2"
        );
        let five: Vec<LspLocation> = (0..5).map(|i| loc(a_uri, i, 0)).collect();
        let capped = format_locations(&five, ws_uri, 2, DEFAULT_MAX_RESULT_CHARS);
        assert!(capped.contains("a.ts:1:1"));
        assert!(capped.contains("\u{2026} 3 more locations omitted (limit 2)."));
        let singular = format_locations(&five[..2], ws_uri, 1, DEFAULT_MAX_RESULT_CHARS);
        assert!(singular.contains("\u{2026} 1 more location omitted (limit 1)."));
        let huge_uri = format!("custom:{}", "x".repeat(10_000));
        let bounded_loc = format_locations(&[loc(&huge_uri, 0, 0)], ws_uri, 1, 80);
        assert_eq!(bounded_loc.chars().count(), 80);
        assert!(bounded_loc.contains("locations truncated"));

        // format_hover (render.spec.ts:143-161)
        assert_eq!(
            format_hover(None, DEFAULT_MAX_RESULT_CHARS),
            "No hover information."
        );
        assert_eq!(
            format_hover(
                Some(&LspHover {
                    contents: "```ts\nx: number\n```".to_owned(),
                    range: None
                }),
                DEFAULT_MAX_RESULT_CHARS,
            ),
            "```ts\nx: number\n```"
        );
        let hover_60 = format_hover(
            Some(&LspHover {
                contents: "a".repeat(100),
                range: None,
            }),
            60,
        );
        assert_eq!(hover_60.chars().count(), 60);
        assert!(hover_60.contains("hover truncated (limit 60 characters)."));
        assert_eq!(
            format_hover(
                Some(&LspHover {
                    contents: "a".repeat(100),
                    range: None,
                }),
                10,
            )
            .chars()
            .count(),
            10
        );

        // present_lsp_call (render.spec.ts:163-171)
        let view = present_lsp_call(&LspToolArgs {
            operation: "findReferences".to_owned(),
            file_path: "a.ts".to_owned(),
            line: 3.0,
            character: 7.0,
        });
        assert_eq!(view.card, "generic");
        assert_eq!(view.kind, "search");
        assert_eq!(view.title, "LSP findReferences a.ts:3:7");
        assert_eq!(view.locations.len(), 1);
        assert_eq!(view.locations[0].path, "a.ts");
        assert_eq!(view.locations[0].line, 3.0);

        // render_query_result
        let res = LspQueryResult::Hover {
            hover: Some(LspHover {
                contents: "number".to_owned(),
                range: None,
            }),
        };
        assert_eq!(
            render_query_result(&res, &ToolLspConfig::default()).expect("render"),
            "number"
        );
    }

    #[test]
    fn boundaries_non_ascii_extreme_overflow_and_debug_redaction() {
        // Non-ASCII & tiny max_chars never panic and respect Unicode scalar count
        let cjk_hover = LspHover {
            contents: "函数签名：🚀处理中文内容与表情符号🔥".repeat(20),
            range: Some(range(u64::MAX, u64::MAX, u64::MAX, u64::MAX)),
        };
        for cap in [0usize, 1, 2, 5, 10, 40, 100] {
            let rendered = format_hover(Some(&cjk_hover), cap);
            assert!(rendered.chars().count() <= cap);
        }
        // Extreme u64::MAX coordinates saturate cleanly without overflow panic
        let max_loc = LspLocation {
            uri: "file:///home/u/proj/中文/文件.ts".to_owned(),
            range: range(u64::MAX, u64::MAX, u64::MAX, u64::MAX),
        };
        let rendered_max = format_locations(&[max_loc.clone()], "file:///home/u/proj", 10, 500);
        assert!(rendered_max.contains("中文/文件.ts"));

        // Over-deep URI path fails safely to verbatim URI
        let deep_uri = format!("file:///{}", "a/".repeat(MAX_URI_PATH_SEGMENTS + 10));
        assert_eq!(render_uri(&deep_uri, "file:///"), deep_uri);

        // Empty / non-ASCII / overlong inputs across public APIs never panic
        assert_eq!(final_extension("目录/文件.ＲＳ"), ".ｒｓ");
        assert!(parse_json("").is_err());
        assert!(parse_json("\"\\uD83D\\uDE80\"").expect("surrogate pair").as_str() == Some("🚀"));
        assert!(parse_json("\"\\uD800\"").is_err());
        assert!(encode_json(&LspJson::Float(f64::NAN), 100).is_err());

        // Debug & error redaction: secrets in paths, URIs, hover bodies, provider ids never leak
        let secret_path = "/secret/client_repo/SECRET_PATH_TOKEN_42.ts";
        let secret_ws = "/secret/SECRET_WORKSPACE_99";
        let secret_uri = "file:///secret/SECRET_URI_77.ts";
        let secret_hover = "SECRET_HOVER_BODY_888";
        let secret_provider = "SECRET_PROVIDER_ID_55";

        let pid = LspProviderId::new(secret_provider);
        assert!(!format!("{pid:?}").contains(secret_provider));

        let req = LspQueryRequest {
            operation: LspOperation::Hover,
            file_path: secret_path.to_owned(),
            position: LspPosition {
                line: 0,
                character: 0,
            },
            workspace_root: secret_ws.to_owned(),
        };
        let req_dbg = format!("{req:?}");
        assert!(!req_dbg.contains(secret_path));
        assert!(!req_dbg.contains(secret_ws));

        let hover_val = LspHover {
            contents: secret_hover.to_owned(),
            range: None,
        };
        assert!(!format!("{hover_val:?}").contains(secret_hover));

        let loc_val = LspLocation {
            uri: secret_uri.to_owned(),
            range: range(0, 0, 0, 1),
        };
        assert!(!format!("{loc_val:?}").contains(secret_uri));

        let result_val = LspQueryResult::Locations {
            locations: vec![loc_val],
            resolved_workspace_uri: secret_uri.to_owned(),
        };
        assert!(!format!("{result_val:?}").contains(secret_uri));

        let json_val = LspJson::String(secret_hover.to_owned());
        assert!(!format!("{json_val:?}").contains(secret_hover));

        let args = LspToolArgs {
            operation: "hover".to_owned(),
            file_path: secret_path.to_owned(),
            line: 1.0,
            character: 1.0,
        };
        assert!(!format!("{args:?}").contains(secret_path));
        let view = present_lsp_call(&args);
        assert!(!format!("{view:?}").contains(secret_path));

        // Errors never echo secret paths or header text
        let registry = LspProviderRegistry::new();
        let unavail = registry.select(secret_path).expect_err("unavailable");
        assert!(!unavail.to_string().contains(secret_path));

        let mut dec = MessageDecoder::new(1_000).expect("dec");
        let hdr_err = dec
            .push(b"X-Secret: SECRET_HEADER_TOKEN\r\n\r\n{}")
            .expect_err("missing content-length");
        assert!(!hdr_err.to_string().contains("SECRET_HEADER_TOKEN"));

        // Overlong path rejected fail-closed
        let huge_path = "a".repeat(MAX_PATH_BYTES + 1);
        assert_eq!(
            registry.select(&huge_path).err().map(|e| e.code),
            Some(LspErrorCode::InvalidArgs)
        );

        // Non-ASCII and empty URI inputs never panic (regression for non-ASCII byte-7 boundary)
        assert_eq!(render_uri("file:///a.ts", "中文测试路径"), "file:///a.ts");
        assert_eq!(render_uri("中文测试路径", "中文测试路径"), "中文测试路径");
        assert_eq!(render_uri("", ""), "");
        assert_eq!(
            render_uri("file://localhost/home/u/proj/a.ts", "file://localhost/home/u/proj"),
            "a.ts"
        );
    }

    #[test]
    fn dos_caps_on_registry_frames_hover_and_encoding_fail_closed() {
        // Provider extension count cap
        let mut registry = LspProviderRegistry::new();
        let too_many_exts: Vec<(String, String)> = (0..=MAX_EXTENSIONS_PER_PROVIDER)
            .map(|i| (format!(".e{i}"), "lang".to_owned()))
            .collect();
        assert_eq!(
            registry
                .register_provider(&LspProviderRegistration {
                    id: LspProviderId::new("big"),
                    extension_to_language: too_many_exts,
                })
                .err()
                .map(|e| e.code),
            Some(LspErrorCode::LspInvalidProvider)
        );

        // Provider count cap
        let mut tokens = Vec::new();
        for i in 0..MAX_PROVIDERS {
            let tok = registry
                .register_provider(&LspProviderRegistration {
                    id: LspProviderId::new(format!("p{i}")),
                    extension_to_language: vec![(format!(".x{i}"), "lang".to_owned())],
                })
                .expect("within cap");
            tokens.push(tok);
        }
        assert_eq!(
            registry
                .register_provider(&reg("overflow", &[(".zz", "lang")]))
                .err()
                .map(|e| e.code),
            Some(LspErrorCode::LspInvalidProvider)
        );
        for tok in tokens {
            assert!(registry.unregister(tok));
        }

        // Frames-per-push DoS cap
        let mut dec = MessageDecoder::new(1_000).expect("dec");
        let one = frame("{}");
        let mut flood = Vec::with_capacity(one.len() * (MAX_FRAMES_PER_PUSH + 2));
        for _ in 0..=(MAX_FRAMES_PER_PUSH + 1) {
            flood.extend_from_slice(&one);
        }
        assert_eq!(
            dec.push(&flood).err().map(|e| e.code),
            Some(LspErrorCode::LspProtocolError)
        );

        // Encode limit checks
        let payload = LspJson::object([("k", LspJson::String("x".repeat(50)))]);
        assert_eq!(
            encode_message_with_limit(&payload, 10).err().map(|e| e.code),
            Some(LspErrorCode::LspMessageTooLarge)
        );
        assert_eq!(
            encode_message_with_limit(&payload, 0).err().map(|e| e.code),
            Some(LspErrorCode::LspInvalidConfig)
        );

        // Hover parts DoS cap
        let many_parts = LspJson::object([(
            "contents",
            LspJson::Array(
                (0..=MAX_HOVER_PARTS)
                    .map(|_| LspJson::String("x".to_owned()))
                    .collect(),
            ),
        )]);
        assert_eq!(
            normalize_hover(Some(&many_parts)).err().map(|e| e.code),
            Some(LspErrorCode::LspMalformedResponse)
        );

        // JSON node count DoS cap
        let mut node_flood = String::from("[");
        for i in 0..=MAX_JSON_NODES {
            if i > 0 {
                node_flood.push(',');
            }
            node_flood.push('0');
        }
        node_flood.push(']');
        assert_eq!(
            parse_json(&node_flood).err().map(|e| e.code),
            Some(LspErrorCode::LspProtocolError)
        );
    }
}
