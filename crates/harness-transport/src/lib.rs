//! `harness-transport` — Real TLS HTTP/SSE Messages API LLM transport (`ureq` 3 + `rustls` 0.23
//! `ring`, `serde`, `serde_json`).
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/llm/llm-deepseek/src/adapter.ts:110-195` (fail-closed
//!     `MISSING_CREDENTIAL`, POST `{messagesApiRoot}/messages`, `content-type`/`accept`/
//!     `anthropic-version: 2023-06-01`/auth headers, `redirect: 'error'`, non-JSON gateway status
//!     fallback, SSE stream reading)
//!   - `upstream/dsh/packages/llm/llm-deepseek/src/transport.ts:11-78` (`providerErrorDetail`,
//!     `retryAfterMs`, `REQUEST_ID_HEADERS`, `TRACE_ID_HEADER`, `responseIdentity`, `providerError`)
//!   - `upstream/dsh/packages/llm/llm-deepseek/src/serialize.ts:12-169` & `wire-types.ts:1-41`
//!     (Messages JSON request body serialization, system merging, role coalescing, tool_use/
//!     tool_result pairing & ordering, structured rejection of unsupported blocks)
//!   - `upstream/dsh/packages/llm/llm-deepseek/src/translate.ts:10-197` & `sse.ts:12-27`
//!     (`message_start`, `content_block_start`/`delta`/`stop`, `message_delta`, `message_stop`,
//!     in-band `error`, cumulative `TokenUsage`, `stopReason`, `refusal`, `checkToolArguments`,
//!     `STREAM_CLOSED`)
//!   - `upstream/dsh/packages/llm/llm-deepseek/src/messages-api.ts:14-17` (`messagesApiRoot`)
//!   - `upstream/dsh/packages/llm/llm-deepseek/src/config.ts:119,335-341` (`PUBLIC_BASE_URL`,
//!     HTTP(S) root validation without credentials/query/fragment)
//!   - `upstream/dsh/packages/llm/llm-deepseek/src/defaults.ts:6,10`
//!     (`DEFAULT_STREAM_IDLE_TIMEOUT_MS`, `DEFAULT_MAX_TOKENS`)
//!   - `upstream/dsh/packages/credentials/credentials/src/api-key.ts:36-41` & `index.ts:31-36`
//!     (`CredentialRef`, `normalizeApiKey`)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/effects.txt:5-23` (isolated edge I/O crate; `harness-core`/`llm`/
//!     `types`/`log`/`caps` remain zero-external-dep and pure; injectable `EnvLookup` for tests)
//!   - `upstream/blood-guide/packages.txt:15-30,103` (strict Rust `rustls`/`ring` TLS verification
//!     with zero bypass switches; secrets never enter errors, logs, or `Debug`)
//!   - `docs/blood-design.md` §1, §2, §7 & `AGENTS.md` §4 Invariants #1, #2, #3, §5, §6
//! - **Own design (`own-design`)**:
//!   - Synchronous `MessagesProvider` implementing `harness_llm::LlmProvider` over `ureq 3` with
//!     explicit `rustls::crypto::ring` `CryptoProvider` and `webpki-roots` (no `aws-lc-sys` C build
//!     chain, no async runtime).
//!   - Non-loopback `base_url` strictly requires `https://`; plaintext `http://` is permitted only
//!     for loopback addresses (`localhost`, `127.0.0.0/8`, `[::1]`) for local mock testing.
//!   - Active-secret literal scrubbing combined with `harness_llm::redact_secrets` + UTF-8-safe
//!     truncation prevents even non-`sk-` credentials echoed by gateways from leaking into errors.
//!   - Outbound `ContentBlock::Reasoning` blocks are rejected with `UnsupportedContent` (native
//!     thinking replay signatures, Files API, images, and request extensions deferred to future
//!     batches; recorded in `docs/tasks/M1.5-batch2.yaml` `known_differences`).

#![forbid(unsafe_code)]

pub mod config;
pub mod error;
pub mod provider;
pub mod serialize;
pub mod translate;

pub use config::{
    messages_api_root, validate_base_url, MessagesConfig, ValidatedBaseUrl, ANTHROPIC_VERSION,
    DEFAULT_API_KEY_ENV, DEFAULT_CONNECT_TIMEOUT, DEFAULT_MAX_ERROR_BODY_BYTES,
    DEFAULT_MAX_RESPONSE_BYTES, DEFAULT_MAX_TOKENS, DEFAULT_PROVIDER_ID, DEFAULT_READ_TIMEOUT,
    DEFAULT_TOTAL_TIMEOUT, MAX_CONNECT_TIMEOUT, MAX_ERROR_BODY_BYTES_CEILING, MAX_READ_TIMEOUT,
    MAX_RESPONSE_BYTES_CEILING, MAX_TOTAL_TIMEOUT, PUBLIC_BASE_URL,
};
pub use error::{
    classify_http_error, classify_provider_error, extract_response_identity, map_ureq_error,
    parse_retry_after_ms, parse_retry_after_value_ms, redirect_rejected_error,
    sanitize_and_truncate, ResponseIdentity, MAX_ERROR_MESSAGE_CHARS,
};
pub use provider::{MessagesProvider, ProcessEnvLookup};
pub use serialize::{serialize_request, serialize_request_value};
pub use translate::MessagesSseTranslator;
