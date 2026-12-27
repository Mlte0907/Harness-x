//! `harness-llm` — Provider-neutral LLM messages, synchronous `LlmProvider` trait,
//! `CallConfig` / `Usage` / `StopReason`, streaming `StreamEvent` + `Assembler`,
//! `LlmError` taxonomy with secret redaction, pure retry/backoff policy, pure-std SSE
//! frame parser, and deterministic `MockProvider`.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/llm/llm/src/types.ts` (`TextBlock`, `ReasoningBlock`, `ToolCallBlock`,
//!     `FinishReasonMap`, `TokenUsage`, `StreamChunk`, `ToolSchema`, `GenerateOptions`, `LlmFailure`)
//!   - `upstream/dsh/packages/llm/llm/src/message.ts` (`MessageRoleMap`, `AssistantMessage`,
//!     `ToolResultMessage`, `extractTextContent`)
//!   - `upstream/dsh/packages/llm/llm/src/content.ts` (content block projection boundaries; image/file
//!     blocks deferred — see `known_differences`)
//!   - `upstream/dsh/packages/llm/llm/src/call-config.ts` (`LlmCallControls`, `LlmCallConfig`,
//!     `callConfigEquals`)
//!   - `upstream/dsh/packages/llm/llm/src/error.ts` (`LLM_FAILURE_CODES`, `RETRY_CODE_CHOICES`,
//!     `isContextWindowExceededError`, `isQuotaExceededError`)
//!   - `upstream/dsh/packages/llm/llm/src/adapter-failure.ts` (`normalizeLlmFailure` validated failure facts)
//!   - `upstream/dsh/packages/llm/llm/src/index.ts:111-161` (`LlmError` status/retry-after invariants)
//!   - `upstream/dsh/packages/llm/llm/src/assembler.ts` (`BlockAssembler`, `interruptedBlocks`, max-tokens
//!     tool-call pruning)
//!   - `upstream/dsh/packages/llm/llm/src/assistant-stream.ts` (`isTokenDelta`, `isVisibleChunk`,
//!     `chunkHasVisibleText`)
//!   - `upstream/dsh/packages/llm/llm/src/retry-policy.ts` (`DEFAULT_MAX_RETRIES`,
//!     `DEFAULT_INITIAL_DELAY_MS`, `DEFAULT_MAX_DELAY_MS`, `DEFAULT_JITTER_RATIO`,
//!     `DEFAULT_RETRYABLE_CODES`, `resolveRetryPolicy`)
//!   - `upstream/dsh/packages/llm/llm-deepseek/src/sse.ts` (`parseSse` complete-frame contract,
//!     JSON object + event type match + in-band error handling)
//!   - `upstream/dsh/packages/llm/llm-deepseek/src/transport.ts:59-78` (`providerError` HTTP/type classification)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/effects.txt:5-23` (zero ambient I/O: pure SSE parsing, pure retry backoff
//!     with explicit jitter input and no sleeping/system clock)
//!   - `upstream/blood-guide/packages.txt:15-30,103` (secrets kept out of errors and logs; zero TLS here)
//!   - `upstream/blood-guide/style.txt:36-46` (discriminated enums making invalid states unrepresentable)
//!   - `docs/blood-design.md` §1, §2, §3, §7 & `AGENTS.md` §4 Invariants #1, #2, #3, §6
//! - **Own design (`own-design`)**:
//!   - Synchronous `LlmProvider::complete(&self, &CompletionRequest) -> Result<CompletionResponse, LlmError>`
//!     replaces DSH's async `LlmAdapter.stream()` / `LlmRuntime` waterfall in M1 batch 2 (zero external
//!     crates, pure `std`; real TLS transport over `HostCaps` deferred to next batch).
//!   - `ContentBlock::ToolUse` & `ContentBlock::ToolResult` align with M1-003 subset vocabulary while
//!     also supporting DSH's `Role::Tool` `ToolResultMessage` representation.
//!   - `Assembler` enforces strict out-of-order and truncated-stream validation (returning structured
//!     `MalformedResponse` / `StreamClosed` errors instead of silently ignoring stragglers as DSH's
//!     `BlockAssembler` does; recorded in `known_differences`).
//!   - `redact_secrets()` scrubs Bearer tokens, `sk-...` keys, and credential header/param values before
//!     storing any message in `LlmError` or `HarnessError` (enforcing `secret-in-code-or-log`).
//!   - `MockProvider` deterministic scripted queue test double for unit and agent-loop testing.

pub mod error;
pub mod message;
pub mod mock;
pub mod provider;
pub mod retry;
pub mod sse;
pub mod stream;

pub use error::{
    is_context_window_exceeded_error, is_quota_exceeded_error, redact_secrets, LlmError,
    LlmFailureCode,
};
pub use message::{extract_text_content, AssistantMessage, ContentBlock, Message, Role};
pub use mock::MockProvider;
pub use provider::{
    call_config_equals, CallConfig, CompletionRequest, CompletionResponse, LlmProvider, StopReason,
    TokenUsage, ToolSpec, Usage,
};
pub use retry::{
    resolve_retry_policy, BackoffConfig, ResolvedRetryBackoff, ResolvedRetryPolicy, RetryDecision,
    RetryPolicyConfig, DEFAULT_INITIAL_DELAY_MS, DEFAULT_JITTER_RATIO, DEFAULT_MAX_DELAY_MS,
    DEFAULT_MAX_RETRIES, DEFAULT_RETRYABLE_CODES, MAX_TIMER_DELAY_MS,
};
pub use sse::{parse_deepseek_sse_frames, parse_sse_bytes, parse_sse_lines, SseEvent, SseParser};
pub use stream::{
    assemble_events, event_has_visible_text, is_token_delta, is_visible_event, Assembler,
    StreamBlockKind, StreamEvent,
};
