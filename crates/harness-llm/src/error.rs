//! LLM error classification, `harness-types::ErrorCode` mapping, and secret redaction.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/llm/llm/src/error.ts:16-164` (`LLM_FAILURE_CODES`, `RETRY_CODE_CHOICES`,
//!     `isContextWindowExceededError`, `isQuotaExceededError`)
//!   - `upstream/dsh/packages/llm/llm/src/adapter-failure.ts:17-112` (`normalizeLlmFailure`, validated
//!     HTTP status `100..=599` and positive `providerRetryAfterMs`)
//!   - `upstream/dsh/packages/llm/llm/src/index.ts:111-161` (`LlmError`)
//!   - `upstream/dsh/packages/llm/llm-deepseek/src/transport.ts:59-78` (`providerError`)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/packages.txt:103` (secrets kept out of errors)
//!   - `AGENTS.md` §5, §6 (never put API keys/tokens in code, logs, or errors; structured diagnostics)
//! - **Own design (`own-design`)**:
//!   - Closed `LlmFailureCode` enum mapping deterministically to `harness_types::ErrorCode`.
//!   - Automatic `redact_secrets()` scrubbing applied to `LlmError` messages and identifiers so raw
//!     API keys or Bearer tokens cannot leak through errors or logs.

use std::fmt;

use harness_types::{ErrorCode, HarnessError};

/// Provider-neutral LLM failure code taxonomy aligned with DSH `LLM_FAILURE_CODES`
/// (`upstream/dsh/packages/llm/llm/src/error.ts:16-71`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LlmFailureCode {
    Aborted,
    AccountQuota,
    AccountSignInRequired,
    AccountTokenInvalid,
    Auth,
    ClientUpgradeRequired,
    ContentRefused,
    ContextWindowExceeded,
    EmptyResponse,
    InvalidConfig,
    InvalidCredential,
    InvalidRequest,
    InvalidResponse,
    InvalidToolArguments,
    MalformedResponse,
    MissingCredential,
    ModelUnsupported,
    NoAdapter,
    Quota,
    RateLimit,
    Server,
    StreamClosed,
    Timeout,
    Transport,
    Unknown,
    UnknownModel,
    UnsupportedContent,
    UnsupportedOption,
    /// Unclassified provider HTTP status (`HTTP_<status>` in `error.ts:74`).
    Http(u16),
}

impl LlmFailureCode {
    /// Stable uppercase wire code string matching DSH `BuiltinLlmFailureCode`.
    pub fn as_code_string(self) -> String {
        match self {
            Self::Aborted => "ABORTED".to_owned(),
            Self::AccountQuota => "ACCOUNT_QUOTA".to_owned(),
            Self::AccountSignInRequired => "ACCOUNT_SIGN_IN_REQUIRED".to_owned(),
            Self::AccountTokenInvalid => "ACCOUNT_TOKEN_INVALID".to_owned(),
            Self::Auth => "AUTH".to_owned(),
            Self::ClientUpgradeRequired => "CLIENT_UPGRADE_REQUIRED".to_owned(),
            Self::ContentRefused => "CONTENT_REFUSED".to_owned(),
            Self::ContextWindowExceeded => "CONTEXT_WINDOW_EXCEEDED".to_owned(),
            Self::EmptyResponse => "EMPTY_RESPONSE".to_owned(),
            Self::InvalidConfig => "INVALID_CONFIG".to_owned(),
            Self::InvalidCredential => "INVALID_CREDENTIAL".to_owned(),
            Self::InvalidRequest => "INVALID_REQUEST".to_owned(),
            Self::InvalidResponse => "INVALID_RESPONSE".to_owned(),
            Self::InvalidToolArguments => "INVALID_TOOL_ARGUMENTS".to_owned(),
            Self::MalformedResponse => "MALFORMED_RESPONSE".to_owned(),
            Self::MissingCredential => "MISSING_CREDENTIAL".to_owned(),
            Self::ModelUnsupported => "MODEL_UNSUPPORTED".to_owned(),
            Self::NoAdapter => "NO_ADAPTER".to_owned(),
            Self::Quota => "QUOTA".to_owned(),
            Self::RateLimit => "RATE_LIMIT".to_owned(),
            Self::Server => "SERVER".to_owned(),
            Self::StreamClosed => "STREAM_CLOSED".to_owned(),
            Self::Timeout => "TIMEOUT".to_owned(),
            Self::Transport => "TRANSPORT".to_owned(),
            Self::Unknown => "UNKNOWN".to_owned(),
            Self::UnknownModel => "UNKNOWN_MODEL".to_owned(),
            Self::UnsupportedContent => "UNSUPPORTED_CONTENT".to_owned(),
            Self::UnsupportedOption => "UNSUPPORTED_OPTION".to_owned(),
            Self::Http(status) => format!("HTTP_{status}"),
        }
    }

    /// Whether this code is marked `retryChoice: true` in DSH `LLM_FAILURE_CODES`
    /// (`upstream/dsh/packages/llm/llm/src/error.ts:76-79`).
    pub const fn is_retry_choice(self) -> bool {
        matches!(
            self,
            Self::EmptyResponse
                | Self::InvalidToolArguments
                | Self::MalformedResponse
                | Self::Quota
                | Self::RateLimit
                | Self::Server
                | Self::StreamClosed
                | Self::Timeout
                | Self::Transport
        )
    }

    /// Map this LLM failure code onto the workspace-wide [`harness_types::ErrorCode`] registry
    /// (`own-design`).
    pub const fn to_error_code(self) -> ErrorCode {
        match self {
            Self::Auth
            | Self::MissingCredential
            | Self::AccountSignInRequired
            | Self::AccountTokenInvalid
            | Self::Quota
            | Self::AccountQuota => ErrorCode::CapabilityDenied,
            Self::InvalidConfig
            | Self::InvalidCredential
            | Self::InvalidRequest
            | Self::InvalidToolArguments
            | Self::ContextWindowExceeded
            | Self::ModelUnsupported
            | Self::UnsupportedContent
            | Self::UnsupportedOption
            | Self::ClientUpgradeRequired => ErrorCode::InvalidInput,
            Self::MalformedResponse | Self::InvalidResponse => ErrorCode::SerializationError,
            Self::NoAdapter | Self::UnknownModel => ErrorCode::NotFound,
            Self::RateLimit
            | Self::Server
            | Self::StreamClosed
            | Self::Timeout
            | Self::Transport => ErrorCode::IoError,
            Self::Aborted | Self::EmptyResponse | Self::ContentRefused => ErrorCode::InvalidState,
            Self::Unknown => ErrorCode::EffectFailed,
            Self::Http(status) => match status {
                401 | 402 | 403 => ErrorCode::CapabilityDenied,
                404 => ErrorCode::NotFound,
                400..=499 => ErrorCode::InvalidInput,
                _ => ErrorCode::IoError,
            },
        }
    }
}

impl fmt::Display for LlmFailureCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.as_code_string())
    }
}

/// Structured, secret-redacted LLM failure aligned with DSH `LlmFailure` / `LlmError`
/// (`upstream/dsh/packages/llm/llm/src/types.ts:46-66`, `index.ts:111-161`).
///
/// Invariant: raw API keys, Bearer tokens, and credential secrets are NEVER stored in any field.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LlmError {
    /// Stable provider-neutral failure code.
    pub code: LlmFailureCode,
    /// Redacted failure summary (guaranteed non-empty).
    pub message: String,
    /// Optional validated HTTP status (`100..=599`).
    pub status: Option<u16>,
    /// Optional positive provider-requested retry delay in milliseconds.
    pub provider_retry_after_ms: Option<u64>,
    /// Optional opaque provider request identifier.
    pub request_id: Option<String>,
    /// Optional opaque provider trace identifier.
    pub trace_id: Option<String>,
    /// Module/upstream location where the failure was classified.
    pub location: String,
    /// Actionable recovery hint for agents/callers.
    pub fix_hint: String,
}

impl LlmError {
    /// Construct a structured `LlmError`, redacting any credential patterns from `message`.
    pub fn new(
        code: LlmFailureCode,
        message: impl Into<String>,
        location: impl Into<String>,
        fix_hint: impl Into<String>,
    ) -> Self {
        let raw = message.into();
        let sanitized = redact_secrets(&raw);
        let message = if sanitized.trim().is_empty() {
            format!("LLM request failed ({code})")
        } else {
            sanitized
        };
        Self {
            code,
            message,
            status: None,
            provider_retry_after_ms: None,
            request_id: None,
            trace_id: None,
            location: location.into(),
            fix_hint: fix_hint.into(),
        }
    }

    /// Attach a validated HTTP status (`100..=599`; out-of-range values are ignored per
    /// `adapter-failure.ts:70`).
    pub fn with_status(mut self, status: u16) -> Self {
        if (100..=599).contains(&status) {
            self.status = Some(status);
        }
        self
    }

    /// Attach a positive provider-requested retry delay in milliseconds (`> 0`).
    pub fn with_retry_after_ms(mut self, delay_ms: u64) -> Self {
        if delay_ms > 0 {
            self.provider_retry_after_ms = Some(delay_ms);
        }
        self
    }

    /// Attach a non-empty opaque provider request identifier (redacted).
    pub fn with_request_id(mut self, request_id: impl Into<String>) -> Self {
        let cleaned = redact_secrets(&request_id.into());
        if !cleaned.is_empty() {
            self.request_id = Some(cleaned);
        }
        self
    }

    /// Attach a non-empty opaque provider trace identifier (redacted).
    pub fn with_trace_id(mut self, trace_id: impl Into<String>) -> Self {
        let cleaned = redact_secrets(&trace_id.into());
        if !cleaned.is_empty() {
            self.trace_id = Some(cleaned);
        }
        self
    }

    /// Classify an HTTP or in-band provider error envelope into a provider-neutral [`LlmError`].
    ///
    /// Mirrors `providerError()` (`upstream/dsh/packages/llm/llm-deepseek/src/transport.ts:59-78`).
    pub fn from_provider_status(
        status: Option<u16>,
        provider_type: &str,
        provider_code: &str,
        message: &str,
        provider_retry_after_ms: Option<u64>,
    ) -> Self {
        let detail = format!("{provider_type} {provider_code} {message}");
        let code = if matches!(status, Some(401 | 403))
            || matches!(provider_type, "authentication_error" | "permission_error")
        {
            LlmFailureCode::Auth
        } else if is_quota_exceeded_error(&detail) || status == Some(402) {
            LlmFailureCode::Quota
        } else if status == Some(429) || provider_type == "rate_limit_error" {
            LlmFailureCode::RateLimit
        } else if is_context_window_exceeded_error(&detail) {
            LlmFailureCode::ContextWindowExceeded
        } else if matches!(status, Some(400 | 413)) || provider_type == "invalid_request_error" {
            LlmFailureCode::InvalidRequest
        } else if status.is_some_and(|s| s >= 500)
            || matches!(provider_type, "api_error" | "overloaded_error")
        {
            LlmFailureCode::Server
        } else {
            match status {
                Some(s) if (100..=599).contains(&s) => LlmFailureCode::Http(s),
                _ => LlmFailureCode::Server,
            }
        };

        let fix_hint = match code {
            LlmFailureCode::Auth => {
                "verify the configured credential reference without logging raw secrets"
            }
            LlmFailureCode::Quota => "check account quota or billing balance before retrying",
            LlmFailureCode::RateLimit => "respect retry policy and provider Retry-After backoff",
            LlmFailureCode::ContextWindowExceeded => {
                "reduce prompt/message length or run compaction before retrying"
            }
            LlmFailureCode::InvalidRequest => "inspect request model, messages, and tool schema",
            _ => "retry if permitted by RetryPolicy or inspect provider status",
        };

        let mut err = Self::new(
            code,
            message,
            "harness-llm::error::LlmError::from_provider_status (upstream: packages/llm/llm-deepseek/src/transport.ts:59)",
            fix_hint,
        );
        if let Some(s) = status {
            err = err.with_status(s);
        }
        if let Some(ms) = provider_retry_after_ms {
            err = err.with_retry_after_ms(ms);
        }
        err
    }

    /// Map to workspace [`ErrorCode`].
    pub const fn error_code(&self) -> ErrorCode {
        self.code.to_error_code()
    }

    /// Convert to a five-field structured [`HarnessError`] (never leaking secrets).
    pub fn to_harness_error(&self) -> HarnessError {
        let mut found = format!("{}: {}", self.code, self.message);
        if let Some(status) = self.status {
            found.push_str(&format!(" (http_status={status})"));
        }
        if let Some(ref req_id) = self.request_id {
            found.push_str(&format!(" [request_id={req_id}]"));
        }
        if let Some(ref trace_id) = self.trace_id {
            found.push_str(&format!(" [trace_id={trace_id}]"));
        }
        HarnessError::new(
            self.error_code(),
            "successful LLM provider response",
            found,
            self.location.clone(),
            self.fix_hint.clone(),
        )
    }
}

impl From<LlmError> for HarnessError {
    fn from(value: LlmError) -> Self {
        value.to_harness_error()
    }
}

impl fmt::Display for LlmError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "[{}] at {}: {}", self.code, self.location, self.message)?;
        if let Some(status) = self.status {
            write!(f, " (status={status})")?;
        }
        write!(f, " (hint: {})", self.fix_hint)
    }
}

impl std::error::Error for LlmError {}

/// Recognize context-window overflow provider wording
/// (`upstream/dsh/packages/llm/llm/src/error.ts:144-150`).
pub fn is_context_window_exceeded_error(detail: &str) -> bool {
    let lower = detail.to_ascii_lowercase();
    let normalized = normalize_separators(&lower);
    normalized.contains("context length exceeded")
        || normalized.contains("context window exceeded")
        || normalized.contains("context length overflow")
        || normalized.contains("context window overflow")
        || normalized.contains("context length limit exceeded")
        || normalized.contains("context window limit exceeded")
        || normalized.contains("maximum context length")
        || normalized.contains("max context length")
        || normalized.contains("maximum context window")
        || normalized.contains("max context window")
        || normalized.contains("too long for context")
        || normalized.contains("too large for context")
        || normalized.contains("too long for this model")
        || normalized.contains("too large for this model")
        || normalized.contains("too long for the model")
        || normalized.contains("too large for the model")
        || (contains_any(&normalized, &["prompt", "input", "request", "message"])
            && contains_any(&normalized, &["exceed", "overflow", "larger than"])
            && normalized.contains("context"))
}

/// Recognize exhausted account quota wording distinct from transient rate limits
/// (`upstream/dsh/packages/llm/llm/src/error.ts:157-164`).
pub fn is_quota_exceeded_error(detail: &str) -> bool {
    let lower = detail.to_ascii_lowercase();
    let normalized = normalize_separators(&lower);
    normalized.contains("insufficient quota")
        || normalized.contains("insufficient balance")
        || normalized.contains("insufficient credit")
        || normalized.contains("quota exceeded")
        || normalized.contains("quota exhausted")
        || normalized.contains("quota reached")
        || normalized.contains("usage limit exceeded")
        || normalized.contains("usage limit exhausted")
        || normalized.contains("usage limit reached")
        || normalized.contains("exceeded your current quota")
        || normalized.contains("exceeded quota")
        || normalized.contains("exceeded the quota")
        || normalized.contains("balance exhausted")
        || normalized.contains("balance depleted")
        || normalized.contains("credit exhausted")
        || normalized.contains("credits exhausted")
        || normalized.contains("credit depleted")
        || normalized.contains("credits depleted")
        || normalized.contains("out of credits")
        || normalized.contains("out of credit")
        || normalized.contains("out of budget")
}

fn normalize_separators(lower: &str) -> String {
    let mut out = String::with_capacity(lower.len());
    let mut prev_space = false;
    for ch in lower.chars() {
        if ch == '_' || ch == '-' || ch.is_ascii_whitespace() {
            if !prev_space {
                out.push(' ');
                prev_space = true;
            }
        } else {
            out.push(ch);
            prev_space = false;
        }
    }
    out
}

fn contains_any(haystack: &str, needles: &[&str]) -> bool {
    needles.iter().any(|n| haystack.contains(n))
}

/// Scrub common API key / Bearer token / credential patterns from text before storing in
/// `LlmError`, `HarnessError`, or logs (`own-design`, enforcing `secret-in-code-or-log`).
pub fn redact_secrets(input: &str) -> String {
    // Scrub key-value pairs first so `Authorization: <scheme> <token>` redacts scheme + token
    // together before standalone `Bearer <token>` scrubbing runs (M1-008 A2).
    let pass1 = redact_key_value_secrets(input);
    let pass2 = redact_bearer_tokens(&pass1);
    redact_sk_tokens(&pass2)
}

fn is_token_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'+' | b'/' | b'=')
}

fn redact_bearer_tokens(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes.len() - i >= 7 && bytes[i..i + 7].eq_ignore_ascii_case(b"bearer ") {
            let boundary_ok = i == 0 || !bytes[i - 1].is_ascii_alphanumeric();
            if boundary_ok {
                let mut j = i + 7;
                while j < bytes.len() && bytes[j] == b' ' {
                    j += 1;
                }
                let start = j;
                while j < bytes.len() && is_token_char(bytes[j]) {
                    j += 1;
                }
                if j > start {
                    out.push_str("Bearer [REDACTED]");
                    i = j;
                    continue;
                }
            }
        }
        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn redact_key_value_secrets(input: &str) -> String {
    const KEYS: [&[u8]; 7] = [
        b"authorization",
        b"x-api-key",
        b"api_key",
        b"api-key",
        b"apikey",
        b"access_token",
        b"secret_key",
    ];
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    while i < bytes.len() {
        let boundary_ok = i == 0 || !(bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_');
        let mut matched = false;
        if boundary_ok {
            for key in KEYS {
                let klen = key.len();
                if bytes.len() - i > klen && bytes[i..i + klen].eq_ignore_ascii_case(key) {
                    let mut j = i + klen;
                    while j < bytes.len() && bytes[j] == b' ' {
                        j += 1;
                    }
                    if j < bytes.len() && (bytes[j] == b'=' || bytes[j] == b':') {
                        let sep = bytes[j] as char;
                        j += 1;
                        while j < bytes.len() && bytes[j] == b' ' {
                            j += 1;
                        }
                        let quoted = j < bytes.len() && (bytes[j] == b'"' || bytes[j] == b'\'');
                        let quote = if quoted { bytes[j] } else { 0 };
                        if quoted {
                            j += 1;
                        }
                        let val_start = j;
                        while j < bytes.len() {
                            if quoted {
                                if bytes[j] == quote {
                                    break;
                                }
                            } else if !is_token_char(bytes[j]) {
                                break;
                            }
                            j += 1;
                        }
                        // For `authorization` headers (`Authorization: Basic <b64>`,
                        // `Authorization: Token <tok>`, `Authorization: Bearer <tok>`, etc.),
                        // scrub the scheme AND the whitespace-separated credential payload
                        // together so non-Bearer schemes never leak raw credentials (M1-008 A2).
                        if !quoted && j > val_start && key == b"authorization" {
                            let mut k = j;
                            while k < bytes.len() && matches!(bytes[k], b' ' | b'\t') {
                                k += 1;
                            }
                            if k > j && k < bytes.len() {
                                if bytes[k] == b'"' || bytes[k] == b'\'' {
                                    let q2 = bytes[k];
                                    k += 1;
                                    while k < bytes.len() && bytes[k] != q2 {
                                        k += 1;
                                    }
                                    if k < bytes.len() && bytes[k] == q2 {
                                        k += 1;
                                    }
                                    j = k;
                                } else if is_token_char(bytes[k]) {
                                    while k < bytes.len() && is_token_char(bytes[k]) {
                                        k += 1;
                                    }
                                    j = k;
                                }
                            }
                        }
                        if j > val_start {
                            out.push_str(&input[i..i + klen]);
                            out.push(sep);
                            if quoted {
                                out.push(quote as char);
                                out.push_str("[REDACTED]");
                                if j < bytes.len() && bytes[j] == quote {
                                    out.push(quote as char);
                                    j += 1;
                                }
                            } else {
                                out.push_str("[REDACTED]");
                            }
                            i = j;
                            matched = true;
                            break;
                        }
                    }
                }
            }
        }
        if matched {
            continue;
        }
        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn redact_sk_tokens(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    while i < bytes.len() {
        let boundary_ok = i == 0 || !bytes[i - 1].is_ascii_alphanumeric();
        if boundary_ok
            && bytes.len() - i >= 11
            && (bytes[i..i + 3] == *b"sk-" || bytes[i..i + 3] == *b"sk_")
        {
            let mut j = i + 3;
            while j < bytes.len() && is_token_char(bytes[j]) {
                j += 1;
            }
            if j - (i + 3) >= 8 {
                out.push_str("[REDACTED_KEY]");
                i = j;
                continue;
            }
        }
        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn llm_error_redacts_api_keys_and_bearer_tokens_and_maps_error_codes() {
        let err = LlmError::new(
            LlmFailureCode::Auth,
            "rejected Authorization: Bearer sk-live-1234567890abcdef and api_key=secret_token_999",
            "test::auth",
            "check credential ref",
        )
        .with_status(401)
        .with_request_id("req-42");

        assert_eq!(err.error_code(), ErrorCode::CapabilityDenied);
        assert!(!err.message.contains("1234567890abcdef"));
        assert!(!err.message.contains("secret_token_999"));
        assert!(err.message.contains("[REDACTED]"));

        let harness_err: HarnessError = err.into();
        assert_eq!(harness_err.code, ErrorCode::CapabilityDenied);
        assert!(!harness_err.to_string().contains("1234567890abcdef"));
        assert!(!harness_err.to_string().contains("secret_token_999"));
        assert!(harness_err.found.contains("req-42"));
    }

    #[test]
    fn provider_status_and_phrase_classifiers_match_dsh_rules() {
        assert!(is_context_window_exceeded_error(
            "This model's maximum context length is 65536 tokens"
        ));
        assert!(is_context_window_exceeded_error("context_window_exceeded"));
        assert!(!is_context_window_exceeded_error("rate limit exceeded"));

        assert!(is_quota_exceeded_error("insufficient_quota: out of credits"));
        assert!(is_quota_exceeded_error("Balance depleted"));
        assert!(!is_quota_exceeded_error("too many requests per second"));

        let rate = LlmError::from_provider_status(
            Some(429),
            "rate_limit_error",
            "",
            "slow down",
            Some(2_000),
        );
        assert_eq!(rate.code, LlmFailureCode::RateLimit);
        assert_eq!(rate.error_code(), ErrorCode::IoError);
        assert_eq!(rate.provider_retry_after_ms, Some(2_000));

        let quota = LlmError::from_provider_status(
            Some(429),
            "rate_limit_error",
            "insufficient_quota",
            "You exceeded your current quota",
            None,
        );
        assert_eq!(quota.code, LlmFailureCode::Quota);
        assert_eq!(quota.error_code(), ErrorCode::CapabilityDenied);

        let ctx = LlmError::from_provider_status(
            Some(400),
            "invalid_request_error",
            "context_length_exceeded",
            "prompt is too long for this model",
            None,
        );
        assert_eq!(ctx.code, LlmFailureCode::ContextWindowExceeded);
        assert_eq!(ctx.error_code(), ErrorCode::InvalidInput);
    }

    #[test]
    fn redact_secrets_handles_unicode_safely() {
        let s = "中文错误: api-key: \"sk-abcdef1234567890\" 失败";
        let scrubbed = redact_secrets(s);
        assert!(scrubbed.contains("中文错误"));
        assert!(scrubbed.contains("失败"));
        assert!(!scrubbed.contains("abcdef1234567890"));
    }

    #[test]
    fn a2_redact_secrets_scrubs_authorization_scheme_and_token_for_basic_token_and_custom() {
        let cases = [
            (
                "Authorization: Basic dXNlcjpzZWNyZXQ= rejected",
                "dXNlcjpzZWNyZXQ=",
            ),
            (
                "authorization: Token ghp_MySecretToken987654, status=401",
                "ghp_MySecretToken987654",
            ),
            (
                "Authorization=ApiKey key_live_supersecret_001 (denied)",
                "key_live_supersecret_001",
            ),
            (
                "Authorization:   Digest   opaque_cred_xyz_999\nnext=ok",
                "opaque_cred_xyz_999",
            ),
            (
                "Authorization: Basic \"quoted_secret_pass_42\"",
                "quoted_secret_pass_42",
            ),
            (
                "Authorization: Bearer sk-live-bearer-secret-12345 and trailing",
                "sk-live-bearer-secret-12345",
            ),
        ];

        for (raw, secret) in cases {
            let scrubbed = redact_secrets(raw);
            assert!(
                !scrubbed.contains(secret),
                "secret `{secret}` leaked in `{scrubbed}` from `{raw}`"
            );
            assert!(
                scrubbed.contains("[REDACTED]"),
                "expected [REDACTED] marker in `{scrubbed}`"
            );
            let err = LlmError::new(
                LlmFailureCode::Auth,
                raw,
                "test::a2",
                "check credential ref",
            );
            assert!(!err.message.contains(secret));
            assert!(!err.to_harness_error().to_string().contains(secret));
        }

        // Trailing non-secret text after newline or punctuation remains intact.
        let preserved = redact_secrets("Authorization: Basic dXNlcjpwYXNz\nX-Trace: req-99");
        assert!(!preserved.contains("dXNlcjpwYXNz"));
        assert!(preserved.contains("X-Trace: req-99"));
    }
}
