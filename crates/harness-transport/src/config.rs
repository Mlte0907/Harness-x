//! Transport configuration, `base_url` validation, and Messages API root resolution.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/llm/llm-deepseek/src/config.ts:119,335-341` (`PUBLIC_BASE_URL`,
//!     HTTP(S) root validation rejecting credentials, query, and fragment)
//!   - `upstream/dsh/packages/llm/llm-deepseek/src/messages-api.ts:14-17` (`messagesApiRoot`)
//!   - `upstream/dsh/packages/llm/llm-deepseek/src/defaults.ts:6,10`
//!     (`DEFAULT_STREAM_IDLE_TIMEOUT_MS`, `DEFAULT_MAX_TOKENS`)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/packages.txt:15-30,103` (secrets kept out of config/errors; no TLS
//!     verification bypass)
//!   - `AGENTS.md` §4 Invariant #2 & §5 (credential reference by env var name only)
//! - **Own design (`own-design`)**:
//!   - Non-loopback endpoints are strictly required to use `https://`; plaintext `http://` is
//!     restricted to loopback hosts (`localhost`, `127.0.0.0/8`, `[::1]`) for local mock testing.
//!   - Configurable connect/read/total timeouts and response/error body byte limits with hard
//!     upper ceilings.

use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::time::Duration;

use harness_llm::{LlmError, LlmFailureCode, ResolvedRetryPolicy};
use harness_settings::CredentialRef;

/// Default public DeepSeek Messages endpoint root (`config.ts:119`).
pub const PUBLIC_BASE_URL: &str = "https://api.deepseek.com/anthropic";

/// Default provider route identifier.
pub const DEFAULT_PROVIDER_ID: &str = "deepseek";

/// Default environment variable name carrying the API key.
pub const DEFAULT_API_KEY_ENV: &str = "DEEPSEEK_API_KEY";

/// Messages API version header (`adapter.ts:163`).
pub const ANTHROPIC_VERSION: &str = "2023-06-01";

/// Default output token cap when `CallConfig::max_tokens` is omitted (`defaults.ts:10`).
pub const DEFAULT_MAX_TOKENS: u32 = 256_000;

/// Default TCP + TLS connect timeout.
pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// Hard ceiling for connect timeout.
pub const MAX_CONNECT_TIMEOUT: Duration = Duration::from_secs(60);

/// Default per-read stream idle timeout (`defaults.ts:6` `DEFAULT_STREAM_IDLE_TIMEOUT_MS`).
pub const DEFAULT_READ_TIMEOUT: Duration = Duration::from_secs(300);
/// Hard ceiling for per-read timeout.
pub const MAX_READ_TIMEOUT: Duration = Duration::from_secs(600);

/// Default total end-to-end request timeout.
pub const DEFAULT_TOTAL_TIMEOUT: Duration = Duration::from_secs(600);
/// Hard ceiling for total request timeout.
pub const MAX_TOTAL_TIMEOUT: Duration = Duration::from_secs(1_800);

/// Default maximum SSE response body size (32 MiB).
pub const DEFAULT_MAX_RESPONSE_BYTES: usize = 32 * 1024 * 1024;
/// Hard ceiling for SSE response body size (64 MiB).
pub const MAX_RESPONSE_BYTES_CEILING: usize = 64 * 1024 * 1024;

/// Default maximum error response body read size (64 KiB).
pub const DEFAULT_MAX_ERROR_BODY_BYTES: usize = 64 * 1024;
/// Hard ceiling for error response body read size (1 MiB).
pub const MAX_ERROR_BODY_BYTES_CEILING: usize = 1024 * 1024;

/// Validated endpoint URL metadata produced by [`validate_base_url`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedBaseUrl {
    normalized: String,
    api_root: String,
    messages_url: String,
    is_loopback: bool,
}

impl ValidatedBaseUrl {
    /// Normalized input `base_url` (scheme lowercased).
    pub fn as_str(&self) -> &str {
        &self.normalized
    }

    /// Resolved Messages API root (`messages-api.ts:14-17`).
    pub fn api_root(&self) -> &str {
        &self.api_root
    }

    /// Resolved POST endpoint (`{messagesApiRoot(base_url)}/messages`, `adapter.ts:144`).
    pub fn messages_url(&self) -> &str {
        &self.messages_url
    }

    /// Whether the endpoint host is a loopback address (`localhost`, `127.0.0.0/8`, `::1`).
    pub const fn is_loopback(&self) -> bool {
        self.is_loopback
    }
}

/// Validate a Messages `base_url` against DSH `config.ts:335-341` and HarnessX HTTPS policy:
/// - Must be an `http://` or `https://` URL with a valid authority (host and optional port).
/// - Must NOT include userinfo credentials (`user@` / `user:pass@`), query (`?`), or fragment (`#`).
/// - Non-loopback hosts MUST use `https://`; `http://` is permitted ONLY for loopback hosts
///   (`localhost`, `127.0.0.0/8`, `[::1]`) for local mock testing.
pub fn validate_base_url(raw: &str) -> Result<ValidatedBaseUrl, LlmError> {
    if raw.is_empty()
        || raw
            .bytes()
            .any(|b| b <= 0x20 || b == 0x7F || b == b'\\')
    {
        return Err(invalid_url(
            "base_url must be a non-empty HTTP(S) URL without whitespace, control chars, or backslashes",
        ));
    }

    if raw.contains('?') || raw.contains('#') {
        return Err(invalid_url(
            "Messages base_url must not contain query (`?`) or fragment (`#`)",
        ));
    }

    let Some(scheme_end) = raw.find("://") else {
        return Err(invalid_url(
            "Messages base_url must begin with `https://` (or `http://` for loopback only)",
        ));
    };

    let scheme = raw[..scheme_end].to_ascii_lowercase();
    if scheme != "http" && scheme != "https" {
        return Err(invalid_url(
            "Messages base_url scheme must be `https` (or `http` for loopback only)",
        ));
    }

    let after_scheme = &raw[scheme_end + 3..];
    let (authority, path) = match after_scheme.find('/') {
        Some(idx) => (&after_scheme[..idx], &after_scheme[idx..]),
        None => (after_scheme, ""),
    };

    if authority.is_empty() {
        return Err(invalid_url("Messages base_url is missing host authority"));
    }

    if authority.contains('@') {
        return Err(invalid_url(
            "Messages base_url must not embed credentials (`user[:pass]@host`)",
        ));
    }

    let host = parse_authority_host(authority)?;
    let loopback = is_loopback_host(host);

    if scheme == "http" && !loopback {
        return Err(invalid_url(
            "non-loopback Messages base_url must use `https://` (plaintext `http://` is allowed only for loopback)",
        ));
    }

    let normalized = format!("{scheme}://{authority}{path}");

    // Cross-check with ureq's http::Uri parser so transport dispatch cannot fail on URI syntax.
    if ureq::http::Uri::try_from(normalized.as_str()).is_err() {
        return Err(invalid_url("Messages base_url failed URI syntax validation"));
    }

    let api_root = messages_api_root_from_parts(&normalized, path);
    let messages_url = format!("{api_root}/messages");

    if ureq::http::Uri::try_from(messages_url.as_str()).is_err() {
        return Err(invalid_url(
            "resolved Messages endpoint URL failed URI syntax validation",
        ));
    }

    Ok(ValidatedBaseUrl {
        normalized,
        api_root,
        messages_url,
        is_loopback: loopback,
    })
}

/// Resolve the Messages API root without duplicating `/v1`
/// (`upstream/dsh/packages/llm/llm-deepseek/src/messages-api.ts:14-17`).
pub fn messages_api_root(base_url: &str) -> Result<String, LlmError> {
    validate_base_url(base_url).map(|v| v.api_root)
}

fn messages_api_root_from_parts(normalized: &str, path: &str) -> String {
    let trimmed = normalized.trim_end_matches('/');
    let trimmed_path = path.trim_end_matches('/');
    if trimmed_path.ends_with("/v1") {
        trimmed.to_owned()
    } else {
        format!("{trimmed}/v1")
    }
}

fn parse_authority_host(authority: &str) -> Result<&str, LlmError> {
    if let Some(rest) = authority.strip_prefix('[') {
        let Some(end_bracket) = rest.find(']') else {
            return Err(invalid_url("unclosed IPv6 host bracket in base_url"));
        };
        let ipv6_str = &rest[..end_bracket];
        if ipv6_str.parse::<Ipv6Addr>().is_err() {
            return Err(invalid_url("invalid IPv6 literal in base_url"));
        }
        let remainder = &rest[end_bracket + 1..];
        if !remainder.is_empty() {
            let Some(port_str) = remainder.strip_prefix(':') else {
                return Err(invalid_url("unexpected characters after IPv6 host in base_url"));
            };
            validate_port(port_str)?;
        }
        return Ok(ipv6_str);
    }

    if authority.contains('[') || authority.contains(']') {
        return Err(invalid_url("malformed brackets in base_url host"));
    }

    let (host, port_opt) = match authority.split_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (authority, None),
    };

    if host.is_empty() {
        return Err(invalid_url("empty host in base_url"));
    }

    if let Some(port_str) = port_opt {
        if port_str.contains(':') {
            return Err(invalid_url(
                "unexpected `:` in base_url authority (wrap IPv6 literals in `[...]`)",
            ));
        }
        validate_port(port_str)?;
    }

    // Validate host characters (RFC 3986 reg-name / IPv4 subset).
    if !host
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_'))
    {
        return Err(invalid_url("invalid characters in base_url host"));
    }

    Ok(host)
}

fn validate_port(port_str: &str) -> Result<u16, LlmError> {
    if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err(invalid_url("invalid port number in base_url"));
    }
    let port = port_str
        .parse::<u16>()
        .map_err(|_| invalid_url("port out of range (1..=65535) in base_url"))?;
    if port == 0 {
        return Err(invalid_url("port 0 is not allowed in base_url"));
    }
    Ok(port)
}

fn is_loopback_host(host: &str) -> bool {
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    if let Ok(v4) = host.parse::<Ipv4Addr>() {
        return v4.is_loopback();
    }
    if let Ok(v6) = host.parse::<Ipv6Addr>() {
        return v6.is_loopback();
    }
    false
}

fn invalid_url(detail: &str) -> LlmError {
    LlmError::new(
        LlmFailureCode::InvalidConfig,
        detail,
        "harness-transport::config::validate_base_url (upstream: packages/llm/llm-deepseek/src/config.ts:335)",
        "pass an https:// root URL (or http://127.0.0.1:<port> / http://localhost:<port> for local tests) without credentials, query, or fragment",
    )
}

/// Validated configuration for [`crate::MessagesProvider`].
///
/// Stores ONLY the credential environment variable name (`CredentialRef`), NEVER a raw secret,
/// and provides NO switch to disable TLS certificate verification.
#[derive(Clone, PartialEq)]
pub struct MessagesConfig {
    provider_id: String,
    base_url: ValidatedBaseUrl,
    api_key_env: CredentialRef,
    default_max_tokens: u32,
    connect_timeout: Duration,
    read_timeout: Duration,
    total_timeout: Duration,
    max_response_bytes: usize,
    max_error_body_bytes: usize,
    retry_policy: ResolvedRetryPolicy,
}

impl MessagesConfig {
    /// Construct a validated [`MessagesConfig`] from a `base_url` and an API key environment
    /// variable name (never a raw API key).
    pub fn new(base_url: impl AsRef<str>, api_key_env: impl AsRef<str>) -> Result<Self, LlmError> {
        let validated_url = validate_base_url(base_url.as_ref())?;
        let cred_ref = CredentialRef::new(api_key_env.as_ref()).map_err(|_| {
            LlmError::new(
                LlmFailureCode::InvalidConfig,
                "api_key_env must be a valid POSIX environment variable name (never a raw secret)",
                "harness-transport::config::MessagesConfig::new (upstream: packages/credentials/credentials/src/index.ts:31)",
                "pass an env var name matching ^[A-Za-z_][A-Za-z0-9_]*$ such as `DEEPSEEK_API_KEY`",
            )
        })?;
        Ok(Self {
            provider_id: DEFAULT_PROVIDER_ID.to_owned(),
            base_url: validated_url,
            api_key_env: cred_ref,
            default_max_tokens: DEFAULT_MAX_TOKENS,
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
            read_timeout: DEFAULT_READ_TIMEOUT,
            total_timeout: DEFAULT_TOTAL_TIMEOUT,
            max_response_bytes: DEFAULT_MAX_RESPONSE_BYTES,
            max_error_body_bytes: DEFAULT_MAX_ERROR_BODY_BYTES,
            retry_policy: ResolvedRetryPolicy::default_normal(),
        })
    }

    /// Construct a default configuration targeting [`PUBLIC_BASE_URL`] and [`DEFAULT_API_KEY_ENV`].
    pub fn default_public() -> Self {
        Self::new(PUBLIC_BASE_URL, DEFAULT_API_KEY_ENV)
            .expect("built-in PUBLIC_BASE_URL and DEFAULT_API_KEY_ENV are valid")
    }

    /// Override the provider route identifier (must be non-empty).
    pub fn with_provider_id(mut self, provider_id: impl Into<String>) -> Result<Self, LlmError> {
        let id = provider_id.into();
        if id.trim().is_empty() {
            return Err(LlmError::new(
                LlmFailureCode::InvalidConfig,
                "provider_id must be non-empty",
                "harness-transport::config::MessagesConfig::with_provider_id",
                "set a non-empty provider identifier such as `deepseek`",
            ));
        }
        self.provider_id = id;
        Ok(self)
    }

    /// Override the default `max_tokens` used when `CallConfig::max_tokens` is `None`.
    pub fn with_default_max_tokens(mut self, max_tokens: u32) -> Result<Self, LlmError> {
        if max_tokens == 0 {
            return Err(LlmError::new(
                LlmFailureCode::InvalidConfig,
                "default_max_tokens must be >= 1",
                "harness-transport::config::MessagesConfig::with_default_max_tokens",
                "pass a positive max_tokens value",
            ));
        }
        self.default_max_tokens = max_tokens;
        Ok(self)
    }

    /// Configure connect, per-read, and total request timeouts (all bounded by hard ceilings).
    pub fn with_timeouts(
        mut self,
        connect: Duration,
        read: Duration,
        total: Duration,
    ) -> Result<Self, LlmError> {
        if connect.is_zero() || connect > MAX_CONNECT_TIMEOUT {
            return Err(LlmError::new(
                LlmFailureCode::InvalidConfig,
                format!(
                    "connect_timeout must be in (0, {}s], got {:?}",
                    MAX_CONNECT_TIMEOUT.as_secs(),
                    connect
                ),
                "harness-transport::config::MessagesConfig::with_timeouts",
                "choose a positive connect timeout within the hard ceiling",
            ));
        }
        if read.is_zero() || read > MAX_READ_TIMEOUT {
            return Err(LlmError::new(
                LlmFailureCode::InvalidConfig,
                format!(
                    "read_timeout must be in (0, {}s], got {:?}",
                    MAX_READ_TIMEOUT.as_secs(),
                    read
                ),
                "harness-transport::config::MessagesConfig::with_timeouts",
                "choose a positive per-read timeout within the hard ceiling",
            ));
        }
        if total.is_zero() || total > MAX_TOTAL_TIMEOUT {
            return Err(LlmError::new(
                LlmFailureCode::InvalidConfig,
                format!(
                    "total_timeout must be in (0, {}s], got {:?}",
                    MAX_TOTAL_TIMEOUT.as_secs(),
                    total
                ),
                "harness-transport::config::MessagesConfig::with_timeouts",
                "choose a positive total timeout within the hard ceiling",
            ));
        }
        if connect > total {
            return Err(LlmError::new(
                LlmFailureCode::InvalidConfig,
                "connect_timeout must not exceed total_timeout",
                "harness-transport::config::MessagesConfig::with_timeouts",
                "set connect_timeout <= total_timeout",
            ));
        }
        self.connect_timeout = connect;
        self.read_timeout = read;
        self.total_timeout = total;
        Ok(self)
    }

    /// Configure the maximum SSE response body size in bytes (bounded by [`MAX_RESPONSE_BYTES_CEILING`]).
    pub fn with_max_response_bytes(mut self, max_bytes: usize) -> Result<Self, LlmError> {
        if max_bytes == 0 || max_bytes > MAX_RESPONSE_BYTES_CEILING {
            return Err(LlmError::new(
                LlmFailureCode::InvalidConfig,
                format!(
                    "max_response_bytes must be in 1..={MAX_RESPONSE_BYTES_CEILING}, got {max_bytes}"
                ),
                "harness-transport::config::MessagesConfig::with_max_response_bytes",
                "choose a positive response size cap within the hard ceiling",
            ));
        }
        self.max_response_bytes = max_bytes;
        Ok(self)
    }

    /// Configure the maximum error body read size in bytes (bounded by [`MAX_ERROR_BODY_BYTES_CEILING`]).
    pub fn with_max_error_body_bytes(mut self, max_bytes: usize) -> Result<Self, LlmError> {
        if max_bytes == 0 || max_bytes > MAX_ERROR_BODY_BYTES_CEILING {
            return Err(LlmError::new(
                LlmFailureCode::InvalidConfig,
                format!(
                    "max_error_body_bytes must be in 1..={MAX_ERROR_BODY_BYTES_CEILING}, got {max_bytes}"
                ),
                "harness-transport::config::MessagesConfig::with_max_error_body_bytes",
                "choose a positive error body size cap within the hard ceiling",
            ));
        }
        self.max_error_body_bytes = max_bytes;
        Ok(self)
    }

    /// Override provider retry policy.
    pub fn with_retry_policy(mut self, retry_policy: ResolvedRetryPolicy) -> Self {
        self.retry_policy = retry_policy;
        self
    }

    pub fn provider_id(&self) -> &str {
        &self.provider_id
    }

    pub fn base_url(&self) -> &ValidatedBaseUrl {
        &self.base_url
    }

    pub fn api_key_env(&self) -> &CredentialRef {
        &self.api_key_env
    }

    pub const fn default_max_tokens(&self) -> u32 {
        self.default_max_tokens
    }

    pub const fn connect_timeout(&self) -> Duration {
        self.connect_timeout
    }

    pub const fn read_timeout(&self) -> Duration {
        self.read_timeout
    }

    pub const fn total_timeout(&self) -> Duration {
        self.total_timeout
    }

    pub const fn max_response_bytes(&self) -> usize {
        self.max_response_bytes
    }

    pub const fn max_error_body_bytes(&self) -> usize {
        self.max_error_body_bytes
    }

    pub fn retry_policy(&self) -> &ResolvedRetryPolicy {
        &self.retry_policy
    }
}

impl fmt::Debug for MessagesConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MessagesConfig")
            .field("provider_id", &self.provider_id)
            .field("base_url", &self.base_url.as_str())
            .field("messages_url", &self.base_url.messages_url())
            .field("is_loopback", &self.base_url.is_loopback())
            .field("api_key_env", &self.api_key_env.as_str())
            .field("default_max_tokens", &self.default_max_tokens)
            .field("connect_timeout", &self.connect_timeout)
            .field("read_timeout", &self.read_timeout)
            .field("total_timeout", &self.total_timeout)
            .field("max_response_bytes", &self.max_response_bytes)
            .field("max_error_body_bytes", &self.max_error_body_bytes)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_base_url_enforces_https_for_remote_and_allows_loopback_http() {
        let public = validate_base_url(PUBLIC_BASE_URL).unwrap();
        assert!(!public.is_loopback());
        assert_eq!(public.api_root(), "https://api.deepseek.com/anthropic/v1");
        assert_eq!(
            public.messages_url(),
            "https://api.deepseek.com/anthropic/v1/messages"
        );

        let with_v1 = validate_base_url("https://api.deepseek.com/anthropic/v1/").unwrap();
        assert_eq!(with_v1.api_root(), "https://api.deepseek.com/anthropic/v1");
        assert_eq!(
            with_v1.messages_url(),
            "https://api.deepseek.com/anthropic/v1/messages"
        );

        let v4_loop = validate_base_url("http://127.0.0.1:8080").unwrap();
        assert!(v4_loop.is_loopback());
        assert_eq!(v4_loop.messages_url(), "http://127.0.0.1:8080/v1/messages");

        let localhost = validate_base_url("http://localhost:9000/v1").unwrap();
        assert!(localhost.is_loopback());
        assert_eq!(localhost.messages_url(), "http://localhost:9000/v1/messages");

        let v6_loop = validate_base_url("http://[::1]:8081/api").unwrap();
        assert!(v6_loop.is_loopback());
        assert_eq!(v6_loop.messages_url(), "http://[::1]:8081/api/v1/messages");
    }

    #[test]
    fn validate_base_url_rejects_non_loopback_http_credentials_query_fragment_and_bad_schemes() {
        let bad_urls = [
            "",
            "http://api.deepseek.com/anthropic",
            "http://10.0.0.5:8080",
            "http://127.0.0.1.evil.test:8080",
            "http://localhost.evil.test",
            "https://user:pass@api.deepseek.com/anthropic",
            "https://user@api.deepseek.com/anthropic",
            "https://api.deepseek.com/anthropic?key=abc",
            "https://api.deepseek.com/anthropic#frag",
            "ftp://api.deepseek.com/anthropic",
            "file:///etc/passwd",
            "https://api.deepseek.com:0/anthropic",
            "https://api.deepseek.com/anthropic\r\nX-Inject: 1",
            "https://",
        ];

        for bad in bad_urls {
            let err = validate_base_url(bad).unwrap_err();
            assert_eq!(
                err.code,
                LlmFailureCode::InvalidConfig,
                "expected InvalidConfig for `{bad}`"
            );
        }
    }

    #[test]
    fn config_rejects_raw_secret_as_env_name_without_echoing_it() {
        let raw_secret = "sk-live-secret-999988887777";
        let err = MessagesConfig::new(PUBLIC_BASE_URL, raw_secret).unwrap_err();
        assert_eq!(err.code, LlmFailureCode::InvalidConfig);
        assert!(!err.to_string().contains(raw_secret));
    }

    #[test]
    fn config_rejects_out_of_bound_timeouts_and_limits() {
        let cfg = MessagesConfig::default_public();
        assert_eq!(
            cfg.clone()
                .with_timeouts(Duration::ZERO, DEFAULT_READ_TIMEOUT, DEFAULT_TOTAL_TIMEOUT)
                .unwrap_err()
                .code,
            LlmFailureCode::InvalidConfig
        );
        assert_eq!(
            cfg.clone()
                .with_timeouts(
                    Duration::from_secs(30),
                    Duration::from_secs(30),
                    Duration::from_secs(10),
                )
                .unwrap_err()
                .code,
            LlmFailureCode::InvalidConfig
        );
        assert_eq!(
            cfg.clone().with_max_response_bytes(0).unwrap_err().code,
            LlmFailureCode::InvalidConfig
        );
        assert_eq!(
            cfg.with_max_response_bytes(MAX_RESPONSE_BYTES_CEILING + 1)
                .unwrap_err()
                .code,
            LlmFailureCode::InvalidConfig
        );
    }
}
