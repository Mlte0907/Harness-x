//! Vocabulary and error types for the web access capability seam (`ctx.web`).
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/web/web/src/types.ts:1-208` (`WebSearchRequest`, `WebSearchResult`,
//!     `WebSearchSource`, `WebFetchRequest`, `WebFetchResult`, `WebFetchBody`,
//!     `WebSearchProvider`, `WebFetchProvider`, `WebProviderInfo`, `WebProviderList`, `WebError`)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/style.txt:36-46` (closed discriminated enum [`WebFetchBody`])
//!   - `AGENTS.md` §5, §6 (five-field structured [`WebError`]; never embeds URL credentials or
//!     untrusted response bodies in error diagnostics)
//! - **Own design (`own-design`)**:
//!   - Synchronous `Send + Sync` provider traits with optional `AtomicBool` cooperative abort
//!     replacing JS `Promise` / `AbortSignal`.
//!   - Open-string `web_code: String` (matching `types.ts:199-208`) paired with workspace
//!     [`ErrorCode`] and well-known constants for all shared and local-fetch error codes.

use std::collections::BTreeMap;
use std::fmt;
use std::sync::atomic::AtomicBool;

use harness_types::{ErrorCode, HarnessError};

// Shared seam & local-fetch error code constants (`web/src/index.ts`, `web-fetch-http/src/{policy,provider,transport-failure}.ts`).
pub const WEB_DUPLICATE_PROVIDER: &str = "WEB_DUPLICATE_PROVIDER";
pub const WEB_PROVIDER_CONFIGURED_MISSING: &str = "WEB_PROVIDER_CONFIGURED_MISSING";
pub const WEB_PROVIDER_CONFIGURED_UNAVAILABLE: &str = "WEB_PROVIDER_CONFIGURED_UNAVAILABLE";
pub const WEB_PROVIDER_UNAVAILABLE: &str = "WEB_PROVIDER_UNAVAILABLE";
pub const WEB_PROVIDER_AMBIGUOUS: &str = "WEB_PROVIDER_AMBIGUOUS";
pub const WEB_ABORTED: &str = "WEB_ABORTED";
pub const WEB_PROVIDER_ERROR: &str = "WEB_PROVIDER_ERROR";
pub const WEB_INVALID_URL: &str = "WEB_INVALID_URL";
pub const WEB_BLOCKED_URL: &str = "WEB_BLOCKED_URL";
pub const WEB_REDIRECT_BLOCKED: &str = "WEB_REDIRECT_BLOCKED";
pub const WEB_FETCH_TOO_LARGE: &str = "WEB_FETCH_TOO_LARGE";
pub const WEB_FETCH_TIMEOUT: &str = "WEB_FETCH_TIMEOUT";
pub const WEB_UNSUPPORTED_CONTENT_TYPE: &str = "WEB_UNSUPPORTED_CONTENT_TYPE";
pub const WEB_FETCH_DNS_FAILED: &str = "WEB_FETCH_DNS_FAILED";
pub const WEB_FETCH_CONNECTION_REFUSED: &str = "WEB_FETCH_CONNECTION_REFUSED";
pub const WEB_FETCH_CONNECTION_TIMEOUT: &str = "WEB_FETCH_CONNECTION_TIMEOUT";
pub const WEB_FETCH_CERTIFICATE_INVALID: &str = "WEB_FETCH_CERTIFICATE_INVALID";
pub const WEB_FETCH_CONNECTION_INTERRUPTED: &str = "WEB_FETCH_CONNECTION_INTERRUPTED";
pub const WEB_FETCH_NETWORK_UNREACHABLE: &str = "WEB_FETCH_NETWORK_UNREACHABLE";
pub const WEB_FETCH_NETWORK_ERROR: &str = "WEB_FETCH_NETWORK_ERROR";

/// Localized description map keyed by lowercase language code (`en`, `zh`, ...).
pub type LocalizedText = BTreeMap<String, String>;

/// Structured, machine-routable web error with open-string `web_code` (`AGENTS.md` §6;
/// `upstream/dsh/packages/web/web/src/types.ts:199-208`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WebError {
    /// Machine-routable web-domain code (e.g. `"WEB_INVALID_URL"`, `"WEB_REDIRECT_BLOCKED"`).
    pub web_code: String,
    /// Workspace-wide stable error code.
    pub code: ErrorCode,
    /// What invariant, URL policy, or provider condition was expected.
    pub expected: String,
    /// What condition was observed (redacted of embedded credentials and page bodies).
    pub found: String,
    /// Module, symbol, and upstream source provenance.
    pub location: String,
    /// Actionable remediation hint.
    pub fix_hint: String,
}

impl WebError {
    /// Construct a five-field structured [`WebError`].
    pub fn new(
        web_code: impl Into<String>,
        expected: impl Into<String>,
        found: impl Into<String>,
        location: impl Into<String>,
        fix_hint: impl Into<String>,
    ) -> Self {
        let web_code = web_code.into();
        let code = map_web_code_to_harness(&web_code);
        Self {
            web_code,
            code,
            expected: expected.into(),
            found: found.into(),
            location: location.into(),
            fix_hint: fix_hint.into(),
        }
    }

    /// Borrow the open-string web error code.
    pub fn web_code(&self) -> &str {
        &self.web_code
    }

    /// Convert into the workspace-wide five-field [`HarnessError`].
    pub fn to_harness_error(&self) -> HarnessError {
        HarnessError::new(
            self.code,
            self.expected.clone(),
            format!("{}: {}", self.web_code, self.found),
            self.location.clone(),
            self.fix_hint.clone(),
        )
    }
}

fn map_web_code_to_harness(web_code: &str) -> ErrorCode {
    match web_code {
        WEB_INVALID_URL | WEB_UNSUPPORTED_CONTENT_TYPE | WEB_FETCH_TOO_LARGE
        | WEB_DUPLICATE_PROVIDER => ErrorCode::InvalidInput,
        WEB_BLOCKED_URL | WEB_REDIRECT_BLOCKED => ErrorCode::CapabilityDenied,
        WEB_PROVIDER_CONFIGURED_MISSING => ErrorCode::NotFound,
        WEB_PROVIDER_CONFIGURED_UNAVAILABLE | WEB_PROVIDER_UNAVAILABLE | WEB_PROVIDER_AMBIGUOUS => {
            ErrorCode::InvalidState
        }
        WEB_ABORTED | WEB_FETCH_TIMEOUT | WEB_FETCH_DNS_FAILED | WEB_FETCH_CONNECTION_REFUSED
        | WEB_FETCH_CONNECTION_TIMEOUT | WEB_FETCH_CERTIFICATE_INVALID
        | WEB_FETCH_CONNECTION_INTERRUPTED | WEB_FETCH_NETWORK_UNREACHABLE
        | WEB_FETCH_NETWORK_ERROR | WEB_PROVIDER_ERROR => ErrorCode::IoError,
        _ => ErrorCode::IoError,
    }
}

impl fmt::Display for WebError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "[{} / {}] at {}: expected {}, found {} (hint: {})",
            self.web_code, self.code, self.location, self.expected, self.found, self.fix_hint
        )
    }
}

impl std::error::Error for WebError {}

impl From<WebError> for HarnessError {
    fn from(err: WebError) -> Self {
        err.to_harness_error()
    }
}

/// Request sent to a search-capable backend (`web/src/types.ts:31-47`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WebSearchRequest {
    pub query: String,
    pub max_results: Option<usize>,
    pub llm_provider: Option<String>,
}

/// One citeable search source (`web/src/types.ts:71-79`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WebSearchSource {
    pub url: String,
    pub title: Option<String>,
    pub snippet: Option<String>,
    pub summary: Option<String>,
    pub published_at: Option<String>,
}

/// Normalized search outcome (`web/src/types.ts:56-63`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WebSearchResult {
    pub content: Option<String>,
    pub sources: Vec<WebSearchSource>,
    pub truncated: bool,
}

/// Request sent to a fetch-capable backend (`web/src/types.ts:87-89`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WebFetchRequest {
    pub url: String,
}

/// Closed discriminated union for decoded fetch bodies (`web/src/types.ts:119-121`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WebFetchBody {
    Html { content: String },
    Text { content: String },
}

impl WebFetchBody {
    /// Canonical lowercase kind tag (`"html"` or `"text"`).
    pub const fn kind_str(&self) -> &'static str {
        match self {
            Self::Html { .. } => "html",
            Self::Text { .. } => "text",
        }
    }

    /// Borrow the decoded content text.
    pub fn content(&self) -> &str {
        match self {
            Self::Html { content } | Self::Text { content } => content.as_str(),
        }
    }
}

/// Normalized fetch outcome; non-2xx HTTP responses resolve as `Ok(WebFetchResult)`
/// (`web/src/types.ts:97-106`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WebFetchResult {
    pub url: String,
    pub status_code: u16,
    pub body: WebFetchBody,
    pub truncated: bool,
}

/// Registered provider picker info (`web/src/types.ts:179-186`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WebProviderInfo {
    pub id: String,
    pub title: Option<String>,
    pub description: Option<LocalizedText>,
}

/// Every registered search and fetch provider in registration order (`web/src/types.ts:193-198`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct WebProviderList {
    pub search: Vec<WebProviderInfo>,
    pub fetch: Vec<WebProviderInfo>,
}

/// Search-capable backend registered with [`crate::WebRuntime`] (`web/src/types.ts:127-147`).
pub trait WebSearchProvider: Send + Sync {
    fn id(&self) -> &str;
    fn title(&self) -> Option<&str> {
        None
    }
    fn description(&self) -> Option<&LocalizedText> {
        None
    }
    /// Cheap local usability check; must not make network calls.
    fn available(&self) -> bool;
    /// Whether this provider can authenticate for `llm_provider`; default `Ok(true)`.
    fn ready(&self, _llm_provider: Option<&str>) -> Result<bool, WebError> {
        Ok(true)
    }
    fn search(
        &self,
        request: &WebSearchRequest,
        abort: Option<&AtomicBool>,
    ) -> Result<WebSearchResult, WebError>;
}

/// Fetch-capable backend registered with [`crate::WebRuntime`] (`web/src/types.ts:153-173`).
pub trait WebFetchProvider: Send + Sync {
    fn id(&self) -> &str;
    fn title(&self) -> Option<&str> {
        None
    }
    fn description(&self) -> Option<&LocalizedText> {
        None
    }
    /// Cheap local usability check; must not make network calls.
    fn available(&self) -> bool;
    /// Whether this provider can authenticate for `llm_provider`; default `Ok(true)`.
    fn ready(&self, _llm_provider: Option<&str>) -> Result<bool, WebError> {
        Ok(true)
    }
    fn fetch(
        &self,
        request: &WebFetchRequest,
        abort: Option<&AtomicBool>,
    ) -> Result<WebFetchResult, WebError>;
}
