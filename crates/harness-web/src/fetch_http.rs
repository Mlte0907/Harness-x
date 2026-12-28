//! Bounded HTTP(S) fetch provider built over an abstract mockable [`HttpTransport`].
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/web/web-fetch-http/src/index.ts:13-94` (`MAX_NODE_TIMER_DELAY_MS`,
//!     `DEFAULT_USER_AGENT`, default limits `5_000_000` bytes / `100_000` chars / `30_000` ms /
//!     `5` redirects, config validation)
//!   - `upstream/dsh/packages/web/web-fetch-http/src/provider.ts:1-256` (`LOCAL_FETCH_PROVIDER_ID`,
//!     `HttpFetchLimits`, `HttpFetchProvider`, redirect budget & same-origin check,
//!     `Content-Length` fast-reject `WEB_FETCH_TOO_LARGE`, chunk-level byte cap truncation,
//!     charset decode, char-length cap, transport failure translation)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/effects.txt:5-23` & `AGENTS.md` §4 Invariant #3 (transport is
//!     explicitly injected via [`HttpTransport`]; zero real network calls in this crate or tests)
//! - **Own design (`own-design`)**:
//!   - Live HTTP/TLS transport wiring (`undici` / `ureq`) is explicitly deferred to a later batch;
//!     [`HttpFetchProvider`] executes all policy, redirect, cap, decoding, and failure
//!     classification logic over any [`HttpTransport`] implementation (such as deterministic mock
//!     transports in tests).

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};

use crate::policy::{
    classify_content_type, decode_body_bytes, is_same_origin, parse_charset,
    resolve_charset_decoder, validate_fetch_url_with_policy, FetchableKind, PrivateAddressPolicy,
};
use crate::transport_failure::{classify_transport_failure, TransportErrorInput};
use crate::types::{
    WebError, WebFetchBody, WebFetchProvider, WebFetchRequest, WebFetchResult, WEB_ABORTED,
    WEB_FETCH_TIMEOUT, WEB_FETCH_TOO_LARGE, WEB_INVALID_URL, WEB_PROVIDER_ERROR,
    WEB_REDIRECT_BLOCKED, WEB_UNSUPPORTED_CONTENT_TYPE,
};

/// Stable provider id matching `web-fetch-http/src/provider.ts:31`.
pub const LOCAL_FETCH_PROVIDER_ID: &str = "http";

/// Explicit product User-Agent (`web-fetch-http/src/index.ts:21`).
pub const DEFAULT_USER_AGENT: &str = "deepseek-harness/0.0.1 (+https://github.com/deepseek-ai)";

/// Default maximum response body size in bytes (`web-fetch-http/src/index.ts:44`).
pub const DEFAULT_MAX_RESPONSE_BYTES: usize = 5_000_000;

/// Default maximum decoded body length in characters (`web-fetch-http/src/index.ts:45`).
pub const DEFAULT_MAX_BODY_CHARS: usize = 100_000;

/// Default fetch timeout in milliseconds (`web-fetch-http/src/index.ts:46`).
pub const DEFAULT_TIMEOUT_MS: u64 = 30_000;

/// Default maximum same-origin redirect hops (`web-fetch-http/src/index.ts:47`).
pub const DEFAULT_MAX_REDIRECTS: usize = 5;

/// Node timer delay upper bound (`web-fetch-http/src/index.ts:13`).
pub const MAX_NODE_TIMER_DELAY_MS: u64 = 2_147_483_647;

/// Resolved transport and response limits for [`HttpFetchProvider`]
/// (`upstream/dsh/packages/web/web-fetch-http/src/provider.ts:16-28`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpFetchLimits {
    pub max_response_bytes: usize,
    pub max_body_chars: usize,
    pub timeout_ms: u64,
    pub max_redirects: usize,
    pub user_agent: String,
    pub private_address_policy: PrivateAddressPolicy,
}

impl Default for HttpFetchLimits {
    fn default() -> Self {
        Self {
            max_response_bytes: DEFAULT_MAX_RESPONSE_BYTES,
            max_body_chars: DEFAULT_MAX_BODY_CHARS,
            timeout_ms: DEFAULT_TIMEOUT_MS,
            max_redirects: DEFAULT_MAX_REDIRECTS,
            user_agent: DEFAULT_USER_AGENT.to_owned(),
            private_address_policy: PrivateAddressPolicy::Allow,
        }
    }
}

impl HttpFetchLimits {
    /// Validate positive finite limits and timeout bounds (`web-fetch-http/src/index.ts:55-86`).
    pub fn validate(&self) -> Result<(), WebError> {
        let location =
            "harness-web::fetch_http::HttpFetchLimits::validate (upstream: packages/web/web-fetch-http/src/index.ts:55-86)";
        if self.max_response_bytes == 0 {
            return Err(WebError::new(
                WEB_INVALID_URL,
                "maxResponseBytes >= 1",
                "maxResponseBytes == 0",
                location,
                "set max_response_bytes to a positive integer",
            ));
        }
        if self.max_body_chars == 0 {
            return Err(WebError::new(
                WEB_INVALID_URL,
                "maxBodyChars >= 1",
                "maxBodyChars == 0",
                location,
                "set max_body_chars to a positive integer",
            ));
        }
        if self.timeout_ms == 0 || self.timeout_ms > MAX_NODE_TIMER_DELAY_MS {
            return Err(WebError::new(
                WEB_INVALID_URL,
                format!("timeoutMs in 1..={MAX_NODE_TIMER_DELAY_MS}"),
                format!("timeoutMs == {}", self.timeout_ms),
                location,
                "set timeout_ms within 1..=2_147_483_647 ms",
            ));
        }
        Ok(())
    }
}

/// Outbound single-hop HTTP GET request passed to [`HttpTransport`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpTransportRequest {
    pub url: String,
    pub headers: BTreeMap<String, String>,
    pub timeout_ms: u64,
}

/// Single-hop HTTP response returned by [`HttpTransport`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpTransportResponse {
    pub status: u16,
    pub headers: BTreeMap<String, String>,
    /// Streamed body chunks (allows testing exact boundary truncation behavior).
    pub chunks: Vec<Vec<u8>>,
}

impl HttpTransportResponse {
    /// Case-insensitive header lookup.
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

/// Transport-layer failure returned by [`HttpTransport::send`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HttpTransportError {
    TimedOut,
    Aborted,
    Network(TransportErrorInput),
}

/// Abstract single-hop HTTP(S) transport (`own-design`, keeping `harness-web` pure-std and
/// mock-testable without real network I/O).
pub trait HttpTransport: Send + Sync {
    fn send(
        &self,
        request: &HttpTransportRequest,
        abort: Option<&AtomicBool>,
    ) -> Result<HttpTransportResponse, HttpTransportError>;
}

/// Anonymous HTTP(S) fetch provider enforcing URL validation, same-origin redirects, byte/char
/// caps, content-type/charset checks, and transport error classification
/// (`upstream/dsh/packages/web/web-fetch-http/src/provider.ts:34-256`).
pub struct HttpFetchProvider<T: HttpTransport> {
    limits: HttpFetchLimits,
    transport: T,
}

impl<T: HttpTransport> HttpFetchProvider<T> {
    /// Construct a validated [`HttpFetchProvider`] wrapping `transport`.
    pub fn new(limits: HttpFetchLimits, transport: T) -> Result<Self, WebError> {
        limits.validate()?;
        Ok(Self { limits, transport })
    }

    fn request_once(
        &self,
        url: &str,
        abort: Option<&AtomicBool>,
    ) -> Result<HttpTransportResponse, WebError> {
        let mut headers = BTreeMap::new();
        headers.insert("user-agent".to_owned(), self.limits.user_agent.clone());
        headers.insert(
            "accept".to_owned(),
            "text/html,application/xhtml+xml,text/*;q=0.9,application/json;q=0.8".to_owned(),
        );
        let req = HttpTransportRequest {
            url: url.to_owned(),
            headers,
            timeout_ms: self.limits.timeout_ms,
        };
        self.transport
            .send(&req, abort)
            .map_err(|err| translate_transport_error(err, abort))
    }

    fn read_body(
        &self,
        response: HttpTransportResponse,
        final_url: &str,
    ) -> Result<WebFetchResult, WebError> {
        let location =
            "harness-web::fetch_http::HttpFetchProvider::read_body (upstream: packages/web/web-fetch-http/src/provider.ts:126-226)";
        let content_type = response.header("content-type");
        let Some(kind) = classify_content_type(content_type) else {
            return Err(WebError::new(
                WEB_UNSUPPORTED_CONTENT_TYPE,
                "text/*, text/html, application/xhtml+xml, JSON, or XML Content-Type",
                format!(
                    "unsupported content type \"{}\"",
                    content_type.unwrap_or("unknown")
                ),
                location,
                "fetch a text, HTML, JSON, or XML resource",
            ));
        };

        let decoder = resolve_charset_decoder(parse_charset(content_type).as_deref())?;

        // Fast-reject declared Content-Length > max_response_bytes (`provider.ts:171-178`).
        if let Some(cl) = response.header("content-length") {
            if let Ok(declared_len) = cl.trim().parse::<usize>() {
                if declared_len > self.limits.max_response_bytes {
                    return Err(WebError::new(
                        WEB_FETCH_TOO_LARGE,
                        format!("response size <= {} bytes", self.limits.max_response_bytes),
                        format!(
                            "response exceeds the maximum of {} bytes",
                            self.limits.max_response_bytes
                        ),
                        location,
                        "fetch a smaller page or raise max_response_bytes",
                    ));
                }
            }
        }

        // Streamed chunk cap: exact fill is NOT truncated; only dropped bytes flag truncation
        // (`provider.ts:189-203`).
        let mut bytes: Vec<u8> = Vec::new();
        let mut truncated_by_bytes = false;
        for chunk in response.chunks {
            let remaining = self.limits.max_response_bytes.saturating_sub(bytes.len());
            if chunk.len() > remaining {
                bytes.extend_from_slice(&chunk[..remaining]);
                truncated_by_bytes = true;
                break;
            }
            bytes.extend_from_slice(&chunk);
        }

        let decoded = decode_body_bytes(&bytes, decoder, truncated_by_bytes)?;
        let char_count = decoded.chars().count();
        let truncated_by_chars = char_count > self.limits.max_body_chars;
        let content = if truncated_by_chars {
            decoded.chars().take(self.limits.max_body_chars).collect()
        } else {
            decoded
        };

        let body = match kind {
            FetchableKind::Html => WebFetchBody::Html { content },
            FetchableKind::Text => WebFetchBody::Text { content },
        };

        Ok(WebFetchResult {
            url: final_url.to_owned(),
            status_code: response.status,
            body,
            truncated: truncated_by_bytes || truncated_by_chars,
        })
    }
}

impl<T: HttpTransport> WebFetchProvider for HttpFetchProvider<T> {
    fn id(&self) -> &str {
        LOCAL_FETCH_PROVIDER_ID
    }

    fn available(&self) -> bool {
        true
    }

    fn fetch(
        &self,
        request: &WebFetchRequest,
        abort: Option<&AtomicBool>,
    ) -> Result<WebFetchResult, WebError> {
        let location =
            "harness-web::fetch_http::HttpFetchProvider::fetch (upstream: packages/web/web-fetch-http/src/provider.ts:56-112)";
        if abort.is_some_and(|f| f.load(Ordering::Relaxed)) {
            return Err(WebError::new(
                WEB_ABORTED,
                "active non-aborted web fetch",
                "web fetch aborted",
                location,
                "retry without an aborted cancellation signal",
            ));
        }

        let mut current_url =
            validate_fetch_url_with_policy(&request.url, self.limits.private_address_policy)?;
        let mut redirects_followed = 0usize;

        loop {
            let response = self.request_once(&current_url.to_string(), abort)?;
            if is_redirect_status(response.status) {
                if redirects_followed >= self.limits.max_redirects {
                    return Err(WebError::new(
                        WEB_REDIRECT_BLOCKED,
                        format!("at most {} same-origin redirects", self.limits.max_redirects),
                        format!("exceeded the maximum of {} redirects", self.limits.max_redirects),
                        location,
                        "fetch the destination URL directly or increase max_redirects",
                    ));
                }
                let Some(loc_header) = response.header("location") else {
                    return Err(WebError::new(
                        WEB_PROVIDER_ERROR,
                        "Location header on redirect response",
                        format!(
                            "redirect response (HTTP {}) without a Location header",
                            response.status
                        ),
                        location,
                        "verify the server returns a Location header for 3xx responses",
                    ));
                };
                let resolved = current_url.resolve_redirect(loc_header)?;
                let validated = validate_fetch_url_with_policy(
                    &resolved.to_string(),
                    self.limits.private_address_policy,
                )?;
                if !is_same_origin(&validated, &current_url) {
                    return Err(WebError::new(
                        WEB_REDIRECT_BLOCKED,
                        format!("same-origin redirect within {}", current_url.origin()),
                        format!(
                            "cross-origin redirect to {} is not followed automatically; retry against that URL directly",
                            validated.origin()
                        ),
                        location,
                        "issue a fresh web_fetch call targeting the redirected origin directly",
                    ));
                }
                current_url = validated;
                redirects_followed += 1;
                continue;
            }

            return self.read_body(response, &current_url.to_string());
        }
    }
}

const fn is_redirect_status(status: u16) -> bool {
    matches!(status, 301 | 302 | 303 | 307 | 308)
}

fn translate_transport_error(err: HttpTransportError, abort: Option<&AtomicBool>) -> WebError {
    let location =
        "harness-web::fetch_http::translate_transport_error (upstream: packages/web/web-fetch-http/src/provider.ts:246-256)";
    match err {
        HttpTransportError::TimedOut => WebError::new(
            WEB_FETCH_TIMEOUT,
            "HTTP response within timeout budget",
            "web fetch timed out",
            location,
            "retry or increase timeout_ms",
        ),
        HttpTransportError::Aborted => WebError::new(
            WEB_ABORTED,
            "non-aborted HTTP fetch",
            "web fetch aborted",
            location,
            "retry with a fresh request",
        ),
        HttpTransportError::Network(input) => {
            if abort.is_some_and(|f| f.load(Ordering::Relaxed)) {
                return WebError::new(
                    WEB_ABORTED,
                    "non-aborted HTTP fetch",
                    "web fetch aborted",
                    location,
                    "retry with a fresh request",
                );
            }
            let failure = classify_transport_failure(&input);
            WebError::new(
                failure.code,
                "reachable HTTP(S) endpoint",
                format!("web fetch failed: {}", failure.message),
                location,
                "check DNS, TLS certificates, and host availability",
            )
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::WEB_FETCH_DNS_FAILED;
    use std::sync::Mutex;

    struct MockTransport {
        responses: Mutex<BTreeMap<String, Result<HttpTransportResponse, HttpTransportError>>>,
    }

    impl MockTransport {
        fn new(items: Vec<(&str, Result<HttpTransportResponse, HttpTransportError>)>) -> Self {
            let map = items
                .into_iter()
                .map(|(k, v)| (k.to_owned(), v))
                .collect();
            Self {
                responses: Mutex::new(map),
            }
        }
    }

    impl HttpTransport for MockTransport {
        fn send(
            &self,
            request: &HttpTransportRequest,
            _abort: Option<&AtomicBool>,
        ) -> Result<HttpTransportResponse, HttpTransportError> {
            self.responses
                .lock()
                .unwrap()
                .get(&request.url)
                .cloned()
                .unwrap_or_else(|| {
                    Err(HttpTransportError::Network(TransportErrorInput::leaf(
                        Some("ENOTFOUND"),
                        "mock host not found",
                    )))
                })
        }
    }

    fn resp(status: u16, headers: &[(&str, &str)], chunks: Vec<Vec<u8>>) -> HttpTransportResponse {
        HttpTransportResponse {
            status,
            headers: headers
                .iter()
                .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                .collect(),
            chunks,
        }
    }

    #[test]
    fn follows_same_origin_redirects_and_blocks_cross_origin_and_excess_hops() {
        let transport = MockTransport::new(vec![
            (
                "https://example.com/start",
                Ok(resp(302, &[("Location", "/final")], vec![])),
            ),
            (
                "https://example.com/final",
                Ok(resp(
                    200,
                    &[("Content-Type", "text/html; charset=utf-8")],
                    vec![b"<h1>Hi</h1>".to_vec()],
                )),
            ),
            (
                "https://example.com/cross",
                Ok(resp(301, &[("Location", "https://other.com/x")], vec![])),
            ),
            (
                "https://example.com/loop",
                Ok(resp(302, &[("Location", "/loop")], vec![])),
            ),
            (
                "https://example.com/notfound",
                Ok(resp(
                    404,
                    &[("Content-Type", "text/plain")],
                    vec![b"missing page".to_vec()],
                )),
            ),
        ]);

        let provider = HttpFetchProvider::new(
            HttpFetchLimits {
                max_redirects: 2,
                ..Default::default()
            },
            transport,
        )
        .unwrap();

        // Same-origin redirect succeeds and reports final URL
        let ok = provider
            .fetch(
                &WebFetchRequest {
                    url: "https://example.com/start".to_owned(),
                },
                None,
            )
            .unwrap();
        assert_eq!(ok.url, "https://example.com/final");
        assert_eq!(ok.status_code, 200);
        assert_eq!(
            ok.body,
            WebFetchBody::Html {
                content: "<h1>Hi</h1>".to_owned()
            }
        );
        assert!(!ok.truncated);

        // Cross-origin redirect blocked
        let cross_err = provider
            .fetch(
                &WebFetchRequest {
                    url: "https://example.com/cross".to_owned(),
                },
                None,
            )
            .unwrap_err();
        assert_eq!(cross_err.web_code(), WEB_REDIRECT_BLOCKED);

        // Excess redirect hops blocked
        let loop_err = provider
            .fetch(
                &WebFetchRequest {
                    url: "https://example.com/loop".to_owned(),
                },
                None,
            )
            .unwrap_err();
        assert_eq!(loop_err.web_code(), WEB_REDIRECT_BLOCKED);

        // Non-2xx response resolves as Ok(WebFetchResult), not Err
        let nf = provider
            .fetch(
                &WebFetchRequest {
                    url: "https://example.com/notfound".to_owned(),
                },
                None,
            )
            .unwrap();
        assert_eq!(nf.status_code, 404);
        assert_eq!(nf.body.content(), "missing page");

        // Unmocked host yields classified WEB_FETCH_DNS_FAILED
        let dns_err = provider
            .fetch(
                &WebFetchRequest {
                    url: "https://unknown.invalid/".to_owned(),
                },
                None,
            )
            .unwrap_err();
        assert_eq!(dns_err.web_code(), WEB_FETCH_DNS_FAILED);
    }

    #[test]
    fn enforces_content_length_fast_reject_and_exact_vs_truncated_stream_caps() {
        let transport = MockTransport::new(vec![
            (
                "https://example.com/too-big",
                Ok(resp(
                    200,
                    &[("Content-Type", "text/plain"), ("Content-Length", "100")],
                    vec![b"hello".to_vec()],
                )),
            ),
            (
                "https://example.com/exact",
                Ok(resp(
                    200,
                    &[("Content-Type", "text/plain")],
                    vec![b"12345".to_vec(), b"67890".to_vec()],
                )),
            ),
            (
                "https://example.com/over-stream",
                Ok(resp(
                    200,
                    &[("Content-Type", "text/plain")],
                    vec![b"12345".to_vec(), b"67890extra".to_vec()],
                )),
            ),
            (
                "https://example.com/binary",
                Ok(resp(
                    200,
                    &[("Content-Type", "application/octet-stream")],
                    vec![b"\x00\x01".to_vec()],
                )),
            ),
        ]);

        let provider = HttpFetchProvider::new(
            HttpFetchLimits {
                max_response_bytes: 10,
                max_body_chars: 10,
                ..Default::default()
            },
            transport,
        )
        .unwrap();

        assert_eq!(
            provider
                .fetch(
                    &WebFetchRequest {
                        url: "https://example.com/too-big".to_owned()
                    },
                    None
                )
                .unwrap_err()
                .web_code(),
            WEB_FETCH_TOO_LARGE
        );

        let exact = provider
            .fetch(
                &WebFetchRequest {
                    url: "https://example.com/exact".to_owned(),
                },
                None,
            )
            .unwrap();
        assert_eq!(exact.body.content(), "1234567890");
        assert!(!exact.truncated);

        let over = provider
            .fetch(
                &WebFetchRequest {
                    url: "https://example.com/over-stream".to_owned(),
                },
                None,
            )
            .unwrap();
        assert_eq!(over.body.content(), "1234567890");
        assert!(over.truncated);

        assert_eq!(
            provider
                .fetch(
                    &WebFetchRequest {
                        url: "https://example.com/binary".to_owned()
                    },
                    None
                )
                .unwrap_err()
                .web_code(),
            WEB_UNSUPPORTED_CONTENT_TYPE
        );
    }
}
