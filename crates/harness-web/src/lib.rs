//! `harness-web` — Pure-`std` web capability seam (`WebRuntime`), HTTP(S) fetch policy &
//! transport failure classifier, mockable `HttpFetchProvider`, and `web_fetch`/`web_search`
//! tool pure logic.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/web/web/src/types.ts:1-208` (`WebError`, request/result/provider
//!     contracts, closed `WebFetchBody`)
//!   - `upstream/dsh/packages/web/web/src/index.ts:43-315` (`WebRuntime`, route-aware provider
//!     selection, `maxResults` enforcement, `searchReady`/`fetchReady`)
//!   - `upstream/dsh/packages/web/web-fetch-http/src/policy.ts:1-125` (`parseFetchUrl`,
//!     `validateFetchUrl`, `isSameOrigin`, `classifyContentType`, `parseCharset`,
//!     `decoderForCharset`)
//!   - `upstream/dsh/packages/web/web-fetch-http/src/transport-failure.ts:1-121`
//!     (`classifyTransportFailure`, dual-stack unreachable rule)
//!   - `upstream/dsh/packages/web/web-fetch-http/src/{index,provider}.ts` (`HttpFetchLimits`,
//!     `HttpFetchProvider`, same-origin redirect budget, byte/char caps)
//!   - `upstream/dsh/packages/web/tool-web/src/{index,fetch,search,readiness,trust}.ts`
//!     (`EXTERNAL_WEB_CONTENT_NOTICE`, `ToolWebConfig`, `parseFetchArgs`, `exceedsConversionDepth`,
//!     `renderFetchOutput`, `formatFetchOutput`, `WebFetchMeta`, `parseSearchArgs`, `modelSource`,
//!     `mergeSearchResults`, `formatSearchOutput`, `WebSearchMeta`, `RouteReadinessTracker`)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/packages.txt:15-30` & `AGENTS.md` §4 Invariant #2 (`web_fetch_tool`
//!     and `web_search_tool` both declare `declared_caps = [Cap::Net]`, denied by default until
//!     explicitly granted)
//!   - `upstream/blood-guide/effects.txt:5-23` & `AGENTS.md` §4 Invariant #3 (`#![forbid(unsafe_code)]`,
//!     zero ambient network/FS/env I/O; all transport calls route through injected `HttpTransport`)
//!   - `AGENTS.md` §5, §6 (five-field structured `WebError`; credentials in URLs never echoed)
//! - **Deferred Scope (recorded in `docs/tasks/M2-batch10.yaml`)**:
//!   - `web-deepseek-api`, `web-search-deepseek`, live HTTP/TLS transport provider wiring
//!     (`undici` / `ureq` + DNS-resolution IP pinning), full `turndown` +
//!     `@joplin/turndown-plugin-gfm` HTML→Markdown conversion, Cordis `AgentToolRegistry` /
//!     `systemPrompt` event listeners, and disk spill persistence.

#![forbid(unsafe_code)]

pub mod fetch_http;
pub mod policy;
pub mod seam;
pub mod tool_web;
pub mod transport_failure;
pub mod types;

pub use fetch_http::{
    HttpFetchLimits, HttpFetchProvider, HttpTransport, HttpTransportError, HttpTransportRequest,
    HttpTransportResponse, DEFAULT_MAX_BODY_CHARS, DEFAULT_MAX_REDIRECTS,
    DEFAULT_MAX_RESPONSE_BYTES, DEFAULT_TIMEOUT_MS, DEFAULT_USER_AGENT, LOCAL_FETCH_PROVIDER_ID,
    MAX_NODE_TIMER_DELAY_MS,
};
pub use policy::{
    classify_content_type, decode_body_bytes, is_private_or_local_host, is_private_or_local_ip,
    is_same_origin, is_utf8_label, parse_charset, parse_fetch_url, resolve_charset_decoder,
    validate_fetch_url, validate_fetch_url_with_policy, CharsetDecoderKind, FetchableKind,
    ParsedHttpUrl, PrivateAddressPolicy, WEB_FETCH_MAX_URL_LENGTH,
};
pub use seam::{
    cap_sources, WebRuntime, WebRuntimeConfig, DEEPSEEK_MODEL_ROUTES,
    DEEPSEEK_ROUTE_SEARCH_PROVIDER, OTHER_ROUTE_SEARCH_PROVIDER,
};
pub use tool_web::{
    evaluate_web_output_spill, exceeds_conversion_depth, fetch_meta_from_result,
    fetch_meta_from_value, format_fetch_output, format_search_output, html_to_readable_text,
    merge_search_results, model_source, parse_fetch_args, parse_search_args, render_fetch_output,
    search_meta_from_result, search_meta_from_value, system_prompt_web_fetch,
    system_prompt_web_search, web_fetch_tool, web_search_tool, RenderedFetch,
    RouteReadinessTracker, ToolWebConfig, WebFetchMeta, WebOutputSpillDecision, WebSearchMeta,
    WebToolContext, DEFAULT_FETCH_MAX_OUTPUT_CHARS, DEFAULT_WEB_TOOL_TIMEOUT_MS,
    EXTERNAL_WEB_CONTENT_NOTICE, HTML_OMISSION_MARKER, MAX_CONVERSION_DEPTH, TRUNCATION_FOOTER,
    WEB_SEARCH_MAX_QUERIES, WEB_SEARCH_MAX_RESULTS, WEB_SEARCH_SUMMARY_MAX_CHARS,
};
pub use transport_failure::{
    classify_transport_failure, TransportErrorInput, TransportFailure, MAX_ATTEMPTS,
    MAX_CAUSE_HOPS, MAX_DETAIL_CHARS,
};
pub use types::{
    LocalizedText, WebError, WebFetchBody, WebFetchProvider, WebFetchRequest, WebFetchResult,
    WebProviderInfo, WebProviderList, WebSearchProvider, WebSearchRequest, WebSearchResult,
    WebSearchSource, WEB_ABORTED, WEB_BLOCKED_URL, WEB_DUPLICATE_PROVIDER,
    WEB_FETCH_CERTIFICATE_INVALID, WEB_FETCH_CONNECTION_INTERRUPTED, WEB_FETCH_CONNECTION_REFUSED,
    WEB_FETCH_CONNECTION_TIMEOUT, WEB_FETCH_DNS_FAILED, WEB_FETCH_NETWORK_ERROR,
    WEB_FETCH_NETWORK_UNREACHABLE, WEB_FETCH_TIMEOUT, WEB_FETCH_TOO_LARGE, WEB_INVALID_URL,
    WEB_PROVIDER_AMBIGUOUS, WEB_PROVIDER_CONFIGURED_MISSING, WEB_PROVIDER_CONFIGURED_UNAVAILABLE,
    WEB_PROVIDER_ERROR, WEB_PROVIDER_UNAVAILABLE, WEB_REDIRECT_BLOCKED,
    WEB_UNSUPPORTED_CONTENT_TYPE,
};
