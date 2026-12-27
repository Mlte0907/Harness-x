//! HTTP error classification, `Retry-After` parsing, response identity extraction, and secret
//! redaction/truncation.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/llm/llm-deepseek/src/transport.ts:11-78` (`providerErrorDetail`,
//!     `retryAfterMs`, `REQUEST_ID_HEADERS`, `TRACE_ID_HEADER`, `responseIdentity`, `providerError`)
//!   - `upstream/dsh/packages/llm/llm-deepseek/src/adapter.ts:176-188` (non-JSON gateway fallback
//!     where HTTP status is authoritative; redirect rejection)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/packages.txt:103` & `AGENTS.md` §5, §6 (secret-scrubbed, truncated,
//!     structured errors)
//! - **Own design (`own-design`)**:
//!   - Active-secret literal scrubbing before `harness_llm::redact_secrets` + UTF-8-safe truncation
//!     so even non-`sk-` credentials echoed by an upstream gateway cannot leak into errors.
//!   - Pure-std RFC-9110 IMF-fixdate parser for `Retry-After` HTTP-date headers (zero extra crates).

use std::io::ErrorKind;
use std::time::{SystemTime, UNIX_EPOCH};

use harness_llm::{redact_secrets, LlmError, LlmFailureCode};
use harness_settings::SecretValue;
use serde_json::Value;
use ureq::http::HeaderMap;

/// Response headers carrying a provider request identifier in lookup order (`transport.ts:36`).
const REQUEST_ID_HEADERS: [&str; 4] = [
    "x-ds-request-id",
    "request-id",
    "x-request-id",
    "x-deepseek-request-id",
];

/// Response header carrying the endpoint trace identifier (`transport.ts:39`).
const TRACE_ID_HEADER: &str = "x-ds-trace-id";

/// Maximum Unicode scalar characters retained in a redacted provider error message.
pub const MAX_ERROR_MESSAGE_CHARS: usize = 512;

/// Request and trace identifiers extracted from HTTP response headers (`transport.ts:29`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ResponseIdentity {
    pub request_id: Option<String>,
    pub trace_id: Option<String>,
}

impl ResponseIdentity {
    /// Attach available `request_id` and `trace_id` metadata onto an [`LlmError`].
    pub fn apply(&self, mut err: LlmError) -> LlmError {
        if let Some(ref req_id) = self.request_id {
            err = err.with_request_id(req_id.clone());
        }
        if let Some(ref trace_id) = self.trace_id {
            err = err.with_trace_id(trace_id.clone());
        }
        err
    }
}

/// Extract request and trace identifiers from HTTP response headers (`transport.ts:45-52`).
pub fn extract_response_identity(headers: &HeaderMap) -> ResponseIdentity {
    let request_id = REQUEST_ID_HEADERS
        .iter()
        .find_map(|name| header_str(headers, name))
        .map(str::to_owned);
    let trace_id = header_str(headers, TRACE_ID_HEADER).map(str::to_owned);
    ResponseIdentity {
        request_id,
        trace_id,
    }
}

/// Parse an HTTP `Retry-After` header value into a positive delay in milliseconds
/// (`transport.ts:22-26`). Supports both non-negative numeric seconds (integer/decimal) and
/// IMF-fixdate HTTP-date strings.
pub fn parse_retry_after_ms(headers: &HeaderMap) -> Option<u64> {
    let raw = header_str(headers, "retry-after")?;
    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .map(|d| d.as_millis() as i128)?;
    parse_retry_after_value_ms(raw, now_ms)
}

/// Pure deterministic `Retry-After` value parser parameterized by current epoch time in ms.
pub fn parse_retry_after_value_ms(raw: &str, now_epoch_ms: i128) -> Option<u64> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }

    // Numeric delay in seconds matching `/^\d+(?:\.\d+)?$/u` (`transport.ts:24`).
    if is_unsigned_decimal(trimmed) {
        let secs: f64 = trimmed.parse().ok()?;
        let delay_ms = secs * 1000.0;
        if delay_ms.is_finite() && delay_ms > 0.0 {
            let rounded = delay_ms.ceil();
            if rounded >= 1.0 && rounded <= u64::MAX as f64 {
                return Some(rounded as u64);
            }
        }
        return None;
    }

    // HTTP-date (RFC 9110 IMF-fixdate, e.g. `Wed, 21 Oct 2015 07:28:00 GMT`).
    let target_secs = parse_imf_fixdate_epoch_secs(trimmed)?;
    let target_ms = i128::from(target_secs) * 1000;
    let delta_ms = target_ms - now_epoch_ms;
    if delta_ms > 0 {
        u64::try_from(delta_ms).ok()
    } else {
        None
    }
}

/// Scrub both the active request credential (literal match) and common secret patterns, then
/// truncate safely to `max_chars` Unicode scalars.
pub fn sanitize_and_truncate(
    raw: &str,
    active_secret: Option<&SecretValue>,
    max_chars: usize,
) -> String {
    let literal_scrubbed = match active_secret {
        Some(secret) if !secret.is_empty() => raw.replace(secret.expose_secret(), "[REDACTED]"),
        _ => raw.to_owned(),
    };
    let redacted = redact_secrets(&literal_scrubbed);
    truncate_chars(&redacted, max_chars)
}

/// Classify a provider error envelope (either from HTTP non-2xx or an in-band SSE `error` event)
/// into a structured, secret-redacted [`LlmError`] (`transport.ts:59-78`).
pub fn classify_provider_error(
    raw_json: Option<&Value>,
    raw_body_fallback: Option<&str>,
    status: Option<u16>,
    headers: Option<&HeaderMap>,
    identity: &ResponseIdentity,
    active_secret: Option<&SecretValue>,
) -> LlmError {
    let err_obj = raw_json
        .and_then(|v| v.as_object())
        .and_then(|env| env.get("error"))
        .and_then(|e| e.as_object());

    let provider_type = err_obj
        .and_then(|e| e.get("type"))
        .and_then(Value::as_str)
        .unwrap_or("");
    let provider_code = err_obj
        .and_then(|e| e.get("code"))
        .and_then(Value::as_str)
        .unwrap_or("");

    let raw_message = match err_obj.and_then(|e| e.get("message")).and_then(Value::as_str) {
        Some(msg) if !msg.trim().is_empty() => msg.to_owned(),
        _ => {
            let base = match status {
                Some(code) => format!("DeepSeek Messages request failed ({code})"),
                None => "DeepSeek Messages request failed (stream error)".to_owned(),
            };
            match raw_body_fallback.map(str::trim).filter(|s| !s.is_empty()) {
                Some(snippet) => format!("{base}: {snippet}"),
                None => base,
            }
        }
    };

    let clean_message = sanitize_and_truncate(&raw_message, active_secret, MAX_ERROR_MESSAGE_CHARS);
    let clean_type = sanitize_and_truncate(provider_type, active_secret, 128);
    let clean_code = sanitize_and_truncate(provider_code, active_secret, 128);
    let retry_after = headers.and_then(parse_retry_after_ms);

    let err = LlmError::from_provider_status(
        status,
        &clean_type,
        &clean_code,
        &clean_message,
        retry_after,
    );
    identity.apply(err)
}

/// Classify a non-2xx HTTP response body where non-JSON gateway responses fall back cleanly to
/// authoritative HTTP status (`adapter.ts:176-188`, `transport.ts:59-78`).
pub fn classify_http_error(
    status: u16,
    headers: &HeaderMap,
    body_bytes: &[u8],
    identity: &ResponseIdentity,
    active_secret: Option<&SecretValue>,
) -> LlmError {
    let parsed_json = serde_json::from_slice::<Value>(body_bytes).ok();
    let fallback_text = if parsed_json.is_none() && !body_bytes.is_empty() {
        Some(String::from_utf8_lossy(body_bytes).into_owned())
    } else {
        None
    };

    classify_provider_error(
        parsed_json.as_ref(),
        fallback_text.as_deref(),
        Some(status),
        Some(headers),
        identity,
        active_secret,
    )
}

/// Build a structured error when an HTTP redirect (3xx) is received and refused
/// (`adapter.ts:159` `redirect: 'error'`).
pub fn redirect_rejected_error(status: u16, identity: &ResponseIdentity) -> LlmError {
    let err = LlmError::new(
        LlmFailureCode::Transport,
        format!("DeepSeek Messages refused HTTP redirect ({status})"),
        "harness-transport::provider::MessagesProvider::complete (upstream: packages/llm/llm-deepseek/src/adapter.ts:159)",
        "configure the final canonical HTTPS base_url directly; redirects are rejected to prevent credential leakage",
    )
    .with_status(status);
    identity.apply(err)
}

/// Map a [`ureq::Error`] into a structured, secret-redacted [`LlmError`].
pub fn map_ureq_error(
    err: ureq::Error,
    identity: Option<&ResponseIdentity>,
    active_secret: Option<&SecretValue>,
) -> LlmError {
    let (code, raw_msg, fix_hint) = match err {
        ureq::Error::Timeout(kind) => (
            LlmFailureCode::Timeout,
            format!("DeepSeek Messages transport timed out ({kind:?})"),
            "retry under RetryPolicy or increase connect/read/total timeout within bounds",
        ),
        ureq::Error::RedirectFailed | ureq::Error::TooManyRedirects => (
            LlmFailureCode::Transport,
            "DeepSeek Messages refused HTTP redirect".to_owned(),
            "configure the final canonical HTTPS base_url directly; redirects are disabled",
        ),
        ureq::Error::BodyExceedsLimit(limit) => (
            LlmFailureCode::InvalidResponse,
            format!("DeepSeek Messages response exceeded byte limit ({limit})"),
            "inspect provider response size or raise max_response_bytes within ceiling",
        ),
        ureq::Error::Rustls(tls_err) => (
            LlmFailureCode::Transport,
            format!("DeepSeek Messages TLS handshake/verification failed: {tls_err}"),
            "verify server certificate chain and TLS 1.2/1.3 compatibility (certificate verification cannot be disabled)",
        ),
        ureq::Error::Tls(detail) => (
            LlmFailureCode::Transport,
            format!("DeepSeek Messages TLS error: {detail}"),
            "verify HTTPS endpoint TLS configuration (certificate verification cannot be disabled)",
        ),
        ureq::Error::RequireHttpsOnly(_) | ureq::Error::TlsRequired => (
            LlmFailureCode::InvalidConfig,
            "DeepSeek Messages transport requires HTTPS for non-loopback endpoints".to_owned(),
            "configure an https:// base_url",
        ),
        ureq::Error::Io(io_err) if matches!(io_err.kind(), ErrorKind::TimedOut | ErrorKind::WouldBlock) => (
            LlmFailureCode::Timeout,
            format!("DeepSeek Messages socket read/write timed out: {io_err}"),
            "retry under RetryPolicy or adjust read/total timeout",
        ),
        other => (
            LlmFailureCode::Transport,
            format!("DeepSeek Messages transport failed: {other}"),
            "check endpoint reachability, DNS, and network connectivity",
        ),
    };

    let sanitized = sanitize_and_truncate(&raw_msg, active_secret, MAX_ERROR_MESSAGE_CHARS);
    let llm_err = LlmError::new(
        code,
        sanitized,
        "harness-transport::error::map_ureq_error (upstream: packages/llm/llm-deepseek/src/adapter.ts:87)",
        fix_hint,
    );
    match identity {
        Some(id) => id.apply(llm_err),
        None => llm_err,
    }
}

fn header_str<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

fn is_unsigned_decimal(s: &str) -> bool {
    let mut parts = s.split('.');
    let Some(int_part) = parts.next() else {
        return false;
    };
    if int_part.is_empty() || !int_part.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    match (parts.next(), parts.next()) {
        (None, _) => true,
        (Some(frac), None) => !frac.is_empty() && frac.bytes().all(|b| b.is_ascii_digit()),
        _ => false,
    }
}

fn truncate_chars(input: &str, max_chars: usize) -> String {
    if max_chars == 0 {
        return String::new();
    }
    let mut iter = input.char_indices();
    if let Some((byte_idx, _)) = iter.nth(max_chars) {
        let mut out = input[..byte_idx].to_owned();
        out.push_str("...[truncated]");
        out
    } else {
        input.to_owned()
    }
}

/// Parse RFC 9110 IMF-fixdate (`Day, DD Mon YYYY HH:MM:SS GMT`) to Unix epoch seconds.
fn parse_imf_fixdate_epoch_secs(s: &str) -> Option<i64> {
    // Example: "Wed, 21 Oct 2015 07:28:00 GMT"
    let (_, rest) = s.split_once(',')?;
    let tokens: Vec<&str> = rest.split_whitespace().collect();
    if tokens.len() != 5 || !tokens[4].eq_ignore_ascii_case("GMT") {
        return None;
    }
    let day: u32 = tokens[0].parse().ok()?;
    let month: u32 = match tokens[1] {
        "Jan" => 1,
        "Feb" => 2,
        "Mar" => 3,
        "Apr" => 4,
        "May" => 5,
        "Jun" => 6,
        "Jul" => 7,
        "Aug" => 8,
        "Sep" => 9,
        "Oct" => 10,
        "Nov" => 11,
        "Dec" => 12,
        _ => return None,
    };
    let year: i64 = tokens[2].parse().ok()?;
    if !(1970..=9999).contains(&year) || !(1..=31).contains(&day) {
        return None;
    }
    let time_parts: Vec<&str> = tokens[3].split(':').collect();
    if time_parts.len() != 3 {
        return None;
    }
    let hour: u32 = time_parts[0].parse().ok()?;
    let min: u32 = time_parts[1].parse().ok()?;
    let sec: u32 = time_parts[2].parse().ok()?;
    if hour > 23 || min > 59 || sec > 60 {
        return None;
    }

    let days = days_from_civil(year, month, day)?;
    Some(days * 86_400 + i64::from(hour) * 3_600 + i64::from(min) * 60 + i64::from(sec))
}

/// Howard Hinnant's civil-to-days algorithm (days since 1970-01-01).
fn days_from_civil(year: i64, month: u32, day: u32) -> Option<i64> {
    let max_day = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0) {
                29
            } else {
                28
            }
        }
        _ => return None,
    };
    if day > max_day {
        return None;
    }
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = (y - era * 400) as u64;
    let m = u64::from(month);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + u64::from(day) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    Some(era * 146_097 + doe as i64 - 719_468)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ureq::http::HeaderValue;

    #[test]
    fn retry_after_parses_numeric_decimal_and_http_date() {
        assert_eq!(parse_retry_after_value_ms("3", 0), Some(3_000));
        assert_eq!(parse_retry_after_value_ms("1.5", 0), Some(1_500));
        assert_eq!(parse_retry_after_value_ms("0", 0), None);
        assert_eq!(parse_retry_after_value_ms("-5", 0), None);

        // 2015-10-21T07:28:00Z = 1445412480s
        let target_ms = 1_445_412_480_i128 * 1000;
        assert_eq!(
            parse_retry_after_value_ms("Wed, 21 Oct 2015 07:28:00 GMT", target_ms - 5_000),
            Some(5_000)
        );
        assert_eq!(
            parse_retry_after_value_ms("Wed, 21 Oct 2015 07:28:00 GMT", target_ms + 1_000),
            None
        );
    }

    #[test]
    fn classify_http_error_handles_status_codes_non_json_and_scrubs_secrets() {
        let mut headers = HeaderMap::new();
        headers.insert("x-ds-request-id", HeaderValue::from_static("req-123"));
        headers.insert("x-ds-trace-id", HeaderValue::from_static("trace-999"));
        headers.insert("retry-after", HeaderValue::from_static("4"));
        let id = extract_response_identity(&headers);
        assert_eq!(id.request_id.as_deref(), Some("req-123"));
        assert_eq!(id.trace_id.as_deref(), Some("trace-999"));

        let secret = SecretValue::new("custom_opaque_secret_value_XYZ".to_owned());

        // 429 JSON with Retry-After and echoed secret
        let body_429 = br#"{"error":{"type":"rate_limit_error","message":"limit hit for custom_opaque_secret_value_XYZ and sk-live-1234567890"}}"#;
        let err_429 = classify_http_error(429, &headers, body_429, &id, Some(&secret));
        assert_eq!(err_429.code, LlmFailureCode::RateLimit);
        assert_eq!(err_429.status, Some(429));
        assert_eq!(err_429.provider_retry_after_ms, Some(4_000));
        assert_eq!(err_429.request_id.as_deref(), Some("req-123"));
        assert_eq!(err_429.trace_id.as_deref(), Some("trace-999"));
        assert!(!err_429.message.contains("custom_opaque_secret_value_XYZ"));
        assert!(!err_429.message.contains("1234567890"));

        // Non-JSON 502 gateway HTML -> HTTP status authoritative, truncated
        let huge_html = format!("<html>{}</html>", "X".repeat(2000));
        let err_502 = classify_http_error(502, &headers, huge_html.as_bytes(), &id, Some(&secret));
        assert_eq!(err_502.code, LlmFailureCode::Server);
        assert_eq!(err_502.status, Some(502));
        assert!(err_502.message.ends_with("...[truncated]"));
        assert!(err_502.message.chars().count() <= MAX_ERROR_MESSAGE_CHARS + 20);

        // 401 -> Auth, 402 -> Quota, 400 -> InvalidRequest, 418 -> Http(418)
        let empty = HeaderMap::new();
        let no_id = ResponseIdentity::default();
        assert_eq!(
            classify_http_error(401, &empty, b"{}", &no_id, None).code,
            LlmFailureCode::Auth
        );
        assert_eq!(
            classify_http_error(402, &empty, b"{}", &no_id, None).code,
            LlmFailureCode::Quota
        );
        assert_eq!(
            classify_http_error(400, &empty, b"{}", &no_id, None).code,
            LlmFailureCode::InvalidRequest
        );
        assert_eq!(
            classify_http_error(418, &empty, b"{}", &no_id, None).code,
            LlmFailureCode::Http(418)
        );
    }
}
