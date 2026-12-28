//! Pure network-free HTTP(S) fetch policy: URL parsing & validation, private/local address
//! classification, same-origin redirect check, content-type classification, and charset decoding.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/web/web-fetch-http/src/policy.ts:1-125` (`WEB_FETCH_MAX_URL_LENGTH`,
//!     `FetchableKind`, `parseFetchUrl`, `validateFetchUrl`, `isSameOrigin`, `classifyContentType`,
//!     `parseCharset`, `decoderForCharset`, `isUtf8Label`)
//!   - `upstream/dsh/packages/web/web-fetch-http/src/provider.ts:39,231-244` (intranet/local
//!     reachability default & relative redirect `resolveRedirect`)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/style.txt:36-46` (closed enums `FetchableKind`, `PrivateAddressPolicy`,
//!     `CharsetDecoderKind`)
//!   - `AGENTS.md` §5, §6 (URLs with embedded credentials are rejected with `WEB_BLOCKED_URL`
//!     without echoing the credentials in error fields)
//! - **Own design (`own-design`)**:
//!   - Pure-`std` RFC 3986 HTTP(S) URL parser and relative redirect resolver (zero external `url`
//!     crate dependency).
//!   - Explicit [`PrivateAddressPolicy`] (`Allow` matching DSH `web-fetch-http` intranet default,
//!     or `Block` rejecting loopback / RFC 1918 / link-local / ULA / CGNAT / `localhost` /
//!     `*.local` literal destinations with `WEB_BLOCKED_URL` for SSRF-hardened deployments).
//!   - Pure-`std` charset decoding covering UTF-8 (lossy & fatal streaming-truncation-aware
//!     recovery matching `policy.ts:112` + `provider.ts:147`), US-ASCII, ISO-8859-1 / Latin-1,
//!     and Windows-1252; other charsets fail closed with `WEB_UNSUPPORTED_CONTENT_TYPE`.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::types::{
    WebError, WEB_BLOCKED_URL, WEB_INVALID_URL, WEB_PROVIDER_ERROR, WEB_UNSUPPORTED_CONTENT_TYPE,
};

/// Maximum accepted request URL length enforced by the fetch provider (`policy.ts:12`).
pub const WEB_FETCH_MAX_URL_LENGTH: usize = 2048;

/// Decodable response body kind (`policy.ts:15`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FetchableKind {
    Html,
    Text,
}

/// Policy governing private / loopback / link-local literal destinations (`own-design`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PrivateAddressPolicy {
    /// Permit intranet and loopback destinations (matches DSH `web-fetch-http/src/provider.ts:39`).
    #[default]
    Allow,
    /// Block loopback, RFC 1918, link-local, ULA, CGNAT, unspecified, `localhost`, and `*.local`
    /// literal destinations with `WEB_BLOCKED_URL` (SSRF defense-in-depth).
    Block,
}

/// Validated HTTP(S) URL with normalized scheme, lowercase host, and effective port.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedHttpUrl {
    /// Lowercase `"http"` or `"https"`.
    pub scheme: String,
    /// Normalized lowercase host (bracketed for IPv6, e.g. `"[::1]"`).
    pub host: String,
    /// Explicit non-default port if specified (default 80 for http / 443 for https normalized to `None`).
    pub port: Option<u16>,
    /// Normalized path starting with `'/'`.
    pub path: String,
    /// Optional raw query without leading `'?'`.
    pub query: Option<String>,
    /// Optional raw fragment without leading `'#'`.
    pub fragment: Option<String>,
}

impl ParsedHttpUrl {
    /// Effective numeric port (`80` for http, `443` for https when omitted).
    pub fn effective_port(&self) -> u16 {
        self.port
            .unwrap_or_else(|| if self.scheme == "https" { 443 } else { 80 })
    }

    /// Origin string `<scheme>://<host>[:<non-default-port>]`.
    pub fn origin(&self) -> String {
        match self.port {
            Some(p) => format!("{}://{}:{p}", self.scheme, self.host),
            None => format!("{}://{}", self.scheme, self.host),
        }
    }

    /// Hostname without surrounding IPv6 brackets.
    pub fn unbracketed_host(&self) -> &str {
        self.host
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .unwrap_or(&self.host)
    }

    /// Resolve a (possibly relative) HTTP `Location` header against `self`
    /// (`upstream/dsh/packages/web/web-fetch-http/src/provider.ts:237-244`).
    pub fn resolve_redirect(&self, location: &str) -> Result<Self, WebError> {
        let loc = location.trim();
        if loc.is_empty() {
            return Err(WebError::new(
                WEB_PROVIDER_ERROR,
                "non-empty redirect Location header",
                "empty redirect Location",
                "harness-web::policy::ParsedHttpUrl::resolve_redirect (upstream: packages/web/web-fetch-http/src/provider.ts:237-244)",
                "check server redirect Location header",
            ));
        }

        // Scheme-relative URL (`//host/path`)
        if loc.starts_with("//") {
            return parse_fetch_url(&format!("{}:{loc}", self.scheme));
        }

        // Absolute URL with scheme (`scheme:...`)
        if has_url_scheme(loc) {
            return parse_fetch_url(loc);
        }

        // Relative reference against `self.origin()`
        let (path_and_query, fragment) = split_once_opt(loc, '#');
        let (rel_path, query) = split_once_opt(path_and_query, '?');

        let resolved_path = if rel_path.is_empty() {
            self.path.clone()
        } else if rel_path.starts_with('/') {
            normalize_dot_segments(rel_path)
        } else {
            let base_dir = match self.path.rfind('/') {
                Some(idx) => &self.path[..=idx],
                None => "/",
            };
            normalize_dot_segments(&format!("{base_dir}{rel_path}"))
        };

        let resolved_query = if query.is_some() {
            query.map(str::to_owned)
        } else if rel_path.is_empty() {
            self.query.clone()
        } else {
            None
        };

        let mut full = format!("{}{}", self.origin(), resolved_path);
        if let Some(q) = resolved_query {
            full.push('?');
            full.push_str(&q);
        }
        if let Some(f) = fragment {
            full.push('#');
            full.push_str(f);
        }
        parse_fetch_url(&full)
    }
}

impl fmt::Display for ParsedHttpUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}{}", self.origin(), self.path)?;
        if let Some(ref q) = self.query {
            write!(f, "?{q}")?;
        }
        if let Some(ref frag) = self.fragment {
            write!(f, "#{frag}")?;
        }
        Ok(())
    }
}

/// Parse an HTTP(S) URL and enforce network-independent transport restrictions:
/// HTTP(S) only and no embedded credentials (`policy.ts:25-38`).
pub fn parse_fetch_url(input: &str) -> Result<ParsedHttpUrl, WebError> {
    let location =
        "harness-web::policy::parse_fetch_url (upstream: packages/web/web-fetch-http/src/policy.ts:25-38)";
    let trimmed = input.trim();
    if trimmed.is_empty()
        || trimmed
            .bytes()
            .any(|b| b <= 0x20 || b == 0x7f)
    {
        return Err(WebError::new(
            WEB_INVALID_URL,
            "valid HTTP(S) URL without control characters or whitespace",
            format!("invalid URL (len={})", input.len()),
            location,
            "provide a properly encoded http:// or https:// URL",
        ));
    }

    let Some(colon) = trimmed.find(':') else {
        return Err(WebError::new(
            WEB_INVALID_URL,
            "absolute URL with http:// or https:// scheme",
            "missing URL scheme",
            location,
            "prefix the URL with https:// or http://",
        ));
    };

    let scheme_raw = &trimmed[..colon];
    if !is_valid_scheme(scheme_raw) {
        return Err(WebError::new(
            WEB_INVALID_URL,
            "valid RFC 3986 URL scheme",
            "malformed URL scheme",
            location,
            "use http:// or https://",
        ));
    }
    let scheme = scheme_raw.to_ascii_lowercase();
    if scheme != "http" && scheme != "https" {
        return Err(WebError::new(
            WEB_INVALID_URL,
            "URL scheme `http:` or `https:`",
            format!("unsupported URL scheme \"{scheme}:\" (only http and https are allowed)"),
            location,
            "use an http:// or https:// URL",
        ));
    }

    let Some(after_slashes) = trimmed[colon + 1..].strip_prefix("//") else {
        return Err(WebError::new(
            WEB_INVALID_URL,
            "http:// or https:// authority",
            "missing `//` authority separator",
            location,
            "use `https://host/path` format",
        ));
    };

    let (without_frag, fragment) = split_once_opt(after_slashes, '#');
    let (auth_and_path, query) = split_once_opt(without_frag, '?');
    let (authority, raw_path) = match auth_and_path.find('/') {
        Some(idx) => (&auth_and_path[..idx], &auth_and_path[idx..]),
        None => (auth_and_path, "/"),
    };

    if authority.is_empty() {
        return Err(WebError::new(
            WEB_INVALID_URL,
            "non-empty URL host",
            "empty URL authority",
            location,
            "include a hostname after http:// or https://",
        ));
    }

    // Reject embedded credentials (`user@host` or `user:pass@host`) WITHOUT echoing them!
    if authority.contains('@') {
        return Err(WebError::new(
            WEB_BLOCKED_URL,
            "HTTP(S) URL without embedded username or password",
            "credentials in URLs are not allowed",
            location,
            "remove `user:pass@` from the URL",
        ));
    }

    let (host, raw_port) = parse_host_and_port(authority, location)?;
    let default_port = if scheme == "https" { 443 } else { 80 };
    let port = raw_port.filter(|&p| p != default_port);

    Ok(ParsedHttpUrl {
        scheme,
        host,
        port,
        path: normalize_dot_segments(raw_path),
        query: query.map(str::to_owned),
        fragment: fragment.map(str::to_owned),
    })
}

/// Validate a request URL against the provider's complete pre-network policy:
/// length `<= 2048` + `http(s)` + no credentials (`policy.ts:48-53`).
pub fn validate_fetch_url(input: &str) -> Result<ParsedHttpUrl, WebError> {
    if input.len() > WEB_FETCH_MAX_URL_LENGTH {
        return Err(WebError::new(
            WEB_INVALID_URL,
            format!("URL length <= {WEB_FETCH_MAX_URL_LENGTH}"),
            format!(
                "URL length {} exceeds the maximum length of {WEB_FETCH_MAX_URL_LENGTH}",
                input.len()
            ),
            "harness-web::policy::validate_fetch_url (upstream: packages/web/web-fetch-http/src/policy.ts:48-53)",
            "shorten the request URL to at most 2048 characters",
        ));
    }
    parse_fetch_url(input)
}

/// Validate a request URL and additionally enforce [`PrivateAddressPolicy`].
pub fn validate_fetch_url_with_policy(
    input: &str,
    policy: PrivateAddressPolicy,
) -> Result<ParsedHttpUrl, WebError> {
    let url = validate_fetch_url(input)?;
    if policy == PrivateAddressPolicy::Block && is_private_or_local_host(url.unbracketed_host()) {
        return Err(WebError::new(
            WEB_BLOCKED_URL,
            "public non-private HTTP(S) host",
            format!("private or local host \"{}\" is blocked by policy", url.host),
            "harness-web::policy::validate_fetch_url_with_policy",
            "fetch a public hostname or configure PrivateAddressPolicy::Allow for local/intranet access",
        ));
    }
    Ok(url)
}

/// Two URLs are same-origin when scheme, hostname, and effective port match (`policy.ts:64-66`).
pub fn is_same_origin(a: &ParsedHttpUrl, b: &ParsedHttpUrl) -> bool {
    a.scheme == b.scheme && a.host == b.host && a.effective_port() == b.effective_port()
}

/// Return whether a literal hostname or IP address refers to a loopback, private, link-local,
/// ULA, CGNAT, unspecified, or local-domain destination.
pub fn is_private_or_local_host(host: &str) -> bool {
    let clean = host
        .trim_matches(|c| c == '[' || c == ']')
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if clean.is_empty()
        || clean == "localhost"
        || clean.ends_with(".localhost")
        || clean.ends_with(".local")
        || clean.ends_with(".internal")
    {
        return true;
    }
    if let Ok(ip) = clean.parse::<IpAddr>() {
        return is_private_or_local_ip(ip);
    }
    false
}

/// Return whether an [`IpAddr`] falls inside non-public ranges (loopback, RFC 1918, link-local,
/// CGNAT 100.64.0.0/10, ULA fc00::/7, unspecified, multicast, broadcast, or IPv4-mapped IPv6).
pub fn is_private_or_local_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_private_or_local_v4(v4),
        IpAddr::V6(v6) => is_private_or_local_v6(v6),
    }
}

fn is_private_or_local_v4(v4: Ipv4Addr) -> bool {
    let [a, b, _, _] = v4.octets();
    v4.is_loopback()
        || v4.is_private()
        || v4.is_link_local()
        || v4.is_unspecified()
        || v4.is_broadcast()
        || v4.is_multicast()
        || a == 0 // 0.0.0.0/8 "this network"
        || (a == 100 && (64..=127).contains(&b)) // RFC 6598 CGNAT 100.64.0.0/10
}

fn is_private_or_local_v6(v6: Ipv6Addr) -> bool {
    if let Some(mapped) = v6.to_ipv4_mapped() {
        return is_private_or_local_v4(mapped);
    }
    let seg0 = v6.segments()[0];
    let is_ula = (seg0 & 0xfe00) == 0xfc00; // fc00::/7
    let is_link_local = (seg0 & 0xffc0) == 0xfe80; // fe80::/10
    v6.is_loopback() || v6.is_unspecified() || v6.is_multicast() || is_ula || is_link_local
}

/// Classify a response `Content-Type` header into [`FetchableKind`] or `None` (`policy.ts:77-83`).
pub fn classify_content_type(content_type: Option<&str>) -> Option<FetchableKind> {
    let raw = content_type.unwrap_or("");
    let mime = raw
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    if mime == "text/html" || mime == "application/xhtml+xml" {
        return Some(FetchableKind::Html);
    }
    if mime.starts_with("text/") {
        return Some(FetchableKind::Text);
    }
    if mime == "application/json"
        || mime == "application/xml"
        || mime.ends_with("+json")
        || mime.ends_with("+xml")
    {
        return Some(FetchableKind::Text);
    }
    None
}

/// Extract lowercased `charset` parameter from a `Content-Type` header (`policy.ts:91-94`).
pub fn parse_charset(content_type: Option<&str>) -> Option<String> {
    let raw = content_type?;
    for param in raw.split(';').skip(1) {
        let Some((k, v)) = param.split_once('=') else {
            continue;
        };
        if k.trim().eq_ignore_ascii_case("charset") {
            let unquoted = v.trim().trim_matches('"').trim();
            if !unquoted.is_empty() {
                return Some(unquoted.to_ascii_lowercase());
            }
        }
    }
    None
}

/// Supported pure-`std` body decoders resolved by [`resolve_charset_decoder`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CharsetDecoderKind {
    /// Standard UTF-8 decoding with U+FFFD replacement on malformed byte sequences.
    Utf8Lossy,
    /// Fatal UTF-8 recovery for malformed comma/whitespace-joined declarations containing a UTF-8
    /// label (`policy.ts:112`); allows incomplete trailing UTF-8 suffix ONLY on byte-cap cut.
    Utf8Fatal,
    /// Single-byte ISO-8859-1 / Latin-1 / Windows-1252 / US-ASCII decoding.
    Windows1252,
}

/// Whether `label` is a standard WHATWG UTF-8 encoding label (`policy.ts:118-125`).
pub fn is_utf8_label(label: &str) -> bool {
    matches!(
        label.trim().to_ascii_lowercase().as_str(),
        "utf-8" | "utf8" | "unicode-1-1-utf-8" | "unicode11utf8" | "unicode20utf8" | "x-unicode20utf8"
    )
}

/// Resolve declared charset to a pure-`std` decoder or fail closed with
/// `WEB_UNSUPPORTED_CONTENT_TYPE` (`policy.ts:107-115`).
pub fn resolve_charset_decoder(charset: Option<&str>) -> Result<CharsetDecoderKind, WebError> {
    let declared = charset.unwrap_or("utf-8").trim().to_ascii_lowercase();
    if is_utf8_label(&declared) {
        return Ok(CharsetDecoderKind::Utf8Lossy);
    }
    if matches!(
        declared.as_str(),
        "us-ascii" | "ascii" | "iso-8859-1" | "iso8859-1" | "iso_8859-1" | "latin1" | "l1"
            | "windows-1252" | "cp1252" | "x-cp1252"
    ) {
        return Ok(CharsetDecoderKind::Windows1252);
    }
    // Malformed comma- or whitespace-joined declaration containing a UTF-8 label uses fatal UTF-8
    // recovery (`policy.ts:112`).
    if declared
        .split(|c: char| c.is_ascii_whitespace() || c == ',')
        .filter(|tok| !tok.is_empty())
        .any(is_utf8_label)
    {
        return Ok(CharsetDecoderKind::Utf8Fatal);
    }
    Err(WebError::new(
        WEB_UNSUPPORTED_CONTENT_TYPE,
        "supported text charset (utf-8, ascii, iso-8859-1, windows-1252)",
        format!("unsupported charset \"{declared}\""),
        "harness-web::policy::resolve_charset_decoder (upstream: packages/web/web-fetch-http/src/policy.ts:107-115)",
        "fetch a UTF-8 or supported single-byte text resource",
    ))
}

/// Decode response bytes with `decoder`, matching `provider.ts:145-154` fatal streaming suffix rules.
pub fn decode_body_bytes(
    bytes: &[u8],
    decoder: CharsetDecoderKind,
    truncated_by_bytes: bool,
) -> Result<String, WebError> {
    match decoder {
        CharsetDecoderKind::Utf8Lossy => {
            let slice = if truncated_by_bytes {
                strip_incomplete_utf8_suffix(bytes)
            } else {
                bytes
            };
            Ok(String::from_utf8_lossy(slice).into_owned())
        }
        CharsetDecoderKind::Utf8Fatal => {
            let slice = if truncated_by_bytes {
                strip_incomplete_utf8_suffix(bytes)
            } else {
                bytes
            };
            std::str::from_utf8(slice)
                .map(str::to_owned)
                .map_err(|_| {
                    WebError::new(
                        WEB_UNSUPPORTED_CONTENT_TYPE,
                        "valid UTF-8 response body for malformed charset declaration",
                        "response body is not valid UTF-8 for the malformed charset declaration",
                        "harness-web::policy::decode_body_bytes (upstream: packages/web/web-fetch-http/src/provider.ts:145-154)",
                        "serve valid UTF-8 with an explicit `charset=utf-8` header",
                    )
                })
        }
        CharsetDecoderKind::Windows1252 => Ok(decode_windows_1252(bytes)),
    }
}

fn strip_incomplete_utf8_suffix(bytes: &[u8]) -> &[u8] {
    match std::str::from_utf8(bytes) {
        Ok(_) => bytes,
        Err(err) if err.error_len().is_none() => &bytes[..err.valid_up_to()],
        Err(_) => bytes,
    }
}

fn decode_windows_1252(bytes: &[u8]) -> String {
    const CP1252_HIGH: [char; 32] = [
        '\u{20AC}', '\u{0081}', '\u{201A}', '\u{0192}', '\u{201E}', '\u{2026}', '\u{2020}',
        '\u{2021}', '\u{02C6}', '\u{2030}', '\u{0160}', '\u{2039}', '\u{0152}', '\u{008D}',
        '\u{017D}', '\u{008F}', '\u{0090}', '\u{2018}', '\u{2019}', '\u{201C}', '\u{201D}',
        '\u{2022}', '\u{2013}', '\u{2014}', '\u{02DC}', '\u{2122}', '\u{0161}', '\u{203A}',
        '\u{0153}', '\u{009D}', '\u{017E}', '\u{0178}',
    ];
    let mut out = String::with_capacity(bytes.len());
    for &b in bytes {
        if (0x80..=0x9F).contains(&b) {
            out.push(CP1252_HIGH[(b - 0x80) as usize]);
        } else {
            out.push(char::from(b));
        }
    }
    out
}

fn split_once_opt(s: &str, ch: char) -> (&str, Option<&str>) {
    match s.split_once(ch) {
        Some((l, r)) => (l, Some(r)),
        None => (s, None),
    }
}

fn is_valid_scheme(s: &str) -> bool {
    let mut bytes = s.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    first.is_ascii_alphabetic()
        && bytes.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
}

fn has_url_scheme(s: &str) -> bool {
    let Some(colon) = s.find(':') else {
        return false;
    };
    is_valid_scheme(&s[..colon])
}

fn parse_host_and_port(
    authority: &str,
    location: &'static str,
) -> Result<(String, Option<u16>), WebError> {
    if authority.starts_with('[') {
        let Some(end_bracket) = authority.find(']') else {
            return Err(WebError::new(
                WEB_INVALID_URL,
                "valid bracketed IPv6 host literal",
                "unclosed '[' in URL host",
                location,
                "enclose IPv6 addresses in matching square brackets, e.g. http://[::1]/",
            ));
        };
        let ip_inner = &authority[1..end_bracket];
        let parsed_v6: Ipv6Addr = ip_inner.parse().map_err(|_| {
            WebError::new(
                WEB_INVALID_URL,
                "valid IPv6 literal inside brackets",
                "invalid IPv6 host literal",
                location,
                "supply a valid RFC 3986 IPv6 literal",
            )
        })?;
        let rest = &authority[end_bracket + 1..];
        let port = parse_optional_port(rest, location)?;
        return Ok((format!("[{parsed_v6}]"), port));
    }

    let (host_raw, rest) = match authority.rfind(':') {
        Some(idx) => (&authority[..idx], &authority[idx..]),
        None => (authority, ""),
    };
    if host_raw.is_empty()
        || !host_raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_'))
    {
        return Err(WebError::new(
            WEB_INVALID_URL,
            "valid ASCII domain or IPv4 host",
            "malformed hostname in URL",
            location,
            "provide a valid hostname or IP literal",
        ));
    }
    let port = parse_optional_port(rest, location)?;
    Ok((host_raw.to_ascii_lowercase(), port))
}

fn parse_optional_port(rest: &str, location: &'static str) -> Result<Option<u16>, WebError> {
    if rest.is_empty() {
        return Ok(None);
    }
    let Some(digits) = rest.strip_prefix(':') else {
        return Err(WebError::new(
            WEB_INVALID_URL,
            "optional `:port` suffix",
            "unexpected characters after host",
            location,
            "use `:port` with digits 1..=65535",
        ));
    };
    if digits.is_empty() {
        return Ok(None);
    }
    if !digits.bytes().all(|b| b.is_ascii_digit()) {
        return Err(WebError::new(
            WEB_INVALID_URL,
            "numeric port in 1..=65535",
            "non-numeric port in URL",
            location,
            "use a valid numeric TCP port in 1..=65535",
        ));
    }
    let port = digits.parse::<u16>().map_err(|_| {
        WebError::new(
            WEB_INVALID_URL,
            "port in 1..=65535",
            "port out of range",
            location,
            "use a port number in 1..=65535",
        )
    })?;
    if port == 0 {
        return Err(WebError::new(
            WEB_INVALID_URL,
            "port in 1..=65535",
            "port 0 is not allowed in HTTP(S) URLs",
            location,
            "use a non-zero TCP port in 1..=65535",
        ));
    }
    Ok(Some(port))
}

fn normalize_dot_segments(path: &str) -> String {
    let trailing_slash = path.ends_with('/') || path.ends_with("/.") || path.ends_with("/..");
    let mut stack: Vec<&str> = Vec::new();
    for seg in path.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                stack.pop();
            }
            other => stack.push(other),
        }
    }
    let mut out = String::from("/");
    out.push_str(&stack.join("/"));
    if trailing_slash && !out.ends_with('/') {
        out.push('/');
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn url_validation_rejects_non_http_credentials_and_overlong_without_leaking_secrets() {
        assert_eq!(
            validate_fetch_url("file:///etc/passwd").unwrap_err().web_code(),
            WEB_INVALID_URL
        );
        assert_eq!(
            validate_fetch_url("javascript:alert(1)").unwrap_err().web_code(),
            WEB_INVALID_URL
        );

        let cred_err =
            validate_fetch_url("https://alice:super-secret-pass@example.com/p").unwrap_err();
        assert_eq!(cred_err.web_code(), WEB_BLOCKED_URL);
        assert!(!cred_err.to_string().contains("super-secret-pass"));
        assert!(!cred_err.to_string().contains("alice"));

        let overlong = format!("https://example.com/{}", "a".repeat(WEB_FETCH_MAX_URL_LENGTH));
        assert_eq!(
            validate_fetch_url(&overlong).unwrap_err().web_code(),
            WEB_INVALID_URL
        );

        // Same-origin normalization handles default ports and case
        let a = validate_fetch_url("HTTPS://Example.COM:443/a").unwrap();
        let b = validate_fetch_url("https://example.com/b").unwrap();
        let c = validate_fetch_url("https://example.com:8443/b").unwrap();
        assert!(is_same_origin(&a, &b));
        assert!(!is_same_origin(&a, &c));

        // Relative redirect resolution
        let base = validate_fetch_url("https://example.com/docs/v1/intro.html").unwrap();
        let rel = base.resolve_redirect("../v2/guide.html?x=1").unwrap();
        assert_eq!(rel.to_string(), "https://example.com/docs/v2/guide.html?x=1");
        assert!(is_same_origin(&base, &rel));
    }

    #[test]
    fn advisory_a2_resolve_redirect_handles_scheme_relative_urls() {
        let https_base = validate_fetch_url("https://example.com/a/b").unwrap();
        let resolved_https = https_base
            .resolve_redirect("//cdn.example.com/assets/app.js?v=2#top")
            .unwrap();
        assert_eq!(
            resolved_https.to_string(),
            "https://cdn.example.com/assets/app.js?v=2#top"
        );
        assert_eq!(resolved_https.scheme, "https");
        assert_eq!(resolved_https.host, "cdn.example.com");

        let http_base = validate_fetch_url("http://example.com/start").unwrap();
        let resolved_http = http_base
            .resolve_redirect("//example.com/next")
            .unwrap();
        assert_eq!(resolved_http.to_string(), "http://example.com/next");
        assert!(is_same_origin(&http_base, &resolved_http));

        // Embedded credentials in scheme-relative redirect stay blocked without leaking secrets
        let cred_err = https_base
            .resolve_redirect("//bob:secret-pw@evil.example/p")
            .unwrap_err();
        assert_eq!(cred_err.web_code(), WEB_BLOCKED_URL);
        assert!(!cred_err.to_string().contains("secret-pw"));
    }

    #[test]
    fn advisory_a4_policy_rejects_port_zero() {
        let err = validate_fetch_url("http://example.com:0/path").unwrap_err();
        assert_eq!(err.web_code(), WEB_INVALID_URL);
        assert!(err.found.contains("port 0"));

        let err_v6 = validate_fetch_url("https://[::1]:0/").unwrap_err();
        assert_eq!(err_v6.web_code(), WEB_INVALID_URL);
        assert!(err_v6.found.contains("port 0"));
    }

    #[test]
    fn private_address_policy_blocks_loopback_rfc1918_link_local_ula_and_mapped_v6() {
        for priv_url in [
            "http://localhost/admin",
            "http://api.localhost:8080/x",
            "http://printer.local/",
            "http://127.0.0.1/secret",
            "http://10.0.0.5/",
            "http://172.16.4.1/",
            "http://192.168.1.1/",
            "http://169.254.169.254/latest/meta-data",
            "http://100.64.0.1/",
            "http://[::1]/",
            "http://[fe80::1]/",
            "http://[fc00::1]/",
            "http://[::ffff:127.0.0.1]/",
        ] {
            assert!(
                validate_fetch_url_with_policy(priv_url, PrivateAddressPolicy::Allow).is_ok(),
                "Allow should accept {priv_url}"
            );
            let err = validate_fetch_url_with_policy(priv_url, PrivateAddressPolicy::Block)
                .unwrap_err();
            assert_eq!(
                err.web_code(),
                WEB_BLOCKED_URL,
                "Block must reject {priv_url}"
            );
        }

        assert!(
            validate_fetch_url_with_policy("https://93.184.216.34/", PrivateAddressPolicy::Block)
                .is_ok()
        );
        assert!(
            validate_fetch_url_with_policy("https://example.com/", PrivateAddressPolicy::Block)
                .is_ok()
        );
    }

    #[test]
    fn content_type_and_charset_resolution_match_upstream_rules() {
        assert_eq!(
            classify_content_type(Some("text/html; charset=UTF-8")),
            Some(FetchableKind::Html)
        );
        assert_eq!(
            classify_content_type(Some("application/xhtml+xml")),
            Some(FetchableKind::Html)
        );
        assert_eq!(
            classify_content_type(Some("application/problem+json; charset=\"utf-8\"")),
            Some(FetchableKind::Text)
        );
        assert_eq!(classify_content_type(Some("application/pdf")), None);
        assert_eq!(classify_content_type(None), None);

        assert_eq!(
            parse_charset(Some("text/html; charset=\"UTF-8\"")),
            Some("utf-8".to_owned())
        );
        assert_eq!(
            resolve_charset_decoder(Some("utf-8, utf-8")).unwrap(),
            CharsetDecoderKind::Utf8Fatal
        );
        assert_eq!(
            resolve_charset_decoder(Some("ebcdic-us")).unwrap_err().web_code(),
            WEB_UNSUPPORTED_CONTENT_TYPE
        );

        // Fatal UTF-8 accepts truncated trailing multibyte byte ONLY when truncated_by_bytes=true
        let cut_cjk = &"你好".as_bytes()[..4]; // 3 bytes for '你' + 1 incomplete byte of '好'
        assert_eq!(
            decode_body_bytes(cut_cjk, CharsetDecoderKind::Utf8Fatal, true).unwrap(),
            "你"
        );
        assert_eq!(
            decode_body_bytes(cut_cjk, CharsetDecoderKind::Utf8Fatal, false)
                .unwrap_err()
                .web_code(),
            WEB_UNSUPPORTED_CONTENT_TYPE
        );
    }
}
