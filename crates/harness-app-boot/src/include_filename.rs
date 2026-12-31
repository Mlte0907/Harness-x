//! Resolve an Include `path` to the absolute filename the Include plugin reads
//! (`include_filename`).
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/boot/app-boot/src/include-filename.ts:1-21`
//!     (`DRIVE_LETTER = /^[A-Za-z]:[\\/]/u`, `includeFilename(path, baseUrl, platform)`)
//! - **Node.js `node:url` semantics modeled in pure `std`**:
//!   - WHATWG URL relative resolution against `base_url` for `file:` URLs (scheme detection,
//!     `\` treated as `/` in `file:` paths, `.` / `..` / `%2e` dot-segment normalization with
//!     Windows drive-letter protection, root-relative `/...` base-drive preservation, `C|` -> `C:`
//!     unencoded drive normalization, `localhost` host normalization).
//!   - Node `fileURLToPath` checks: `file:` scheme required, POSIX host must be empty or
//!     `"localhost"`, POSIX rejects encoded `/` (`%2F`), Windows rejects encoded `/` (`%2F`) and
//!     `\` (`%5C`), Windows local `file:` URL must decode to `<drive>:...`, Windows non-empty
//!     host formats as `\\<host>\<path>`.
//! - **Blood discipline** (`blood 0.0.23`):
//!   - Zero ambient `process.platform` fallback (Invariant #3); caller passes `platform` explicitly.
//!   - Bar v2 length/segment bounds and fail-closed NUL (literal `\0` and `%00`) rejection.

use crate::bundle_platform::MAX_PLATFORM_BYTES;
use crate::error::{AppBootError, AppBootErrorCode};

/// Bar v2 cap on UTF-8 byte length of the Include `path` argument.
pub const MAX_INCLUDE_PATH_BYTES: usize = 8_192;

/// Bar v2 cap on UTF-8 byte length of the owning tree `base_url` argument.
pub const MAX_BASE_URL_BYTES: usize = 8_192;

/// Bar v2 cap on total path segments processed during normalization/resolution.
pub const MAX_INCLUDE_SEGMENTS: usize = 1_024;

const LOC_INCLUDE: &str =
    "harness-app-boot::include_filename::include_filename (upstream: packages/boot/app-boot/src/include-filename.ts:17-21)";

/// Resolve an Include `path` as DSH's Include plugin does
/// (`upstream/dsh/packages/boot/app-boot/src/include-filename.ts:17-21`):
/// - When `platform == "win32"` and `path` starts with a Windows drive-letter prefix
///   (`^[A-Za-z]:[/\\]`), normalize `path` as a Windows file path (keeping literal `%20`, `#`,
///   and `?` characters).
/// - Otherwise resolve `path` as a URL reference against `base_url`, require the resolved URL
///   scheme to be `file:`, and convert it to a platform filename following Node's `fileURLToPath`
///   rules.
pub fn include_filename(path: &str, base_url: &str, platform: &str) -> Result<String, AppBootError> {
    validate_bounded_no_nul("path", path, MAX_INCLUDE_PATH_BYTES)?;
    validate_bounded_no_nul("base_url", base_url, MAX_BASE_URL_BYTES)?;
    validate_bounded_no_nul("platform", platform, MAX_PLATFORM_BYTES)?;

    let windows = platform == "win32";
    if windows && starts_with_drive_letter_path(path) {
        return normalize_win32_drive_path(path);
    }

    let trimmed_base = trim_url_c0_space(base_url);
    let parsed_base = parse_base_url(trimmed_base)?;

    let trimmed_path = trim_url_c0_space(path);
    let resolved = resolve_to_file_url(trimmed_path, &parsed_base)?;
    file_url_to_path(&resolved, windows)
}

fn validate_bounded_no_nul(field: &str, value: &str, cap: usize) -> Result<(), AppBootError> {
    if value.len() > cap {
        return Err(AppBootError::input_too_large(
            field,
            value.len(),
            cap,
            "bytes",
            LOC_INCLUDE,
        ));
    }
    if value.as_bytes().contains(&0) {
        return Err(AppBootError::contains_nul(field, LOC_INCLUDE));
    }
    Ok(())
}

/// Match `^[A-Za-z]:[\\/]` (`include-filename.ts:6`).
fn starts_with_drive_letter_path(path: &str) -> bool {
    let bytes = path.as_bytes();
    bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && (bytes[2] == b'/' || bytes[2] == b'\\')
}

/// Normalize a Windows drive-letter file path (`C:/config/extra.yml` -> `C:\config\extra.yml`).
fn normalize_win32_drive_path(path: &str) -> Result<String, AppBootError> {
    let bytes = path.as_bytes();
    let drive = bytes[0] as char;
    let rest = &path[2..];
    let trailing_sep = rest.ends_with('/') || rest.ends_with('\\');

    let mut segments: Vec<&str> = Vec::new();
    let mut seen: usize = 0;
    for seg in rest.split(['/', '\\']) {
        seen = seen.checked_add(1).ok_or_else(|| {
            AppBootError::input_too_large(
                "path",
                usize::MAX,
                MAX_INCLUDE_SEGMENTS,
                "segments",
                LOC_INCLUDE,
            )
        })?;
        if seen > MAX_INCLUDE_SEGMENTS {
            return Err(AppBootError::input_too_large(
                "path",
                seen,
                MAX_INCLUDE_SEGMENTS,
                "segments",
                LOC_INCLUDE,
            ));
        }
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            let _ = segments.pop();
            continue;
        }
        segments.push(seg);
    }

    if segments.is_empty() {
        return Ok(format!("{drive}:\\"));
    }

    let mut out = String::with_capacity(path.len().saturating_add(2));
    out.push(drive);
    out.push(':');
    for seg in &segments {
        out.push('\\');
        out.push_str(seg);
    }
    if trailing_sep {
        out.push('\\');
    }
    Ok(out)
}

fn trim_url_c0_space(s: &str) -> &str {
    s.trim_matches(|c: char| (c as u32) <= 0x20)
}

/// Extract a valid RFC/WHATWG URL scheme prefix (`^[A-Za-z][A-Za-z0-9+.-]*:`).
/// Returns `(lowercased_scheme, rest_after_colon)`.
fn split_url_scheme(input: &str) -> Option<(String, &str)> {
    let bytes = input.as_bytes();
    if bytes.is_empty() || !bytes[0].is_ascii_alphabetic() {
        return None;
    }
    let mut idx = 1;
    while idx < bytes.len() {
        let b = bytes[idx];
        if b == b':' {
            let scheme = input[..idx].to_ascii_lowercase();
            let rest = &input[idx + 1..];
            return Some((scheme, rest));
        }
        if b.is_ascii_alphanumeric() || b == b'+' || b == b'-' || b == b'.' {
            idx += 1;
        } else {
            return None;
        }
    }
    None
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ParsedFileUrl {
    /// Lowercased ASCII host, or empty `""` for local / `localhost`.
    host: String,
    /// Raw URL path segments (percent-encoded preserved until `file_url_to_path`).
    segments: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ParsedBaseUrl {
    File(ParsedFileUrl),
    NonFile { scheme: String },
}

fn parse_base_url(base_url: &str) -> Result<ParsedBaseUrl, AppBootError> {
    let Some((scheme, rest)) = split_url_scheme(base_url) else {
        return Err(AppBootError::new(
            AppBootErrorCode::InvalidBaseUrl,
            "Invalid base URL",
            "absolute URL with valid scheme (e.g. file:///app/cordis.yml)",
            format!("base_url without valid scheme ({} bytes)", base_url.len()),
            LOC_INCLUDE,
        ));
    };

    if scheme == "file" {
        let file_url = parse_absolute_file_url_rest(rest, AppBootErrorCode::InvalidBaseUrl)?;
        return Ok(ParsedBaseUrl::File(file_url));
    }

    // Special network schemes require `//` (or `\\`) and a non-empty host in WHATWG URLs.
    if matches!(
        scheme.as_str(),
        "http" | "https" | "ws" | "wss" | "ftp"
    ) {
        let after_slashes = strip_two_slashes(rest).ok_or_else(|| {
            AppBootError::new(
                AppBootErrorCode::InvalidBaseUrl,
                "Invalid base URL",
                "special base URL with authority host",
                format!("scheme `{scheme}:` missing authority"),
                LOC_INCLUDE,
            )
        })?;
        let authority = take_until_path_query_frag(after_slashes);
        if authority.is_empty() {
            return Err(AppBootError::new(
                AppBootErrorCode::InvalidBaseUrl,
                "Invalid base URL",
                "special base URL with non-empty host",
                format!("scheme `{scheme}:` had empty authority"),
                LOC_INCLUDE,
            ));
        }
    }

    Ok(ParsedBaseUrl::NonFile { scheme })
}

fn resolve_to_file_url(
    input: &str,
    base: &ParsedBaseUrl,
) -> Result<ParsedFileUrl, AppBootError> {
    if let Some((scheme, rest)) = split_url_scheme(input) {
        if scheme != "file" {
            return Err(AppBootError::new(
                AppBootErrorCode::UnsupportedIncludeScheme,
                "The URL must be of scheme file",
                "resolved Include URL scheme `file`",
                format!("resolved scheme `{scheme}`"),
                LOC_INCLUDE,
            ));
        }
        // `file:` with leading slash/backslash is independent of base; bare `file:rel` inherits
        // a `file:` base unless `rel` begins with a Windows drive letter (`C:/...`).
        let starts_slash = rest.starts_with('/') || rest.starts_with('\\');
        if starts_slash || starts_with_url_drive_letter_prefix(rest) {
            return parse_absolute_file_url_rest(rest, AppBootErrorCode::InvalidIncludePath);
        }
        return match base {
            ParsedBaseUrl::File(base_file) => {
                resolve_relative_against_file_base(rest, base_file)
            }
            ParsedBaseUrl::NonFile { .. } => {
                parse_absolute_file_url_rest(rest, AppBootErrorCode::InvalidIncludePath)
            }
        };
    }

    let base_file = match base {
        ParsedBaseUrl::File(file) => file,
        ParsedBaseUrl::NonFile { scheme } => {
            return Err(AppBootError::new(
                AppBootErrorCode::UnsupportedIncludeScheme,
                "The URL must be of scheme file",
                "resolved Include URL scheme `file`",
                format!("resolved scheme `{scheme}` inherited from base_url"),
                LOC_INCLUDE,
            ));
        }
    };

    // Protocol-relative URL (`//host/path` or `\\host\path`)
    if let Some(after_slashes) = strip_two_slashes(input) {
        return parse_file_authority_and_path(after_slashes, AppBootErrorCode::InvalidIncludePath);
    }

    // Root-relative path (`/foo` or `\foo`)
    if let Some(after_slash) = strip_one_slash(input) {
        let raw_path = strip_query_and_fragment(after_slash);
        let mut segments = Vec::new();
        // WHATWG URL spec: for a `file:` base with empty host and a leading Windows drive letter,
        // a root-relative path preserves the base drive unless the input itself begins with a
        // Windows drive letter (`/C:/...`).
        if base_file.host.is_empty()
            && !starts_with_url_drive_letter_prefix(raw_path)
            && base_file
                .segments
                .first()
                .is_some_and(|seg| is_normalized_windows_drive_letter(seg))
        {
            if let Some(drive) = base_file.segments.first() {
                segments.push(drive.clone());
            }
        }
        append_url_path_segments(&mut segments, raw_path, AppBootErrorCode::InvalidIncludePath)?;
        if segments.is_empty() {
            segments.push(String::new());
        }
        return Ok(ParsedFileUrl {
            host: base_file.host.clone(),
            segments,
        });
    }

    resolve_relative_against_file_base(input, base_file)
}

fn resolve_relative_against_file_base(
    relative: &str,
    base_file: &ParsedFileUrl,
) -> Result<ParsedFileUrl, AppBootError> {
    let raw_path = strip_query_and_fragment(relative);
    if raw_path.is_empty() {
        return Ok(base_file.clone());
    }

    let mut segments = base_file.segments.clone();
    // Shorten base path by dropping the filename (or trailing empty segment), while protecting
    // a sole leading Windows drive letter (`file:///D:` + `./extra.yml` -> `file:///D:/extra.yml`).
    if segments.len() > 1
        || (segments.len() == 1 && !is_normalized_windows_drive_letter(&segments[0]))
    {
        let _ = segments.pop();
    }

    append_url_path_segments(&mut segments, raw_path, AppBootErrorCode::InvalidIncludePath)?;
    if segments.is_empty() {
        segments.push(String::new());
    }

    Ok(ParsedFileUrl {
        host: base_file.host.clone(),
        segments,
    })
}

fn parse_absolute_file_url_rest(
    rest: &str,
    err_code: AppBootErrorCode,
) -> Result<ParsedFileUrl, AppBootError> {
    if let Some(after_two) = strip_two_slashes(rest) {
        return parse_file_authority_and_path(after_two, err_code);
    }

    let trimmed = strip_one_slash(rest).unwrap_or(rest);
    let raw_path = strip_query_and_fragment(trimmed);
    let mut segments = Vec::new();
    append_url_path_segments(&mut segments, raw_path, err_code)?;
    if segments.is_empty() {
        segments.push(String::new());
    }
    Ok(ParsedFileUrl {
        host: String::new(),
        segments,
    })
}

fn parse_file_authority_and_path(
    after_two_slashes: &str,
    err_code: AppBootErrorCode,
) -> Result<ParsedFileUrl, AppBootError> {
    // `file:///...` (empty authority) or `file://\...`
    if let Some(after_third) = strip_one_slash(after_two_slashes) {
        let raw_path = strip_query_and_fragment(after_third);
        let mut segments = Vec::new();
        append_url_path_segments(&mut segments, raw_path, err_code)?;
        if segments.is_empty() {
            segments.push(String::new());
        }
        return Ok(ParsedFileUrl {
            host: String::new(),
            segments,
        });
    }

    // Split host from path/query/fragment.
    let split_idx = after_two_slashes
        .find(['/', '\\', '?', '#'])
        .unwrap_or(after_two_slashes.len());
    let raw_host = &after_two_slashes[..split_idx];
    let remainder = &after_two_slashes[split_idx..];

    // Special case: `file://C:/...` (Windows drive letter directly after `//` has empty host).
    if is_windows_drive_letter_segment(raw_host) {
        let raw_path = strip_query_and_fragment(after_two_slashes);
        let mut segments = Vec::new();
        append_url_path_segments(&mut segments, raw_path, err_code)?;
        if segments.is_empty() {
            segments.push(String::new());
        }
        return Ok(ParsedFileUrl {
            host: String::new(),
            segments,
        });
    }

    let host = normalize_file_host(raw_host, err_code)?;
    let path_after_slash = strip_one_slash(remainder).unwrap_or("");
    let raw_path = strip_query_and_fragment(path_after_slash);

    let mut segments = Vec::new();
    append_url_path_segments(&mut segments, raw_path, err_code)?;
    if segments.is_empty() {
        segments.push(String::new());
    }
    Ok(ParsedFileUrl { host, segments })
}

fn normalize_file_host(raw_host: &str, err_code: AppBootErrorCode) -> Result<String, AppBootError> {
    if raw_host.is_empty() {
        return Ok(String::new());
    }
    // WHATWG rejects userinfo (`@`), ports (`:`), whitespace, or non-ASCII (unsupported IDNA in
    // pure std) in `file:` authority hosts.
    for b in raw_host.bytes() {
        if !(b.is_ascii_alphanumeric() || b == b'-' || b == b'.' || b == b'_') {
            return Err(AppBootError::new(
                err_code,
                "Invalid file URL host",
                "empty host, localhost, or ASCII UNC hostname without userinfo or port",
                format!("unsupported host syntax ({} bytes)", raw_host.len()),
                LOC_INCLUDE,
            ));
        }
    }
    let lowered = raw_host.to_ascii_lowercase();
    if lowered == "localhost" {
        Ok(String::new())
    } else {
        Ok(lowered)
    }
}

fn append_url_path_segments(
    segments: &mut Vec<String>,
    raw_path: &str,
    err_code: AppBootErrorCode,
) -> Result<(), AppBootError> {
    if raw_path.is_empty() {
        return Ok(());
    }

    let parts: Vec<&str> = raw_path.split(['/', '\\']).collect();
    let total_check = segments
        .len()
        .checked_add(parts.len())
        .ok_or_else(|| {
            AppBootError::input_too_large(
                "path",
                usize::MAX,
                MAX_INCLUDE_SEGMENTS,
                "segments",
                LOC_INCLUDE,
            )
        })?;
    if total_check > MAX_INCLUDE_SEGMENTS {
        return Err(AppBootError::input_too_large(
            "path",
            total_check,
            MAX_INCLUDE_SEGMENTS,
            "segments",
            LOC_INCLUDE,
        ));
    }

    let last_idx = parts.len().saturating_sub(1);
    for (idx, part) in parts.iter().enumerate() {
        let is_last = idx == last_idx;
        if is_double_dot_segment(part) {
            if segments.len() > 1
                || (segments.len() == 1 && !is_normalized_windows_drive_letter(&segments[0]))
            {
                let _ = segments.pop();
            }
            if is_last {
                segments.push(String::new());
            }
            continue;
        }
        if is_single_dot_segment(part) {
            if is_last {
                segments.push(String::new());
            }
            continue;
        }
        if segments.is_empty() && is_windows_drive_letter_segment(part) {
            let drive = part.as_bytes()[0] as char;
            segments.push(format!("{drive}:"));
            continue;
        }
        if segments.len() >= MAX_INCLUDE_SEGMENTS {
            return Err(AppBootError::input_too_large(
                "path",
                segments.len().saturating_add(1),
                MAX_INCLUDE_SEGMENTS,
                "segments",
                LOC_INCLUDE,
            ));
        }
        segments.push((*part).to_string());
    }

    // Keep error code available for future URL path checks without unused warnings.
    let _ = err_code;
    Ok(())
}

fn file_url_to_path(url: &ParsedFileUrl, windows: bool) -> Result<String, AppBootError> {
    if !windows && !url.host.is_empty() {
        return Err(AppBootError::new(
            AppBootErrorCode::InvalidIncludePath,
            "File URL host must be \"localhost\" or empty",
            "empty or localhost file URL host on POSIX",
            format!("non-local host ({} bytes)", url.host.len()),
            LOC_INCLUDE,
        ));
    }

    let mut decoded_segments = Vec::with_capacity(url.segments.len());
    for seg in &url.segments {
        let decoded = percent_decode_file_segment(seg, windows)?;
        decoded_segments.push(decoded);
    }

    if !windows {
        let mut out = String::new();
        for seg in &decoded_segments {
            out.push('/');
            out.push_str(seg);
        }
        if out.is_empty() {
            out.push('/');
        }
        return Ok(out);
    }

    // Windows UNC path (`file://server/share/...` -> `\\server\share\...`)
    if !url.host.is_empty() {
        let mut out = String::new();
        out.push_str("\\\\");
        out.push_str(&url.host);
        for seg in &decoded_segments {
            out.push('\\');
            out.push_str(seg);
        }
        return Ok(out);
    }

    // Windows local file path (`file:///C:/dir/a.yml` -> `C:\dir\a.yml`)
    let joined = decoded_segments.join("\\");
    let bytes = joined.as_bytes();
    if bytes.len() < 2 || !bytes[0].is_ascii_alphabetic() || bytes[1] != b':' {
        return Err(AppBootError::new(
            AppBootErrorCode::InvalidIncludePath,
            "File URL path must be absolute",
            "Windows drive letter prefix `<letter>:` in decoded file: URL path",
            "decoded Windows file: URL path lacked a drive letter",
            LOC_INCLUDE,
        ));
    }
    Ok(joined)
}

fn percent_decode_file_segment(segment: &str, windows: bool) -> Result<String, AppBootError> {
    let bytes = segment.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let Some(&hi) = bytes.get(i + 1) else {
                return Err(invalid_percent_escape());
            };
            let Some(&lo) = bytes.get(i + 2) else {
                return Err(invalid_percent_escape());
            };
            let Some(h) = hex_val(hi) else {
                return Err(invalid_percent_escape());
            };
            let Some(l) = hex_val(lo) else {
                return Err(invalid_percent_escape());
            };
            let byte = (h << 4) | l;
            if byte == 0 {
                return Err(AppBootError::contains_nul("path", LOC_INCLUDE));
            }
            if byte == b'/' || (windows && byte == b'\\') {
                return Err(AppBootError::new(
                    AppBootErrorCode::InvalidIncludePath,
                    if windows {
                        "File URL path must not include encoded \\ or / characters"
                    } else {
                        "File URL path must not include encoded / characters"
                    },
                    "file URL path without encoded path separator",
                    "encoded separator byte in file URL segment",
                    LOC_INCLUDE,
                ));
            }
            out.push(byte);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }

    String::from_utf8(out).map_err(|_| {
        AppBootError::new(
            AppBootErrorCode::InvalidIncludePath,
            "URI malformed",
            "valid UTF-8 after percent-decoding file URL path",
            "invalid UTF-8 byte sequence after percent-decoding",
            LOC_INCLUDE,
        )
    })
}

fn invalid_percent_escape() -> AppBootError {
    AppBootError::new(
        AppBootErrorCode::InvalidIncludePath,
        "URI malformed",
        "valid %HH hexadecimal escape in file URL path",
        "malformed percent escape in file URL segment",
        LOC_INCLUDE,
    )
}

const fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn strip_one_slash(s: &str) -> Option<&str> {
    s.strip_prefix('/').or_else(|| s.strip_prefix('\\'))
}

fn strip_two_slashes(s: &str) -> Option<&str> {
    let after_first = strip_one_slash(s)?;
    strip_one_slash(after_first)
}

fn take_until_path_query_frag(s: &str) -> &str {
    let end = s.find(['/', '\\', '?', '#']).unwrap_or(s.len());
    &s[..end]
}

fn strip_query_and_fragment(s: &str) -> &str {
    let end = s.find(['?', '#']).unwrap_or(s.len());
    &s[..end]
}

fn is_single_dot_segment(seg: &str) -> bool {
    seg == "." || seg.eq_ignore_ascii_case("%2e")
}

fn is_double_dot_segment(seg: &str) -> bool {
    seg == ".."
        || seg.eq_ignore_ascii_case(".%2e")
        || seg.eq_ignore_ascii_case("%2e.")
        || seg.eq_ignore_ascii_case("%2e%2e")
}

/// Match `^[A-Za-z][:|]$` (unencoded WHATWG Windows drive letter segment).
fn is_windows_drive_letter_segment(seg: &str) -> bool {
    let b = seg.as_bytes();
    b.len() == 2 && b[0].is_ascii_alphabetic() && (b[1] == b':' || b[1] == b'|')
}

/// Match `^[A-Za-z]:$` (normalized Windows drive letter segment).
fn is_normalized_windows_drive_letter(seg: &str) -> bool {
    let b = seg.as_bytes();
    b.len() == 2 && b[0].is_ascii_alphabetic() && b[1] == b':'
}

/// Check whether `s` starts with a Windows drive letter segment (`[A-Za-z][:|]`) followed by
/// end-of-string, `/`, `\`, `?`, or `#`.
fn starts_with_url_drive_letter_prefix(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() < 2 || !b[0].is_ascii_alphabetic() || (b[1] != b':' && b[1] != b'|') {
        return false;
    }
    b.len() == 2 || matches!(b[2], b'/' | b'\\' | b'?' | b'#')
}
