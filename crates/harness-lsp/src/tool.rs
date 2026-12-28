//! Pure `tool-lsp` argument validation, one-based<->zero-based UTF-16 coordinate conversion,
//! `file:` URI relativization, location/hover formatting & capping, and UI call presentation.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/lsp/tool-lsp/src/index.ts:43-69,103-112,169-189,235-245`
//!     (`name`, `inject`, `DEFAULT_LSP_TOOL_TIMEOUT_MS`, `LSP_PROMPT_TEXT`, `Config`,
//!     `LSP_WORKSPACE_REQUIRED`, `assertPositiveInteger`, `assertTimer`)
//!   - `upstream/dsh/packages/core/system-prompt/src/index.ts:213`
//!     (`SECTION_ORDERS.TOOL_LSP = 2200`)
//!   - `upstream/dsh/packages/lsp/tool-lsp/src/render.ts:1-193`
//!     (`DEFAULT_MAX_LOCATIONS`, `DEFAULT_MAX_RESULT_CHARS`, `parseLspArgs`, `formatLocations`,
//!     `formatHover`, `boundResult`, `renderUri`, `presentLspCall`)
//!   - `upstream/dsh/packages/lsp/tool-lsp/tests/render.spec.ts:1-172`
//!   - `upstream/dsh/packages/lsp/tool-lsp/tests/tool-lsp.spec.ts:1-271`
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/traps.txt:19-28` (checked arithmetic, UTF-8 char-boundary-safe
//!     truncation, path segment depth cap, zero panics on empty/extreme/non-ASCII inputs)
//!   - `AGENTS.md` §6 (manual `Debug` redacts file paths and call titles; errors never echo raw
//!     paths or hover payloads)

use std::collections::HashMap;
use std::fmt;

use crate::error::{LspError, LspErrorCode};
use crate::json::LspJson;
use crate::protocol::MAX_TIMER_DELAY_MS;
use crate::seam::{
    LspHover, LspLocation, LspOperation, LspPosition, LspQueryResult, MAX_PATH_BYTES,
    MAX_URI_BYTES,
};

/// Cordis plugin name matching `tool-lsp/src/index.ts:43`.
pub const TOOL_PLUGIN_NAME: &str = "tool-lsp";

/// Registered model-facing tool name matching `tool-lsp/src/index.ts:110`.
pub const TOOL_NAME: &str = "lsp";

/// Required Cordis services matching `tool-lsp/src/index.ts:46`.
pub const TOOL_INJECT_SERVICES: [&str; 4] = ["tools", "lsp", "systemPrompt", "workingDirectory"];

/// System-prompt section identifier matching `tool-lsp/src/index.ts:103`.
pub const TOOL_PROMPT_SECTION_NAME: &str = "tool:lsp";

/// Central prompt-section order token matching `tool-lsp/src/index.ts:104`.
pub const TOOL_PROMPT_SECTION_ORDER_NAME: &str = "TOOL_LSP";

/// Numeric section order matching `SECTION_ORDERS.TOOL_LSP`
/// (`upstream/dsh/packages/core/system-prompt/src/index.ts:213`).
pub const TOOL_PROMPT_SECTION_ORDER: i32 = 2200;

/// Stable system-prompt guidance text matching `tool-lsp/src/index.ts:52-53`.
pub const LSP_PROMPT_TEXT: &str = "Use search/read for ordinary navigation. Use lsp when textual matches are ambiguous or before a change requires precise definitions, implementations, or references. Positions are one-based line and character (UTF-16) at the cursor; an off-symbol position may return no results. findReferences always includes the declaration.";

/// System-prompt retirement notice matching `tool-lsp/src/index.ts:106`.
pub const LSP_PROMPT_RETIREMENT: &str =
    "The lsp tool is no longer available. Its guidance no longer applies.";

/// Default cap on rendered locations before an omission marker (`render.ts:19`).
pub const DEFAULT_MAX_LOCATIONS: usize = 100;

/// Default cap on complete rendered tool result characters (`render.ts:22`).
pub const DEFAULT_MAX_RESULT_CHARS: usize = 16_000;

/// Default tool-call timeout budget in ms (`tool-lsp/src/index.ts:49`).
pub const DEFAULT_LSP_TOOL_TIMEOUT_MS: u64 = 60_000;

/// Hard upper bound for configured `max_locations` (DoS cap).
pub const MAX_CONFIGURED_LOCATIONS: usize = 100_000;

/// Hard upper bound for configured `max_result_chars` (DoS cap).
pub const MAX_CONFIGURED_RESULT_CHARS: usize = 1_000_000;

/// Maximum path segment depth accepted when normalizing `file:` URIs (Bar v2 depth cap).
pub const MAX_URI_PATH_SEGMENTS: usize = 1_024;

/// Largest exact integer representable in IEEE-754 f64 (`Number.MAX_SAFE_INTEGER`).
const MAX_SAFE_F64_INT: f64 = 9_007_199_254_740_991.0;

/// Validated `tool-lsp` plugin configuration (`tool-lsp/src/index.ts:56-69`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ToolLspConfig {
    /// Largest number of rendered locations before an omission marker (default 100).
    pub max_locations: usize,
    /// Largest complete rendered result in characters, including truncation notice (default 16000).
    pub max_result_chars: usize,
    /// Tool-call timeout budget in ms (default 60000).
    pub timeout_ms: u64,
}

impl Default for ToolLspConfig {
    fn default() -> Self {
        Self {
            max_locations: DEFAULT_MAX_LOCATIONS,
            max_result_chars: DEFAULT_MAX_RESULT_CHARS,
            timeout_ms: DEFAULT_LSP_TOOL_TIMEOUT_MS,
        }
    }
}

impl ToolLspConfig {
    /// Validate configuration bounds fail-closed (`tool-lsp/src/index.ts:98-100,235-245`).
    pub fn validate(&self) -> Result<(), LspError> {
        let location =
            "harness-lsp::tool::ToolLspConfig::validate (upstream: tool-lsp/src/index.ts:235-245)";
        if self.max_locations == 0 || self.max_locations > MAX_CONFIGURED_LOCATIONS {
            return Err(LspError::new(
                LspErrorCode::LspInvalidConfig,
                "tool-lsp: maxLocations must be a positive integer",
                format!("1..={MAX_CONFIGURED_LOCATIONS}"),
                format!("{}", self.max_locations),
                location,
                "configure maxLocations within 1..=MAX_CONFIGURED_LOCATIONS",
            ));
        }
        if self.max_result_chars == 0 || self.max_result_chars > MAX_CONFIGURED_RESULT_CHARS {
            return Err(LspError::new(
                LspErrorCode::LspInvalidConfig,
                "tool-lsp: maxResultChars must be a positive integer",
                format!("1..={MAX_CONFIGURED_RESULT_CHARS}"),
                format!("{}", self.max_result_chars),
                location,
                "configure maxResultChars within 1..=MAX_CONFIGURED_RESULT_CHARS",
            ));
        }
        if self.timeout_ms == 0 || self.timeout_ms > MAX_TIMER_DELAY_MS {
            return Err(LspError::new(
                LspErrorCode::LspInvalidConfig,
                format!(
                    "tool-lsp: timeoutMs must be a positive integer no greater than {MAX_TIMER_DELAY_MS}"
                ),
                format!("1..={MAX_TIMER_DELAY_MS} ms"),
                format!("{} ms", self.timeout_ms),
                location,
                "configure timeoutMs within 1..=MAX_TIMER_DELAY_MS",
            ));
        }
        Ok(())
    }
}

/// Raw model-supplied arguments to the `lsp` tool (`render.ts:33-38`).
///
/// Manual `Debug` redacts `file_path`.
#[derive(Clone, PartialEq)]
pub struct LspToolArgs {
    /// Raw operation name.
    pub operation: String,
    /// Target file path.
    pub file_path: String,
    /// Raw one-based line number (floating-point to mirror JS `number` validation).
    pub line: f64,
    /// Raw one-based UTF-16 column number.
    pub character: f64,
}

impl fmt::Debug for LspToolArgs {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LspToolArgs")
            .field("operation", &self.operation)
            .field("file_path_bytes", &self.file_path.len())
            .field("line", &self.line)
            .field("character", &self.character)
            .finish()
    }
}

/// Validated `lsp` tool arguments with zero-based UTF-16 cursor coordinates (`render.ts:25-30`).
///
/// Manual `Debug` redacts `file_path`.
#[derive(Clone, PartialEq, Eq)]
pub struct LspToolInput {
    /// Validated closed operation.
    pub operation: LspOperation,
    /// Validated non-empty file path.
    pub file_path: String,
    /// Zero-based UTF-16 position converted from one-based model coordinates.
    pub position: LspPosition,
}

impl fmt::Debug for LspToolInput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LspToolInput")
            .field("operation", &self.operation)
            .field("file_path_bytes", &self.file_path.len())
            .field("position", &self.position)
            .finish()
    }
}

/// Validate and convert raw [`LspToolArgs`] fail-closed (`render.ts:48-74`).
pub fn parse_lsp_args(args: &LspToolArgs) -> Result<LspToolInput, LspError> {
    let location =
        "harness-lsp::tool::parse_lsp_args (upstream: tool-lsp/src/render.ts:48-74)";
    let Some(operation) = LspOperation::parse(&args.operation) else {
        return Err(LspError::new(
            LspErrorCode::InvalidArgs,
            "operation must be one of goToDefinition, findReferences, goToImplementation, hover",
            "goToDefinition | findReferences | goToImplementation | hover",
            format!("unrecognized operation ({} bytes)", args.operation.len()),
            location,
            "pass one of the four supported LSP operations",
        ));
    };
    validate_file_path(&args.file_path, location)?;
    let line = parse_one_based_f64(args.line, "line", location)?;
    let character = parse_one_based_f64(args.character, "character", location)?;
    Ok(LspToolInput {
        operation,
        file_path: args.file_path.clone(),
        position: LspPosition {
            line: line.checked_sub(1).ok_or_else(|| {
                LspError::new(
                    LspErrorCode::InvalidArgs,
                    "line must be a positive integer (one-based)",
                    "integer >= 1",
                    "underflow",
                    location,
                    "supply a one-based positive integer line",
                )
            })?,
            character: character.checked_sub(1).ok_or_else(|| {
                LspError::new(
                    LspErrorCode::InvalidArgs,
                    "character must be a positive integer (one-based)",
                    "integer >= 1",
                    "underflow",
                    location,
                    "supply a one-based positive integer character",
                )
            })?,
        },
    })
}

/// Validate and convert an untrusted JSON object payload into [`LspToolInput`] fail-closed
/// (`tool-lsp/src/index.ts:112-123`, `render.ts:48-74`).
pub fn parse_lsp_args_json(raw: &LspJson) -> Result<LspToolInput, LspError> {
    let location =
        "harness-lsp::tool::parse_lsp_args_json (upstream: tool-lsp/src/render.ts:48-74)";
    let Some(obj) = raw.as_object() else {
        return Err(LspError::new(
            LspErrorCode::InvalidArgs,
            "lsp tool arguments must be a JSON object",
            "JSON object with operation, file_path, line, character",
            raw.kind_name(),
            location,
            "pass a JSON object with required lsp tool parameters",
        ));
    };
    let Some(op_str) = obj.get("operation").and_then(LspJson::as_str) else {
        return Err(LspError::new(
            LspErrorCode::InvalidArgs,
            "operation must be one of goToDefinition, findReferences, goToImplementation, hover",
            "string operation",
            "missing or non-string operation",
            location,
            "supply a valid operation string",
        ));
    };
    let Some(operation) = LspOperation::parse(op_str) else {
        return Err(LspError::new(
            LspErrorCode::InvalidArgs,
            "operation must be one of goToDefinition, findReferences, goToImplementation, hover",
            "goToDefinition | findReferences | goToImplementation | hover",
            format!("unrecognized operation ({} bytes)", op_str.len()),
            location,
            "pass one of the four supported LSP operations",
        ));
    };
    let Some(file_path) = obj.get("file_path").and_then(LspJson::as_str) else {
        return Err(LspError::new(
            LspErrorCode::InvalidArgs,
            "file_path must be a non-empty string",
            "non-empty string file_path",
            "missing or non-string file_path",
            location,
            "supply a non-empty file_path string",
        ));
    };
    validate_file_path(file_path, location)?;
    let line = parse_one_based_json(obj.get("line"), "line", location)?;
    let character = parse_one_based_json(obj.get("character"), "character", location)?;
    Ok(LspToolInput {
        operation,
        file_path: file_path.to_owned(),
        position: LspPosition {
            line: line.saturating_sub(1),
            character: character.saturating_sub(1),
        },
    })
}

/// Require a session workspace root for `tool-lsp` execution (`tool-lsp/src/index.ts:185-188`).
pub fn require_workspace_root(workspace_root: Option<&str>) -> Result<&str, LspError> {
    let location =
        "harness-lsp::tool::require_workspace_root (upstream: tool-lsp/src/index.ts:185-188)";
    let Some(root) = workspace_root else {
        return Err(LspError::new(
            LspErrorCode::LspWorkspaceRequired,
            "the lsp tool requires a session workspace cwd",
            "present session workspace root",
            "missing workspace root",
            location,
            "run the lsp tool inside a session with a configured workspace directory",
        ));
    };
    if root.trim().is_empty() || root.len() > MAX_PATH_BYTES || root.contains('\0') {
        return Err(LspError::new(
            LspErrorCode::LspWorkspaceRequired,
            "the lsp tool requires a valid non-empty session workspace cwd",
            format!("non-empty path without NUL (<= {MAX_PATH_BYTES} bytes)"),
            format!("{} bytes", root.len()),
            location,
            "supply a valid bounded session workspace directory",
        ));
    }
    Ok(root)
}

fn validate_file_path(file_path: &str, location: &'static str) -> Result<(), LspError> {
    if file_path.trim().is_empty()
        || file_path.len() > MAX_PATH_BYTES
        || file_path.contains('\0')
    {
        return Err(LspError::new(
            LspErrorCode::InvalidArgs,
            "file_path must be a non-empty string",
            format!("non-empty path without NUL (<= {MAX_PATH_BYTES} bytes)"),
            format!("{} bytes", file_path.len()),
            location,
            "supply a bounded non-empty file_path",
        ));
    }
    Ok(())
}

fn parse_one_based_f64(value: f64, name: &str, location: &'static str) -> Result<u64, LspError> {
    if !value.is_finite() || value.fract() != 0.0 || value < 1.0 || value > MAX_SAFE_F64_INT {
        return Err(LspError::new(
            LspErrorCode::InvalidArgs,
            format!("{name} must be a positive integer (one-based)"),
            format!("finite integer in 1..={MAX_SAFE_F64_INT:.0}"),
            format!("invalid {name} coordinate"),
            location,
            "supply a positive one-based integer coordinate",
        ));
    }
    Ok(value as u64)
}

fn parse_one_based_json(
    value: Option<&LspJson>,
    name: &str,
    location: &'static str,
) -> Result<u64, LspError> {
    match value {
        Some(LspJson::Int(n)) if *n >= 1 => u64::try_from(*n).map_err(|_| {
            LspError::new(
                LspErrorCode::InvalidArgs,
                format!("{name} must be a positive integer (one-based)"),
                "positive integer >= 1",
                "out of range",
                location,
                "supply a positive one-based integer coordinate",
            )
        }),
        _ => Err(LspError::new(
            LspErrorCode::InvalidArgs,
            format!("{name} must be a positive integer (one-based)"),
            "positive integer >= 1",
            value.map_or("missing", LspJson::kind_name),
            location,
            "supply a positive one-based integer coordinate",
        )),
    }
}

/// Render a locations result grouped by file, converting zero-based positions back to one-based
/// `path:line:character` lines, applying `max_locations` omission and `max_result_chars`
/// character-boundary-safe truncation (`render.ts:87-111`).
pub fn format_locations(
    locations: &[LspLocation],
    workspace_uri: &str,
    max_locations: usize,
    max_result_chars: usize,
) -> String {
    if locations.is_empty() {
        return bound_result("No results.", max_result_chars, "locations");
    }
    let shown_len = locations.len().min(max_locations);
    let omitted = locations.len().saturating_sub(shown_len);

    // Preserve first-seen file insertion order while grouping entries per file (matches JS Map).
    let mut group_indices: HashMap<String, usize> = HashMap::new();
    let mut groups: Vec<Vec<String>> = Vec::new();
    for loc in &locations[..shown_len] {
        let path = render_uri(&loc.uri, workspace_uri);
        let line = loc.range.start.line.saturating_add(1);
        let character = loc.range.start.character.saturating_add(1);
        let entry = format!("{path}:{line}:{character}");
        if let Some(&idx) = group_indices.get(&path) {
            groups[idx].push(entry);
        } else {
            let idx = groups.len();
            group_indices.insert(path, idx);
            groups.push(vec![entry]);
        }
    }

    let mut lines: Vec<String> = Vec::with_capacity(shown_len.saturating_add(1));
    for group in groups {
        lines.extend(group);
    }
    if omitted > 0 {
        let plural = if omitted == 1 { "" } else { "s" };
        lines.push(format!(
            "\u{2026} {omitted} more location{plural} omitted (limit {max_locations})."
        ));
    }
    bound_result(&lines.join("\n"), max_result_chars, "locations")
}

/// Render a hover result, applying `max_result_chars` truncation last (`render.ts:119-122`).
pub fn format_hover(hover: Option<&LspHover>, max_result_chars: usize) -> String {
    let text = match hover {
        None => "No hover information.",
        Some(h) => h.contents.as_str(),
    };
    bound_result(text, max_result_chars, "hover")
}

/// Render any closed [`LspQueryResult`] using validated [`ToolLspConfig`]
/// (`tool-lsp/src/index.ts:169-179`).
pub fn render_query_result(
    result: &LspQueryResult,
    config: &ToolLspConfig,
) -> Result<String, LspError> {
    config.validate()?;
    Ok(match result {
        LspQueryResult::Locations {
            locations,
            resolved_workspace_uri,
        } => format_locations(
            locations,
            resolved_workspace_uri,
            config.max_locations,
            config.max_result_chars,
        ),
        LspQueryResult::Hover { hover } => format_hover(hover.as_ref(), config.max_result_chars),
    })
}

/// Bound a rendered result to `max_chars` Unicode scalar characters, including the truncation
/// notice (`render.ts:125-130`). Never splits a UTF-8 scalar or panics on small `max_chars`.
pub fn bound_result(text: &str, max_chars: usize, label: &str) -> String {
    if text.chars().count() <= max_chars {
        return text.to_owned();
    }
    let notice = format!("\n\u{2026} {label} truncated (limit {max_chars} characters).");
    let notice_chars = notice.chars().count();
    if notice_chars >= max_chars {
        return notice.chars().take(max_chars).collect();
    }
    let keep = max_chars.saturating_sub(notice_chars);
    let mut out: String = text.chars().take(keep).collect();
    out.push_str(&notice);
    out
}

/// Resolve a location URI relative to `workspace_uri` without using host OS path rules
/// (`render.ts:135-172`, `render.spec.ts:46-108`).
///
/// A valid `file:` URI inside `workspace_uri` becomes workspace-relative (with `/` separators);
/// outside it becomes a URI-derived absolute path; non-`file:` and malformed URIs stay verbatim.
pub fn render_uri(uri: &str, workspace_uri: &str) -> String {
    if !uri.starts_with("file:") {
        return uri.to_owned();
    }
    let Some(target) = parse_file_url(uri) else {
        return uri.to_owned();
    };
    let Some(workspace) = parse_file_url(workspace_uri) else {
        return uri.to_owned();
    };

    let windows_world = !workspace.host.is_empty() || is_windows_drive_pathname(&workspace.pathname);
    let target_windows_world =
        windows_world && (!target.host.is_empty() || is_windows_drive_pathname(&target.pathname));

    let Some(workspace_path) = file_url_to_path(&workspace, windows_world) else {
        return uri.to_owned();
    };
    let Some(target_path) = file_url_to_path(&target, target_windows_world) else {
        return uri.to_owned();
    };

    if windows_world != target_windows_world {
        return target_path.display_forward_slash();
    }

    match workspace_path.relativize(&target_path) {
        Some(rel) => rel,
        None => target_path.display_forward_slash(),
    }
}

struct ParsedFileUrl<'a> {
    host: &'a str,
    pathname: &'a str,
}

fn parse_file_url(raw: &str) -> Option<ParsedFileUrl<'_>> {
    if raw.len() > MAX_URI_BYTES {
        return None;
    }
    let rest = raw.strip_prefix("file://").or_else(|| {
        if raw
            .as_bytes()
            .get(..7)
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case(b"file://"))
        {
            Some(&raw[7..])
        } else {
            None
        }
    })?;
    // Strip query / fragment if present.
    let before_qf = match rest.find(['?', '#']) {
        Some(idx) => &rest[..idx],
        None => rest,
    };
    let (raw_host, pathname) = match before_qf.find('/') {
        Some(idx) => (&before_qf[..idx], &before_qf[idx..]),
        None => (before_qf, "/"),
    };
    if !is_valid_file_host(raw_host) {
        return None;
    }
    let host = if raw_host.eq_ignore_ascii_case("localhost") {
        ""
    } else {
        raw_host
    };
    Some(ParsedFileUrl { host, pathname })
}

fn is_valid_file_host(host: &str) -> bool {
    if host.is_empty() {
        return true;
    }
    if host.len() > 255 {
        return false;
    }
    host.bytes().all(|b| {
        b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_')
    })
}

/// Matches `/^\/[a-z](?::|%3A)/i` (`render.ts:149`).
fn is_windows_drive_pathname(pathname: &str) -> bool {
    let bytes = pathname.as_bytes();
    if bytes.len() < 3 || bytes[0] != b'/' || !bytes[1].is_ascii_alphabetic() {
        return false;
    }
    if bytes[2] == b':' {
        return true;
    }
    bytes.len() >= 5
        && bytes[2] == b'%'
        && bytes[3] == b'3'
        && (bytes[4] == b'A' || bytes[4] == b'a')
}

#[derive(Clone)]
enum CanonicalFilePath {
    Posix {
        segments: Vec<String>,
    },
    WindowsDrive {
        drive: char,
        segments: Vec<String>,
    },
    WindowsUnc {
        host: String,
        segments: Vec<String>,
    },
}

impl CanonicalFilePath {
    fn display_forward_slash(&self) -> String {
        match self {
            Self::Posix { segments } => {
                if segments.is_empty() {
                    "/".to_owned()
                } else {
                    format!("/{}", segments.join("/"))
                }
            }
            Self::WindowsDrive { drive, segments } => {
                if segments.is_empty() {
                    format!("{drive}:/")
                } else {
                    format!("{drive}:/{}", segments.join("/"))
                }
            }
            Self::WindowsUnc { host, segments } => {
                if segments.is_empty() {
                    format!("//{host}/")
                } else {
                    format!("//{host}/{}", segments.join("/"))
                }
            }
        }
    }

    /// Return `Some(relative_path)` when `target` is inside (or equal to) `self`; `None` when
    /// outside (`render.ts:156-159`).
    fn relativize(&self, target: &Self) -> Option<String> {
        match (self, target) {
            (
                Self::Posix { segments: ws },
                Self::Posix {
                    segments: target_segs,
                },
            ) => {
                if target_segs.len() < ws.len() {
                    return None;
                }
                if !ws.iter().zip(target_segs.iter()).all(|(a, b)| a == b) {
                    return None;
                }
                let rem = &target_segs[ws.len()..];
                if rem.is_empty() {
                    Some(".".to_owned())
                } else {
                    Some(rem.join("/"))
                }
            }
            (
                Self::WindowsDrive {
                    drive: ws_drive,
                    segments: ws,
                },
                Self::WindowsDrive {
                    drive: t_drive,
                    segments: target_segs,
                },
            ) => {
                if !ws_drive.eq_ignore_ascii_case(t_drive) {
                    return None;
                }
                if target_segs.len() < ws.len() {
                    return None;
                }
                if !ws
                    .iter()
                    .zip(target_segs.iter())
                    .all(|(a, b)| a.eq_ignore_ascii_case(b))
                {
                    return None;
                }
                let rem = &target_segs[ws.len()..];
                if rem.is_empty() {
                    Some(".".to_owned())
                } else {
                    Some(rem.join("/"))
                }
            }
            (
                Self::WindowsUnc {
                    host: ws_host,
                    segments: ws,
                },
                Self::WindowsUnc {
                    host: t_host,
                    segments: target_segs,
                },
            ) => {
                if !ws_host.eq_ignore_ascii_case(t_host) {
                    return None;
                }
                if target_segs.len() < ws.len() {
                    return None;
                }
                if !ws
                    .iter()
                    .zip(target_segs.iter())
                    .all(|(a, b)| a.eq_ignore_ascii_case(b))
                {
                    return None;
                }
                let rem = &target_segs[ws.len()..];
                if rem.is_empty() {
                    Some(".".to_owned())
                } else {
                    Some(rem.join("/"))
                }
            }
            _ => None,
        }
    }
}

fn file_url_to_path(url: &ParsedFileUrl<'_>, windows: bool) -> Option<CanonicalFilePath> {
    let decoded = decode_file_pathname(url.pathname, windows)?;
    if !windows {
        if !url.host.is_empty() && !url.host.eq_ignore_ascii_case("localhost") {
            return None;
        }
        let segments = normalize_segments(&decoded)?;
        return Some(CanonicalFilePath::Posix { segments });
    }

    if !url.host.is_empty() {
        let segments = normalize_segments(&decoded)?;
        return Some(CanonicalFilePath::WindowsUnc {
            host: url.host.to_owned(),
            segments,
        });
    }

    // Windows drive path: `/X:/...` (or `/X:` with trailing slash required if further chars follow).
    let bytes = decoded.as_bytes();
    if bytes.len() < 3 || bytes[0] != b'/' || !bytes[1].is_ascii_alphabetic() || bytes[2] != b':' {
        return None;
    }
    let drive = char::from(bytes[1]);
    let rest = &decoded[3..];
    if !rest.is_empty() && !rest.starts_with('/') {
        return None;
    }
    let segments = normalize_segments(rest)?;
    Some(CanonicalFilePath::WindowsDrive { drive, segments })
}

/// Percent-decode a `file:` URL pathname, rejecting malformed escapes, NUL bytes, encoded `/`
/// (`%2F`), and (on Windows) encoded `\` (`%5C`) (`render.ts:163-171`, `render.spec.ts:82-108`).
fn decode_file_pathname(pathname: &str, windows: bool) -> Option<String> {
    let bytes = pathname.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'%' {
            let hi = hex_val(*bytes.get(i.checked_add(1)?)?)?;
            let lo = hex_val(*bytes.get(i.checked_add(2)?)?)?;
            let decoded = (hi << 4) | lo;
            if decoded == 0 || decoded == b'/' || (windows && decoded == b'\\') {
                return None;
            }
            out.push(decoded);
            i = i.checked_add(3)?;
        } else {
            if b == 0 {
                return None;
            }
            out.push(b);
            i = i.checked_add(1)?;
        }
    }
    String::from_utf8(out).ok()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn normalize_segments(path: &str) -> Option<Vec<String>> {
    let mut out = Vec::new();
    let mut count = 0usize;
    for seg in path.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        count = count.checked_add(1)?;
        if count > MAX_URI_PATH_SEGMENTS {
            return None;
        }
        if seg == ".." {
            out.pop();
        } else {
            out.push(seg.to_owned());
        }
    }
    Some(out)
}

/// Focused location attached to an [`LspCallView`] (`render.ts:190`).
///
/// Manual `Debug` redacts `path`.
#[derive(Clone, PartialEq)]
pub struct LspCallLocation {
    /// Queried file path.
    pub path: String,
    /// One-based line coordinate.
    pub line: f64,
}

impl fmt::Debug for LspCallLocation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LspCallLocation")
            .field("path_bytes", &self.path.len())
            .field("line", &self.line)
            .finish()
    }
}

/// UI presentation card for a pending `lsp` call (`render.ts:185-192`).
///
/// Manual `Debug` redacts `title` and location paths.
#[derive(Clone, PartialEq)]
pub struct LspCallView {
    /// Always `"generic"`.
    pub card: &'static str,
    /// Always `"search"`.
    pub kind: &'static str,
    /// Human-visible title carrying operation and one-based cursor.
    pub title: String,
    /// Single-entry location focus list.
    pub locations: Vec<LspCallLocation>,
}

impl fmt::Debug for LspCallView {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LspCallView")
            .field("card", &self.card)
            .field("kind", &self.kind)
            .field("title_bytes", &self.title.len())
            .field("locations", &self.locations)
            .finish()
    }
}

/// Present a pending `lsp` tool call as a generic search card (`render.ts:185-192`).
pub fn present_lsp_call(args: &LspToolArgs) -> LspCallView {
    LspCallView {
        card: "generic",
        kind: "search",
        title: format!(
            "LSP {} {}:{}:{}",
            args.operation,
            args.file_path,
            format_js_coord(args.line),
            format_js_coord(args.character)
        ),
        locations: vec![LspCallLocation {
            path: args.file_path.clone(),
            line: args.line,
        }],
    }
}

fn format_js_coord(value: f64) -> String {
    if value.is_finite() && value.fract() == 0.0 && value >= -MAX_SAFE_F64_INT && value <= MAX_SAFE_F64_INT {
        format!("{}", value as i64)
    } else {
        format!("{value}")
    }
}
