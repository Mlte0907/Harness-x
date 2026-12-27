//! Capability-declared coding tools (`fs_read`, `fs_write`, `fs_edit`, `shell`) built strictly
//! over injected `HostCaps` (`LiveHost` in production / `SimHost` in deterministic tests).
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/bundle/base/cordis.patch.yml:255-305` (`tool-fs`, `tool-bash`
//!     timeout & workspace-confined coding tool roles)
//!   - `upstream/dsh/packages/core/tools/src/contracts.ts` (`ToolDefinition`, `ToolExecutionSuccess`,
//!     `ToolFailure`, `ToolErrorInfo`)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/packages.txt:15-30` (`fs_*` declare `[Cap::Fs]`; `shell` declares
//!     `[Cap::Process]`; unauthorized calls are intercepted by `ToolsService` BEFORE the handler
//!     body ever runs, Invariant #2)
//!   - `upstream/blood-guide/effects.txt:5-23` (all I/O flows through injected `Arc<H: HostCaps>`,
//!     zero direct `std::fs` or `Command` in tool definitions, Invariant #3)
//! - **Own design (`own-design`)**:
//!   - Pure-`std` JSON-object / `ToolInput::Map` argument extractor so tools work identically
//!     whether driven by `AgentLoop` (`ToolInput::Text` JSON string) or direct `ToolInput::Map`.
//!   - All paths validated via `SafePath::new` (rejecting `../`, absolute paths, Windows drives,
//!     and NUL bytes); symlink escapes are rejected by `LiveHost`.

use std::collections::BTreeMap;
use std::sync::Arc;

use harness_caps::{Cap, HostCaps, ProcessSpec};
use harness_core::{
    ToolDefinition, ToolErrorInfo, ToolExecutionRequest, ToolExecutionSuccess, ToolFailure,
    ToolInput,
};
use harness_types::{HarnessError, SafePath};

/// Resource limits applied by the `shell` coding tool.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CodingToolsConfig {
    /// Default timeout for `shell` invocations in milliseconds.
    pub shell_default_timeout_ms: u64,
    /// Hard maximum timeout accepted from model arguments in milliseconds.
    pub shell_max_timeout_ms: u64,
    /// Default per-stream output byte cap for `shell` invocations.
    pub shell_default_max_output_bytes: usize,
    /// Hard maximum per-stream output byte cap accepted from model arguments.
    pub shell_max_output_bytes: usize,
}

impl Default for CodingToolsConfig {
    fn default() -> Self {
        Self {
            shell_default_timeout_ms: 15_000,
            shell_max_timeout_ms: 60_000,
            shell_default_max_output_bytes: 32_768,
            shell_max_output_bytes: 262_144,
        }
    }
}

/// Build the full M1.5 coding toolset (`fs_read`, `fs_write`, `fs_edit`, `shell`) bound to an
/// injected [`HostCaps`] implementation.
pub fn coding_tools<H: HostCaps + 'static>(
    host: Arc<H>,
    config: CodingToolsConfig,
) -> Vec<ToolDefinition> {
    vec![
        fs_read_tool(Arc::clone(&host)),
        fs_write_tool(Arc::clone(&host)),
        fs_edit_tool(Arc::clone(&host)),
        shell_tool(host, config),
    ]
}

/// Read a workspace-relative UTF-8 file (`declared_caps = [Cap::Fs]`).
///
/// Arguments: `path` (required `SafePath`), optional `offset_line` (1-based), optional `limit_lines`.
pub fn fs_read_tool<H: HostCaps + 'static>(host: Arc<H>) -> ToolDefinition {
    ToolDefinition::new(
        "fs_read",
        "Read a UTF-8 file inside the workspace root (SafePath-confined; requires Cap::Fs)",
        move |req| {
            let args = parse_args(req)?;
            let raw_path = required_str(&args, "path")?;
            let safe = validate_safe_path(raw_path)?;
            let content = host
                .read_to_string(&safe)
                .map_err(|e| harness_to_tool_failure("FsReadError", e))?;

            let offset = optional_usize(&args, "offset_line")?.unwrap_or(1);
            let limit = optional_usize(&args, "limit_lines")?;
            let rendered = if offset <= 1 && limit.is_none() {
                content
            } else {
                let start_idx = offset.saturating_sub(1);
                let lines: Vec<&str> = content.lines().collect();
                let slice = if start_idx >= lines.len() {
                    &[][..]
                } else {
                    match limit {
                        Some(n) => &lines[start_idx..(start_idx.saturating_add(n)).min(lines.len())],
                        None => &lines[start_idx..],
                    }
                };
                slice.join("\n")
            };
            Ok(ToolExecutionSuccess::text(rendered))
        },
    )
    .with_declared_caps([Cap::Fs])
}

/// Write UTF-8 content to a workspace-relative file (`declared_caps = [Cap::Fs]`).
///
/// Arguments: `path` (required `SafePath`), `content` (required string).
pub fn fs_write_tool<H: HostCaps + 'static>(host: Arc<H>) -> ToolDefinition {
    ToolDefinition::new(
        "fs_write",
        "Write a UTF-8 file inside the workspace root (SafePath-confined; requires Cap::Fs)",
        move |req| {
            let args = parse_args(req)?;
            let raw_path = required_str(&args, "path")?;
            let content = required_str(&args, "content")?;
            let safe = validate_safe_path(raw_path)?;
            host.write_string(&safe, content)
                .map_err(|e| harness_to_tool_failure("FsWriteError", e))?;
            Ok(ToolExecutionSuccess::text(format!(
                "wrote {} bytes to {}",
                content.len(),
                safe.as_str()
            )))
        },
    )
    .with_declared_caps([Cap::Fs])
}

/// Perform exact substring replacement in a workspace-relative file (`declared_caps = [Cap::Fs]`).
///
/// Arguments: `path` (required `SafePath`), `old_text` (required non-empty string),
/// `new_text` (required string), optional `replace_all` (`"true"` / `"false"`).
pub fn fs_edit_tool<H: HostCaps + 'static>(host: Arc<H>) -> ToolDefinition {
    ToolDefinition::new(
        "fs_edit",
        "Edit an existing UTF-8 file by exact text replacement (SafePath-confined; requires Cap::Fs)",
        move |req| {
            let args = parse_args(req)?;
            let raw_path = required_str(&args, "path")?;
            let old_text = required_str(&args, "old_text")?;
            let new_text = required_str(&args, "new_text")?;
            let replace_all = args
                .get("replace_all")
                .map(|v| v == "true")
                .unwrap_or(false);

            if old_text.is_empty() {
                return Err(ToolFailure::with_info(
                    "`old_text` must be non-empty",
                    ToolErrorInfo::new("FsEditError", "INVALID_INPUT"),
                ));
            }

            let safe = validate_safe_path(raw_path)?;
            let original = host
                .read_to_string(&safe)
                .map_err(|e| harness_to_tool_failure("FsEditError", e))?;

            let count = original.matches(old_text).count();
            if count == 0 {
                return Err(ToolFailure::with_info(
                    format!("`old_text` not found in `{}`", safe.as_str()),
                    ToolErrorInfo::new("FsEditError", "EDIT_TARGET_NOT_FOUND"),
                ));
            }
            if count > 1 && !replace_all {
                return Err(ToolFailure::with_info(
                    format!(
                        "`old_text` matched {count} times in `{}`; set `replace_all=true` or provide more context",
                        safe.as_str()
                    ),
                    ToolErrorInfo::new("FsEditError", "EDIT_TARGET_AMBIGUOUS"),
                ));
            }

            let updated = if replace_all {
                original.replace(old_text, new_text)
            } else {
                original.replacen(old_text, new_text, 1)
            };
            host.write_string(&safe, &updated)
                .map_err(|e| harness_to_tool_failure("FsEditError", e))?;

            Ok(ToolExecutionSuccess::text(format!(
                "edited {} ({} replacement(s))",
                safe.as_str(),
                if replace_all { count } else { 1 }
            )))
        },
    )
    .with_declared_caps([Cap::Fs])
}

/// Run a shell command confined to the workspace root with timeout & output truncation
/// (`declared_caps = [Cap::Process]`).
///
/// Arguments: `command` (required string), optional `cwd` (`SafePath`), optional `timeout_ms`,
/// optional `max_output_bytes`.
pub fn shell_tool<H: HostCaps + 'static>(host: Arc<H>, config: CodingToolsConfig) -> ToolDefinition {
    ToolDefinition::new(
        "shell",
        "Run a workspace-confined shell command with timeout and output truncation (requires Cap::Process)",
        move |req| {
            let args = parse_args(req)?;
            let command = required_str(&args, "command")?;
            if command.trim().is_empty() {
                return Err(ToolFailure::with_info(
                    "`command` must be non-empty",
                    ToolErrorInfo::new("ShellError", "INVALID_INPUT"),
                ));
            }

            let cwd = match args.get("cwd") {
                Some(raw) if !raw.is_empty() => Some(validate_safe_path(raw)?),
                _ => None,
            };

            let timeout_ms = optional_u64(&args, "timeout_ms")?
                .unwrap_or(config.shell_default_timeout_ms)
                .clamp(1, config.shell_max_timeout_ms);
            let max_output_bytes = optional_usize(&args, "max_output_bytes")?
                .unwrap_or(config.shell_default_max_output_bytes)
                .min(config.shell_max_output_bytes);

            #[cfg(windows)]
            let (program, flag) = ("cmd", "/C");
            #[cfg(not(windows))]
            let (program, flag) = ("sh", "-c");

            let mut spec = ProcessSpec::new(program)
                .with_timeout_ms(timeout_ms)
                .with_max_output_bytes(max_output_bytes);
            spec.args = vec![flag.to_owned(), command.to_owned()];
            spec.cwd = cwd;

            let out = host
                .run(&spec)
                .map_err(|e| harness_to_tool_failure("ShellError", e))?;

            let rendered = format!(
                "exit_code={}\nstdout:\n{}\nstderr:\n{}",
                out.exit_code, out.stdout, out.stderr
            );
            if out.exit_code != 0 {
                return Err(ToolFailure::with_info(
                    rendered,
                    ToolErrorInfo::new("ShellError", "NON_ZERO_EXIT"),
                ));
            }
            Ok(ToolExecutionSuccess::text(rendered))
        },
    )
    .with_declared_caps([Cap::Process])
}

fn validate_safe_path(raw: &str) -> Result<SafePath, ToolFailure> {
    SafePath::new(raw).map_err(|e| harness_to_tool_failure("SafePathError", e))
}

fn harness_to_tool_failure(name: &str, err: HarnessError) -> ToolFailure {
    ToolFailure::with_info(
        err.to_string(),
        ToolErrorInfo::new(name, err.code.as_str()),
    )
}

fn required_str<'a>(map: &'a BTreeMap<String, String>, key: &str) -> Result<&'a str, ToolFailure> {
    map.get(key).map(String::as_str).ok_or_else(|| {
        ToolFailure::with_info(
            format!("missing required argument `{key}`"),
            ToolErrorInfo::new("ToolInputError", "INVALID_INPUT"),
        )
    })
}

fn optional_usize(
    map: &BTreeMap<String, String>,
    key: &str,
) -> Result<Option<usize>, ToolFailure> {
    match map.get(key) {
        None => Ok(None),
        Some(v) => v.parse::<usize>().map(Some).map_err(|_| {
            ToolFailure::with_info(
                format!("argument `{key}` must be a non-negative integer"),
                ToolErrorInfo::new("ToolInputError", "INVALID_INPUT"),
            )
        }),
    }
}

fn optional_u64(map: &BTreeMap<String, String>, key: &str) -> Result<Option<u64>, ToolFailure> {
    match map.get(key) {
        None => Ok(None),
        Some(v) => v.parse::<u64>().map(Some).map_err(|_| {
            ToolFailure::with_info(
                format!("argument `{key}` must be a non-negative integer"),
                ToolErrorInfo::new("ToolInputError", "INVALID_INPUT"),
            )
        }),
    }
}

/// Extract a flat string map from either [`ToolInput::Map`] or a JSON object in [`ToolInput::Text`].
fn parse_args(req: &ToolExecutionRequest) -> Result<BTreeMap<String, String>, ToolFailure> {
    match &req.arguments {
        ToolInput::Map(m) => Ok(m.clone()),
        ToolInput::Text(raw) => parse_json_args_object(raw),
    }
}

/// Pure-`std` JSON object argument parser accepting string, integer, and boolean field values
/// (converted to canonical strings for tool argument lookup).
fn parse_json_args_object(input: &str) -> Result<BTreeMap<String, String>, ToolFailure> {
    let bytes = input.as_bytes();
    let mut pos = 0;

    let skip_ws = |pos: &mut usize| {
        while *pos < bytes.len() && matches!(bytes[*pos], b' ' | b'\t' | b'\r' | b'\n') {
            *pos += 1;
        }
    };

    let fail = |msg: &str| {
        ToolFailure::with_info(
            format!("invalid JSON tool arguments: {msg}"),
            ToolErrorInfo::new("ToolInputError", "INVALID_INPUT"),
        )
    };

    let parse_str = |pos: &mut usize| -> Result<String, ToolFailure> {
        skip_ws(pos);
        if bytes.get(*pos) != Some(&b'"') {
            return Err(fail("expected string"));
        }
        *pos += 1;
        let mut out = String::new();
        while *pos < bytes.len() {
            match bytes[*pos] {
                b'"' => {
                    *pos += 1;
                    return Ok(out);
                }
                b'\\' => {
                    *pos += 1;
                    let esc = *bytes.get(*pos).ok_or_else(|| fail("truncated escape"))?;
                    *pos += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\x08'),
                        b'f' => out.push('\x0c'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            if *pos + 4 > bytes.len() {
                                return Err(fail("truncated \\u escape"));
                            }
                            let code = u16::from_str_radix(&input[*pos..*pos + 4], 16)
                                .map_err(|_| fail("invalid \\u hex"))?;
                            *pos += 4;
                            let ch = char::from_u32(code as u32)
                                .ok_or_else(|| fail("invalid unicode escape"))?;
                            out.push(ch);
                        }
                        _ => return Err(fail("invalid escape sequence")),
                    }
                }
                _ => {
                    let ch = input[*pos..]
                        .chars()
                        .next()
                        .ok_or_else(|| fail("unexpected end of string"))?;
                    out.push(ch);
                    *pos += ch.len_utf8();
                }
            }
        }
        Err(fail("unterminated string"))
    };

    skip_ws(&mut pos);
    if bytes.get(pos) != Some(&b'{') {
        return Err(fail("expected JSON object `{...}`"));
    }
    pos += 1;
    let mut map = BTreeMap::new();
    skip_ws(&mut pos);
    if bytes.get(pos) == Some(&b'}') {
        pos += 1;
        skip_ws(&mut pos);
        if pos != bytes.len() {
            return Err(fail("trailing characters after object"));
        }
        return Ok(map);
    }

    loop {
        let key = parse_str(&mut pos)?;
        skip_ws(&mut pos);
        if bytes.get(pos) != Some(&b':') {
            return Err(fail("expected ':'"));
        }
        pos += 1;
        skip_ws(&mut pos);

        let val = match bytes.get(pos) {
            Some(b'"') => parse_str(&mut pos)?,
            Some(b't') if bytes[pos..].starts_with(b"true") => {
                pos += 4;
                "true".to_owned()
            }
            Some(b'f') if bytes[pos..].starts_with(b"false") => {
                pos += 5;
                "false".to_owned()
            }
            Some(b'-' | b'0'..=b'9') => {
                let start = pos;
                if bytes[pos] == b'-' {
                    pos += 1;
                }
                while matches!(bytes.get(pos), Some(b'0'..=b'9')) {
                    pos += 1;
                }
                input[start..pos].to_owned()
            }
            _ => return Err(fail("expected string, integer, or boolean field value")),
        };
        map.insert(key, val);

        skip_ws(&mut pos);
        match bytes.get(pos) {
            Some(b',') => pos += 1,
            Some(b'}') => {
                pos += 1;
                break;
            }
            _ => return Err(fail("expected ',' or '}'")),
        }
    }

    skip_ws(&mut pos);
    if pos != bytes.len() {
        return Err(fail("trailing characters after object"));
    }
    Ok(map)
}
