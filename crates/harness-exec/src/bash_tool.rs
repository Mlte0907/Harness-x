//! Model-facing `bash`, `bash_output`, and `bash_kill` tool definitions over
//! [`LocalBashExecutor`] and [`ShellEnvRegistry`].
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/shell/tool-bash/src/index.ts:98-185,575-628` (`validateCommandArgs`,
//!     `resolveWorkdir`, `bash` tool parameters & foreground/background dispatch)
//!   - `upstream/dsh/packages/shell/tool-bash/src/render.ts:11-118` (`streamText` truncation +
//!     spill path hint, `renderResult`, `renderJobRead` lossy/spill notices)
//!   - `upstream/dsh/packages/shell/tool-bash/src/background.ts` (background status/output semantics)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/packages.txt:15-30` (`declared_caps = [Cap::Process]` on `bash`,
//!     `bash_output`, and `bash_kill`, Invariant #2)
//!   - `docs/blood-design.md` §1 & §7 (structured `ToolFailure` with `ToolErrorInfo`)
//! - **Own design (`own-design`)**:
//!   - In-process [`BackgroundProcessRegistry`] + companion `bash_output` and `bash_kill` tools
//!     substitute for DSH's cross-session `dsh-jobs` registry (deferred to a later batch; see
//!     `docs/tasks/M2-batch1.yaml` `known_differences`).
//!   - Pure-`std` JSON-object / `ToolInput::Map` argument parser matching `harness-cli/src/tools.rs`
//!     without modifying `harness-cli`.
//!   - Foreground non-zero exits, timeouts, and signal terminations return `Err(ToolFailure)`
//!     carrying the full rendered output (matching `harness-cli` tool failure conventions).

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use harness_caps::Cap;
use harness_core::{
    ToolDefinition, ToolErrorInfo, ToolExecutionRequest, ToolExecutionSuccess, ToolFailure,
    ToolInput,
};
use harness_types::{ErrorCode, HarnessError};

use crate::shell::{
    LocalBashExecutor, ShellExecRequest, ShellExpiryPolicy, ShellProcess, ShellProcessRead,
    ShellProcessStatus, ShellRunResult,
};
use crate::shell_env::ShellEnvRegistry;
use crate::subprocess::{CollectedOutput, DshEnvironment};

/// Snapshot returned by [`BackgroundProcessRegistry::read_output`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackgroundOutputSnapshot {
    pub id: String,
    pub status: ShellProcessStatus,
    pub exit_code: Option<i32>,
    pub signal: Option<String>,
    pub read: ShellProcessRead,
}

/// Process-local registry storing background [`ShellProcess`] handles spawned by the `bash` tool
/// (`own-design` M2-batch1 substitute for `dsh-jobs`).
#[derive(Debug, Default)]
pub struct BackgroundProcessRegistry {
    next_id: AtomicU64,
    processes: Mutex<HashMap<String, ShellProcess>>,
}

impl BackgroundProcessRegistry {
    /// Create an empty [`BackgroundProcessRegistry`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Register a newly-started [`ShellProcess`] and return its monotonic handle id (`bg-1`, ...).
    pub fn insert(&self, process: ShellProcess) -> String {
        let seq = self.next_id.fetch_add(1, Ordering::SeqCst) + 1;
        let id = format!("bg-{seq}");
        self.processes
            .lock()
            .expect("background process registry mutex poisoned")
            .insert(id.clone(), process);
        id
    }

    /// Perform an incremental consuming read and status snapshot for background process `id`.
    pub fn read_output(&self, id: &str) -> Result<BackgroundOutputSnapshot, HarnessError> {
        let map = self
            .processes
            .lock()
            .expect("background process registry mutex poisoned");
        let Some(proc) = map.get(id) else {
            return Err(HarnessError::new(
                ErrorCode::NotFound,
                format!("registered background process id `{id}`"),
                format!("unknown background process id `{id}`"),
                "harness-exec::bash_tool::BackgroundProcessRegistry::read_output",
                "pass an id returned by `bash` with `run_in_background=true`",
            ));
        };
        Ok(BackgroundOutputSnapshot {
            id: id.to_owned(),
            status: proc.status(),
            exit_code: proc.exit_code(),
            signal: proc.signal(),
            read: proc.read_output(),
        })
    }

    /// Idempotently kill background process `id`.
    ///
    /// Returns `Ok(true)` if this call terminated a running process, `Ok(false)` if it had
    /// already finished or been killed, or `Err(NotFound)` if `id` does not exist.
    pub fn kill(&self, id: &str) -> Result<bool, HarnessError> {
        let map = self
            .processes
            .lock()
            .expect("background process registry mutex poisoned");
        let Some(proc) = map.get(id) else {
            return Err(HarnessError::new(
                ErrorCode::NotFound,
                format!("registered background process id `{id}`"),
                format!("unknown background process id `{id}`"),
                "harness-exec::bash_tool::BackgroundProcessRegistry::kill",
                "pass an id returned by `bash` with `run_in_background=true`",
            ));
        };
        Ok(proc.kill())
    }

    /// Kill every background process currently tracked in this registry.
    pub fn kill_all(&self) {
        let map = self
            .processes
            .lock()
            .expect("background process registry mutex poisoned");
        for proc in map.values() {
            let _ = proc.kill();
        }
    }

    /// Number of tracked background processes.
    pub fn len(&self) -> usize {
        self.processes
            .lock()
            .expect("background process registry mutex poisoned")
            .len()
    }

    /// Returns `true` when no background processes are registered.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// Source of trusted `DSH_*` environment variables injected into `bash` tool invocations.
#[derive(Clone)]
pub enum BashEnvSource {
    /// Do not inject additional `DSH_*` variables beyond ambient scrub.
    None,
    /// Inject a fixed pre-collected `DSH_*` snapshot on every invocation.
    Snapshot(DshEnvironment),
    /// Collect fresh `DSH_*` variables from [`ShellEnvRegistry`] on each invocation.
    Registry {
        registry: Arc<ShellEnvRegistry>,
        session_id: Option<Arc<dyn Fn() -> Option<String> + Send + Sync>>,
    },
}

impl BashEnvSource {
    /// Collect `DSH_*` variables from `registry` with an optional session-id provider closure.
    pub fn from_registry(
        registry: Arc<ShellEnvRegistry>,
        session_id: Option<Arc<dyn Fn() -> Option<String> + Send + Sync>>,
    ) -> Self {
        Self::Registry {
            registry,
            session_id,
        }
    }

    /// Collect `DSH_*` variables for one invocation.
    fn collect(&self) -> Result<Option<DshEnvironment>, ToolFailure> {
        match self {
            Self::None => Ok(None),
            Self::Snapshot(map) => Ok(Some(map.clone())),
            Self::Registry {
                registry,
                session_id,
            } => {
                let sid = session_id.as_ref().and_then(|f| f());
                registry
                    .collect(sid.as_deref())
                    .map(Some)
                    .map_err(|err| {
                        ToolFailure::with_info(
                            err.to_string(),
                            ToolErrorInfo::new("ShellEnvError", err.code.as_str()),
                        )
                    })
            }
        }
    }
}

/// Construct the full `bash` toolset (`bash`, `bash_output`, `bash_kill`) sharing one
/// [`BackgroundProcessRegistry`] (all declaring `[Cap::Process]`).
pub fn bash_tools(
    executor: Arc<LocalBashExecutor>,
    env_source: BashEnvSource,
) -> (Vec<ToolDefinition>, Arc<BackgroundProcessRegistry>) {
    let registry = Arc::new(BackgroundProcessRegistry::new());
    let tools = vec![
        bash_tool(executor, env_source, Arc::clone(&registry)),
        bash_output_tool(Arc::clone(&registry)),
        bash_kill_tool(Arc::clone(&registry)),
    ];
    (tools, registry)
}

/// Construct the `bash` [`ToolDefinition`] (`declared_caps = [Cap::Process]`)
/// (`upstream/dsh/packages/shell/tool-bash/src/index.ts`).
///
/// Arguments:
/// - `command` (required, non-empty string)
/// - `description` (optional, non-empty string when present)
/// - `timeoutMs` (optional, positive integer in milliseconds)
/// - `workdir` (optional, path override; relative paths resolved against executor cwd)
/// - `run_in_background` (optional boolean; starts background process and returns its handle id)
pub fn bash_tool(
    executor: Arc<LocalBashExecutor>,
    env_source: BashEnvSource,
    registry: Arc<BackgroundProcessRegistry>,
) -> ToolDefinition {
    ToolDefinition::new(
        "bash",
        "Execute a bash command (`bash -c`) with bounded tail/spill output and optional background execution (requires Cap::Process).",
        move |req| {
            let args = parse_args(req)?;

            let command = required_str(&args, "command")?;
            if command.trim().is_empty() {
                return Err(ToolFailure::with_info(
                    "invalid command: expected a non-empty string",
                    ToolErrorInfo::new("ToolArgsError", "INVALID_INPUT"),
                ));
            }
            if let Some(desc) = args.get("description") {
                if desc.trim().is_empty() {
                    return Err(ToolFailure::with_info(
                        "invalid description: expected a non-empty string",
                        ToolErrorInfo::new("ToolArgsError", "INVALID_INPUT"),
                    ));
                }
            }
            let timeout_ms = optional_positive_u64(&args, "timeoutMs")?;
            let run_in_background = optional_bool(&args, "run_in_background")?.unwrap_or(false);
            let workdir = match args.get("workdir") {
                Some(raw) if raw.trim().is_empty() => {
                    return Err(ToolFailure::with_info(
                        "invalid workdir: expected a non-empty path",
                        ToolErrorInfo::new("ToolArgsError", "INVALID_INPUT"),
                    ));
                }
                Some(raw) => Some(resolve_workdir(raw, executor.config().cwd.as_deref())),
                None => None,
            };

            let dsh_env = env_source.collect()?;

            let mut exec_req = ShellExecRequest::new(command);
            exec_req.workdir = workdir;
            exec_req.timeout_ms = timeout_ms;
            exec_req.dsh_env = dsh_env;

            if run_in_background {
                exec_req.on_expiry = Some(ShellExpiryPolicy::None);
                let spec = executor
                    .resolve(&exec_req)
                    .map_err(|e| harness_to_tool_failure("BashToolError", e))?;
                let proc = executor.start(&spec).map_err(|e| {
                    ToolFailure::with_info(
                        e.to_string(),
                        ToolErrorInfo::new("SubprocessError", e.code.as_str()),
                    )
                })?;
                let id = registry.insert(proc);
                return Ok(ToolExecutionSuccess::new(
                    id.clone(),
                    vec![format!("started background process {id}")],
                ));
            }

            let spec = executor
                .resolve(&exec_req)
                .map_err(|e| harness_to_tool_failure("BashToolError", e))?;
            let result = executor.execute(&spec).map_err(|e| {
                ToolFailure::with_info(
                    e.to_string(),
                    ToolErrorInfo::new("SubprocessError", e.code.as_str()),
                )
            })?;

            let rendered = render_shell_result(&result);
            if result.timed_out {
                return Err(ToolFailure::with_info(
                    rendered,
                    ToolErrorInfo::new("BashToolError", "BASH_TIMED_OUT"),
                ));
            }
            if result.aborted {
                return Err(ToolFailure::with_info(
                    rendered,
                    ToolErrorInfo::new("BashToolError", "BASH_ABORTED"),
                ));
            }
            if result.signal.is_some() {
                return Err(ToolFailure::with_info(
                    rendered,
                    ToolErrorInfo::new("BashToolError", "SIGNAL_TERMINATED"),
                ));
            }
            if result.exit_code != Some(0) {
                return Err(ToolFailure::with_info(
                    rendered,
                    ToolErrorInfo::new("BashToolError", "NON_ZERO_EXIT"),
                ));
            }
            Ok(ToolExecutionSuccess::text(rendered))
        },
    )
    .with_declared_caps([Cap::Process])
}

/// Construct the `bash_output` [`ToolDefinition`] (`declared_caps = [Cap::Process]`) for polling
/// incremental output and status of a background process registered in `registry`.
///
/// Arguments: `id` (required non-empty background handle id).
pub fn bash_output_tool(registry: Arc<BackgroundProcessRegistry>) -> ToolDefinition {
    ToolDefinition::new(
        "bash_output",
        "Read incremental output and status from a background bash process by handle id (requires Cap::Process).",
        move |req| {
            let args = parse_args(req)?;
            let id = required_non_empty_str(&args, "id")?;
            let snap = registry
                .read_output(id)
                .map_err(|e| harness_to_tool_failure("BashOutputError", e))?;
            Ok(ToolExecutionSuccess::text(render_background_snapshot(&snap)))
        },
    )
    .with_declared_caps([Cap::Process])
}

/// Construct the `bash_kill` [`ToolDefinition`] (`declared_caps = [Cap::Process]`) for
/// idempotently terminating a background process registered in `registry`.
///
/// Arguments: `id` (required non-empty background handle id).
pub fn bash_kill_tool(registry: Arc<BackgroundProcessRegistry>) -> ToolDefinition {
    ToolDefinition::new(
        "bash_kill",
        "Terminate a background bash process by handle id (idempotent; requires Cap::Process).",
        move |req| {
            let args = parse_args(req)?;
            let id = required_non_empty_str(&args, "id")?;
            let killed = registry
                .kill(id)
                .map_err(|e| harness_to_tool_failure("BashKillError", e))?;
            let msg = if killed {
                format!("killed background process {id}")
            } else {
                format!("background process {id} already finished")
            };
            Ok(ToolExecutionSuccess::text(msg))
        },
    )
    .with_declared_caps([Cap::Process])
}

/// Render a foreground [`ShellRunResult`] into model-facing text containing stdout, marked
/// stderr, truncation/spill path notices, and exit/signal/timeout markers
/// (`upstream/dsh/packages/shell/tool-bash/src/render.ts:11-63`).
pub fn render_shell_result(result: &ShellRunResult) -> String {
    let out = render_stream_text(&result.stdout);
    let err = render_stream_text(&result.stderr);

    let mut body = out;
    if !err.is_empty() {
        if !body.is_empty() && !body.ends_with('\n') {
            body.push('\n');
        }
        body.push_str("[stderr]\n");
        body.push_str(&err);
    }
    if body.is_empty() {
        body.push_str("(no output)");
    }

    let mut markers: Vec<String> = Vec::new();
    if result.timed_out {
        markers.push(format!("[timed out after {}ms]", result.timeout_ms));
    }
    if result.aborted {
        markers.push("[aborted]".to_owned());
    }
    if let Some(sig) = &result.signal {
        markers.push(format!("[killed by signal: {sig}]"));
    } else if let Some(code) = result.exit_code {
        markers.push(format!("[exit code: {code}]"));
    }

    if markers.is_empty() {
        return body;
    }
    if !body.ends_with('\n') {
        body.push('\n');
    }
    body.push_str(&markers.join("\n"));
    body
}

fn render_stream_text(output: &CollectedOutput) -> String {
    if !output.truncated {
        return output.text.clone();
    }
    let path_str = output
        .spill_path
        .as_ref()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|| "(unavailable)".to_owned());
    let notice = format!("[output truncated; full output: {path_str}]");
    if output.text.is_empty() {
        notice
    } else {
        format!("{}\n{notice}", output.text)
    }
}

fn render_background_snapshot(snap: &BackgroundOutputSnapshot) -> String {
    let mut header = format!("id={} status={}", snap.id, snap.status.as_str());
    if let Some(code) = snap.exit_code {
        header.push_str(&format!(" exit_code={code}"));
    }
    if let Some(sig) = &snap.signal {
        header.push_str(&format!(" signal={sig}"));
    }

    let mut out = header;
    if !snap.read.delta.is_empty() {
        out.push('\n');
        out.push_str(&snap.read.delta);
    }

    if snap.read.lossy {
        let mut paths = Vec::new();
        if let Some(p) = &snap.read.stdout_spill_path {
            paths.push(p.display().to_string());
        }
        if let Some(p) = &snap.read.stderr_spill_path {
            paths.push(p.display().to_string());
        }
        let joined = if paths.is_empty() {
            "(unavailable)".to_owned()
        } else {
            paths.join(", ")
        };
        if !out.ends_with('\n') {
            out.push('\n');
        }
        out.push_str(&format!(
            "[some output was dropped from memory; full output: {joined}]"
        ));
    }

    out
}

fn resolve_workdir(model_workdir: &str, base_cwd: Option<&Path>) -> PathBuf {
    let path = Path::new(model_workdir);
    if path.is_absolute() {
        return path.to_path_buf();
    }
    match base_cwd {
        Some(base) => base.join(path),
        None => path.to_path_buf(),
    }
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
            ToolErrorInfo::new("ToolArgsError", "INVALID_INPUT"),
        )
    })
}

fn required_non_empty_str<'a>(
    map: &'a BTreeMap<String, String>,
    key: &str,
) -> Result<&'a str, ToolFailure> {
    let val = required_str(map, key)?;
    if val.trim().is_empty() {
        return Err(ToolFailure::with_info(
            format!("argument `{key}` must be a non-empty string"),
            ToolErrorInfo::new("ToolArgsError", "INVALID_INPUT"),
        ));
    }
    Ok(val)
}

fn optional_positive_u64(
    map: &BTreeMap<String, String>,
    key: &str,
) -> Result<Option<u64>, ToolFailure> {
    match map.get(key) {
        None => Ok(None),
        Some(raw) => match raw.parse::<u64>() {
            Ok(v) if v > 0 => Ok(Some(v)),
            _ => Err(ToolFailure::with_info(
                format!("invalid {key}: expected a positive integer, got {raw:?}"),
                ToolErrorInfo::new("ToolArgsError", "INVALID_INPUT"),
            )),
        },
    }
}

fn optional_bool(map: &BTreeMap<String, String>, key: &str) -> Result<Option<bool>, ToolFailure> {
    match map.get(key) {
        None => Ok(None),
        Some(v) if v == "true" => Ok(Some(true)),
        Some(v) if v == "false" => Ok(Some(false)),
        Some(other) => Err(ToolFailure::with_info(
            format!("invalid {key}: expected boolean (`true` or `false`), got {other:?}"),
            ToolErrorInfo::new("ToolArgsError", "INVALID_INPUT"),
        )),
    }
}

/// Extract a flat string map from either [`ToolInput::Map`] or a JSON object in [`ToolInput::Text`].
fn parse_args(req: &ToolExecutionRequest) -> Result<BTreeMap<String, String>, ToolFailure> {
    match &req.arguments {
        ToolInput::Map(m) => Ok(m.clone()),
        ToolInput::Text(raw) => parse_json_args_object(raw),
    }
}

/// Pure-`std` JSON object argument parser accepting string, number, boolean, and null field values
/// (mirrors `crates/harness-cli/src/tools.rs` without external JSON crate dependencies).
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
            ToolErrorInfo::new("ToolArgsError", "INVALID_INPUT"),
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

        match bytes.get(pos) {
            Some(b'"') => {
                let val = parse_str(&mut pos)?;
                map.insert(key, val);
            }
            Some(b't') if bytes[pos..].starts_with(b"true") => {
                pos += 4;
                map.insert(key, "true".to_owned());
            }
            Some(b'f') if bytes[pos..].starts_with(b"false") => {
                pos += 5;
                map.insert(key, "false".to_owned());
            }
            Some(b'n') if bytes[pos..].starts_with(b"null") => {
                pos += 4;
            }
            Some(b'-' | b'0'..=b'9') => {
                let start = pos;
                if bytes[pos] == b'-' {
                    pos += 1;
                }
                while matches!(bytes.get(pos), Some(b'0'..=b'9')) {
                    pos += 1;
                }
                if bytes.get(pos) == Some(&b'.') {
                    pos += 1;
                    while matches!(bytes.get(pos), Some(b'0'..=b'9')) {
                        pos += 1;
                    }
                }
                if matches!(bytes.get(pos), Some(b'e' | b'E')) {
                    pos += 1;
                    if matches!(bytes.get(pos), Some(b'+' | b'-')) {
                        pos += 1;
                    }
                    while matches!(bytes.get(pos), Some(b'0'..=b'9')) {
                        pos += 1;
                    }
                }
                map.insert(key, input[start..pos].to_owned());
            }
            _ => return Err(fail("expected string, number, boolean, or null field value")),
        }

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

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::thread;
    use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

    use harness_caps::{CapabilityGate, Grant};
    use harness_core::{MemoryToolSink, ToolRegistry, ToolsService};
    use harness_types::ToolCallId;

    use crate::local::LocalSubprocess;
    use crate::shell::LocalBashConfig;
    use crate::shell_env::{BashEnvContributor, BashEnvVariable, ShellEnvValue};

    static TOOL_TEST_SEQ: AtomicU64 = AtomicU64::new(0);

    struct TempDirGuard {
        path: PathBuf,
    }

    impl TempDirGuard {
        fn new(tag: &str) -> Self {
            let seq = TOOL_TEST_SEQ.fetch_add(1, Ordering::Relaxed) + 1;
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let path = std::env::temp_dir().join(format!(
                "harness-exec-tool-{tag}-{}-{seq}-{nanos:x}",
                std::process::id()
            ));
            fs::create_dir_all(&path).unwrap();
            Self { path }
        }
    }

    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    fn setup_service(
        dir: &Path,
        max_output_bytes: usize,
        env_source: BashEnvSource,
    ) -> (ToolsService, CapabilityGate, Arc<BackgroundProcessRegistry>) {
        let sub = Arc::new(LocalSubprocess::with_spill_dir(dir.join("spills")));
        let cfg = LocalBashConfig {
            cwd: Some(dir.to_path_buf()),
            max_output_bytes,
            grace_ms: 150,
            ..LocalBashConfig::default()
        };
        let executor = Arc::new(LocalBashExecutor::new(sub, cfg));
        let (tools, bg_reg) = bash_tools(executor, env_source);

        let sink = Arc::new(MemoryToolSink::new());
        let service = ToolsService::new(sink);
        for t in tools {
            let _ = service.register(t).unwrap();
        }
        let gate = CapabilityGate::from_grants("test-agent", [Grant::direct([Cap::Process])]);
        (service, gate, bg_reg)
    }

    fn call_req(id: &str, tool: &str, input: ToolInput) -> ToolExecutionRequest {
        ToolExecutionRequest::new(ToolCallId::new(id).unwrap(), tool, input)
    }

    #[cfg(unix)]
    #[test]
    fn bash_tool_enforces_cap_process_and_runs_foreground_success_and_failure() {
        let tmp = TempDirGuard::new("fg");
        let env_reg = Arc::new(ShellEnvRegistry::new(Some(tmp.path.join("dsh-home"))));
        let mut vars = BTreeMap::new();
        vars.insert("DSH_TOOL_TEST".to_owned(), BashEnvVariable::new("Test tag"));
        env_reg
            .register(BashEnvContributor::new("test-contrib", vars, |_| {
                let mut m = BTreeMap::new();
                m.insert("DSH_TOOL_TEST".to_owned(), ShellEnvValue::from("injected-ok"));
                m
            }))
            .unwrap();

        let env_source = BashEnvSource::from_registry(
            env_reg,
            Some(Arc::new(|| Some("sess-tool-1".to_owned()))),
        );
        let (service, allow_gate, _bg) = setup_service(&tmp.path, 64_000, env_source);

        // 1. Deny-by-default gate blocks `bash`, `bash_output`, `bash_kill`
        let deny_gate = CapabilityGate::deny_all("unprivileged");
        let denied = service
            .dispatch(
                &call_req("c-deny", "bash", ToolInput::text(r#"{"command":"echo hi"}"#)),
                &deny_gate,
            )
            .unwrap_err();
        assert_eq!(denied.code, ErrorCode::CapabilityDenied);

        // 2. Foreground success via JSON Text input, verifying DSH_* injection
        let res = service
            .dispatch(
                &call_req(
                    "c-ok-json",
                    "bash",
                    ToolInput::text(
                        r#"{"description":"Print injected env","command":"printf '%s:%s:%s' \"$DSH_SHELL\" \"$DSH_SESSION_ID\" \"$DSH_TOOL_TEST\""}"#,
                    ),
                ),
                &allow_gate,
            )
            .unwrap();
        let success = res.as_success().expect("expected foreground success");
        assert!(success.value.contains("1:sess-tool-1:injected-ok"));
        assert!(success.value.contains("[exit code: 0]"));

        // 3. Foreground success via ToolInput::Map
        let res = service
            .dispatch(
                &call_req(
                    "c-ok-map",
                    "bash",
                    ToolInput::map([("command", "echo map-mode")]),
                ),
                &allow_gate,
            )
            .unwrap();
        assert!(res.as_success().unwrap().value.contains("map-mode"));

        // 4. Non-zero exit returns ToolFailure carrying rendered output + exit code
        let res = service
            .dispatch(
                &call_req(
                    "c-fail",
                    "bash",
                    ToolInput::text(r#"{"command":"echo out-msg; echo err-msg >&2; exit 3"}"#),
                ),
                &allow_gate,
            )
            .unwrap();
        let failure = res.as_failure().expect("expected ToolFailure on non-zero exit");
        assert_eq!(failure.error.info.as_ref().unwrap().code, "NON_ZERO_EXIT");
        assert!(failure.error.message.contains("out-msg"));
        assert!(failure.error.message.contains("[stderr]\nerr-msg"));
        assert!(failure.error.message.contains("[exit code: 3]"));
    }

    #[cfg(unix)]
    #[test]
    fn bash_tool_renders_truncation_spill_path_and_validates_arguments() {
        let tmp = TempDirGuard::new("trunc-val");
        let (service, gate, _bg) = setup_service(&tmp.path, 32, BashEnvSource::None);

        // Truncated output includes spill path hint and spill file has full output
        let res = service
            .dispatch(
                &call_req(
                    "c-trunc",
                    "bash",
                    ToolInput::map([("command", "printf '0123456789%.0s' {1..10}")]),
                ),
                &gate,
            )
            .unwrap();
        let text = &res.as_success().unwrap().value;
        assert!(text.contains("[output truncated; full output: "));
        let start = text.find("[output truncated; full output: ").unwrap()
            + "[output truncated; full output: ".len();
        let end = text[start..].find(']').unwrap() + start;
        let spill_path = Path::new(&text[start..end]);
        assert!(spill_path.exists());
        assert_eq!(fs::read_to_string(spill_path).unwrap().len(), 100);

        // Argument validation errors
        for (cid, input) in [
            ("v-missing", ToolInput::text(r#"{}"#)),
            ("v-blank-cmd", ToolInput::text(r#"{"command":"   "}"#)),
            ("v-blank-desc", ToolInput::text(r#"{"command":"echo ok","description":"  "}"#)),
            ("v-zero-to", ToolInput::text(r#"{"command":"echo ok","timeoutMs":0}"#)),
            ("v-neg-to", ToolInput::text(r#"{"command":"echo ok","timeoutMs":-5}"#)),
            ("v-bad-bg", ToolInput::map([("command", "echo ok"), ("run_in_background", "maybe")])),
            ("v-bad-json", ToolInput::text("not-json")),
        ] {
            let res = service.dispatch(&call_req(cid, "bash", input), &gate).unwrap();
            let failure = res.as_failure().expect("expected ToolFailure for invalid args");
            assert_eq!(
                failure.error.info.as_ref().unwrap().code,
                "INVALID_INPUT",
                "case {cid} failed with {:?}",
                failure.error
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn bash_tool_background_output_and_kill_lifecycle() {
        let tmp = TempDirGuard::new("bg-tool");
        let (service, gate, bg_reg) = setup_service(&tmp.path, 64_000, BashEnvSource::None);

        // Start background process via bash tool
        let started = service
            .dispatch(
                &call_req(
                    "c-bg-start",
                    "bash",
                    ToolInput::text(
                        r#"{"command":"echo bg-hello; sleep 30","run_in_background":true}"#,
                    ),
                ),
                &gate,
            )
            .unwrap();
        let bg_id = started.as_success().unwrap().value.clone();
        assert_eq!(bg_id, "bg-1");
        assert_eq!(bg_reg.len(), 1);

        // Poll bash_output until "bg-hello" arrives
        let mut saw_hello = false;
        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline {
            let out = service
                .dispatch(
                    &call_req("c-bg-poll", "bash_output", ToolInput::map([("id", bg_id.as_str())])),
                    &gate,
                )
                .unwrap();
            let text = &out.as_success().unwrap().value;
            if text.contains("bg-hello") {
                saw_hello = true;
                assert!(text.contains("status=running"));
                break;
            }
            thread::sleep(Duration::from_millis(20));
        }
        assert!(saw_hello, "expected incremental output from bash_output");

        // Kill via bash_kill
        let killed = service
            .dispatch(
                &call_req("c-bg-kill-1", "bash_kill", ToolInput::map([("id", bg_id.as_str())])),
                &gate,
            )
            .unwrap();
        assert!(killed.as_success().unwrap().value.contains("killed background process bg-1"));

        // Second bash_kill is idempotent
        let killed_again = service
            .dispatch(
                &call_req("c-bg-kill-2", "bash_kill", ToolInput::map([("id", bg_id.as_str())])),
                &gate,
            )
            .unwrap();
        assert!(killed_again.as_success().unwrap().value.contains("already finished"));

        // Subsequent bash_output reports killed status
        let after = service
            .dispatch(
                &call_req("c-bg-after", "bash_output", ToolInput::map([("id", bg_id.as_str())])),
                &gate,
            )
            .unwrap();
        assert!(after.as_success().unwrap().value.contains("status=killed"));

        // Unknown id returns failure with NOT_FOUND
        let missing = service
            .dispatch(
                &call_req("c-bg-missing", "bash_kill", ToolInput::map([("id", "bg-999")])),
                &gate,
            )
            .unwrap();
        assert_eq!(
            missing.as_failure().unwrap().error.info.as_ref().unwrap().code,
            "NOT_FOUND"
        );
    }
}
