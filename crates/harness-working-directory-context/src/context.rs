//! Pure-`std` working-directory validation, host-policy selection, literal context formatting,
//! visibility gating, and prompt-assembly context reconciliation.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/context/working-directory-context/src/index.ts:15-75`
//!     (`name`, `inject`, `Config`, `CONTEXT`, `text`, `required` scope guard, lifecycle disposal,
//!     and `system-prompt/assemble` reconciliation restoring literal `interpolate: false`)
//!   - `upstream/dsh/packages/core/system-prompt/src/index.ts:233`
//!     (`CONTEXT_ORDERS.WORKING_DIRECTORY = 100`)
//!   - `upstream/dsh/packages/session/working-directory/src/types.ts:9-14`
//!     (`WorkingDirectoryHost`)
//!   - `upstream/dsh/packages/context/working-directory-context/tests/working-directory-context.spec.ts:1-192`
//!     (host optional recovery, scoped optional override, literal variable-looking path names,
//!     host selection matrix, disposal failure with `WORKING_DIRECTORY_UNAVAILABLE`)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/style.txt:36-46` (closed enums `ExecHostSwitchPolicy`,
//!     `WorkingDirectoryContextLifecycle`)
//!   - `upstream/blood-guide/effects.txt:5-23` (zero filesystem/process/env/Cordis I/O; caller
//!     injects session cwd, optional host descriptor, and switch policy)
//!   - `upstream/blood-guide/traps.txt:19-28` (path byte & depth caps, assembly count cap, checked
//!     arithmetic, zero panics on all public APIs)
//!   - `AGENTS.md` §6 (manual `Debug` redacts raw paths, host IDs, and formatted context text)

use std::fmt;

use crate::error::{WorkingDirectoryContextError, WorkingDirectoryContextErrorCode};

/// Cordis plugin name matching DSH (`index.ts:15`).
pub const PLUGIN_NAME: &str = "working-directory-context";

/// Required Cordis services matching DSH (`index.ts:17`).
pub const INJECT_SERVICES: [&str; 2] = ["systemPrompt", "workingDirectory"];

/// Runtime-context entry name matching DSH (`index.ts:30`).
pub const CONTEXT_NAME: &str = "working-directory:current";

/// Central prompt-context order token matching DSH (`index.ts:50`).
pub const CONTEXT_ORDER_NAME: &str = "WORKING_DIRECTORY";

/// Numeric context order matching `CONTEXT_ORDERS.WORKING_DIRECTORY`
/// (`upstream/dsh/packages/core/system-prompt/src/index.ts:233`).
pub const CONTEXT_ORDER: i32 = 100;

/// Maximum UTF-8 bytes accepted for a working directory path (DoS cap).
pub const MAX_CWD_BYTES: usize = 4_096;

/// Maximum path components accepted in a working directory path (depth cap).
pub const MAX_PATH_DEPTH: usize = 256;

/// Maximum UTF-8 bytes accepted for an execution host identifier (DoS cap).
pub const MAX_HOST_ID_BYTES: usize = 256;

/// Maximum config keys inspected during fail-closed validation (DoS cap).
pub const MAX_CONFIG_KEYS: usize = 64;

/// Maximum runtime context entries inspected during assembly reconciliation (DoS cap).
pub const MAX_ASSEMBLY_CONTEXTS: usize = 1_024;

/// Visibility configuration matching `Config` (`index.ts:20-28`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WorkingDirectoryContextConfig {
    /// Keep the directory when optional runtime context is suppressed (`default(true)`).
    pub required: bool,
}

impl Default for WorkingDirectoryContextConfig {
    fn default() -> Self {
        Self { required: true }
    }
}

impl WorkingDirectoryContextConfig {
    /// Construct from an optional `required` flag (`None` defaults to `true`, `index.ts:26,42`).
    pub const fn from_raw(required: Option<bool>) -> Self {
        Self {
            required: match required {
                Some(v) => v,
                None => true,
            },
        }
    }

    /// Validate raw config key names fail-closed: only `"required"` is allowed.
    pub fn validate_raw_keys(keys: &[&str]) -> Result<(), WorkingDirectoryContextError> {
        let location = "harness-working-directory-context::context::WorkingDirectoryContextConfig::validate_raw_keys (upstream: index.ts:25-27)";
        if keys.len() > MAX_CONFIG_KEYS {
            return Err(WorkingDirectoryContextError::new(
                WorkingDirectoryContextErrorCode::WorkingDirectoryInvalid,
                "working-directory-context: config key count exceeds MAX_CONFIG_KEYS",
                format!("<= {MAX_CONFIG_KEYS} config keys"),
                format!("{} keys", keys.len()),
                location,
                "only supply the optional `required` boolean field",
            ));
        }
        for &key in keys {
            if key != "required" {
                return Err(WorkingDirectoryContextError::new(
                    WorkingDirectoryContextErrorCode::WorkingDirectoryInvalid,
                    "working-directory-context: unsupported configuration key",
                    "only optional key \"required\"",
                    format!("unsupported key ({} bytes)", key.len()),
                    location,
                    "remove unknown keys from working-directory-context config",
                ));
            }
        }
        Ok(())
    }
}

/// Resolve the upstream runtime-context order token fail-closed (`index.ts:50`,
/// `upstream/dsh/packages/core/system-prompt/src/index.ts:233`).
pub fn resolve_context_order(order_name: &str) -> Result<i32, WorkingDirectoryContextError> {
    let location = "harness-working-directory-context::context::resolve_context_order (upstream: index.ts:50, system-prompt/src/index.ts:233)";
    if order_name == CONTEXT_ORDER_NAME {
        return Ok(CONTEXT_ORDER);
    }
    Err(WorkingDirectoryContextError::new(
        WorkingDirectoryContextErrorCode::WorkingDirectoryInvalid,
        "working-directory-context: unknown runtime context order token",
        CONTEXT_ORDER_NAME,
        format!("unrecognized order token ({} bytes)", order_name.len()),
        location,
        "use CONTEXT_ORDER_NAME (\"WORKING_DIRECTORY\")",
    ))
}

/// Non-local execution host descriptor (`working-directory/src/types.ts:9-14`).
///
/// Manual `Debug` redacts `id` and `cwd`.
#[derive(Clone, PartialEq, Eq)]
pub struct WorkingDirectoryHost {
    /// Handle of the execution host.
    pub id: String,
    /// Absolute directory on that host.
    pub cwd: String,
}

impl WorkingDirectoryHost {
    /// Construct a host descriptor after fail-closed validation of `id` and `cwd`.
    pub fn new(
        id: impl Into<String>,
        cwd: impl Into<String>,
    ) -> Result<Self, WorkingDirectoryContextError> {
        let host = Self {
            id: id.into(),
            cwd: cwd.into(),
        };
        validate_host(&host)?;
        Ok(host)
    }
}

impl fmt::Debug for WorkingDirectoryHost {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WorkingDirectoryHost")
            .field("id_bytes", &self.id.len())
            .field("cwd_bytes", &self.cwd.len())
            .finish()
    }
}

/// Closed policy state reflecting `ctx.get('execHostPolicy')?.canSwitchHosts(session)`
/// (`index.ts:46`, `spec.ts:154-169`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum ExecHostSwitchPolicy {
    /// No `execHostPolicy` service is mounted (`undefined`).
    #[default]
    Unavailable,
    /// Model may switch execution hosts (`true`).
    CanSwitch,
    /// Model cannot switch execution hosts (`false`); selected host's cwd becomes authoritative.
    CannotSwitch,
}

/// Closed lifecycle state for the `system-prompt/assemble` validation listener (`index.ts:57-65`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum WorkingDirectoryContextLifecycle {
    /// Listener is active and may reconcile assembly contexts.
    #[default]
    Active,
    /// Plugin has been disposed; in-flight assemblies must reject with
    /// [`WorkingDirectoryContextErrorCode::WorkingDirectoryUnavailable`].
    Disposed,
}

/// Check whether `path` is an absolute POSIX or Windows path without touching the OS filesystem.
fn is_absolute_path(path: &str) -> bool {
    let bytes = path.as_bytes();
    if bytes.is_empty() {
        return false;
    }
    if bytes[0] == b'/' {
        return true;
    }
    // Windows UNC (\\server\share)
    if bytes.len() >= 2 && bytes[0] == b'\\' && bytes[1] == b'\\' {
        return true;
    }
    // Windows drive-letter absolute path (C:\... or C:/...)
    bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && (bytes[2] == b'\\' || bytes[2] == b'/')
}

/// Validate a working directory path fail-closed (non-empty, absolute, no NUL, bounded bytes and
/// component depth).
pub fn validate_cwd(cwd: &str) -> Result<&str, WorkingDirectoryContextError> {
    let location =
        "harness-working-directory-context::context::validate_cwd (upstream: working-directory/src/index.ts:254)";
    if cwd.is_empty() {
        return Err(WorkingDirectoryContextError::new(
            WorkingDirectoryContextErrorCode::WorkingDirectoryInvalid,
            "working-directory: path must not be empty",
            "non-empty absolute directory path",
            "empty path",
            location,
            "supply a non-empty absolute working directory path",
        ));
    }
    if cwd.len() > MAX_CWD_BYTES {
        return Err(WorkingDirectoryContextError::new(
            WorkingDirectoryContextErrorCode::WorkingDirectoryInvalid,
            "working-directory: path exceeds MAX_CWD_BYTES",
            format!("<= {MAX_CWD_BYTES} bytes"),
            format!("{} bytes", cwd.len()),
            location,
            "bound working directory path length to MAX_CWD_BYTES",
        ));
    }
    if cwd.contains('\0') {
        return Err(WorkingDirectoryContextError::new(
            WorkingDirectoryContextErrorCode::WorkingDirectoryInvalid,
            "working-directory: path must not contain NUL bytes",
            "absolute path without NUL bytes",
            format!("{} bytes containing NUL", cwd.len()),
            location,
            "remove NUL bytes from the working directory path",
        ));
    }
    if !is_absolute_path(cwd) {
        return Err(WorkingDirectoryContextError::new(
            WorkingDirectoryContextErrorCode::WorkingDirectoryInvalid,
            "working-directory: path must be absolute",
            "absolute POSIX or Windows directory path",
            format!("relative path ({} bytes)", cwd.len()),
            location,
            "resolve the directory to an absolute path before injecting context",
        ));
    }
    let depth = cwd
        .split(['/', '\\'])
        .filter(|seg| !seg.is_empty())
        .count();
    if depth > MAX_PATH_DEPTH {
        return Err(WorkingDirectoryContextError::new(
            WorkingDirectoryContextErrorCode::WorkingDirectoryInvalid,
            "working-directory: path component depth exceeds MAX_PATH_DEPTH",
            format!("<= {MAX_PATH_DEPTH} path components"),
            format!("{depth} components"),
            location,
            "bound directory nesting depth to MAX_PATH_DEPTH",
        ));
    }
    Ok(cwd)
}

/// Validate a [`WorkingDirectoryHost`] descriptor fail-closed.
pub fn validate_host(host: &WorkingDirectoryHost) -> Result<(), WorkingDirectoryContextError> {
    let location =
        "harness-working-directory-context::context::validate_host (upstream: working-directory/src/types.ts:9-14)";
    if host.id.is_empty()
        || host.id.len() > MAX_HOST_ID_BYTES
        || host.id.bytes().any(|b| b == 0 || b.is_ascii_control())
    {
        return Err(WorkingDirectoryContextError::new(
            WorkingDirectoryContextErrorCode::WorkingDirectoryContextInvalidInput,
            "working-directory-context: invalid execution host id",
            format!("non-empty printable host id (<= {MAX_HOST_ID_BYTES} bytes)"),
            format!("{} bytes", host.id.len()),
            location,
            "supply a valid non-empty execution host identifier",
        ));
    }
    validate_cwd(&host.cwd)?;
    Ok(())
}

/// Select the authoritative directory to announce (`index.ts:43-47`, `spec.ts:154-169`).
///
/// While the model cannot switch hosts (`ExecHostSwitchPolicy::CannotSwitch`), a selected
/// execution host's `cwd` overrides the Session's local directory; otherwise the Session directory
/// is reported.
pub fn select_effective_directory<'a>(
    session_cwd: &'a str,
    selected_host: Option<&'a WorkingDirectoryHost>,
    policy: ExecHostSwitchPolicy,
) -> Result<&'a str, WorkingDirectoryContextError> {
    let valid_session = validate_cwd(session_cwd)?;
    if matches!(policy, ExecHostSwitchPolicy::CannotSwitch) {
        if let Some(host) = selected_host {
            validate_host(host)?;
            return Ok(&host.cwd);
        }
    }
    Ok(valid_session)
}

/// JSON-escape one string matching ECMAScript `JSON.stringify` (`index.ts:47`).
fn json_quote_str(input: &str) -> String {
    let mut out = String::with_capacity(input.len().saturating_add(2));
    out.push('"');
    for ch in input.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0C}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                use std::fmt::Write as _;
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Format the literal runtime-context line `Current working directory: "<dir>".` (`index.ts:47`).
///
/// Variable-looking path segments (such as `{{project}}`) are preserved literally and paired with
/// `interpolate: false`.
pub fn format_working_directory_line(
    directory: &str,
) -> Result<String, WorkingDirectoryContextError> {
    let valid = validate_cwd(directory)?;
    Ok(format!(
        "Current working directory: {}.",
        json_quote_str(valid)
    ))
}

/// Whether the plugin should install the `system-prompt/assemble` validation listener
/// (`index.ts:55`, `spec.ts:43-72`).
///
/// A scoped `required: false` overrides visibility and leaves validation to the Host; a Host-level
/// (unscoped) `required: false` still validates and recovers a missing directory.
pub const fn should_install_validation_listener(
    config: &WorkingDirectoryContextConfig,
    has_scope: bool,
) -> bool {
    config.required || !has_scope
}

/// Pure visibility decision: whether the `working-directory:current` runtime-context entry is
/// emitted for a request (`index.ts:48-54`, `spec.ts:43-84`).
pub const fn should_include_context(
    config: &WorkingDirectoryContextConfig,
    include_runtime_context: bool,
    has_agent: bool,
) -> bool {
    has_agent && (config.required || include_runtime_context)
}

/// One runtime-context entry in a prompt assembly (`index.ts:67-72`).
///
/// Manual `Debug` redacts `text` (prints byte length only).
#[derive(Clone, PartialEq, Eq)]
pub struct RuntimeContextEntry {
    /// Context entry name (e.g. `"working-directory:current"`).
    pub name: String,
    /// Rendered context line.
    pub text: String,
    /// Whether template variables in `text` may be interpolated (`false` for working directory).
    pub interpolate: bool,
}

impl fmt::Debug for RuntimeContextEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RuntimeContextEntry")
            .field("name", &self.name)
            .field("text_bytes", &self.text.len())
            .field("interpolate", &self.interpolate)
            .finish()
    }
}

/// Reconcile an assembled `contexts` list after downstream listeners run (`index.ts:62-73`,
/// `spec.ts:86-111,179-191`).
///
/// - When `!has_agent`, returns `existing` unchanged.
/// - When `lifecycle` is [`WorkingDirectoryContextLifecycle::Disposed`], fails closed with
///   [`WorkingDirectoryContextErrorCode::WorkingDirectoryUnavailable`].
/// - Otherwise restores `"working-directory:current"` with literal `interpolate: false` (updating
///   in place if present, or inserting at index 0 if removed by a downstream listener).
pub fn reconcile_assembly_contexts(
    lifecycle: WorkingDirectoryContextLifecycle,
    existing: &[RuntimeContextEntry],
    has_agent: bool,
    directory: &str,
) -> Result<Vec<RuntimeContextEntry>, WorkingDirectoryContextError> {
    let location = "harness-working-directory-context::context::reconcile_assembly_contexts (upstream: index.ts:62-73)";
    if existing.len() > MAX_ASSEMBLY_CONTEXTS {
        return Err(WorkingDirectoryContextError::new(
            WorkingDirectoryContextErrorCode::WorkingDirectoryContextInvalidInput,
            "assembly contexts exceed MAX_ASSEMBLY_CONTEXTS",
            format!("0..={MAX_ASSEMBLY_CONTEXTS} contexts"),
            format!("{} contexts", existing.len()),
            location,
            "bound prompt assembly context entries to MAX_ASSEMBLY_CONTEXTS",
        ));
    }
    if !has_agent {
        return Ok(existing.to_vec());
    }
    if matches!(lifecycle, WorkingDirectoryContextLifecycle::Disposed) {
        return Err(WorkingDirectoryContextError::new(
            WorkingDirectoryContextErrorCode::WorkingDirectoryUnavailable,
            "working-directory context disposed",
            "active working-directory-context lifecycle",
            "disposed",
            location,
            "re-mount working-directory-context or abort assembly before disposing",
        ));
    }

    let line = format_working_directory_line(directory)?;
    let mut out = existing.to_vec();
    if let Some(entry) = out.iter_mut().find(|c| c.name == CONTEXT_NAME) {
        entry.text = line;
        entry.interpolate = false;
    } else {
        let next_len = out.len().checked_add(1).ok_or_else(|| {
            WorkingDirectoryContextError::new(
                WorkingDirectoryContextErrorCode::WorkingDirectoryContextInvalidInput,
                "assembly context count overflow",
                format!("<= {MAX_ASSEMBLY_CONTEXTS} contexts"),
                "overflow",
                location,
                "bound assembly contexts to MAX_ASSEMBLY_CONTEXTS",
            )
        })?;
        if next_len > MAX_ASSEMBLY_CONTEXTS {
            return Err(WorkingDirectoryContextError::new(
                WorkingDirectoryContextErrorCode::WorkingDirectoryContextInvalidInput,
                "restoring working-directory context would exceed MAX_ASSEMBLY_CONTEXTS",
                format!("<= {MAX_ASSEMBLY_CONTEXTS} contexts"),
                format!("{next_len} contexts"),
                location,
                "leave room for working-directory:current within MAX_ASSEMBLY_CONTEXTS",
            ));
        }
        out.insert(
            0,
            RuntimeContextEntry {
                name: CONTEXT_NAME.to_owned(),
                text: line,
                interpolate: false,
            },
        );
    }
    Ok(out)
}
