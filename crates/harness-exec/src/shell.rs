//! Shell execution seam (`ShellDialect`, `ShellExecRequest`, `ShellExecSpec`, `ShellRunResult`,
//! `ShellProcess`) and local bash executor (`LocalBashExecutor`).
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/shell/shell/src/types.ts:15-248` (`ShellDialect`, `ShellProgram`,
//!     `ShellObservedStreams`, `ShellSandboxInfo`, `ShellExpiryPolicy`, `ShellExecRequest`,
//!     `ShellExecSpec`, `ShellRunResult`, `ShellProcessStatus`, `ShellProcessRead`, `ShellProcess`)
//!   - `upstream/dsh/packages/shell/shell/src/index.ts` (`ShellExecutor` contract)
//!   - `upstream/dsh/packages/shell/shell/src/render.ts:15-42` (`ParsedExitStatus`,
//!     `parseExitStatus`)
//!   - `upstream/dsh/packages/shell/bash-local/src/index.ts:27-409` (`ENV_OVERRIDES`,
//!     `DEFAULT_GRACE_MS`, `DEFAULT_MAX_SPILL_BYTES`, `LocalBashExecutor::resolve`,
//!     `LocalBashExecutor::execute`, consuming `readOutput` with `[stderr]` section,
//!     idempotent `kill()`)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/style.txt:36-46` (closed enums for `ShellDialect`,
//!     `ShellExpiryPolicy`, `ShellProcessStatus`, and mutually exclusive first-cause timeout/abort)
//!   - `upstream/blood-guide/ownership.txt:39-48` (`#[must_use]` + consuming `close(self)` on
//!     `ShellProcess`, Invariant #4)
//! - **Own design (`own-design`)**:
//!   - Synchronous `execute(&spec)` (foreground blocking) and `start(&spec)` (background handle)
//!     with `Arc<AtomicBool>` cancellation instead of async `AbortSignal`/`Promise`.
//!   - `SandboxExecutionPolicy` / `ShellSandboxInfo` are placeholder types only; actual sandbox
//!     confinement belongs to the next batch (`harness-sandbox`, see `known_differences`).

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use harness_types::{ErrorCode, HarnessError};

use crate::local::{LocalSubprocess, LocalSubprocessHandle, OutputCollectorHandle};
use crate::subprocess::{
    CollectedOutput, DshEnvironment, SubprocessCollect, SubprocessError, SubprocessOutputMode,
    SubprocessOutputReader, SubprocessSpawnSpec, SubprocessSpillConfig, SubprocessStdio,
    SubprocessStdinMode, MAX_TIMER_DELAY_MS,
};

/// Default foreground timeout in milliseconds (`bash-local/src/index.ts:100`).
pub const DEFAULT_TIMEOUT_MS: u64 = 120_000;
/// Default maximum per-call timeout cap in milliseconds (`bash-local/src/index.ts:101`).
pub const DEFAULT_MAX_TIMEOUT_MS: u64 = 600_000;
/// Default per-stream in-memory output tail cap in bytes (`bash-local/src/index.ts:102`).
pub const DEFAULT_MAX_OUTPUT_BYTES: usize = 64_000;
/// Default per-stream spill-file cap in bytes (`bash-local/src/index.ts:38`, 64 MiB).
pub const DEFAULT_MAX_SPILL_BYTES: usize = 64 * 1024 * 1024;
/// Default SIGTERM->SIGKILL grace period in milliseconds (`bash-local/src/index.ts:35`).
pub const DEFAULT_GRACE_MS: u64 = 3_000;

/// Model-friendly environment defaults applied before caller `env` and `dshEnv`
/// (`upstream/dsh/packages/shell/bash-local/src/index.ts:27-32`).
pub const ENV_OVERRIDES: [(&str, &str); 4] = [
    ("NO_COLOR", "1"),
    ("TERM", "dumb"),
    ("PAGER", "cat"),
    ("GIT_PAGER", "cat"),
];

/// Calling-contract dialect a shell executor implements
/// (`upstream/dsh/packages/shell/shell/src/types.ts:15`).
///
/// `Pwsh` is registered for enum parity only; Windows/pwsh executor is deferred to a later batch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ShellDialect {
    Bash,
    Pwsh,
}

impl ShellDialect {
    /// Canonical lowercase dialect identifier.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Bash => "bash",
            Self::Pwsh => "pwsh",
        }
    }
}

/// Identity of the shell program a shell executor runs commands through
/// (`upstream/dsh/packages/shell/shell/src/types.ts:18-23`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShellProgram {
    pub dialect: ShellDialect,
    pub executable: String,
}

/// What the executor does when `timeout_ms` expires
/// (`upstream/dsh/packages/shell/shell/src/types.ts:62`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ShellExpiryPolicy {
    /// Kill the managed process range on deadline expiry and classify result as `timed_out`.
    Kill,
    /// Arm no deadline timer; only caller abort or explicit `kill()` stops the command.
    None,
}

/// Placeholder sandbox execution policy carried through on specs
/// (`upstream/dsh/packages/shell/shell/src/types.ts:116`, actual confinement deferred to
/// `harness-sandbox` batch; `LocalBashExecutor` does NOT claim sandboxing).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SandboxExecutionPolicy {
    pub mode: String,
}

/// Placeholder sandbox execution facts (`upstream/dsh/packages/shell/shell/src/types.ts:44-53`).
/// Always `None` for unsandboxed [`LocalBashExecutor`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShellSandboxInfo {
    pub mode: String,
    pub denied: bool,
    pub enforcement: Option<String>,
    pub runner_failed: Option<bool>,
}

/// Unresolved caller execution request passed into [`LocalBashExecutor::resolve`]
/// (`upstream/dsh/packages/shell/shell/src/types.ts:70-117`).
#[derive(Debug, Clone)]
pub struct ShellExecRequest {
    pub command: String,
    pub workdir: Option<PathBuf>,
    pub timeout_ms: Option<u64>,
    pub on_expiry: Option<ShellExpiryPolicy>,
    pub stdout_max_bytes: Option<usize>,
    pub abort: Option<Arc<AtomicBool>>,
    pub stdin: Option<String>,
    pub env: Option<BTreeMap<String, String>>,
    pub dsh_env: Option<DshEnvironment>,
    pub sandbox_policy: Option<SandboxExecutionPolicy>,
}

impl ShellExecRequest {
    /// Create a minimal execution request for `command` with all optional overrides unset.
    pub fn new(command: impl Into<String>) -> Self {
        Self {
            command: command.into(),
            workdir: None,
            timeout_ms: None,
            on_expiry: None,
            stdout_max_bytes: None,
            abort: None,
            stdin: None,
            env: None,
            dsh_env: None,
            sandbox_policy: None,
        }
    }

    pub fn with_workdir(mut self, workdir: impl Into<PathBuf>) -> Self {
        self.workdir = Some(workdir.into());
        self
    }

    pub fn with_timeout_ms(mut self, timeout_ms: u64) -> Self {
        self.timeout_ms = Some(timeout_ms);
        self
    }

    pub fn with_on_expiry(mut self, on_expiry: ShellExpiryPolicy) -> Self {
        self.on_expiry = Some(on_expiry);
        self
    }

    pub fn with_stdout_max_bytes(mut self, max_bytes: usize) -> Self {
        self.stdout_max_bytes = Some(max_bytes);
        self
    }

    pub fn with_abort(mut self, abort: Arc<AtomicBool>) -> Self {
        self.abort = Some(abort);
        self
    }

    pub fn with_stdin(mut self, stdin: impl Into<String>) -> Self {
        self.stdin = Some(stdin.into());
        self
    }

    pub fn with_env(mut self, env: BTreeMap<String, String>) -> Self {
        self.env = Some(env);
        self
    }

    pub fn with_dsh_env(mut self, dsh_env: DshEnvironment) -> Self {
        self.dsh_env = Some(dsh_env);
        self
    }
}

/// Fully resolved shell execution spec produced by [`LocalBashExecutor::resolve`]
/// (`upstream/dsh/packages/shell/shell/src/types.ts:124-152`).
#[derive(Debug, Clone)]
pub struct ShellExecSpec {
    pub command: String,
    pub workdir: PathBuf,
    pub timeout_ms: u64,
    pub on_expiry: ShellExpiryPolicy,
    pub stdout_max_bytes: usize,
    pub abort: Option<Arc<AtomicBool>>,
    pub stdin: Option<String>,
    pub env: Option<BTreeMap<String, String>>,
    pub dsh_env: Option<DshEnvironment>,
    pub sandbox_policy: Option<SandboxExecutionPolicy>,
}

/// Settled outcome of one foreground shell execution
/// (`upstream/dsh/packages/shell/shell/src/types.ts:155-182`).
///
/// `timed_out` and `aborted` are strictly mutually exclusive: first-cause wins.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShellRunResult {
    pub exit_code: Option<i32>,
    pub signal: Option<String>,
    pub timed_out: bool,
    pub aborted: bool,
    pub timeout_ms: u64,
    pub stdout: CollectedOutput,
    pub stderr: CollectedOutput,
    pub sandbox: Option<ShellSandboxInfo>,
}

/// Lifecycle state of a background [`ShellProcess`]
/// (`upstream/dsh/packages/shell/shell/src/types.ts:185`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ShellProcessStatus {
    Running,
    Completed,
    Killed,
}

impl ShellProcessStatus {
    /// Canonical lowercase status label.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Running => "running",
            Self::Completed => "completed",
            Self::Killed => "killed",
        }
    }
}

/// One incremental consuming read from [`ShellProcess::read_output`]
/// (`upstream/dsh/packages/shell/shell/src/types.ts:188-197`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShellProcessRead {
    /// Output produced since the previous read (stderr placed in a `[stderr]` section).
    pub delta: String,
    /// True when bytes were evicted from the in-memory tail before being read.
    pub lossy: bool,
    /// Full stdout spill file path when stdout spilled and remains intact.
    pub stdout_spill_path: Option<PathBuf>,
    /// Full stderr spill file path when stderr spilled and remains intact.
    pub stderr_spill_path: Option<PathBuf>,
}

/// Non-consuming offset readers over a background process's captured streams
/// (`upstream/dsh/packages/shell/shell/src/types.ts:33-38`).
#[derive(Clone)]
pub struct ShellObservedStreams {
    pub stdout: Arc<dyn SubprocessOutputReader>,
    pub stderr: Arc<dyn SubprocessOutputReader>,
}

/// Parsed exit status recovered from rendered shell-tool output
/// (`upstream/dsh/packages/shell/shell/src/render.ts:14-42`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedExitStatus {
    pub body: String,
    pub exit_code: Option<i32>,
    pub signal: Option<String>,
}

/// Split rendered shell-tool text into its body and trailing `[exit code: N]` /
/// `[killed by signal: X]` marker (`upstream/dsh/packages/shell/shell/src/render.ts:37-42`).
pub fn parse_exit_status(text: &str) -> ParsedExitStatus {
    if let Some(pos) = text.rfind("\n[killed by signal: ") {
        let rest = &text[pos + "\n[killed by signal: ".len()..];
        if let Some(sig) = rest.strip_suffix(']') {
            if !sig.is_empty() && !sig.contains('\n') && !sig.contains(']') {
                return ParsedExitStatus {
                    body: text[..pos].to_owned(),
                    exit_code: None,
                    signal: Some(sig.to_owned()),
                };
            }
        }
    }
    if let Some(pos) = text.rfind("\n[exit code: ") {
        let rest = &text[pos + "\n[exit code: ".len()..];
        if let Some(num) = rest.strip_suffix(']') {
            if let Ok(code) = num.parse::<i32>() {
                return ParsedExitStatus {
                    body: text[..pos].to_owned(),
                    exit_code: Some(code),
                    signal: None,
                };
            }
        }
    }
    ParsedExitStatus {
        body: text.to_owned(),
        exit_code: Some(0),
        signal: None,
    }
}

/// Live background process handle returned by [`LocalBashExecutor::start`]
/// (`upstream/dsh/packages/shell/shell/src/types.ts:205-235`).
#[must_use = "background shell process should be awaited, polled, or explicitly killed/closed"]
pub struct ShellProcess {
    handle: Arc<LocalSubprocessHandle>,
    stdout: OutputCollectorHandle,
    stderr: OutputCollectorHandle,
    cursors: Mutex<(usize, usize)>,
    killed_by_caller: AtomicBool,
    abort: Option<Arc<AtomicBool>>,
    sandbox: Option<ShellSandboxInfo>,
    grace_ms: u64,
}

impl std::fmt::Debug for ShellProcess {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ShellProcess")
            .field("pid", &self.handle.pid())
            .field("status", &self.status())
            .field("exit_code", &self.exit_code())
            .field("signal", &self.signal())
            .finish()
    }
}

impl ShellProcess {
    /// Current lifecycle state (`running`, `completed`, or `killed`).
    pub fn status(&self) -> ShellProcessStatus {
        if self.killed_by_caller.load(Ordering::SeqCst) {
            return ShellProcessStatus::Killed;
        }
        match self.handle.outcome() {
            None => ShellProcessStatus::Running,
            Some(outcome) => {
                if outcome.signal.is_some()
                    || self
                        .abort
                        .as_ref()
                        .is_some_and(|a| a.load(Ordering::SeqCst))
                {
                    ShellProcessStatus::Killed
                } else {
                    ShellProcessStatus::Completed
                }
            }
        }
    }

    /// Exit code once finished (`None` while running or when killed by signal).
    pub fn exit_code(&self) -> Option<i32> {
        self.handle.outcome().and_then(|o| o.exit_code)
    }

    /// Terminating signal name once signal-killed (`None` otherwise).
    pub fn signal(&self) -> Option<String> {
        self.handle.outcome().and_then(|o| o.signal)
    }

    /// Sandbox facts when confined (always `None` for unsandboxed [`LocalBashExecutor`]).
    pub fn sandbox(&self) -> Option<&ShellSandboxInfo> {
        self.sandbox.as_ref()
    }

    /// Block until the underlying process settles.
    pub fn wait(&self) {
        let _ = self.handle.wait();
    }

    /// Wait until the managed process group is empty (or `timeout` elapses).
    pub fn wait_for_exit(&self, timeout: Option<Duration>) -> bool {
        self.handle.wait_for_exit(timeout)
    }

    /// Consuming incremental read of stdout + stderr produced since the previous read
    /// (`upstream/dsh/packages/shell/bash-local/src/index.ts:331-351`).
    pub fn read_output(&self) -> ShellProcessRead {
        let mut cursors = self.cursors.lock().expect("shell process cursors poisoned");
        let out = self.stdout.read_from(cursors.0);
        let err = self.stderr.read_from(cursors.1);
        cursors.0 = out.next_offset;
        cursors.1 = err.next_offset;

        let mut delta = out.text;
        if !err.text.is_empty() {
            if !delta.is_empty() && !delta.ends_with('\n') {
                delta.push('\n');
            }
            delta.push_str("[stderr]\n");
            delta.push_str(&err.text);
        }

        ShellProcessRead {
            delta,
            lossy: out.lossy || err.lossy,
            stdout_spill_path: out.spill_path,
            stderr_spill_path: err.spill_path,
        }
    }

    /// Non-consuming offset readers over the same captured stdout/stderr streams
    /// (`upstream/dsh/packages/shell/shell/src/types.ts:227-228`).
    pub fn observed(&self) -> ShellObservedStreams {
        ShellObservedStreams {
            stdout: Arc::new(self.stdout.clone()),
            stderr: Arc::new(self.stderr.clone()),
        }
    }

    /// Idempotently terminate the managed process range.
    ///
    /// Returns `true` if this call initiated termination of a running process, or `false` if the
    /// process had already finished or been killed (`bash-local/src/index.ts:352-357`).
    pub fn kill(&self) -> bool {
        if self.status() != ShellProcessStatus::Running {
            return false;
        }
        if self.killed_by_caller.swap(true, Ordering::SeqCst) {
            return false;
        }
        self.handle.terminate();
        true
    }

    /// Explicitly consume the background handle (Blood Invariant #4): kills if still running and
    /// awaits bounded exit.
    pub fn close(self) {
        let _ = self.kill();
        let _ = self.wait_for_exit(Some(Duration::from_millis(
            self.grace_ms.saturating_add(500),
        )));
    }
}

/// Configuration budgets for [`LocalBashExecutor`]
/// (`upstream/dsh/packages/shell/bash-local/src/index.ts:41-54`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalBashConfig {
    /// Default working directory when request omits `workdir` (falls back to `current_dir()`).
    pub cwd: Option<PathBuf>,
    /// Default foreground timeout in milliseconds (default: `120_000`).
    pub timeout_ms: u64,
    /// Hard ceiling for per-call `timeout_ms` overrides (default: `600_000`).
    pub max_timeout_ms: u64,
    /// Default per-stream in-memory tail cap in bytes (default: `64_000`).
    pub max_output_bytes: usize,
    /// Per-stream spill file cap in bytes (default: `64 MiB`).
    pub max_spill_bytes: usize,
    /// SIGTERM->SIGKILL and pipe-drain grace period in milliseconds (default: `3_000`).
    pub grace_ms: u64,
    /// Shell executable name or absolute path (default: `"bash"`).
    pub executable: String,
}

impl Default for LocalBashConfig {
    fn default() -> Self {
        Self {
            cwd: None,
            timeout_ms: DEFAULT_TIMEOUT_MS,
            max_timeout_ms: DEFAULT_MAX_TIMEOUT_MS,
            max_output_bytes: DEFAULT_MAX_OUTPUT_BYTES,
            max_spill_bytes: DEFAULT_MAX_SPILL_BYTES,
            grace_ms: DEFAULT_GRACE_MS,
            executable: "bash".to_owned(),
        }
    }
}

/// Local bash executor over [`LocalSubprocess`]
/// (`upstream/dsh/packages/shell/bash-local/src/index.ts:94-407`).
#[derive(Debug, Clone)]
pub struct LocalBashExecutor {
    subprocess: Arc<LocalSubprocess>,
    config: LocalBashConfig,
}

const CAUSE_NONE: u8 = 0;
const CAUSE_TIMED_OUT: u8 = 1;
const CAUSE_ABORTED: u8 = 2;

impl LocalBashExecutor {
    /// Construct a [`LocalBashExecutor`] over `subprocess` with `config`.
    pub fn new(subprocess: Arc<LocalSubprocess>, config: LocalBashConfig) -> Self {
        Self { subprocess, config }
    }

    /// Borrow active configuration.
    pub fn config(&self) -> &LocalBashConfig {
        &self.config
    }

    /// Borrow underlying [`LocalSubprocess`] provider.
    pub fn subprocess(&self) -> &Arc<LocalSubprocess> {
        &self.subprocess
    }

    /// Declared shell program identity (`bash-local/src/index.ts:112-114`).
    pub fn program(&self) -> ShellProgram {
        ShellProgram {
            dialect: ShellDialect::Bash,
            executable: self.config.executable.clone(),
        }
    }

    /// Validate configuration and apply defaults/caps to produce a [`ShellExecSpec`]
    /// (`upstream/dsh/packages/shell/bash-local/src/index.ts:123-147`).
    pub fn resolve(&self, request: &ShellExecRequest) -> Result<ShellExecSpec, HarnessError> {
        validate_bash_config(&self.config)?;

        let requested_timeout = match request.timeout_ms {
            Some(0) => {
                return Err(HarnessError::new(
                    ErrorCode::InvalidInput,
                    "positive timeout_ms (> 0)",
                    "timeout_ms = 0",
                    "harness-exec::shell::LocalBashExecutor::resolve",
                    "pass a positive timeout_ms or omit it to use the configured default",
                ));
            }
            Some(v) => v,
            None => self.config.timeout_ms,
        };
        let timeout_ms = requested_timeout.min(self.config.max_timeout_ms);

        let stdout_max_bytes = request
            .stdout_max_bytes
            .unwrap_or(self.config.max_output_bytes);
        if stdout_max_bytes == 0 {
            return Err(HarnessError::new(
                ErrorCode::InvalidInput,
                "positive stdout_max_bytes (> 0)",
                "stdout_max_bytes = 0",
                "harness-exec::shell::LocalBashExecutor::resolve",
                "pass a positive stdout_max_bytes or omit it to use the configured default",
            ));
        }

        let workdir = match (&request.workdir, &self.config.cwd) {
            (Some(w), _) => w.clone(),
            (None, Some(c)) => c.clone(),
            (None, None) => std::env::current_dir().map_err(|err| {
                HarnessError::new(
                    ErrorCode::IoError,
                    "readable current working directory",
                    err.to_string(),
                    "harness-exec::shell::LocalBashExecutor::resolve",
                    "supply an explicit workdir on ShellExecRequest or LocalBashConfig",
                )
            })?,
        };

        Ok(ShellExecSpec {
            command: request.command.clone(),
            workdir,
            timeout_ms,
            on_expiry: request.on_expiry.unwrap_or(ShellExpiryPolicy::Kill),
            stdout_max_bytes,
            abort: request.abort.clone(),
            stdin: request.stdin.clone(),
            env: request.env.clone(),
            dsh_env: request.dsh_env.clone(),
            sandbox_policy: request.sandbox_policy.clone(),
        })
    }

    fn build_spawn_spec(
        &self,
        spec: &ShellExecSpec,
        pass_abort_to_subprocess: bool,
    ) -> Result<SubprocessSpawnSpec, SubprocessError> {
        // Explicit environment layering: ENV_OVERRIDES < request.env < dsh_env.
        // LocalSubprocess merges this map AFTER scrubbing ambient sensitive keys and DSH_*.
        let mut explicit_env: BTreeMap<String, Option<String>> = BTreeMap::new();
        for (k, v) in ENV_OVERRIDES {
            explicit_env.insert(k.to_owned(), Some(v.to_owned()));
        }
        if let Some(env) = &spec.env {
            for (k, v) in env {
                explicit_env.insert(k.clone(), Some(v.clone()));
            }
        }
        if let Some(dsh_env) = &spec.dsh_env {
            for (k, v) in dsh_env {
                explicit_env.insert(k.clone(), Some(v.clone()));
            }
        }

        let resolved_bash = self
            .subprocess
            .resolve_executable(&self.config.executable, Some(&explicit_env))?;

        let collect = |max_bytes: usize| {
            SubprocessOutputMode::Collect(SubprocessCollect {
                max_bytes,
                spill: Some(SubprocessSpillConfig {
                    max_bytes: self.config.max_spill_bytes,
                }),
            })
        };

        Ok(SubprocessSpawnSpec {
            argv: vec![
                resolved_bash.to_string_lossy().into_owned(),
                "-c".to_owned(),
                spec.command.clone(),
            ],
            cwd: spec.workdir.clone(),
            stdio: SubprocessStdio {
                stdin: match &spec.stdin {
                    Some(data) => SubprocessStdinMode::Data(data.clone()),
                    None => SubprocessStdinMode::Ignore,
                },
                stdout: collect(spec.stdout_max_bytes),
                stderr: collect(self.config.max_output_bytes),
                control: None,
            },
            grace_ms: self.config.grace_ms,
            abort: if pass_abort_to_subprocess {
                spec.abort.clone()
            } else {
                None
            },
            env: explicit_env,
        })
    }

    /// Execute a resolved spec in the foreground, blocking until exit, timeout, or caller abort
    /// (`upstream/dsh/packages/shell/bash-local/src/index.ts:186-380`).
    ///
    /// - Non-zero exits, timeouts, and aborts return `Ok(ShellRunResult)`.
    /// - Spawn/infrastructure failures (missing executable or missing cwd) return `Err(SubprocessError)`.
    /// - `timed_out` and `aborted` are strictly mutually exclusive (first-cause wins).
    pub fn execute(&self, spec: &ShellExecSpec) -> Result<ShellRunResult, SubprocessError> {
        if spec
            .abort
            .as_ref()
            .is_some_and(|flag| flag.load(Ordering::SeqCst))
        {
            return Ok(ShellRunResult {
                exit_code: None,
                signal: None,
                timed_out: false,
                aborted: true,
                timeout_ms: spec.timeout_ms,
                stdout: CollectedOutput::empty(),
                stderr: CollectedOutput::empty(),
                sandbox: None,
            });
        }

        let spawn_spec = self.build_spawn_spec(spec, false)?;
        let handle = self.subprocess.spawn(spawn_spec)?;

        let first_cause = AtomicU8::new(CAUSE_NONE);
        let deadline = match spec.on_expiry {
            ShellExpiryPolicy::Kill => Some(Instant::now() + Duration::from_millis(spec.timeout_ms)),
            ShellExpiryPolicy::None => None,
        };

        let outcome = loop {
            if let Some(done) = handle.outcome() {
                break done;
            }
            if spec
                .abort
                .as_ref()
                .is_some_and(|flag| flag.load(Ordering::SeqCst))
            {
                let _ = first_cause.compare_exchange(
                    CAUSE_NONE,
                    CAUSE_ABORTED,
                    Ordering::SeqCst,
                    Ordering::SeqCst,
                );
                handle.terminate();
                break handle.wait();
            }
            if let Some(dl) = deadline {
                if Instant::now() >= dl {
                    let _ = first_cause.compare_exchange(
                        CAUSE_NONE,
                        CAUSE_TIMED_OUT,
                        Ordering::SeqCst,
                        Ordering::SeqCst,
                    );
                    handle.terminate();
                    break handle.wait();
                }
            }
            let wait_slice = match deadline {
                Some(dl) => dl
                    .saturating_duration_since(Instant::now())
                    .min(Duration::from_millis(5)),
                None => Duration::from_millis(5),
            };
            if let Some(done) = handle.wait_timeout(wait_slice.max(Duration::from_millis(1))) {
                break done;
            }
        };

        let _ = handle.wait_for_exit(Some(Duration::from_millis(
            self.config.grace_ms.saturating_add(500),
        )));

        let stdout = handle
            .collected_stdout()
            .map(|r| final_output(&r))
            .unwrap_or_else(CollectedOutput::empty);
        let stderr = handle
            .collected_stderr()
            .map(|r| final_output(&r))
            .unwrap_or_else(CollectedOutput::empty);

        let (timed_out, aborted) = match first_cause.load(Ordering::SeqCst) {
            CAUSE_TIMED_OUT => (true, false),
            CAUSE_ABORTED => (false, true),
            _ => (false, false),
        };

        Ok(ShellRunResult {
            exit_code: outcome.exit_code,
            signal: outcome.signal,
            timed_out,
            aborted,
            timeout_ms: spec.timeout_ms,
            stdout,
            stderr,
            sandbox: None,
        })
    }

    /// Start a resolved spec in the background and return a live [`ShellProcess`] handle
    /// (`upstream/dsh/packages/shell/shell/src/types.ts:205-235`, `bash-local/src/index.ts:294-370`).
    pub fn start(&self, spec: &ShellExecSpec) -> Result<ShellProcess, SubprocessError> {
        let spawn_spec = self.build_spawn_spec(spec, true)?;
        let handle = Arc::new(self.subprocess.spawn(spawn_spec)?);
        let stdout = handle
            .collected_stdout()
            .expect("collect stdout reader must exist for LocalBashExecutor");
        let stderr = handle
            .collected_stderr()
            .expect("collect stderr reader must exist for LocalBashExecutor");

        if spec.on_expiry == ShellExpiryPolicy::Kill {
            let watched = Arc::clone(&handle);
            let timeout = Duration::from_millis(spec.timeout_ms);
            thread::spawn(move || {
                if watched.wait_timeout(timeout).is_none() {
                    watched.terminate();
                }
            });
        }

        Ok(ShellProcess {
            handle,
            stdout,
            stderr,
            cursors: Mutex::new((0, 0)),
            killed_by_caller: AtomicBool::new(false),
            abort: spec.abort.clone(),
            sandbox: None,
            grace_ms: self.config.grace_ms,
        })
    }
}

fn final_output(reader: &OutputCollectorHandle) -> CollectedOutput {
    let read = reader.read_from(0);
    CollectedOutput {
        text: read.text,
        truncated: read.lossy,
        spill_path: read.spill_path,
    }
}

fn validate_bash_config(config: &LocalBashConfig) -> Result<(), HarnessError> {
    let check_pos_u64 = |name: &str, v: u64| -> Result<(), HarnessError> {
        if v == 0 {
            return Err(HarnessError::new(
                ErrorCode::InvalidInput,
                format!("positive {name} (> 0)"),
                format!("{name} = 0"),
                "harness-exec::shell::validate_bash_config",
                format!("configure a positive {name} in LocalBashConfig"),
            ));
        }
        Ok(())
    };
    let check_pos_usize = |name: &str, v: usize| -> Result<(), HarnessError> {
        if v == 0 {
            return Err(HarnessError::new(
                ErrorCode::InvalidInput,
                format!("positive {name} (> 0)"),
                format!("{name} = 0"),
                "harness-exec::shell::validate_bash_config",
                format!("configure a positive {name} in LocalBashConfig"),
            ));
        }
        Ok(())
    };

    check_pos_u64("timeout_ms", config.timeout_ms)?;
    check_pos_u64("max_timeout_ms", config.max_timeout_ms)?;
    check_pos_usize("max_output_bytes", config.max_output_bytes)?;
    check_pos_usize("max_spill_bytes", config.max_spill_bytes)?;
    check_pos_u64("grace_ms", config.grace_ms)?;
    if config.grace_ms > MAX_TIMER_DELAY_MS {
        return Err(HarnessError::new(
            ErrorCode::InvalidInput,
            format!("grace_ms <= {MAX_TIMER_DELAY_MS}"),
            format!("grace_ms = {}", config.grace_ms),
            "harness-exec::shell::validate_bash_config",
            "reduce LocalBashConfig::grace_ms within MAX_TIMER_DELAY_MS",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::subprocess::SubprocessErrorCode;
    use std::fs;
    use std::sync::atomic::AtomicU64;
    use std::time::{SystemTime, UNIX_EPOCH};

    static TEST_DIR_SEQ: AtomicU64 = AtomicU64::new(0);

    struct TempDirGuard {
        path: PathBuf,
    }

    impl TempDirGuard {
        fn new(tag: &str) -> Self {
            let seq = TEST_DIR_SEQ.fetch_add(1, Ordering::Relaxed) + 1;
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let path = std::env::temp_dir().join(format!(
                "harness-exec-shell-{tag}-{}-{seq}-{nanos:x}",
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

    fn make_executor(dir: &PathBuf) -> LocalBashExecutor {
        let sub = Arc::new(LocalSubprocess::with_spill_dir(dir.join("spills")));
        let cfg = LocalBashConfig {
            cwd: Some(dir.clone()),
            grace_ms: 150,
            ..LocalBashConfig::default()
        };
        LocalBashExecutor::new(sub, cfg)
    }

    #[test]
    fn resolve_fills_defaults_caps_timeout_and_validates_inputs() {
        let tmp = TempDirGuard::new("resolve");
        let sub = Arc::new(LocalSubprocess::with_spill_dir(tmp.path.join("spills")));
        let exec = LocalBashExecutor::new(sub, LocalBashConfig::default());

        assert_eq!(exec.program().dialect, ShellDialect::Bash);
        assert_eq!(exec.program().executable, "bash");

        let spec = exec.resolve(&ShellExecRequest::new("echo hi")).unwrap();
        assert_eq!(spec.timeout_ms, DEFAULT_TIMEOUT_MS);
        assert_eq!(spec.stdout_max_bytes, DEFAULT_MAX_OUTPUT_BYTES);
        assert_eq!(spec.on_expiry, ShellExpiryPolicy::Kill);

        // Caps timeout at max_timeout_ms
        let capped = exec
            .resolve(&ShellExecRequest::new("echo hi").with_timeout_ms(DEFAULT_MAX_TIMEOUT_MS + 999))
            .unwrap();
        assert_eq!(capped.timeout_ms, DEFAULT_MAX_TIMEOUT_MS);

        // Zero timeout rejected
        let err = exec
            .resolve(&ShellExecRequest::new("echo hi").with_timeout_ms(0))
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::InvalidInput);
    }

    #[cfg(unix)]
    #[test]
    fn execute_echo_nonzero_spawn_failure_and_env_precedence() {
        let tmp = TempDirGuard::new("exec");
        let exec = make_executor(&tmp.path);

        // 1. Echo foreground
        let spec = exec
            .resolve(&ShellExecRequest::new("echo hello-bash"))
            .unwrap();
        let res = exec.execute(&spec).unwrap();
        assert_eq!(res.exit_code, Some(0));
        assert_eq!(res.signal, None);
        assert!(!res.timed_out);
        assert!(!res.aborted);
        assert_eq!(res.stdout.text, "hello-bash\n");
        assert!(res.stderr.text.is_empty());

        // 2. Non-zero exit resolves Ok (does NOT error)
        let spec = exec
            .resolve(&ShellExecRequest::new("echo err-msg >&2; exit 7"))
            .unwrap();
        let res = exec.execute(&spec).unwrap();
        assert_eq!(res.exit_code, Some(7));
        assert_eq!(res.stderr.text, "err-msg\n");

        // 3. Spawn failure (nonexistent workdir) returns Err(SubprocessError)
        let bad_spec = exec
            .resolve(&ShellExecRequest::new("echo hi").with_workdir(tmp.path.join("nope")))
            .unwrap();
        let err = exec.execute(&bad_spec).unwrap_err();
        assert_eq!(err.code, SubprocessErrorCode::SpawnNotFound);

        // 4. env & dsh_env injection: request.env CANNOT override dsh_env; ambient DSH_* stripped
        let mut req_env = BTreeMap::new();
        req_env.insert("CUSTOM_VAR".to_owned(), "from-request".to_owned());
        req_env.insert("DSH_HOME".to_owned(), "/evil-override".to_owned());

        let mut dsh_env = BTreeMap::new();
        dsh_env.insert("DSH_HOME".to_owned(), "/trusted-dsh-home".to_owned());
        dsh_env.insert("DSH_SHELL".to_owned(), "1".to_owned());

        let spec = exec
            .resolve(
                &ShellExecRequest::new(
                    "printf '%s|%s|%s|%s' \"$CUSTOM_VAR\" \"$DSH_HOME\" \"$DSH_SHELL\" \"$NO_COLOR\"",
                )
                .with_env(req_env)
                .with_dsh_env(dsh_env),
            )
            .unwrap();
        let res = exec.execute(&spec).unwrap();
        assert_eq!(res.exit_code, Some(0));
        assert_eq!(res.stdout.text, "from-request|/trusted-dsh-home|1|1");

        // 5. Verify no credential-shaped or undeclared DSH_* ambient vars leak into bash child
        let spec = exec
            .resolve(&ShellExecRequest::new("env"))
            .unwrap();
        let res = exec.execute(&spec).unwrap();
        assert_eq!(res.exit_code, Some(0));
        for line in res.stdout.text.lines() {
            if let Some((key, _)) = line.split_once('=') {
                assert!(
                    !crate::subprocess::is_dsh_env_name(key),
                    "ambient DSH_* variable leaked: {key}"
                );
                assert!(
                    !crate::subprocess::is_sensitive_env_name(key),
                    "ambient sensitive variable leaked: {key}"
                );
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn execute_timeout_and_abort_are_mutually_exclusive() {
        let tmp = TempDirGuard::new("timeout-abort");
        let exec = make_executor(&tmp.path);

        // 1. Timeout classification
        let spec = exec
            .resolve(&ShellExecRequest::new("sleep 30").with_timeout_ms(120))
            .unwrap();
        let start = Instant::now();
        let res = exec.execute(&spec).unwrap();
        assert!(res.timed_out);
        assert!(!res.aborted);
        assert!(res.signal.is_some());
        assert!(start.elapsed() < Duration::from_secs(5));

        // 2. Abort classification during execution
        let abort = Arc::new(AtomicBool::new(false));
        let abort_trigger = Arc::clone(&abort);
        thread::spawn(move || {
            thread::sleep(Duration::from_millis(60));
            abort_trigger.store(true, Ordering::SeqCst);
        });
        let spec = exec
            .resolve(
                &ShellExecRequest::new("sleep 30")
                    .with_timeout_ms(10_000)
                    .with_abort(abort),
            )
            .unwrap();
        let start = Instant::now();
        let res = exec.execute(&spec).unwrap();
        assert!(res.aborted);
        assert!(!res.timed_out);
        assert!(res.signal.is_some());
        assert!(start.elapsed() < Duration::from_secs(5));

        // 3. Pre-aborted flag returns aborted without spawning
        let pre_abort = Arc::new(AtomicBool::new(true));
        let spec = exec
            .resolve(&ShellExecRequest::new("echo should-not-run").with_abort(pre_abort))
            .unwrap();
        let res = exec.execute(&spec).unwrap();
        assert!(res.aborted);
        assert!(!res.timed_out);
        assert!(res.stdout.text.is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn background_start_incremental_read_observed_reader_and_idempotent_kill() {
        let tmp = TempDirGuard::new("bg");
        let exec = make_executor(&tmp.path);

        // 1. Incremental read + stderr section + independent observed reader + status transition
        let spec = exec
            .resolve(
                &ShellExecRequest::new(
                    "echo part1; sleep 0.08; echo part2; echo err-line >&2",
                )
                .with_on_expiry(ShellExpiryPolicy::None),
            )
            .unwrap();
        let proc = exec.start(&spec).unwrap();
        let observed = proc.observed();

        let mut combined = String::new();
        let deadline = Instant::now() + Duration::from_secs(5);
        while proc.status() == ShellProcessStatus::Running && Instant::now() < deadline {
            let chunk = proc.read_output();
            combined.push_str(&chunk.delta);
            thread::sleep(Duration::from_millis(20));
        }
        proc.wait();
        let final_chunk = proc.read_output();
        combined.push_str(&final_chunk.delta);

        assert_eq!(proc.status(), ShellProcessStatus::Completed);
        assert_eq!(proc.exit_code(), Some(0));
        assert!(combined.contains("part1\n"));
        assert!(combined.contains("part2\n"));
        assert!(combined.contains("[stderr]\nerr-line\n"));

        // Next consuming read yields empty delta
        assert!(proc.read_output().delta.is_empty());

        // Non-consuming observed reader still reads from offset 0 independently!
        let obs_out = observed.stdout.read_from(0);
        let obs_err = observed.stderr.read_from(0);
        assert_eq!(obs_out.text, "part1\npart2\n");
        assert_eq!(obs_err.text, "err-line\n");

        // Kill on already-completed process returns false
        assert!(!proc.kill());
        proc.close();

        // 2. Kill on running process is idempotent (true then false)
        let spec = exec
            .resolve(&ShellExecRequest::new("sleep 30").with_on_expiry(ShellExpiryPolicy::None))
            .unwrap();
        let proc = exec.start(&spec).unwrap();
        assert_eq!(proc.status(), ShellProcessStatus::Running);
        assert!(proc.kill());
        assert!(!proc.kill());
        assert_eq!(proc.status(), ShellProcessStatus::Killed);
        assert!(proc.wait_for_exit(Some(Duration::from_secs(3))));
        proc.close();
    }

    #[test]
    fn parse_exit_status_recovers_code_and_signal_markers() {
        let p0 = parse_exit_status("hello\n[exit code: 0]");
        assert_eq!(p0.body, "hello");
        assert_eq!(p0.exit_code, Some(0));
        assert_eq!(p0.signal, None);

        let p2 = parse_exit_status("boom\n[exit code: 2]");
        assert_eq!(p2.body, "boom");
        assert_eq!(p2.exit_code, Some(2));

        let psig = parse_exit_status("cut\n[killed by signal: SIGTERM]");
        assert_eq!(psig.body, "cut");
        assert_eq!(psig.exit_code, None);
        assert_eq!(psig.signal.as_deref(), Some("SIGTERM"));

        let plain = parse_exit_status("plain output");
        assert_eq!(plain.body, "plain output");
        assert_eq!(plain.exit_code, Some(0));
    }
}
