//! Subprocess capability seam: types, structured error codes, environment scrubbing,
//! executable resolution, and control-channel constants.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/subprocess/subprocess/src/types.ts:12-160` (`DSH_ENV_PREFIX`,
//!     `CollectedOutput`, `SubprocessStdinMode`, `SubprocessCollect`, `SubprocessOutputMode`,
//!     `SubprocessStdio`, `SubprocessSpawnSpec`, `SubprocessOutcome`, `SubprocessOutputRead`,
//!     `SubprocessOutputReader`)
//!   - `upstream/dsh/packages/subprocess/subprocess/src/error.ts:15-82` (`SUBPROCESS_ERROR_CODES`,
//!     `SubprocessError`, `SubprocessExecutableNotFoundError`, `subprocessSpawnFailure`)
//!   - `upstream/dsh/packages/subprocess/subprocess/src/index.ts:46-82,126-143`
//!     (`SENSITIVE_ENV_PATTERN`, `scrubbedParentEnv`, `SubprocessRuntime::resolveExecutable`)
//!   - `upstream/dsh/packages/subprocess/subprocess/src/control.ts:7-10`
//!     (`SUBPROCESS_CONTROL_FD`, `SUBPROCESS_CONTROL_ENV`)
//!   - `upstream/dsh/packages/subprocess/subprocess-local/src/index.ts:154-194`
//!     (`LocalSubprocessRuntime::resolveExecutable`, `isExecutableFile`)
//!   - `upstream/dsh/packages/util/timeout/src/index.ts:24` (`MAX_TIMER_DELAY_MS`)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/style.txt:36-46` (closed enums making invalid states unrepresentable)
//!   - `docs/blood-design.md` §1 & §7 (credential scrubbing, structured machine-routable errors)
//! - **Own design (`own-design`)**:
//!   - Synchronous pure-`std` API replacing Node `Promise`/`AbortSignal` with `Arc<AtomicBool>`
//!     cancellation flags and blocking/polling readers.
//!   - `control` fd 7 constants are registered here for contract parity; inherited fd 7 transport
//!     is deferred (Node-child specific; see `docs/tasks/M2-batch1.yaml` `known_differences`).

use std::collections::BTreeMap;
use std::fmt;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use harness_types::{ErrorCode, HarnessError};

/// Namespace prefix reserved for DeepSeek Harness-managed child environment facts
/// (`upstream/dsh/packages/subprocess/subprocess/src/types.ts:12`).
pub const DSH_ENV_PREFIX: &str = "DSH_";

/// Child file descriptor reserved for the optional subprocess control channel
/// (`upstream/dsh/packages/subprocess/subprocess/src/control.ts:7`).
///
/// Constant registered for contract parity; fd 7 inheritance transport is not implemented in
/// M2-batch1 (see `known_differences`).
pub const SUBPROCESS_CONTROL_FD: i32 = 7;

/// Private launch marker environment variable for inherited control channels
/// (`upstream/dsh/packages/subprocess/subprocess/src/control.ts:10`).
pub const SUBPROCESS_CONTROL_ENV: &str = "DSH_SUBPROCESS_CONTROL";

/// Maximum timer/grace delay accepted by subprocess and shell specs
/// (`upstream/dsh/packages/util/timeout/src/index.ts:24`).
pub const MAX_TIMER_DELAY_MS: u64 = 2_147_483_647;

/// Case-insensitive substrings treated as credential-shaped environment variable names
/// (`upstream/dsh/packages/subprocess/subprocess/src/index.ts:46`, `SENSITIVE_ENV_PATTERN`).
pub const SENSITIVE_ENV_SUBSTRINGS: [&str; 4] = ["KEY", "PASSWORD", "SECRET", "TOKEN"];

/// Trusted DeepSeek Harness variables (`DSH_*`) injected for one child execution
/// (`upstream/dsh/packages/subprocess/subprocess/src/types.ts:18`).
pub type DshEnvironment = BTreeMap<String, String>;

/// Every stable [`SubprocessErrorCode`] string identifier
/// (`upstream/dsh/packages/subprocess/subprocess/src/error.ts:15-23`).
pub const SUBPROCESS_ERROR_CODES: [&str; 7] = [
    "SUBPROCESS_INVALID_ARGV",
    "SUBPROCESS_EXECUTABLE_NOT_FOUND",
    "SUBPROCESS_SPAWN_NOT_FOUND",
    "SUBPROCESS_SPAWN_FAILED",
    "SUBPROCESS_RUNNER_FAILED",
    "SUBPROCESS_RUNNER_IPC_FAILED",
    "SUBPROCESS_PTY_UNAVAILABLE",
];

/// Machine-routable subprocess error codes matching DSH `SUBPROCESS_ERROR_CODES`
/// (`upstream/dsh/packages/subprocess/subprocess/src/error.ts:15-26`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SubprocessErrorCode {
    /// Request argv is empty, has an empty program, invalid grace/cwd/relative path syntax.
    InvalidArgv,
    /// Executable lookup completed without finding an executable file.
    ExecutableNotFound,
    /// Platform reported `ENOENT` for the program or working directory.
    SpawnNotFound,
    /// Platform refused the spawn for another reason.
    SpawnFailed,
    /// Provider's private runner exited or failed before proving the range empty.
    RunnerFailed,
    /// Provider's private runner channel was missing or malformed.
    RunnerIpcFailed,
    /// Host cannot load or allocate its terminal implementation.
    PtyUnavailable,
}

impl SubprocessErrorCode {
    /// Exact uppercase string matching upstream `SUBPROCESS_ERROR_CODES`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InvalidArgv => "SUBPROCESS_INVALID_ARGV",
            Self::ExecutableNotFound => "SUBPROCESS_EXECUTABLE_NOT_FOUND",
            Self::SpawnNotFound => "SUBPROCESS_SPAWN_NOT_FOUND",
            Self::SpawnFailed => "SUBPROCESS_SPAWN_FAILED",
            Self::RunnerFailed => "SUBPROCESS_RUNNER_FAILED",
            Self::RunnerIpcFailed => "SUBPROCESS_RUNNER_IPC_FAILED",
            Self::PtyUnavailable => "SUBPROCESS_PTY_UNAVAILABLE",
        }
    }

    /// Map [`SubprocessErrorCode`] onto the workspace [`ErrorCode`] registry:
    /// - `InvalidArgv` -> [`ErrorCode::InvalidInput`]
    /// - `ExecutableNotFound` | `SpawnNotFound` -> [`ErrorCode::NotFound`]
    /// - `SpawnFailed` | `RunnerFailed` | `RunnerIpcFailed` | `PtyUnavailable` -> [`ErrorCode::ProcessFailed`]
    pub const fn to_harness_error_code(self) -> ErrorCode {
        match self {
            Self::InvalidArgv => ErrorCode::InvalidInput,
            Self::ExecutableNotFound | Self::SpawnNotFound => ErrorCode::NotFound,
            Self::SpawnFailed
            | Self::RunnerFailed
            | Self::RunnerIpcFailed
            | Self::PtyUnavailable => ErrorCode::ProcessFailed,
        }
    }
}

impl fmt::Display for SubprocessErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Structured subprocess failure carrying a stable [`SubprocessErrorCode`]
/// (`upstream/dsh/packages/subprocess/subprocess/src/error.ts:29-42`).
///
/// Error messages MUST never embed environment values, credentials, or secrets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubprocessError {
    /// Machine-routable subprocess failure class.
    pub code: SubprocessErrorCode,
    /// Safe diagnostic describing the failed operation (never contains env values/secrets).
    pub message: String,
}

impl SubprocessError {
    /// Construct a [`SubprocessError`] with an explicit code and safe message.
    pub fn new(code: SubprocessErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }

    /// Construct a `SUBPROCESS_EXECUTABLE_NOT_FOUND` error
    /// (mirrors `SubprocessExecutableNotFoundError`, `error.ts:45-54`).
    pub fn executable_not_found(message: impl Into<String>) -> Self {
        Self::new(SubprocessErrorCode::ExecutableNotFound, message)
    }

    /// Construct a `SUBPROCESS_INVALID_ARGV` error.
    pub fn invalid_argv(message: impl Into<String>) -> Self {
        Self::new(SubprocessErrorCode::InvalidArgv, message)
    }

    /// Convert this error into a five-field [`HarnessError`] with explicit location and fix hint.
    pub fn to_harness_error(
        &self,
        location: impl Into<String>,
        fix_hint: impl Into<String>,
    ) -> HarnessError {
        let expected = match self.code {
            SubprocessErrorCode::InvalidArgv => "valid non-empty argv, path, and grace_ms",
            SubprocessErrorCode::ExecutableNotFound => "executable file at path or on PATH",
            SubprocessErrorCode::SpawnNotFound => "existing executable and working directory",
            SubprocessErrorCode::SpawnFailed => "successful OS subprocess spawn",
            SubprocessErrorCode::RunnerFailed => "healthy managed process runner",
            SubprocessErrorCode::RunnerIpcFailed => "valid runner IPC exchange",
            SubprocessErrorCode::PtyUnavailable => "available PTY terminal implementation",
        };
        HarnessError::new(
            self.code.to_harness_error_code(),
            expected,
            format!("{}: {}", self.code.as_str(), self.message),
            location,
            fix_hint,
        )
    }
}

impl fmt::Display for SubprocessError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "[{}] {}", self.code.as_str(), self.message)
    }
}

impl std::error::Error for SubprocessError {}

impl From<SubprocessError> for HarnessError {
    fn from(err: SubprocessError) -> Self {
        let fix_hint = match err.code {
            SubprocessErrorCode::InvalidArgv => {
                "provide a non-empty program name, absolute path or bare PATH name, and valid positive grace_ms"
            }
            SubprocessErrorCode::ExecutableNotFound => {
                "verify the executable exists, has execute permissions, or is reachable on PATH"
            }
            SubprocessErrorCode::SpawnNotFound => {
                "verify both the executable and the working directory exist before spawning"
            }
            SubprocessErrorCode::SpawnFailed => {
                "inspect OS permissions and spawn arguments for the requested program"
            }
            SubprocessErrorCode::RunnerFailed
            | SubprocessErrorCode::RunnerIpcFailed
            | SubprocessErrorCode::PtyUnavailable => {
                "inspect local subprocess runtime health and platform support"
            }
        };
        err.to_harness_error(
            "harness-exec::subprocess (upstream: packages/subprocess/subprocess/src/error.ts)",
            fix_hint,
        )
    }
}

/// Classify a platform spawn [`io::Error`] into [`SubprocessError`]
/// (`upstream/dsh/packages/subprocess/subprocess/src/error.ts:69-82`).
///
/// Maps `ENOENT` (`io::ErrorKind::NotFound`) to [`SubprocessErrorCode::SpawnNotFound`] and all
/// other platform errors to [`SubprocessErrorCode::SpawnFailed`].
pub fn subprocess_spawn_failure(error: &io::Error, program: &str) -> SubprocessError {
    if error.kind() == io::ErrorKind::NotFound {
        SubprocessError::new(
            SubprocessErrorCode::SpawnNotFound,
            format!(
                "cannot start {program:?}: the program or the working directory does not exist ({error})"
            ),
        )
    } else {
        SubprocessError::new(
            SubprocessErrorCode::SpawnFailed,
            format!("cannot start {program:?}: {error}"),
        )
    }
}

/// One captured stream: retained (possibly tail-truncated) UTF-8 text plus spill recovery info
/// (`upstream/dsh/packages/subprocess/subprocess/src/types.ts:21-28`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CollectedOutput {
    /// Collected text — the TAIL of the stream when truncated.
    pub text: String,
    /// True when bytes were dropped from the head of `text`.
    pub truncated: bool,
    /// Path to a file holding the complete stream, when truncated and within spill cap.
    pub spill_path: Option<PathBuf>,
}

impl CollectedOutput {
    /// Empty, untruncated collected output with no spill path.
    pub fn empty() -> Self {
        Self {
            text: String::new(),
            truncated: false,
            spill_path: None,
        }
    }
}

/// stdin disposition (`upstream/dsh/packages/subprocess/subprocess/src/types.ts:35`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SubprocessStdinMode {
    /// Leave fd 0 attached to `/dev/null`.
    Ignore,
    /// Expose raw piped stdin on the handle.
    Pipe,
    /// Write UTF-8 bytes to stdin and close fd 0 immediately (batch mode).
    Data(String),
}

/// Full-stream spill file configuration for [`SubprocessCollect`]
/// (`upstream/dsh/packages/subprocess/subprocess/src/types.ts:46-49`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SubprocessSpillConfig {
    /// Whole-stream byte cap; exceeding this discards the incomplete spill file.
    pub max_bytes: usize,
}

/// Bounded in-memory tail collection with optional full-stream spill file
/// (`upstream/dsh/packages/subprocess/subprocess/src/types.ts:43-50`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SubprocessCollect {
    /// In-memory tail cap in bytes.
    pub max_bytes: usize,
    /// Optional spill file configuration; `None` keeps only the in-memory tail.
    pub spill: Option<SubprocessSpillConfig>,
}

/// stdout/stderr disposition (`upstream/dsh/packages/subprocess/subprocess/src/types.ts:58`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SubprocessOutputMode {
    /// Expose raw piped stream on the handle.
    Pipe,
    /// Inherit parent's stdout/stderr descriptor.
    Inherit,
    /// Buffer bounded tail in memory with optional spill file and offset reader.
    Collect(SubprocessCollect),
}

/// Optional control channel disposition (`upstream/dsh/packages/subprocess/subprocess/src/types.ts:66`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SubprocessControlMode {
    /// Request a separate byte-mode duplex channel (fd 7 transport deferred in M2-batch1).
    Pipe,
}

/// Per-stream stdio dispositions; explicit with no hidden defaults
/// (`upstream/dsh/packages/subprocess/subprocess/src/types.ts:61-67`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubprocessStdio {
    pub stdin: SubprocessStdinMode,
    pub stdout: SubprocessOutputMode,
    pub stderr: SubprocessOutputMode,
    pub control: Option<SubprocessControlMode>,
}

/// Fully-specified subprocess spawn request
/// (`upstream/dsh/packages/subprocess/subprocess/src/types.ts:75-107`).
#[derive(Debug, Clone)]
pub struct SubprocessSpawnSpec {
    /// Executable and arguments (`argv[0]` is the executable; never shell-interpreted).
    pub argv: Vec<String>,
    /// Working directory for the child process (must exist and be a directory).
    pub cwd: PathBuf,
    /// Explicit per-stream stdio dispositions.
    pub stdio: SubprocessStdio,
    /// Positive grace period in milliseconds (<= [`MAX_TIMER_DELAY_MS`]) for SIGTERM->SIGKILL
    /// escalation and post-exit collected pipe drain.
    pub grace_ms: u64,
    /// Synchronous cancellation flag (`own-design` replacement for `AbortSignal`).
    pub abort: Option<Arc<AtomicBool>>,
    /// Explicit environment entries merged after ambient scrubbing.
    /// `Some(value)` sets/overrides a variable (deliberate caller opt-in);
    /// `None` is a tombstone removing an ambient variable from the child.
    pub env: BTreeMap<String, Option<String>>,
}

/// Exit facts of one settled subprocess
/// (`upstream/dsh/packages/subprocess/subprocess/src/types.ts:116-121`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubprocessOutcome {
    /// Exit status code, or `None` when terminated by a signal.
    pub exit_code: Option<i32>,
    /// Terminating signal name (e.g. `"SIGTERM"`, `"SIGKILL"`), or `None` on normal exit.
    pub signal: Option<String>,
}

/// Result of one non-consuming offset read over a collected stream
/// (`upstream/dsh/packages/subprocess/subprocess/src/types.ts:124-133`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubprocessOutputRead {
    /// Stream text from the requested offset (or whole retained tail when `lossy` is true).
    pub text: String,
    /// Whole-stream byte coordinate to resume from on the next read.
    pub next_offset: usize,
    /// True when `from_byte` slid out of the in-memory tail window.
    pub lossy: bool,
    /// Path to the full-stream spill file when one was created and remains intact.
    pub spill_path: Option<PathBuf>,
}

/// Cursor-free incremental reader over one collected output stream
/// (`upstream/dsh/packages/subprocess/subprocess/src/types.ts:142-152`).
pub trait SubprocessOutputReader: Send + Sync {
    /// Read everything captured since whole-stream byte offset `from_byte`.
    fn read_from(&self, from_byte: usize) -> SubprocessOutputRead;
}

/// Returns `true` when `name` matches `SENSITIVE_ENV_PATTERN` (`KEY|PASSWORD|SECRET|TOKEN`,
/// ASCII case-insensitive).
pub fn is_sensitive_env_name(name: &str) -> bool {
    let upper = name.to_ascii_uppercase();
    SENSITIVE_ENV_SUBSTRINGS
        .iter()
        .any(|needle| upper.contains(needle))
}

/// Returns `true` when `name` starts with `DSH_` (ASCII case-insensitive).
pub fn is_dsh_env_name(name: &str) -> bool {
    name.len() >= DSH_ENV_PREFIX.len()
        && name[..DSH_ENV_PREFIX.len()].eq_ignore_ascii_case(DSH_ENV_PREFIX)
}

/// Filter an arbitrary ambient environment iterable, stripping credential-shaped names
/// (`KEY|PASSWORD|SECRET|TOKEN`, case-insensitive) and all `DSH_*` names (case-insensitive)
/// (`upstream/dsh/packages/subprocess/subprocess/src/index.ts:64-73`).
pub fn scrubbed_env_from<I, K, V>(ambient: I) -> BTreeMap<String, String>
where
    I: IntoIterator<Item = (K, V)>,
    K: Into<String>,
    V: Into<String>,
{
    let mut out = BTreeMap::new();
    for (k, v) in ambient {
        let key = k.into();
        if !is_sensitive_env_name(&key) && !is_dsh_env_name(&key) {
            out.insert(key, v.into());
        }
    }
    out
}

/// Return the current process environment minus credential-shaped names and minus all `DSH_*`
/// names (`upstream/dsh/packages/subprocess/subprocess/src/index.ts:64-82`).
pub fn scrubbed_parent_env() -> BTreeMap<String, String> {
    scrubbed_env_from(std::env::vars())
}

/// Merge explicit environment entries and `None` tombstones onto an already-scrubbed base
/// (`upstream/dsh/packages/subprocess/subprocess-local/src/spawn.ts:44-54`).
pub fn build_child_env(
    mut base: BTreeMap<String, String>,
    explicit: &BTreeMap<String, Option<String>>,
) -> BTreeMap<String, String> {
    for (key, value_opt) in explicit {
        match value_opt {
            Some(val) => {
                base.insert(key.clone(), val.clone());
            }
            None => {
                base.remove(key);
            }
        }
    }
    base
}

/// Build the complete child environment: `scrubbed_parent_env()` merged with `explicit` overrides
/// and tombstones (`upstream/dsh/packages/subprocess/subprocess-local/src/spawn.ts:44-54`).
pub fn child_env(explicit: &BTreeMap<String, Option<String>>) -> BTreeMap<String, String> {
    build_child_env(scrubbed_parent_env(), explicit)
}

/// Resolve an executable path using `scrubbed_parent_env()` merged with optional `explicit_env`
/// (`upstream/dsh/packages/subprocess/subprocess-local/src/index.ts:154-194`).
///
/// - Empty command -> [`SubprocessErrorCode::InvalidArgv`].
/// - Absolute path -> verifies regular file + execute bit; else [`SubprocessErrorCode::ExecutableNotFound`].
/// - Relative path containing `'/'` (or `'\\'` on Windows) -> fail-loud
///   [`SubprocessErrorCode::InvalidArgv`] (upstream `subprocess-local/src/index.ts:163-167` rejects
///   relative paths with separators before PATH lookup rather than guessing a base directory).
/// - Bare name -> searches each directory in `PATH` from the merged environment and returns the
///   first executable file; else [`SubprocessErrorCode::ExecutableNotFound`].
pub fn resolve_executable(
    command: &str,
    explicit_env: Option<&BTreeMap<String, Option<String>>>,
) -> Result<PathBuf, SubprocessError> {
    let env = match explicit_env {
        Some(extra) => child_env(extra),
        None => scrubbed_parent_env(),
    };
    resolve_executable_with_env(command, &env)
}

/// Pure-environment variant of [`resolve_executable`] taking an explicit pre-built environment map.
pub fn resolve_executable_with_env(
    command: &str,
    env: &BTreeMap<String, String>,
) -> Result<PathBuf, SubprocessError> {
    if command.is_empty() {
        return Err(SubprocessError::invalid_argv(
            "subprocess-local: executable must be non-empty",
        ));
    }

    let path = Path::new(command);
    let is_absolute = path.is_absolute();
    if !is_absolute && has_path_separator(command) {
        // Upstream `subprocess-local/src/index.ts:163-167` fails loud before PATH lookup when a
        // relative path contains separators; mapped to SUBPROCESS_INVALID_ARGV (InvalidInput) so
        // callers distinguish invalid path syntax from a missing PATH lookup.
        return Err(SubprocessError::invalid_argv(format!(
            "subprocess-local: command {command:?} is a relative path; use an absolute path or a bare PATH name"
        )));
    }

    if is_absolute {
        if is_executable_file(path) {
            return Ok(path.to_path_buf());
        }
        return Err(SubprocessError::executable_not_found(format!(
            "subprocess-local: command {command:?} is not an executable file"
        )));
    }

    let path_var = env.get("PATH").map(String::as_str).unwrap_or("");
    if !path_var.is_empty() {
        for dir in std::env::split_paths(path_var) {
            let candidate = if dir.as_os_str().is_empty() {
                Path::new(".").join(command)
            } else {
                dir.join(command)
            };
            if is_executable_file(&candidate) {
                return Ok(candidate);
            }
        }
    }

    Err(SubprocessError::executable_not_found(format!(
        "subprocess-local: command {command:?} was not found on PATH"
    )))
}

fn has_path_separator(command: &str) -> bool {
    if command.contains('/') {
        return true;
    }
    #[cfg(windows)]
    if command.contains('\\') {
        return true;
    }
    false
}

/// Check whether `path` resolves to an existing regular file with execute permission.
pub fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        (meta.permissions().mode() & 0o111) != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

/// Maximum bounded retries when `Command::spawn` fails with `ETXTBSY`
/// (`io::ErrorKind::ExecutableFileBusy`), e.g. under concurrent fork/exec of a freshly written
/// script (batch15 A4, matching `harness-mcp` transport retry policy).
pub(crate) const MAX_ETXTBSY_SPAWN_ATTEMPTS: usize = 50;
/// Sleep between `ETXTBSY` spawn retry attempts (batch15 A4).
pub(crate) const ETXTBSY_RETRY_DELAY: Duration = Duration::from_millis(10);

/// Returns `true` iff `err` is `ETXTBSY` (`io::ErrorKind::ExecutableFileBusy` / Unix errno 26).
pub(crate) fn is_executable_file_busy(err: &io::Error) -> bool {
    if err.kind() == io::ErrorKind::ExecutableFileBusy {
        return true;
    }
    #[cfg(unix)]
    if err.raw_os_error() == Some(26) {
        return true;
    }
    false
}

/// Spawn `cmd`, retrying with a bounded backoff ONLY on `ETXTBSY` (`ExecutableFileBusy`).
pub(crate) fn spawn_with_etxtbsy_retry(cmd: &mut Command) -> io::Result<Child> {
    spawn_with_etxtbsy_retry_using(
        || cmd.spawn(),
        MAX_ETXTBSY_SPAWN_ATTEMPTS,
        ETXTBSY_RETRY_DELAY,
    )
}

pub(crate) fn spawn_with_etxtbsy_retry_using<T, F>(
    mut spawn_fn: F,
    max_attempts: usize,
    delay: Duration,
) -> io::Result<T>
where
    F: FnMut() -> io::Result<T>,
{
    let limit = max_attempts.max(1);
    let mut attempt = 0usize;
    loop {
        match spawn_fn() {
            Ok(val) => return Ok(val),
            Err(err)
                if is_executable_file_busy(&err)
                    && attempt.checked_add(1).is_some_and(|next| next < limit) =>
            {
                attempt = attempt.saturating_add(1);
                if !delay.is_zero() {
                    thread::sleep(delay);
                }
            }
            Err(err) => return Err(err),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    struct TempDirGuard {
        path: PathBuf,
    }

    impl TempDirGuard {
        fn new(tag: &str) -> Self {
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let path = std::env::temp_dir().join(format!(
                "harness-exec-subproc-{tag}-{}-{nanos:x}",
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

    #[test]
    fn scrub_strips_sensitive_and_dsh_vars_preserves_ordinary_and_supports_override_and_tombstone() {
        let ambient = vec![
            ("PATH", "/usr/bin:/bin"),
            ("HOME", "/home/tester"),
            ("LANG", "C.UTF-8"),
            ("FAKE_API_KEY", "not-a-real-key"),
            ("db_password", "not-a-real-pass"),
            ("MY_SECRET_VALUE", "not-a-real-secret"),
            ("github_token", "not-a-real-token"),
            ("DSH_FOO", "stale-dsh"),
            ("dsh_lower", "stale-lower"),
        ];

        let scrubbed = scrubbed_env_from(ambient);
        assert_eq!(scrubbed.get("PATH").map(String::as_str), Some("/usr/bin:/bin"));
        assert_eq!(scrubbed.get("HOME").map(String::as_str), Some("/home/tester"));
        assert_eq!(scrubbed.get("LANG").map(String::as_str), Some("C.UTF-8"));
        assert!(!scrubbed.contains_key("FAKE_API_KEY"));
        assert!(!scrubbed.contains_key("db_password"));
        assert!(!scrubbed.contains_key("MY_SECRET_VALUE"));
        assert!(!scrubbed.contains_key("github_token"));
        assert!(!scrubbed.contains_key("DSH_FOO"));
        assert!(!scrubbed.contains_key("dsh_lower"));

        let mut explicit: BTreeMap<String, Option<String>> = BTreeMap::new();
        explicit.insert("LANG".to_owned(), None); // tombstone deletes ambient entry
        explicit.insert("DSH_SHELL".to_owned(), Some("1".to_owned())); // explicit opt-in survives
        explicit.insert("EXPLICIT_TOKEN".to_owned(), Some("opt-in".to_owned()));
        explicit.insert("PATH".to_owned(), Some("/custom/bin".to_owned()));

        let merged = build_child_env(scrubbed, &explicit);
        assert!(!merged.contains_key("LANG"));
        assert_eq!(merged.get("DSH_SHELL").map(String::as_str), Some("1"));
        assert_eq!(merged.get("EXPLICIT_TOKEN").map(String::as_str), Some("opt-in"));
        assert_eq!(merged.get("PATH").map(String::as_str), Some("/custom/bin"));
        assert_eq!(merged.get("HOME").map(String::as_str), Some("/home/tester"));
    }

    #[cfg(unix)]
    fn write_executable_script(path: &Path, body: &str) {
        use std::fs::OpenOptions;
        use std::io::Write;
        use std::os::unix::fs::PermissionsExt;

        {
            let mut file = OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .open(path)
                .expect("create executable script");
            file.write_all(body.as_bytes())
                .expect("write executable script");
            file.sync_all().expect("sync executable script");
        }
        let mut perms = fs::metadata(path).unwrap().permissions();
        perms.set_mode(0o755);
        fs::set_permissions(path, perms).expect("chmod +x executable script");
    }

    #[cfg(unix)]
    #[test]
    fn resolve_executable_handles_bare_absolute_relative_and_missing() {
        let tmp = TempDirGuard::new("resolve");
        let custom_bin = tmp.path.join("my-custom-tool");
        write_executable_script(&custom_bin, "#!/bin/sh\necho ok\n");

        let non_exec = tmp.path.join("not-executable");
        fs::write(&non_exec, "plain text").unwrap();

        // 1. Bare name `sh` found via parent PATH
        let sh_path = resolve_executable("sh", None).expect("sh on PATH");
        assert!(sh_path.is_absolute());
        assert!(is_executable_file(&sh_path));

        // 2. Absolute executable path accepted
        let abs = resolve_executable(custom_bin.to_str().unwrap(), None).unwrap();
        assert_eq!(abs, custom_bin);

        // 3. Absolute non-executable file rejected with ExecutableNotFound
        let err = resolve_executable(non_exec.to_str().unwrap(), None).unwrap_err();
        assert_eq!(err.code, SubprocessErrorCode::ExecutableNotFound);

        // 4. Bare name found via explicit PATH override
        let mut env_override = BTreeMap::new();
        env_override.insert(
            "PATH".to_owned(),
            Some(tmp.path.to_string_lossy().into_owned()),
        );
        let found = resolve_executable("my-custom-tool", Some(&env_override)).unwrap();
        assert_eq!(found, custom_bin);

        // 5. Relative path containing `/` rejected fail-loud
        let err = resolve_executable("./my-custom-tool", None).unwrap_err();
        assert_eq!(err.code, SubprocessErrorCode::InvalidArgv);
        let err = resolve_executable("sub/tool", None).unwrap_err();
        assert_eq!(err.code, SubprocessErrorCode::InvalidArgv);

        // 6. Missing bare executable -> ExecutableNotFound
        let err = resolve_executable("definitely-nonexistent-binary-harnessx-9999", None).unwrap_err();
        assert_eq!(err.code, SubprocessErrorCode::ExecutableNotFound);
    }

    #[test]
    fn error_codes_spawn_failure_classification_and_control_constants() {
        assert_eq!(SUBPROCESS_CONTROL_FD, 7);
        assert_eq!(SUBPROCESS_CONTROL_ENV, "DSH_SUBPROCESS_CONTROL");

        let all = [
            SubprocessErrorCode::InvalidArgv,
            SubprocessErrorCode::ExecutableNotFound,
            SubprocessErrorCode::SpawnNotFound,
            SubprocessErrorCode::SpawnFailed,
            SubprocessErrorCode::RunnerFailed,
            SubprocessErrorCode::RunnerIpcFailed,
            SubprocessErrorCode::PtyUnavailable,
        ];
        for (code, expected_str) in all.iter().zip(SUBPROCESS_ERROR_CODES.iter()) {
            assert_eq!(code.as_str(), *expected_str);
        }

        let enoent = io::Error::new(io::ErrorKind::NotFound, "No such file or directory");
        let classified = subprocess_spawn_failure(&enoent, "missing-bin");
        assert_eq!(classified.code, SubprocessErrorCode::SpawnNotFound);
        let he: HarnessError = classified.into();
        assert_eq!(he.code, ErrorCode::NotFound);

        let eacces = io::Error::new(io::ErrorKind::PermissionDenied, "Permission denied");
        let classified = subprocess_spawn_failure(&eacces, "secret-bin");
        assert_eq!(classified.code, SubprocessErrorCode::SpawnFailed);
        let he: HarnessError = classified.into();
        assert_eq!(he.code, ErrorCode::ProcessFailed);

        let inv: HarnessError = SubprocessError::invalid_argv("empty argv").into();
        assert_eq!(inv.code, ErrorCode::InvalidInput);
    }

    #[test]
    fn etxtbsy_spawn_retry_retries_only_executable_file_busy_within_bound() {
        let busy = io::Error::from(io::ErrorKind::ExecutableFileBusy);
        assert!(is_executable_file_busy(&busy));
        let not_found = io::Error::from(io::ErrorKind::NotFound);
        assert!(!is_executable_file_busy(&not_found));
        let denied = io::Error::from(io::ErrorKind::PermissionDenied);
        assert!(!is_executable_file_busy(&denied));

        // Succeeds after transient ETXTBSY failures.
        let mut calls = 0usize;
        let ok = spawn_with_etxtbsy_retry_using(
            || {
                calls += 1;
                if calls < 3 {
                    Err(io::Error::from(io::ErrorKind::ExecutableFileBusy))
                } else {
                    Ok(42usize)
                }
            },
            5,
            Duration::ZERO,
        )
        .unwrap();
        assert_eq!(ok, 42);
        assert_eq!(calls, 3);

        // Does NOT retry non-ETXTBSY errors.
        let mut non_busy_calls = 0usize;
        let err = spawn_with_etxtbsy_retry_using::<usize, _>(
            || {
                non_busy_calls += 1;
                Err(io::Error::from(io::ErrorKind::NotFound))
            },
            5,
            Duration::ZERO,
        )
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::NotFound);
        assert_eq!(non_busy_calls, 1);

        // Stops at bounded max_attempts when ETXTBSY persists.
        let mut bounded_calls = 0usize;
        let err = spawn_with_etxtbsy_retry_using::<usize, _>(
            || {
                bounded_calls += 1;
                Err(io::Error::from(io::ErrorKind::ExecutableFileBusy))
            },
            4,
            Duration::ZERO,
        )
        .unwrap_err();
        assert!(is_executable_file_busy(&err));
        assert_eq!(bounded_calls, 4);
    }
}
