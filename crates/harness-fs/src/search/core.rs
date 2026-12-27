//! Ripgrep execution core, failure classification, partial-search diagnostics,
//! bounded retention/preview helpers, workdir-relative display normalization,
//! and formatted-result spill seam.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/fs/tool-fs-search/src/search-core.ts:25-54`
//!     (`RAW_OUTPUT_MAX_BYTES`, `SEARCH_TIMEOUT_MS`, `SEARCH_STDERR_MAX_BYTES`,
//!     `SEARCH_GRACE_MS`, `SEARCH_META_MAX_BYTES`)
//!   - `upstream/dsh/packages/fs/tool-fs-search/src/search-core.ts:67-99`
//!     (`SearchErrorCode`, `SearchError`, `RipgrepRun`, `SearchRunOutcome`)
//!   - `upstream/dsh/packages/fs/tool-fs-search/src/search-core.ts:111-185`
//!     (`stderrExcerpt`, `classifyRunFailure`, `classifySearchRun`,
//!     `PARTIAL_SEARCH_NOTE`, `withPartialDiagnostics`)
//!   - `upstream/dsh/packages/fs/tool-fs-search/src/search-core.ts:188-224`
//!     (`RipgrepOutcome`, `interpretRipgrep`)
//!   - `upstream/dsh/packages/fs/tool-fs-search/src/search-core.ts:270-340`
//!     (`runRipgrep` with `--no-config`, bounded collect streams, abort/timeout handling)
//!   - `upstream/dsh/packages/fs/tool-fs-search/src/search-core.ts:341-422`
//!     (`toWorkdirRelative`, `GrepMatch`, `previewLine`, `retainGrepMatches`,
//!     `retainGlobPaths`)
//!   - `upstream/dsh/packages/fs/tool-fs-search/src/search-core.ts:436-453`
//!     (`trySaveFormattedResult` optional spill seam)
//!   - `upstream/dsh/packages/util/ripgrep/src/index.ts:15-40`
//!     (`resolveRgPath`, `spawnRipgrep` prepending `--no-config`)
//!   - `upstream/dsh/packages/util/output-retention/src/index.ts:14-160,180-340`
//!     (`Omitted`, `RetainedItems`, `ItemRetainer`, `TextRetainer` UTF-8 boundary trim)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/effects.txt:5-23` (subprocess execution confined to
//!     `harness-exec::LocalSubprocess` seam; zero direct I/O in `harness-core`, Invariant #3)
//!   - `upstream/blood-guide/ownership.txt:39-48` (explicit `handle.close()` consumption of
//!     `#[must_use]` `LocalSubprocessHandle`, Invariant #4)
//!   - `upstream/blood-guide/style.txt:36-46` (closed `SearchRunOutcome` enum making
//!     simultaneous `error` and `incomplete` unrepresentable)
//!   - `upstream/blood-guide/traps.txt` (UTF-8 boundary-safe truncation in `preview_line`)
//!   - `docs/blood-design.md` §1, §4, §7 & `AGENTS.md` §4 Invariants #2–#4, §6
//! - **Own design (`own-design`)**:
//!   - Packaged `@vscode/ripgrep` binary is not bundled in Rust; [`resolve_rg_path`] checks
//!     configured path first, then `HARNESS_RG_PATH`, then system `PATH` for `rg` via
//!     `harness-exec::resolve_executable`, returning structured `SearchError` when missing.
//!   - Synchronous pure-`std` execution with `Option<Arc<AtomicBool>>` cancellation and
//!     `wait_timeout` cooperative timeout enforcement; `SpillStoreSeam` defaults to `None`.

use std::collections::BTreeMap;
use std::fmt;
use std::path::{Component, Path, PathBuf, MAIN_SEPARATOR};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use harness_core::{ToolErrorInfo, ToolFailure};
use harness_exec::{
    resolve_executable, resolve_executable_with_env, LocalSubprocess, SubprocessCollect,
    SubprocessOutputMode, SubprocessOutputReader, SubprocessSpawnSpec, SubprocessStdio,
    SubprocessStdinMode,
};
use harness_types::{ErrorCode, HarnessError};

/// Environment variable overriding the `rg` executable path before `PATH` lookup
/// (`own-design` explicit override alongside config `rg_path`).
pub const RG_PATH_ENV: &str = "HARNESS_RG_PATH";

/// Default cap on complete raw `rg` stdout parsed in memory (20 MB)
/// (`upstream/dsh/packages/fs/tool-fs-search/src/search-core.ts:25`).
pub const RAW_OUTPUT_MAX_BYTES: usize = 20_000_000;

/// Default cooperative tool-call timeout budget in milliseconds (30 s)
/// (`upstream/dsh/packages/fs/tool-fs-search/src/search-core.ts:32`).
pub const SEARCH_TIMEOUT_MS: u64 = 30_000;

/// Default cap in bytes on the retained stderr diagnostic tail (64 KiB)
/// (`upstream/dsh/packages/fs/tool-fs-search/src/search-core.ts:40`).
pub const SEARCH_STDERR_MAX_BYTES: usize = 64 * 1024;

/// Default terminate-escalation grace period in milliseconds (3 s)
/// (`upstream/dsh/packages/fs/tool-fs-search/src/search-core.ts:43`).
pub const SEARCH_GRACE_MS: u64 = 3_000;

/// Default cap in bytes on serialized `presentationMeta` (64 KiB)
/// (`upstream/dsh/packages/fs/tool-fs-search/src/search-core.ts:54`).
pub const SEARCH_META_MAX_BYTES: usize = 65_536;

/// Model-facing note marking a partial search result (exit 2 with results)
/// (`upstream/dsh/packages/fs/tool-fs-search/src/search-core.ts:166`).
pub const PARTIAL_SEARCH_NOTE: &str =
    "(Incomplete result: ripgrep reported an error for part of this search, so some results are missing.)";

/// Every stable [`SearchErrorCode`] string identifier
/// (`upstream/dsh/packages/fs/tool-fs-search/src/search-core.ts:67-71`).
pub const SEARCH_ERROR_CODES: [&str; 4] = [
    "SEARCH_INVALID_PATTERN",
    "SEARCH_FAILED",
    "SEARCH_RAW_OUTPUT_OVERFLOW",
    "SEARCH_ABORTED",
];

/// Stable, machine-routable search failure codes
/// (`upstream/dsh/packages/fs/tool-fs-search/src/search-core.ts:67-71`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SearchErrorCode {
    /// Ripgrep rejected the regex or glob pattern (`SEARCH_INVALID_PATTERN`).
    SearchInvalidPattern,
    /// Search could not start, failed on exit without results, signal kill, or malformed `--json`.
    SearchFailed,
    /// Raw `rg` stdout exceeded `raw_output_max_bytes` or was truncated by the subprocess seam.
    SearchRawOutputOverflow,
    /// Cooperative tool timeout or caller cancellation stopped the search (`SEARCH_ABORTED`).
    SearchAborted,
}

impl SearchErrorCode {
    /// Exact uppercase string matching upstream `SearchErrorCode`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SearchInvalidPattern => "SEARCH_INVALID_PATTERN",
            Self::SearchFailed => "SEARCH_FAILED",
            Self::SearchRawOutputOverflow => "SEARCH_RAW_OUTPUT_OVERFLOW",
            Self::SearchAborted => "SEARCH_ABORTED",
        }
    }

    /// Map onto the workspace [`ErrorCode`] registry.
    pub const fn to_harness_error_code(self) -> ErrorCode {
        match self {
            Self::SearchInvalidPattern => ErrorCode::InvalidInput,
            Self::SearchFailed | Self::SearchRawOutputOverflow | Self::SearchAborted => {
                ErrorCode::ProcessFailed
            }
        }
    }
}

impl fmt::Display for SearchErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Structured search error carrying upstream `code` + `message` alongside Blood-style
/// five-field diagnostics (`code`, `expected`, `found`, `location`, `fix_hint`) per AGENTS §6
/// (`upstream/dsh/packages/fs/tool-fs-search/src/search-core.ts:79-86`).
///
/// Error fields MUST never embed environment values, credentials, or secrets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SearchError {
    /// Machine-routable search error code.
    pub code: SearchErrorCode,
    /// Exact upstream model-facing failure message.
    pub message: String,
    /// Expected precondition or invariant (AGENTS §6).
    pub expected: String,
    /// Observed failure detail, bounded and scrubbed of secrets (AGENTS §6).
    pub found: String,
    /// Crate/module symbol and upstream DSH location (AGENTS §6).
    pub location: String,
    /// Actionable remediation hint (AGENTS §6).
    pub fix_hint: String,
    /// Optional safe underlying cause description (never embeds env/secrets).
    pub cause: Option<String>,
}

impl SearchError {
    /// Construct a structured [`SearchError`] with all mandatory diagnostic fields.
    pub fn new(
        code: SearchErrorCode,
        message: impl Into<String>,
        expected: impl Into<String>,
        found: impl Into<String>,
        location: impl Into<String>,
        fix_hint: impl Into<String>,
    ) -> Self {
        Self {
            code,
            message: message.into(),
            expected: expected.into(),
            found: found.into(),
            location: location.into(),
            fix_hint: fix_hint.into(),
            cause: None,
        }
    }

    /// Attach a safe, secret-free underlying cause description.
    pub fn with_cause(mut self, cause: impl Into<String>) -> Self {
        self.cause = Some(cause.into());
        self
    }

    /// Convert into a workspace five-field [`HarnessError`].
    pub fn to_harness_error(&self) -> HarnessError {
        HarnessError::new(
            self.code.to_harness_error_code(),
            self.expected.clone(),
            format!("[{}] {}", self.code, self.found),
            self.location.clone(),
            self.fix_hint.clone(),
        )
    }

    /// Convert into a `harness-core` [`ToolFailure`] preserving upstream error name and code.
    pub fn to_tool_failure(&self) -> ToolFailure {
        let mut info = ToolErrorInfo::new("SearchError", self.code.as_str());
        if let Some(ref cause) = self.cause {
            info = info.with_reason(cause.clone());
        }
        ToolFailure::with_info(self.message.clone(), info)
    }
}

impl fmt::Display for SearchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "[{}] {} (expected: {}; found: {}; at: {}; hint: {})",
            self.code, self.message, self.expected, self.found, self.location, self.fix_hint
        )
    }
}

impl std::error::Error for SearchError {}

impl From<SearchError> for HarnessError {
    fn from(err: SearchError) -> Self {
        err.to_harness_error()
    }
}

/// Completed acquisition of one `rg` run
/// (`upstream/dsh/packages/fs/tool-fs-search/src/search-core.ts:89-97`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RipgrepRun {
    /// Complete raw stdout retained within `raw_output_max_bytes`.
    pub stdout: String,
    /// Resolved working directory the command ran in (display-relativization base).
    pub workdir: String,
    /// Ripgrep exit code: 0 found results, 1 found none, 2 reported an error on some paths.
    pub exit_code: i32,
    /// Trimmed stderr diagnostic excerpt (marked when seam dropped bytes); empty if none.
    pub stderr: String,
}

/// Exit facts and retained output of one finished `rg` process
/// (`upstream/dsh/packages/fs/tool-fs-search/src/search-core.ts:188-200`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RipgrepOutcome {
    /// Exit code, or `None` when a signal ended the process.
    pub exit_code: Option<i32>,
    /// Terminating signal name, or `None` after a normal exit.
    pub signal: Option<String>,
    /// Retained standard output.
    pub stdout: String,
    /// Whether earlier standard output bytes were discarded by the subprocess seam.
    pub stdout_truncated: bool,
    /// Retained standard error.
    pub stderr: String,
    /// Whether earlier standard error bytes were discarded by the subprocess seam.
    pub stderr_truncated: bool,
}

/// Closed classification of a finished run against its parsed result count
/// (`upstream/dsh/packages/fs/tool-fs-search/src/search-core.ts:100-108,151-159`;
/// Blood closed-enum discipline prevents simultaneous `error` and `incomplete`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SearchRunOutcome {
    /// Complete search (exit 0 or exit 1).
    Complete,
    /// Partial search (exit 2 with >= 1 parsed results and no pattern error).
    Partial { incomplete: String },
    /// Fatal search failure.
    Fatal(SearchError),
}

/// Format the retained stderr tail as a bounded diagnostic excerpt
/// (`upstream/dsh/packages/fs/tool-fs-search/src/search-core.ts:114-118`).
pub fn stderr_excerpt(stderr_text: &str, truncated: bool) -> String {
    let text = stderr_text.trim();
    if text.is_empty() {
        return String::new();
    }
    if truncated {
        format!("{text} [stderr truncated]")
    } else {
        text.to_owned()
    }
}

/// Classify a nonzero-exit `rg` run into the `SEARCH_*` error vocabulary
/// (`upstream/dsh/packages/fs/tool-fs-search/src/search-core.ts:125-130`).
fn classify_run_failure(tool_name: &str, exit_code: i32, stderr: &str) -> SearchError {
    let lower = stderr.to_ascii_lowercase();
    if lower.contains("regex parse error") || lower.contains("error parsing glob") {
        return SearchError::new(
            SearchErrorCode::SearchInvalidPattern,
            format!("{tool_name} pattern rejected by ripgrep: {stderr}"),
            "valid ripgrep regex or glob pattern",
            format!("exit {exit_code}: {stderr}"),
            "harness-fs::search::core::classify_run_failure (dsh tool-fs-search/src/search-core.ts:126-127)",
            "fix the regex or glob syntax and retry",
        );
    }
    let msg = if stderr.is_empty() {
        format!("{tool_name} search failed (exit {exit_code})")
    } else {
        format!("{tool_name} search failed (exit {exit_code}): {stderr}")
    };
    SearchError::new(
        SearchErrorCode::SearchFailed,
        msg,
        "ripgrep exit 0 (matches) or 1 (no matches)",
        if stderr.is_empty() {
            format!("exit {exit_code}")
        } else {
            format!("exit {exit_code}: {stderr}")
        },
        "harness-fs::search::core::classify_run_failure (dsh tool-fs-search/src/search-core.ts:129)",
        "verify the search target path exists and is readable, then retry",
    )
}

/// Classify one finished run against the count of results parsed from `run.stdout`
/// (`upstream/dsh/packages/fs/tool-fs-search/src/search-core.ts:151-159`).
pub fn classify_search_run(tool_name: &str, run: &RipgrepRun, found: usize) -> SearchRunOutcome {
    if run.exit_code == 0 || run.exit_code == 1 {
        return SearchRunOutcome::Complete;
    }
    let err = classify_run_failure(tool_name, run.exit_code, &run.stderr);
    if run.exit_code != 2 || found == 0 || err.code == SearchErrorCode::SearchInvalidPattern {
        return SearchRunOutcome::Fatal(err);
    }
    SearchRunOutcome::Partial {
        incomplete: run.stderr.clone(),
    }
}

/// Append partial-search diagnostics and the trailing incomplete note when `incomplete` is `Some`
/// (`upstream/dsh/packages/fs/tool-fs-search/src/search-core.ts:180-183`).
pub fn with_partial_diagnostics(text: &str, incomplete: Option<&str>) -> String {
    match incomplete {
        None => text.to_owned(),
        Some(diag) if !diag.is_empty() => format!("{text}\n\n{diag}\n\n{PARTIAL_SEARCH_NOTE}"),
        Some(_) => format!("{text}\n\n{PARTIAL_SEARCH_NOTE}"),
    }
}

/// Interpret one finished `rg` process before result parsing
/// (`upstream/dsh/packages/fs/tool-fs-search/src/search-core.ts:212-231`).
pub fn interpret_ripgrep(
    tool_name: &str,
    aborted: bool,
    outcome: &RipgrepOutcome,
    raw_output_max_bytes: usize,
    discarded: &str,
) -> Result<(String, i32, String), SearchError> {
    if aborted {
        return Err(SearchError::new(
            SearchErrorCode::SearchAborted,
            format!("{tool_name} was aborted before completion (tool timeout or caller cancellation)"),
            "search completes within timeout without caller cancellation",
            "search aborted or timed out",
            "harness-fs::search::core::interpret_ripgrep (dsh tool-fs-search/src/search-core.ts:215-217)",
            "narrow the search pattern/path or increase timeout_ms and retry",
        ));
    }
    if outcome.signal.is_some() || outcome.exit_code.is_none() {
        let sig = outcome.signal.as_deref().unwrap_or("(unknown)");
        return Err(SearchError::new(
            SearchErrorCode::SearchFailed,
            format!("{tool_name} search command was killed by signal {sig}"),
            "normal ripgrep process exit",
            format!("terminated by signal {sig}"),
            "harness-fs::search::core::interpret_ripgrep (dsh tool-fs-search/src/search-core.ts:218-220)",
            "inspect external process termination and retry",
        ));
    }
    let narrow = "narrow pattern, path, or include and retry";
    if outcome.stdout_truncated {
        return Err(SearchError::new(
            SearchErrorCode::SearchRawOutputOverflow,
            format!("{tool_name} {discarded}; {narrow}"),
            format!("raw ripgrep stdout <= {raw_output_max_bytes} bytes"),
            "stdout truncated by subprocess collector",
            "harness-fs::search::core::interpret_ripgrep (dsh tool-fs-search/src/search-core.ts:222)",
            narrow,
        ));
    }
    let bytes = outcome.stdout.len();
    if bytes > raw_output_max_bytes {
        return Err(SearchError::new(
            SearchErrorCode::SearchRawOutputOverflow,
            format!(
                "{tool_name} produced {bytes} bytes of raw output, over the {raw_output_max_bytes}-byte cap; {narrow}"
            ),
            format!("raw ripgrep stdout <= {raw_output_max_bytes} bytes"),
            format!("{bytes} bytes"),
            "harness-fs::search::core::interpret_ripgrep (dsh tool-fs-search/src/search-core.ts:224-229)",
            narrow,
        ));
    }
    let exit_code = outcome.exit_code.expect("checked Some above");
    Ok((
        outcome.stdout.clone(),
        exit_code,
        stderr_excerpt(&outcome.stderr, outcome.stderr_truncated),
    ))
}

/// Resolve the ripgrep (`rg`) binary path without panicking
/// (`upstream/dsh/packages/util/ripgrep/src/index.ts:15-27`; `own-design` host `rg` resolution).
///
/// Precedence:
/// 1. Explicit configured `explicit_path` (when `Some` and non-empty).
/// 2. Environment variable [`RG_PATH_ENV`] (`HARNESS_RG_PATH`, when set and non-empty).
/// 3. System `PATH` lookup for `"rg"` via `harness_exec::resolve_executable`.
pub fn resolve_rg_path(explicit_path: Option<&Path>) -> Result<PathBuf, SearchError> {
    let env_override = std::env::var(RG_PATH_ENV).ok();
    resolve_rg_path_with(explicit_path, env_override.as_deref(), None)
}

/// Pure testable variant of [`resolve_rg_path`] accepting explicit env override and `PATH` map.
pub fn resolve_rg_path_with(
    explicit_path: Option<&Path>,
    env_rg_path: Option<&str>,
    env: Option<&BTreeMap<String, String>>,
) -> Result<PathBuf, SearchError> {
    let resolve_candidate = |candidate: &str, source: &str| -> Result<PathBuf, SearchError> {
        let res = match env {
            Some(map) => resolve_executable_with_env(candidate, map),
            None => resolve_executable(candidate, None),
        };
        res.map_err(|err| {
            SearchError::new(
                SearchErrorCode::SearchFailed,
                format!("ripgrep executable could not be resolved from {source}: {}", err.message),
                "executable ripgrep (rg) binary",
                format!("{}: {}", err.code, err.message),
                "harness-fs::search::core::resolve_rg_path (dsh util/ripgrep/src/index.ts:15-27)",
                "install ripgrep (rg) on PATH or configure rg_path / HARNESS_RG_PATH to an executable binary",
            )
            .with_cause(err.code.as_str())
        })
    };

    if let Some(path) = explicit_path {
        let s = path.to_string_lossy();
        if !s.trim().is_empty() {
            return resolve_candidate(s.as_ref(), "config rg_path");
        }
    }
    if let Some(env_val) = env_rg_path {
        if !env_val.trim().is_empty() {
            return resolve_candidate(env_val.trim(), RG_PATH_ENV);
        }
    }
    resolve_candidate("rg", "PATH")
}

/// Request parameters for [`run_ripgrep`].
#[derive(Debug, Clone)]
pub struct RunRipgrepRequest<'a> {
    pub rg_path: &'a Path,
    pub workdir: &'a Path,
    pub tool_name: &'a str,
    pub argv: &'a [String],
    pub raw_output_max_bytes: usize,
    pub grace_ms: u64,
    pub stderr_max_bytes: usize,
    pub timeout_ms: u64,
    pub abort: Option<Arc<AtomicBool>>,
}

/// Run ripgrep directly via [`LocalSubprocess`] with a plain argv vector (no shell),
/// prepending `--no-config`, scrubbing parent env, enforcing bounded stdout/stderr,
/// cooperative timeout, and explicit handle consumption (`handle.close()`)
/// (`upstream/dsh/packages/fs/tool-fs-search/src/search-core.ts:270-340`,
/// `upstream/dsh/packages/util/ripgrep/src/index.ts:36-40`).
pub fn run_ripgrep(
    subprocess: &LocalSubprocess,
    req: &RunRipgrepRequest<'_>,
) -> Result<RipgrepRun, SearchError> {
    if req
        .abort
        .as_ref()
        .is_some_and(|flag| flag.load(Ordering::SeqCst))
    {
        return Err(SearchError::new(
            SearchErrorCode::SearchAborted,
            format!(
                "{} was aborted before completion (tool timeout or caller cancellation)",
                req.tool_name
            ),
            "unaborted search request before spawn",
            "caller abort flag already set",
            "harness-fs::search::core::run_ripgrep (dsh tool-fs-search/src/search-core.ts:279-281)",
            "retry with a fresh unaborted execution context",
        ));
    }

    let mut full_argv = Vec::with_capacity(req.argv.len() + 2);
    full_argv.push(req.rg_path.to_string_lossy().into_owned());
    full_argv.push("--no-config".to_owned());
    full_argv.extend(req.argv.iter().cloned());

    let spec = SubprocessSpawnSpec {
        argv: full_argv,
        cwd: req.workdir.to_path_buf(),
        stdio: SubprocessStdio {
            stdin: SubprocessStdinMode::Ignore,
            stdout: SubprocessOutputMode::Collect(SubprocessCollect {
                max_bytes: req.raw_output_max_bytes,
                spill: None,
            }),
            stderr: SubprocessOutputMode::Collect(SubprocessCollect {
                max_bytes: req.stderr_max_bytes,
                spill: None,
            }),
            control: None,
        },
        grace_ms: req.grace_ms,
        abort: req.abort.clone(),
        // Empty explicit env map => LocalSubprocess applies scrubbed_parent_env() (strips
        // KEY/PASSWORD/SECRET/TOKEN and DSH_*).
        env: BTreeMap::new(),
    };

    let handle = match subprocess.spawn(spec) {
        Ok(h) => h,
        Err(err) => {
            if req
                .abort
                .as_ref()
                .is_some_and(|flag| flag.load(Ordering::SeqCst))
            {
                return Err(SearchError::new(
                    SearchErrorCode::SearchAborted,
                    format!(
                        "{} was aborted before completion (tool timeout or caller cancellation)",
                        req.tool_name
                    ),
                    "unaborted search spawn",
                    "abort observed during spawn",
                    "harness-fs::search::core::run_ripgrep (dsh tool-fs-search/src/search-core.ts:304-306)",
                    "retry with an unaborted context",
                ));
            }
            return Err(SearchError::new(
                SearchErrorCode::SearchFailed,
                format!(
                    "{} could not start its search command (ripgrep launch failed)",
                    req.tool_name
                ),
                "successful ripgrep subprocess launch",
                format!("{}: {}", err.code, err.message),
                "harness-fs::search::core::run_ripgrep (dsh tool-fs-search/src/search-core.ts:307)",
                "verify rg_path is executable and workdir exists",
            )
            .with_cause(err.code.as_str()));
        }
    };

    let stdout_reader = handle.collected_stdout();
    let stderr_reader = handle.collected_stderr();

    let (outcome, timed_out) = match handle.wait_timeout(Duration::from_millis(req.timeout_ms)) {
        Some(outcome) => {
            // Explicitly consume handle so process group settles cleanly (Blood Invariant #4).
            let _ = handle.close();
            (outcome, false)
        }
        None => {
            // Cooperative timeout elapsed: escalate SIGTERM -> grace_ms -> SIGKILL via close().
            handle.terminate();
            let outcome = handle.close();
            (outcome, true)
        }
    };

    let (Some(stdout_reader), Some(stderr_reader)) = (stdout_reader, stderr_reader) else {
        return Err(SearchError::new(
            SearchErrorCode::SearchFailed,
            format!(
                "{} search command produced no collected output streams",
                req.tool_name
            ),
            "collected stdout and stderr readers from subprocess handle",
            "missing collected reader",
            "harness-fs::search::core::run_ripgrep (dsh tool-fs-search/src/search-core.ts:316-318)",
            "configure SubprocessOutputMode::Collect for stdout and stderr",
        ));
    };

    let stdout_read = stdout_reader.read_from(0);
    let stderr_read = stderr_reader.read_from(0);

    let finished = RipgrepOutcome {
        exit_code: outcome.exit_code,
        signal: outcome.signal,
        stdout: stdout_read.text,
        stdout_truncated: stdout_read.lossy,
        stderr: stderr_read.text,
        stderr_truncated: stderr_read.lossy,
    };

    let aborted = timed_out
        || req
            .abort
            .as_ref()
            .is_some_and(|flag| flag.load(Ordering::SeqCst));
    let discarded = format!(
        "produced more raw output than the subprocess seam retained within the {}-byte cap",
        req.raw_output_max_bytes
    );

    let (stdout, exit_code, stderr) = interpret_ripgrep(
        req.tool_name,
        aborted,
        &finished,
        req.raw_output_max_bytes,
        &discarded,
    )?;

    Ok(RipgrepRun {
        stdout,
        workdir: req.workdir.to_string_lossy().into_owned(),
        exit_code,
        stderr,
    })
}

/// Lexically normalize an absolute path without touching the filesystem (mirrors Node `path.resolve`).
fn normalize_absolute(path: &Path) -> Vec<String> {
    let mut stack: Vec<String> = Vec::new();
    for comp in path.components() {
        match comp {
            Component::Prefix(p) => stack.push(p.as_os_str().to_string_lossy().into_owned()),
            Component::RootDir | Component::CurDir => {}
            Component::ParentDir => {
                stack.pop();
            }
            Component::Normal(seg) => stack.push(seg.to_string_lossy().into_owned()),
        }
    }
    stack
}

/// Map an `rg` output path to its display form: absolute paths inside `workdir` become
/// workdir-relative; relative paths and paths outside `workdir` pass through unchanged
/// (`upstream/dsh/packages/fs/tool-fs-search/src/search-core.ts:355-361`).
pub fn to_workdir_relative(path: &str, workdir: &str) -> String {
    let p = Path::new(path);
    if !p.is_absolute() {
        return path.to_owned();
    }
    let w = Path::new(workdir);
    let norm_p = normalize_absolute(p);
    let norm_w = normalize_absolute(w);

    if norm_p.len() < norm_w.len() {
        return path.to_owned();
    }
    if norm_p[..norm_w.len()] != norm_w[..] {
        return path.to_owned();
    }
    if norm_p.len() == norm_w.len() {
        return ".".to_owned();
    }
    let sep = MAIN_SEPARATOR.to_string();
    norm_p[norm_w.len()..].join(&sep)
}

/// One parsed `grep` match: display path, 1-based line number, and line text
/// (`upstream/dsh/packages/fs/tool-fs-search/src/search-core.ts:364-368`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrepMatch {
    pub path: String,
    pub line_number: usize,
    pub line: String,
}

/// How much content a retainer omitted
/// (`upstream/dsh/packages/util/output-retention/src/index.ts:14-17`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Omitted {
    None,
    Exact(usize),
    Unknown,
}

/// Final retention snapshot for ordered logical units
/// (`upstream/dsh/packages/util/output-retention/src/index.ts:35-41`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RetainedItems<T> {
    pub items: Vec<T>,
    pub truncated: bool,
    pub seen: usize,
    pub kept: usize,
    pub omitted: Omitted,
}

/// Bound one matched-line preview to `max_bytes` preserving UTF-8 character boundaries,
/// suffixing ` (line truncated)` when bytes were cut
/// (`upstream/dsh/packages/fs/tool-fs-search/src/search-core.ts:379-384`,
/// `upstream/dsh/packages/util/output-retention/src/index.ts:183-194,295-330`).
pub fn preview_line(line: &str, max_bytes: usize) -> String {
    if line.len() <= max_bytes {
        return line.to_owned();
    }
    let mut cut = max_bytes;
    while cut > 0 && !line.is_char_boundary(cut) {
        cut -= 1;
    }
    format!("{} (line truncated)", &line[..cut])
}

/// Apply the shared inline cap to a canonical `grep` match list: keep the first
/// `max_matches` entries and preview each retained line to `max_line_bytes`
/// (`upstream/dsh/packages/fs/tool-fs-search/src/search-core.ts:398-402`).
pub fn retain_grep_matches(
    matches: &[GrepMatch],
    max_matches: usize,
    max_line_bytes: usize,
) -> RetainedItems<GrepMatch> {
    let seen = matches.len();
    let keep = seen.min(max_matches);
    let items: Vec<GrepMatch> = matches[..keep]
        .iter()
        .map(|m| GrepMatch {
            path: m.path.clone(),
            line_number: m.line_number,
            line: preview_line(&m.line, max_line_bytes),
        })
        .collect();
    let omitted_count = seen.saturating_sub(keep);
    let truncated = omitted_count > 0;
    RetainedItems {
        kept: items.len(),
        items,
        truncated,
        seen,
        omitted: if truncated {
            Omitted::Exact(omitted_count)
        } else {
            Omitted::None
        },
    }
}

/// Apply the shared inline cap to a canonical `glob` path list: keep the first `max_results`
/// (`upstream/dsh/packages/fs/tool-fs-search/src/search-core.ts:413-417`).
pub fn retain_glob_paths(paths: &[String], max_results: usize) -> RetainedItems<String> {
    let seen = paths.len();
    let keep = seen.min(max_results);
    let items = paths[..keep].to_vec();
    let omitted_count = seen.saturating_sub(keep);
    let truncated = omitted_count > 0;
    RetainedItems {
        kept: items.len(),
        items,
        truncated,
        seen,
        omitted: if truncated {
            Omitted::Exact(omitted_count)
        } else {
            Omitted::None
        },
    }
}

/// Saved formatted-result spill reference returned by an optional [`SpillStoreSeam`]
/// (`upstream/dsh/packages/fs/tool-fs-search/src/search-core.ts:17,436-453`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpillRef {
    pub locator: String,
    pub bytes: usize,
    pub retrieval_hint: String,
}

/// Optional best-effort formatted-result spill seam (`trySaveFormattedResult` in
/// `search-core.ts:436-453`; concrete spill store implementation is deferred to a later batch).
pub trait SpillStoreSeam: Send + Sync {
    /// Persist one complete formatted result text; failures are ignored by callers.
    fn save_text(&self, suggested_name: &str, content: &str) -> Result<SpillRef, String>;
}

/// Best-effort save of one complete formatted search result through an optional
/// [`SpillStoreSeam`] (`upstream/dsh/packages/fs/tool-fs-search/src/search-core.ts:436-453`).
///
/// Missing backend or storage error returns `None` so search success never turns into an error.
pub fn try_save_formatted_result(
    spill_store: Option<&dyn SpillStoreSeam>,
    suggested_name: &str,
    content: &str,
) -> Option<SpillRef> {
    spill_store?.save_text(suggested_name, content).ok()
}
