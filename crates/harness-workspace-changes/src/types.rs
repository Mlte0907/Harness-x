//! Per-turn workspace change vocabulary, config bounds, and session eligibility rules.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/deliverables/workspace-changes/src/types.ts:1-108`
//!     (`WorkspaceChangedFile`, `WorkspaceChangesSummary`, `WorkspaceDiffHunk`,
//!     `WorkspaceFileDiff`, `'workspace/changes'` Session event)
//!   - `upstream/dsh/packages/deliverables/workspace-changes/src/index.ts:30-66,96-101`
//!     (`name`, `inject`, `Config`, `eligible`, positive integer validation)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/style.txt:36-46` (closed `WorkspaceFileDiff` enum)
//!   - `upstream/blood-guide/traps.txt:19-28` (strict safe-integer and Bar v2 DoS caps)
//!   - `AGENTS.md` §6 (redacted `Debug` on all types holding paths, tree IDs, or diff lines)

use std::fmt;

use crate::error::{WorkspaceChangesError, WorkspaceChangesErrorCode};

/// Stable Loader identity (`index.ts:30`).
pub const PLUGIN_NAME: &str = "workspace-changes";

/// Cordis context service name (`index.ts:26,116`).
pub const SERVICE_NAME: &str = "workspaceChanges";

/// Session log event type (`types.ts:106`, `recorder.ts:386`).
pub const EVENT_TYPE_CHANGES: &str = "workspace/changes";

/// Services injected by the Cordis plugin (`index.ts:33`).
pub const INJECT_SERVICES: [&str; 2] = ["subprocess", "fs"];

/// Default per-command git timeout in milliseconds (`index.ts:54`).
pub const DEFAULT_TIMEOUT_MS: u64 = 3_000;

/// Default retained stdout bytes per git command (`index.ts:55`).
pub const DEFAULT_OUTPUT_MAX_BYTES: usize = 8 * 1024 * 1024;

/// Default maximum files carried by one summary (`index.ts:56`).
pub const DEFAULT_MAX_FILES: usize = 500;

/// Default maximum bytes for captured copies and snapshot blob comparisons (`index.ts:57`).
pub const DEFAULT_MAX_FILE_BYTES: usize = 2 * 1024 * 1024;

/// Default line comparison timeout in milliseconds (`index.ts:58`).
pub const DEFAULT_DIFF_TIMEOUT_MS: u64 = 100;

/// JavaScript `Number.MAX_SAFE_INTEGER` (`2^53 - 1`, `index.ts:100`).
pub const JS_MAX_SAFE_INTEGER: u64 = 9_007_199_254_740_991;

/// Maximum UTF-8 byte length of a single path (Bar v2 DoS cap).
pub const MAX_PATH_BYTES: usize = 4_096;

/// Maximum component depth of a normalized path (Bar v2 DoS cap).
pub const MAX_PATH_DEPTH: usize = 128;

/// Upper bound on `config.max_files` (Bar v2 DoS cap).
pub const MAX_FILES_CAP: usize = 10_000;

/// Upper bound on `config.max_file_bytes` (64 MiB, Bar v2 DoS cap).
pub const MAX_FILE_BYTES_CAP: usize = 64 * 1024 * 1024;

/// Upper bound on `config.output_max_bytes` (64 MiB, Bar v2 DoS cap).
pub const MAX_OUTPUT_BYTES_CAP: usize = 64 * 1024 * 1024;

/// Maximum numstat records accepted per diff (Bar v2 DoS cap).
pub const MAX_NUMSTAT_ENTRIES: usize = 50_000;

/// Maximum distinct file captures tracked in one turn (Bar v2 DoS cap).
pub const MAX_CAPTURES_PER_TURN: usize = 10_000;

/// Maximum turn summaries retained in one recorder (Bar v2 DoS cap).
pub const MAX_RECORDS_PER_SESSION: usize = 4_096;

/// Maximum lines per side for fine-grained Myers diff before degrading to coarse (Bar v2 DoS cap).
pub const DEFAULT_MAX_DIFF_LINES: usize = 50_000;

/// Default Myers trace-cell budget before degrading to whole-file coarse replacement (Bar v2).
pub const DEFAULT_MAX_DIFF_WORK_STEPS: usize = 2_000_000;

/// Snapshot, capture, and comparison bounds (`index.ts:36-60`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WorkspaceChangesConfig {
    /// Milliseconds one git command may run before the turn's record is abandoned.
    pub timeout_ms: u64,
    /// Bytes of git output retained per command.
    pub output_max_bytes: usize,
    /// Maximum files carried by one summary (`total` still reports the complete count).
    pub max_files: usize,
    /// Inclusive byte cap on captured copies and snapshot blob reads.
    pub max_file_bytes: usize,
    /// Milliseconds a line comparison may run before degrading to whole-file replacement.
    pub diff_timeout_ms: u64,
}

impl Default for WorkspaceChangesConfig {
    fn default() -> Self {
        Self {
            timeout_ms: DEFAULT_TIMEOUT_MS,
            output_max_bytes: DEFAULT_OUTPUT_MAX_BYTES,
            max_files: DEFAULT_MAX_FILES,
            max_file_bytes: DEFAULT_MAX_FILE_BYTES,
            diff_timeout_ms: DEFAULT_DIFF_TIMEOUT_MS,
        }
    }
}

impl WorkspaceChangesConfig {
    /// Validate all bounds fail-closed (`index.ts:96-101`).
    pub fn validate(&self) -> Result<(), WorkspaceChangesError> {
        check_u64_bound("timeoutMs", self.timeout_ms, JS_MAX_SAFE_INTEGER)?;
        check_usize_bound("outputMaxBytes", self.output_max_bytes, MAX_OUTPUT_BYTES_CAP)?;
        check_usize_bound("maxFiles", self.max_files, MAX_FILES_CAP)?;
        check_usize_bound("maxFileBytes", self.max_file_bytes, MAX_FILE_BYTES_CAP)?;
        check_u64_bound("diffTimeoutMs", self.diff_timeout_ms, JS_MAX_SAFE_INTEGER)?;
        Ok(())
    }

    /// Validate raw JS-style numeric fields (`index.ts:96-101`, `plugin.spec.ts:346-353`).
    pub fn from_raw_f64(
        timeout_ms: f64,
        output_max_bytes: f64,
        max_files: f64,
        max_file_bytes: f64,
        diff_timeout_ms: f64,
    ) -> Result<Self, WorkspaceChangesError> {
        let cfg = Self {
            timeout_ms: parse_positive_safe_u64("timeoutMs", timeout_ms)?,
            output_max_bytes: parse_positive_safe_usize(
                "outputMaxBytes",
                output_max_bytes,
                MAX_OUTPUT_BYTES_CAP,
            )?,
            max_files: parse_positive_safe_usize("maxFiles", max_files, MAX_FILES_CAP)?,
            max_file_bytes: parse_positive_safe_usize(
                "maxFileBytes",
                max_file_bytes,
                MAX_FILE_BYTES_CAP,
            )?,
            diff_timeout_ms: parse_positive_safe_u64("diffTimeoutMs", diff_timeout_ms)?,
        };
        cfg.validate()?;
        Ok(cfg)
    }
}

fn check_u64_bound(
    field: &'static str,
    value: u64,
    cap: u64,
) -> Result<(), WorkspaceChangesError> {
    if value == 0 || value > cap {
        return Err(WorkspaceChangesError::new(
            WorkspaceChangesErrorCode::InvalidConfig,
            format!("workspace-changes requires a positive integer {field}"),
            format!("integer in 1..={cap}"),
            format!("{field}={value}"),
            "harness-workspace-changes::types::WorkspaceChangesConfig::validate (index.ts:96-101)",
            "set the bound to a positive integer within limits",
        ));
    }
    Ok(())
}

fn check_usize_bound(
    field: &'static str,
    value: usize,
    cap: usize,
) -> Result<(), WorkspaceChangesError> {
    if value == 0 || value > cap {
        return Err(WorkspaceChangesError::new(
            WorkspaceChangesErrorCode::InvalidConfig,
            format!("workspace-changes requires a positive integer {field}"),
            format!("integer in 1..={cap}"),
            format!("{field}={value}"),
            "harness-workspace-changes::types::WorkspaceChangesConfig::validate (index.ts:96-101)",
            "set the bound to a positive integer within limits",
        ));
    }
    Ok(())
}

fn parse_positive_safe_u64(field: &'static str, raw: f64) -> Result<u64, WorkspaceChangesError> {
    if !raw.is_finite() || raw.fract() != 0.0 || raw < 1.0 || raw > JS_MAX_SAFE_INTEGER as f64 {
        return Err(WorkspaceChangesError::new(
            WorkspaceChangesErrorCode::InvalidConfig,
            format!("workspace-changes requires a positive integer {field}"),
            "positive safe integer",
            format!("invalid numeric {field}"),
            "harness-workspace-changes::types::WorkspaceChangesConfig::from_raw_f64 (index.ts:96-101)",
            "provide a positive safe integer",
        ));
    }
    Ok(raw as u64)
}

fn parse_positive_safe_usize(
    field: &'static str,
    raw: f64,
    cap: usize,
) -> Result<usize, WorkspaceChangesError> {
    let val = parse_positive_safe_u64(field, raw)?;
    let as_usize = usize::try_from(val).map_err(|_| {
        WorkspaceChangesError::new(
            WorkspaceChangesErrorCode::InvalidConfig,
            format!("workspace-changes requires a positive integer {field}"),
            format!("integer in 1..={cap}"),
            format!("{field}={val}"),
            "harness-workspace-changes::types::WorkspaceChangesConfig::from_raw_f64 (index.ts:96-101)",
            "reduce value within platform and DoS cap",
        )
    })?;
    check_usize_bound(field, as_usize, cap)?;
    Ok(as_usize)
}

/// Session header fields controlling whether workspace changes are recorded (`index.ts:62-65`).
#[derive(Clone, PartialEq, Eq, Default)]
pub struct SessionEligibilityInput {
    /// Recorded Session working directory.
    pub cwd: Option<String>,
    /// Session origin (`"subagent"` is excluded).
    pub origin: Option<String>,
    /// Delegation depth (`> 0` is excluded).
    pub delegation_depth: Option<u32>,
}

impl fmt::Debug for SessionEligibilityInput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionEligibilityInput")
            .field("has_cwd", &self.cwd.is_some())
            .field("origin_bytes", &self.origin.as_ref().map(String::len))
            .field("delegation_depth", &self.delegation_depth)
            .finish()
    }
}

/// Return the Session's original working directory when it is eligible for workspace change
/// summarization: a top-level Session (not a subagent) with a recorded working directory
/// (`index.ts:62-65`, `plugin.spec.ts:505-523`).
pub fn eligible_session_cwd(input: &SessionEligibilityInput) -> Option<&str> {
    if input.origin.as_deref() == Some("subagent") || input.delegation_depth.unwrap_or(0) > 0 {
        return None;
    }
    input.cwd.as_deref().filter(|cwd| !cwd.is_empty())
}

/// One file changed during a turn (`types.ts:5-23`).
#[derive(Clone, PartialEq, Eq)]
pub struct WorkspaceChangedFile {
    /// Path relative to the Session working directory, or an absolute Host path outside it.
    pub path: String,
    /// Sort key and slash-separated display label.
    pub display: String,
    /// Lines added; zero for a binary or oversized file.
    pub added: u64,
    /// Lines deleted; zero for a binary or oversized file.
    pub deleted: u64,
    /// True when git reported the file as binary, or when a captured side holds a NUL byte.
    pub binary: bool,
    /// True when a captured side exceeded `max_file_bytes`.
    pub oversized: bool,
}

impl fmt::Debug for WorkspaceChangedFile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WorkspaceChangedFile")
            .field("path_bytes", &self.path.len())
            .field("display_bytes", &self.display.len())
            .field("added", &self.added)
            .field("deleted", &self.deleted)
            .field("binary", &self.binary)
            .field("oversized", &self.oversized)
            .finish()
    }
}

/// Turn-start and turn-end git tree object IDs (`types.ts:39`).
#[derive(Clone, PartialEq, Eq)]
pub struct SnapshotPair {
    /// Turn-start snapshot tree ID.
    pub before: String,
    /// Turn-end snapshot tree ID.
    pub after: String,
}

impl fmt::Debug for SnapshotPair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SnapshotPair")
            .field("before_bytes", &self.before.len())
            .field("after_bytes", &self.after.len())
            .finish()
    }
}

/// Files changed during one top-level turn (`types.ts:26-40`).
#[derive(Clone, PartialEq, Eq)]
pub struct WorkspaceChangesSummary {
    /// Turn whose file changes this summary describes.
    pub turn: u64,
    /// Session working directory as it stood when the turn started.
    pub cwd: String,
    /// Changed files in `display` order, capped at `max_files`.
    pub files: Vec<WorkspaceChangedFile>,
    /// Complete changed-file count, including files omitted by the cap.
    pub total: usize,
    /// Lines added over every changed file, including files omitted by the cap.
    pub added: u64,
    /// Lines deleted over every changed file, including files omitted by the cap.
    pub deleted: u64,
    /// Git tree IDs of the turn-start and turn-end snapshots, if taken.
    pub snapshot: Option<SnapshotPair>,
}

impl fmt::Debug for WorkspaceChangesSummary {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WorkspaceChangesSummary")
            .field("turn", &self.turn)
            .field("cwd_bytes", &self.cwd.len())
            .field("listed_files", &self.files.len())
            .field("total", &self.total)
            .field("added", &self.added)
            .field("deleted", &self.deleted)
            .field("has_snapshot", &self.snapshot.is_some())
            .finish()
    }
}

/// One unified-diff hunk with three context lines (`types.ts:43-54`).
#[derive(Clone, PartialEq, Eq)]
pub struct WorkspaceDiffHunk {
    /// First line in turn-start content (1-based; 1 with `old_lines == 0` when absent).
    pub old_start: usize,
    /// Number of lines from turn-start content.
    pub old_lines: usize,
    /// First line in turn-end content (1-based; 1 with `new_lines == 0` when absent).
    pub new_start: usize,
    /// Number of lines from turn-end content.
    pub new_lines: usize,
    /// Hunk body lines prefixed with `'+'`, `'-'`, or `' '`.
    pub lines: Vec<String>,
}

impl fmt::Debug for WorkspaceDiffHunk {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WorkspaceDiffHunk")
            .field("old_start", &self.old_start)
            .field("old_lines", &self.old_lines)
            .field("new_start", &self.new_start)
            .field("new_lines", &self.new_lines)
            .field("line_count", &self.lines.len())
            .finish()
    }
}

/// On-demand comparison of one listed file's turn-start and turn-end contents (`types.ts:57-77`).
#[derive(Clone, PartialEq, Eq)]
pub enum WorkspaceFileDiff {
    /// Textual comparison with unified-diff hunks.
    Text {
        /// Listed file's durable `path`.
        path: String,
        /// Listed file's `display` label.
        display: String,
        /// Whether the file existed at turn start.
        before: bool,
        /// Whether the file existed at turn end.
        after: bool,
        /// Unified-diff hunks in file order.
        hunks: Vec<WorkspaceDiffHunk>,
        /// True when the line diff exceeded its budget and degraded to whole-file replacement.
        coarse: bool,
    },
    /// Binary side; no lines are served.
    Binary {
        /// Listed file's durable `path`.
        path: String,
        /// Listed file's `display` label.
        display: String,
    },
    /// Side larger than `max_file_bytes`; no lines are served.
    Oversized {
        /// Listed file's durable `path`.
        path: String,
        /// Listed file's `display` label.
        display: String,
    },
}

impl fmt::Debug for WorkspaceFileDiff {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Text {
                path,
                display,
                before,
                after,
                hunks,
                coarse,
            } => f
                .debug_struct("WorkspaceFileDiff::Text")
                .field("path_bytes", &path.len())
                .field("display_bytes", &display.len())
                .field("before", before)
                .field("after", after)
                .field("hunk_count", &hunks.len())
                .field("coarse", coarse)
                .finish(),
            Self::Binary { path, display } => f
                .debug_struct("WorkspaceFileDiff::Binary")
                .field("path_bytes", &path.len())
                .field("display_bytes", &display.len())
                .finish(),
            Self::Oversized { path, display } => f
                .debug_struct("WorkspaceFileDiff::Oversized")
                .field("path_bytes", &path.len())
                .field("display_bytes", &display.len())
                .finish(),
        }
    }
}
