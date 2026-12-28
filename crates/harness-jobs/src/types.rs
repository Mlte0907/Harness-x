//! Core background-job value types, branded `JobId`, lifecycle state machine, and seam traits.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/jobs/jobs/src/brand.ts:1-18` (`JobId`)
//!   - `upstream/dsh/packages/jobs/jobs/src/view.ts:1-107` (`JobStatus`, `JobChannel`, `JobChunk`,
//!     `JobView`)
//!   - `upstream/dsh/packages/jobs/jobs/src/types.ts:1-325` (`JobToolCall`, `JobRegisteredData`,
//!     `JobSettledData`, `JobOutcome`, `JobSourceRead`, `JobOutputSource`, `JobAppendOptions`,
//!     `JobRead`, `JobOutputRead`, `JobSettleCause`, `JobEvent`, `JobEventFilter`)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/style.txt:36-46` (discriminated enums making invalid states
//!     unrepresentable: `JobTerminalStatus` vs `JobStatus`, `JobEvent`, `JobEventFilter`)

use std::fmt;

use harness_types::{SessionId, ToolCallId};

use crate::error::{JobError, JobErrorCode};

/// Branded job identity (`upstream/dsh/packages/jobs/jobs/src/brand.ts:9-17`).
///
/// The local registry mints `<kind>-<16-hex>` identifiers; runtime access is always fenced by
/// owner authorization rather than id secrecy.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct JobId(String);

impl JobId {
    /// Validate and construct a non-empty [`JobId`].
    pub fn new(raw: impl Into<String>) -> Result<Self, JobError> {
        let s = raw.into();
        if s.is_empty() || s.trim() != s {
            return Err(JobError::new(
                JobErrorCode::JobInvalidArgument,
                "non-empty trimmed job id",
                format!("invalid job_id {s:?}"),
                "harness-jobs::types::JobId::new (upstream: packages/jobs/jobs/src/brand.ts:9-17)",
                "pass a non-empty job id returned by job start or job_list",
            ));
        }
        Ok(Self(s))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for JobId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Terminal outcome status (`upstream/dsh/packages/jobs/jobs/src/types.ts:71`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum JobTerminalStatus {
    Completed,
    Killed,
    Failed,
}

impl JobTerminalStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Completed => "completed",
            Self::Killed => "killed",
            Self::Failed => "failed",
        }
    }

    pub const fn to_job_status(self) -> JobStatus {
        match self {
            Self::Completed => JobStatus::Completed,
            Self::Killed => JobStatus::Killed,
            Self::Failed => JobStatus::Failed,
        }
    }
}

impl fmt::Display for JobTerminalStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Job lifecycle status (`upstream/dsh/packages/jobs/jobs/src/view.ts:19`):
/// `Running`, optionally `Stopping`, then exactly one terminal status.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum JobStatus {
    Running,
    Stopping,
    Completed,
    Killed,
    Failed,
}

impl JobStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Running => "running",
            Self::Stopping => "stopping",
            Self::Completed => "completed",
            Self::Killed => "killed",
            Self::Failed => "failed",
        }
    }

    /// True for the three terminal statuses (`jobs-local/src/index.ts:132-134`).
    pub const fn is_terminal(self) -> bool {
        matches!(self, Self::Completed | Self::Killed | Self::Failed)
    }

    /// True while the job holds an active concurrency slot (`running` or `stopping`).
    pub const fn is_active(self) -> bool {
        matches!(self, Self::Running | Self::Stopping)
    }

    /// Enforce legal lifecycle transitions fail-closed:
    /// - `Running -> Stopping | Completed | Killed | Failed`
    /// - `Stopping -> Completed | Killed | Failed`
    /// - Any transition out of a terminal state, or `Stopping -> Running`, or `Stopping -> Stopping`
    ///   is rejected with `JOB_INVALID_TRANSITION`.
    pub fn transition(self, next: Self) -> Result<Self, JobError> {
        let allowed = matches!(
            (self, next),
            (
                Self::Running,
                Self::Stopping | Self::Completed | Self::Killed | Self::Failed
            ) | (
                Self::Stopping,
                Self::Completed | Self::Killed | Self::Failed
            )
        );
        if allowed {
            Ok(next)
        } else {
            Err(JobError::new(
                JobErrorCode::JobInvalidTransition,
                format!("legal transition from `{self}`"),
                format!("illegal job status transition `{self}` -> `{next}`"),
                "harness-jobs::types::JobStatus::transition (upstream: packages/jobs/jobs/src/view.ts:19)",
                "only `running` may enter `stopping`, and terminal jobs cannot transition again",
            ))
        }
    }
}

impl fmt::Display for JobStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Stream label of one output chunk (`upstream/dsh/packages/jobs/jobs/src/view.ts:44`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum JobChannel {
    Stdout,
    Stderr,
    Log,
}

impl JobChannel {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Stdout => "stdout",
            Self::Stderr => "stderr",
            Self::Log => "log",
        }
    }
}

/// One chunk of a job's output ring (`upstream/dsh/packages/jobs/jobs/src/view.ts:47-56`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JobChunk {
    /// Absolute UTF-8 byte offset of the chunk's first byte.
    pub at: usize,
    /// Chunk text (possibly tail-trimmed by retention).
    pub text: String,
    /// Stream label, when supplied by the producer.
    pub channel: Option<JobChannel>,
    /// True when bytes immediately before this chunk were lost.
    pub gap_before: bool,
}

/// Output ring coordinates and advertised spill paths (`view.ts:105`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct JobOutputCoordinates {
    pub total: usize,
    pub earliest: usize,
    pub spill_paths: Vec<String>,
}

/// Read-only projection of one job (`upstream/dsh/packages/jobs/jobs/src/view.ts:63-106`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JobView {
    pub id: JobId,
    pub kind: String,
    pub label: String,
    pub description: Option<String>,
    pub owner: Option<SessionId>,
    pub output_limit_bytes: Option<usize>,
    pub status: JobStatus,
    pub attached: bool,
    pub progress: Option<String>,
    pub detail: Option<String>,
    pub exit_code: Option<i32>,
    pub started_at: u64,
    pub finished_at: Option<u64>,
    pub output: JobOutputCoordinates,
}

/// Tool dispatch that created a job (`upstream/dsh/packages/jobs/jobs/src/types.ts:16-21`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JobToolCall {
    pub call_id: ToolCallId,
    pub root_call_id: ToolCallId,
}

/// Why a job settled (`upstream/dsh/packages/jobs/jobs/src/types.ts:264`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum JobSettleCause {
    Producer,
    Kill,
    Teardown,
}

impl JobSettleCause {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Producer => "producer",
            Self::Kill => "kill",
            Self::Teardown => "teardown",
        }
    }
}

/// Append-only registration record (`upstream/dsh/packages/jobs/jobs/src/types.ts:24-36`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JobRegisteredData {
    pub job_id: JobId,
    pub owner: SessionId,
    pub kind: String,
    pub label: String,
    pub started_at: u64,
    pub tool_call: Option<JobToolCall>,
}

/// Append-only settlement record (`upstream/dsh/packages/jobs/jobs/src/types.ts:39-51`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JobSettledData {
    pub registered: JobRegisteredData,
    pub finished_at: u64,
    pub status: JobTerminalStatus,
    pub cause: JobSettleCause,
    pub producer_reported: bool,
    pub detail: Option<String>,
}

/// Durable append-only job lifecycle event (Invariant #1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JobLifecycleRecord {
    Registered(JobRegisteredData),
    Settled(JobSettledData),
}

/// Terminal result supplied by a producer (`upstream/dsh/packages/jobs/jobs/src/types.ts:69-88`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JobOutcome {
    pub status: JobTerminalStatus,
    pub detail: Option<String>,
    pub exit_code: Option<i32>,
    pub result: Option<String>,
}

impl JobOutcome {
    pub fn completed() -> Self {
        Self {
            status: JobTerminalStatus::Completed,
            detail: None,
            exit_code: None,
            result: None,
        }
    }

    pub fn killed(detail: Option<String>) -> Self {
        Self {
            status: JobTerminalStatus::Killed,
            detail,
            exit_code: None,
            result: None,
        }
    }

    pub fn failed(detail: impl Into<String>) -> Self {
        Self {
            status: JobTerminalStatus::Failed,
            detail: Some(detail.into()),
            exit_code: None,
            result: None,
        }
    }
}

/// One incremental pull read from a [`JobOutputSource`] (`types.ts:91-104`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct JobSourceRead {
    pub text: String,
    pub next_offset: usize,
    pub lossy: bool,
    pub spill_path: Option<String>,
}

/// Pull source pumped by the registry (`upstream/dsh/packages/jobs/jobs/src/types.ts:112-119`).
pub trait JobOutputSource: Send {
    /// Stream label attached to every chunk yielded by this source.
    fn channel(&self) -> Option<JobChannel> {
        None
    }

    /// Read bytes captured since `from_byte` without consuming the source.
    fn read(&mut self, from_byte: usize) -> Result<JobSourceRead, String>;
}

/// Options for one ring append (`upstream/dsh/packages/jobs/jobs/src/types.ts:122-132`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct JobAppendOptions {
    pub channel: Option<JobChannel>,
    pub gap_before: bool,
}

/// Hooks returned by a producer when starting a job (`types.ts:164-177`).
pub trait JobHooks: Send + Sync {
    /// Request cancellation synchronously; errors propagate without mutating job status on `kill`.
    fn cancel(&self, reason: Option<&str>) -> Result<(), String>;
}

/// Static declaration passed to start one background job (`types.ts:185-235`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JobStartSpec {
    pub kind: String,
    pub label: String,
    pub description: Option<String>,
    pub owner: Option<SessionId>,
    pub tool_call: Option<JobToolCall>,
    pub attached: bool,
    pub output_limit_bytes: Option<usize>,
}

impl JobStartSpec {
    pub fn new(kind: impl Into<String>, label: impl Into<String>) -> Self {
        Self {
            kind: kind.into(),
            label: label.into(),
            description: None,
            owner: None,
            tool_call: None,
            attached: false,
            output_limit_bytes: None,
        }
    }
}

/// Result of consuming model `read` (`upstream/dsh/packages/jobs/jobs/src/types.ts:238-247`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JobRead {
    pub chunks: Vec<JobChunk>,
    pub lossy: bool,
    pub result: Option<String>,
    pub job: JobView,
}

/// Result of non-consuming observer `read_at` (`types.ts:250-261`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JobOutputRead {
    pub chunks: Vec<JobChunk>,
    pub next: usize,
    pub lossy: bool,
}

/// Result of `kill` (`upstream/dsh/packages/jobs/jobs/src/index.ts:164`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum JobKillOutcome {
    Requested,
    AlreadyFinished,
}

/// Lifecycle or output event emitted after each commit (`types.ts:272-302`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JobEvent {
    Registered(JobView),
    Progress(JobView),
    Stopping(JobView),
    Detached(JobView),
    Removed(JobView),
    Settled {
        job: JobView,
        cause: JobSettleCause,
        awaited: bool,
    },
    Output {
        id: JobId,
        owner: Option<SessionId>,
        total: usize,
    },
}

/// Event subscription filter (`upstream/dsh/packages/jobs/jobs/src/types.ts:311-313`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JobEventFilter {
    /// Delivers that session's jobs plus every unowned job.
    Owner(SessionId),
    /// Delivers every job regardless of owner or scope.
    All,
    /// Delivers jobs whose owner belongs to the named scope (plus global/unscoped jobs when global).
    Scope(String),
}
