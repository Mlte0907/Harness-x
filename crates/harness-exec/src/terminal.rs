//! Terminal/PTY capability seam, structured error taxonomy, and owner-scoped session registry
//! (`TerminalSessionService`).
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/terminal/terminal/src/types.ts:1-169` (`TerminalSessionId`,
//!     `TerminalWaitReason`, `TerminalSignal`, `TerminalSessionStatus`, `TerminalSessionControl`,
//!     `TerminalSpawnRequest`, `TerminalBackendSpawnSpec`, `TerminalSendRequest`,
//!     `TerminalSendRead`, `TerminalSendResult`, `TerminalSendOperation`, `TerminalReadRequest`,
//!     `TerminalReadResult`, `TerminalSignalResult`, `TerminalSessionSnapshot`,
//!     `TerminalBackendSession`, `TerminalBackend`, `TerminalSpawnResult`)
//!   - `upstream/dsh/packages/terminal/terminal/src/error.ts:1-74` (`TerminalErrorCode` 15 codes,
//!     `TerminalError`, `TerminalBackendCleanupError` with `CLEANUP_FAILED` + paired errors)
//!   - `upstream/dsh/packages/terminal/terminal/src/index.ts:1-460` (`TerminalSessionService`:
//!     backend registration & exact-contribution disposal, owner-scoped publication, duplicate
//!     name reservation, unpublished spawn rollback & cleanup-failure retention, exclusive active
//!     send fence, idempotent in-flight `kill`, owner/service disposal)
//!   - `upstream/dsh/packages/subprocess/subprocess/src/error.ts:22` (`SUBPROCESS_PTY_UNAVAILABLE`
//!     reused via [`SubprocessErrorCode::PtyUnavailable`])
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/effects.txt:5-23` (narrow capability seam isolating PTY I/O behind
//!     [`TerminalBackend`] / [`TerminalBackendSession`]; `harness-core` keeps zero ambient side
//!     effects, Invariant #3)
//!   - `upstream/blood-guide/ownership.txt:39-48` (`#[must_use]` + consuming `close(self)` on
//!     [`TerminalSessionService`], Invariant #4)
//!   - `upstream/blood-guide/style.txt:36-46` (closed enums making illegal states unrepresentable)
//!   - `docs/blood-design.md` §7 & `AGENTS.md` §6 (structured five-field errors carrying
//!     `code`, `expected`, `found`, `location`, `fix_hint`, zero secrets in errors)
//! - **Own design (`own-design`) & M2-batch9 Advisory fixes (A3, A5)**:
//!   - Synchronous pure-`std` API replaces Node `Promise` / `AbortSignal`: cancellation uses
//!     `Option<Arc<AtomicBool>>`, and [`TerminalSendOperation`] exposes blocking `wait()`,
//!     `wait_timeout()`, non-blocking `try_result()`, and `is_settled()`.
//!   - Advisory A3 (`dsh terminal/src/index.ts:139-141`): `spawn` merges caller `abort` and
//!     `PendingSpawn::abort` into one backend-visible flag so either caller cancellation or
//!     owner/service disposal aborts an in-flight `backend.spawn`.
//!   - Advisory A5 (`dsh terminal/src/index.ts:212-223`): `start_send` reserves the per-session
//!     active slot under `self.state` and invokes `session.start_send` outside the registry lock
//!     so a slow/blocking backend never stalls operations on other sessions.
//!   - Explicit branded [`TerminalOwnerId`] + `register_owner` / `dispose_owner` replaces Cordis
//!     `Agent` object identity and `owner.ctx.effect(...)` disposal hooks (Cordis `AgentRegistry`
//!     lives outside `harness-exec`).
//!   - [`TerminalErrorKind`] preserves the exact 15 upstream [`TerminalErrorCode`] variants while
//!     also routing [`SubprocessErrorCode`], caller cancellation (`Aborted`), input validation
//!     (`InvalidInput`), and transport I/O (`IoError`) as five-field structured errors without
//!     inventing unauthorized `TerminalErrorCode` strings.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

use harness_types::{ErrorCode, HarnessError};

use crate::subprocess::{SubprocessError, SubprocessErrorCode};

/// Opaque registry-minted identity for one live PTY session
/// (`upstream/dsh/packages/terminal/terminal/src/types.ts:11`, `index.ts:46-60`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TerminalSessionId(String);

impl TerminalSessionId {
    /// Brand a non-empty session identifier string.
    pub fn new(value: impl Into<String>) -> Result<Self, TerminalError> {
        let value = value.into();
        if value.trim().is_empty() {
            return Err(TerminalError::invalid_input(
                "terminal session id must be non-empty",
                "non-empty terminal session id",
                "empty or whitespace-only session id",
                "harness-exec::terminal::TerminalSessionId::new (dsh terminal/src/index.ts:58)",
                "use a TerminalSessionId minted by TerminalSessionService::spawn",
            ));
        }
        Ok(Self(value))
    }

    pub(crate) fn from_minted(value: String) -> Self {
        Self(value)
    }

    /// Borrow the underlying session id string.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for TerminalSessionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Exact owner identity scoping session visibility, name uniqueness, and cleanup
/// (`own-design` replacing Cordis `Agent` object identity in
/// `upstream/dsh/packages/terminal/terminal/src/index.ts:62-97`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TerminalOwnerId(String);

impl TerminalOwnerId {
    /// Construct a validated non-empty owner identity.
    pub fn new(value: impl Into<String>) -> Result<Self, TerminalError> {
        let value = value.into();
        if value.trim().is_empty() {
            return Err(TerminalError::invalid_input(
                "terminal owner id must be non-empty",
                "non-empty owner id",
                "empty or whitespace-only owner id",
                "harness-exec::terminal::TerminalOwnerId::new",
                "provide a unique non-empty owner identifier",
            ));
        }
        Ok(Self(value))
    }

    /// Borrow the owner identifier string.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for TerminalOwnerId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Why one interactive send returned control to its caller
/// (`upstream/dsh/packages/terminal/terminal/src/types.ts:14`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TerminalWaitReason {
    StdinRead,
    InferredIdle,
    Timeout,
    SessionExit,
}

impl TerminalWaitReason {
    /// Canonical lowercase wire string matching DSH `TerminalWaitReason`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::StdinRead => "stdin_read",
            Self::InferredIdle => "inferred_idle",
            Self::Timeout => "timeout",
            Self::SessionExit => "session_exit",
        }
    }
}

impl fmt::Display for TerminalWaitReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Signals the model-facing PTY surface permits for foreground process groups
/// (`upstream/dsh/packages/terminal/terminal/src/types.ts:21`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TerminalSignal {
    SigInt,
    SigTerm,
    SigKill,
    SigTstp,
    SigHup,
}

impl TerminalSignal {
    /// Canonical POSIX uppercase signal name matching DSH `TerminalSignal`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SigInt => "SIGINT",
            Self::SigTerm => "SIGTERM",
            Self::SigKill => "SIGKILL",
            Self::SigTstp => "SIGTSTP",
            Self::SigHup => "SIGHUP",
        }
    }

    /// Parse one of the five permitted POSIX signal names.
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "SIGINT" => Some(Self::SigInt),
            "SIGTERM" => Some(Self::SigTerm),
            "SIGKILL" => Some(Self::SigKill),
            "SIGTSTP" => Some(Self::SigTstp),
            "SIGHUP" => Some(Self::SigHup),
            _ => None,
        }
    }

    /// Platform POSIX signal number for Unix `kill(2)` delivery.
    #[cfg(unix)]
    pub(crate) const fn to_unix_sig(self) -> i32 {
        match self {
            Self::SigHup => 1,
            Self::SigInt => 2,
            Self::SigKill => 9,
            Self::SigTerm => 15,
            #[cfg(target_os = "linux")]
            Self::SigTstp => 20,
            #[cfg(not(target_os = "linux"))]
            Self::SigTstp => 18,
        }
    }
}

impl fmt::Display for TerminalSignal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Top-level PTY process status, independent of a send's wait reason
/// (`upstream/dsh/packages/terminal/terminal/src/types.ts:24-26`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TerminalSessionStatus {
    Running,
    Exited {
        exit_code: Option<i32>,
        signal: Option<String>,
    },
}

impl TerminalSessionStatus {
    /// Discriminant label matching DSH `status.kind` (`"running"` | `"exited"`).
    pub const fn kind_str(&self) -> &'static str {
        match self {
            Self::Running => "running",
            Self::Exited { .. } => "exited",
        }
    }

    /// Returns `true` when the top-level PTY process is still running.
    pub const fn is_running(&self) -> bool {
        matches!(self, Self::Running)
    }

    /// Returns `true` when the top-level PTY process has exited.
    pub const fn is_exited(&self) -> bool {
        matches!(self, Self::Exited { .. })
    }
}

/// Party that can write to a session whose backend lets the user take it over
/// (`upstream/dsh/packages/terminal/terminal/src/types.ts:29`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TerminalSessionControl {
    Agent,
    User,
}

impl TerminalSessionControl {
    /// Canonical lowercase wire string matching DSH `TerminalSessionControl`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Agent => "agent",
            Self::User => "user",
        }
    }
}

impl fmt::Display for TerminalSessionControl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Request to create one owner-scoped PTY session
/// (`upstream/dsh/packages/terminal/terminal/src/types.ts:32-39`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TerminalSpawnRequest {
    /// Registered backend type (maps to `type` in DSH).
    pub backend_type: String,
    /// Optional owner-local display name.
    pub name: Option<String>,
    /// Optional initial working directory interpreted by the backend.
    pub cwd: Option<PathBuf>,
}

impl TerminalSpawnRequest {
    /// Create a minimal spawn request for `backend_type`.
    pub fn new(backend_type: impl Into<String>) -> Self {
        Self {
            backend_type: backend_type.into(),
            name: None,
            cwd: None,
        }
    }

    /// Attach an owner-local display name.
    pub fn with_name(mut self, name: impl Into<String>) -> Self {
        self.name = Some(name.into());
        self
    }

    /// Attach an initial working directory.
    pub fn with_cwd(mut self, cwd: impl Into<PathBuf>) -> Self {
        self.cwd = Some(cwd.into());
        self
    }
}

/// Fully identified request handed from the registry to a backend
/// (`upstream/dsh/packages/terminal/terminal/src/types.ts:42-49`).
#[derive(Debug, Clone)]
pub struct TerminalBackendSpawnSpec {
    /// Registry-minted session identity.
    pub session_id: TerminalSessionId,
    /// Exact live owner for authority-aware backend setup.
    pub owner: TerminalOwnerId,
    /// Registered backend type.
    pub backend_type: String,
    /// Optional owner-local display name.
    pub name: Option<String>,
    /// Optional initial working directory.
    pub cwd: Option<PathBuf>,
    /// Synchronous cancellation flag (`own-design` replacement for `AbortSignal`).
    pub abort: Option<Arc<AtomicBool>>,
}

/// Input for one line-oriented terminal interaction
/// (`upstream/dsh/packages/terminal/terminal/src/types.ts:52-59`).
#[derive(Debug, Clone)]
pub struct TerminalSendRequest {
    /// UTF-8 text to write.
    pub text: String,
    /// Whether to write the backend's Enter sequence (`\r`) after `text`.
    pub submit: bool,
    /// Synchronous cancellation flag (`own-design` replacement for `AbortSignal`).
    pub abort: Option<Arc<AtomicBool>>,
}

impl TerminalSendRequest {
    /// Construct a send request without an abort flag.
    pub fn new(text: impl Into<String>, submit: bool) -> Self {
        Self {
            text: text.into(),
            submit,
            abort: None,
        }
    }

    /// Attach a synchronous cancellation flag.
    pub fn with_abort(mut self, abort: Arc<AtomicBool>) -> Self {
        self.abort = Some(abort);
        self
    }
}

/// Incremental output consumed from one live send operation
/// (`upstream/dsh/packages/terminal/terminal/src/types.ts:62-67`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TerminalSendRead {
    /// Output produced since the previous operation read.
    pub delta: String,
    /// Whether unread operation output was dropped by the backend's bound.
    pub truncated: bool,
}

/// Settled result for one foreground or background send
/// (`upstream/dsh/packages/terminal/terminal/src/types.ts:70-79`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TerminalSendResult {
    /// Bounded rendered terminal delta remaining at settlement.
    pub viewport: String,
    /// Why the wait returned; this does not imply arbitrary child-process exit.
    pub wait_reason: TerminalWaitReason,
    /// Top-level session status observed at settlement.
    pub session_status: TerminalSessionStatus,
    /// Whether output was dropped from the operation or retained scrollback.
    pub truncated: bool,
}

/// Live backend-owned send; at most one unsettled send may be active per PTY session
/// (`upstream/dsh/packages/terminal/terminal/src/types.ts:82-89`, synchronous `own-design`
/// replacement for `done: Promise<TerminalSendResult>`).
pub trait TerminalSendOperation: Send + Sync {
    /// Block until readiness, timeout, cancellation, failure, or top-level process exit.
    fn wait(&self) -> Result<TerminalSendResult, TerminalError>;

    /// Block up to `timeout` for settlement; returns `None` if still in flight.
    fn wait_timeout(&self, timeout: Duration) -> Option<Result<TerminalSendResult, TerminalError>>;

    /// Non-blocking snapshot of the settled result, or `None` while active.
    fn try_result(&self) -> Option<Result<TerminalSendResult, TerminalError>>;

    /// Returns `true` once the operation has settled (resolved or failed).
    fn is_settled(&self) -> bool {
        self.try_result().is_some()
    }

    /// Consume output produced since the prior `read_output` call.
    fn read_output(&self) -> TerminalSendRead;

    /// Request `SIGINT`; returns `false` after the operation has already settled.
    fn cancel(&self) -> bool;
}

/// Request for one backward scrollback page
/// (`upstream/dsh/packages/terminal/terminal/src/types.ts:92-97`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TerminalReadRequest {
    /// Offset from the newest retained line; backend defaults to `0`.
    pub offset: Option<usize>,
    /// Requested line count; backend defaults to `500` and enforces byte bounds.
    pub count: Option<usize>,
}

/// Bounded scrollback page (`upstream/dsh/packages/terminal/terminal/src/types.ts:100-111`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TerminalReadResult {
    /// Retained text in chronological order.
    pub text: String,
    /// Number of lines currently retained.
    pub total_lines: usize,
    /// Inclusive newest-relative offset of the first returned line.
    pub line_begin: usize,
    /// Exclusive newest-relative offset after the returned page.
    pub line_end: usize,
    /// Whether older retained output or the requested result exceeded a bound.
    pub truncated: bool,
}

/// Result of delivering a signal to a verified foreground process group
/// (`upstream/dsh/packages/terminal/terminal/src/types.ts:114-119`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TerminalSignalResult {
    /// `true` only after the backend delivered the signal.
    pub delivered: bool,
    /// Process group that received the signal.
    pub target_pgid: u32,
}

/// Owner-visible summary of one published PTY session
/// (`upstream/dsh/packages/terminal/terminal/src/types.ts:122-135`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TerminalSessionSnapshot {
    pub session_id: TerminalSessionId,
    pub name: Option<String>,
    pub backend_type: String,
    pub pid: Option<u32>,
    pub status: TerminalSessionStatus,
    pub control: Option<TerminalSessionControl>,
}

/// Successful publication returned by [`TerminalSessionService::spawn`]
/// (`upstream/dsh/packages/terminal/terminal/src/types.ts:165-168`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TerminalSpawnResult {
    pub session_id: TerminalSessionId,
    pub name: Option<String>,
    pub backend_type: String,
    pub pid: Option<u32>,
    pub status: TerminalSessionStatus,
    pub control: Option<TerminalSessionControl>,
    /// Initial bounded output captured before publication.
    pub motd: String,
}

impl TerminalSpawnResult {
    /// Project into the [`TerminalSessionSnapshot`] subset.
    pub fn snapshot(&self) -> TerminalSessionSnapshot {
        TerminalSessionSnapshot {
            session_id: self.session_id.clone(),
            name: self.name.clone(),
            backend_type: self.backend_type.clone(),
            pid: self.pid,
            status: self.status.clone(),
            control: self.control,
        }
    }
}

/// Every stable upstream [`TerminalErrorCode`] string identifier
/// (`upstream/dsh/packages/terminal/terminal/src/error.ts:16-31`).
pub const TERMINAL_ERROR_CODES: [&str; 15] = [
    "CLEANUP_FAILED",
    "DUPLICATE_BACKEND",
    "DUPLICATE_NAME",
    "FOREIGN_SESSION",
    "INIT_REJECTED",
    "NO_BACKEND",
    "NO_SANDBOX",
    "NO_SESSION",
    "OWNER_NOT_LIVE",
    "SEND_ACTIVE",
    "SERVICE_DISPOSING",
    "SESSION_CLOSING",
    "SESSION_EXITED",
    "STARTUP_EXITED",
    "STARTUP_TIMEOUT",
];

/// Exact 15 machine-routable PTY service and backend failure codes matching DSH
/// `TerminalErrorCode` (`upstream/dsh/packages/terminal/terminal/src/error.ts:16-31`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TerminalErrorCode {
    CleanupFailed,
    DuplicateBackend,
    DuplicateName,
    ForeignSession,
    InitRejected,
    NoBackend,
    NoSandbox,
    NoSession,
    OwnerNotLive,
    SendActive,
    ServiceDisposing,
    SessionClosing,
    SessionExited,
    StartupExited,
    StartupTimeout,
}

impl TerminalErrorCode {
    /// Exact uppercase string matching upstream `error.ts:16-31`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::CleanupFailed => "CLEANUP_FAILED",
            Self::DuplicateBackend => "DUPLICATE_BACKEND",
            Self::DuplicateName => "DUPLICATE_NAME",
            Self::ForeignSession => "FOREIGN_SESSION",
            Self::InitRejected => "INIT_REJECTED",
            Self::NoBackend => "NO_BACKEND",
            Self::NoSandbox => "NO_SANDBOX",
            Self::NoSession => "NO_SESSION",
            Self::OwnerNotLive => "OWNER_NOT_LIVE",
            Self::SendActive => "SEND_ACTIVE",
            Self::ServiceDisposing => "SERVICE_DISPOSING",
            Self::SessionClosing => "SESSION_CLOSING",
            Self::SessionExited => "SESSION_EXITED",
            Self::StartupExited => "STARTUP_EXITED",
            Self::StartupTimeout => "STARTUP_TIMEOUT",
        }
    }

    /// Parse an upstream wire code string into [`TerminalErrorCode`].
    pub fn from_code_str(code: &str) -> Option<Self> {
        match code {
            "CLEANUP_FAILED" => Some(Self::CleanupFailed),
            "DUPLICATE_BACKEND" => Some(Self::DuplicateBackend),
            "DUPLICATE_NAME" => Some(Self::DuplicateName),
            "FOREIGN_SESSION" => Some(Self::ForeignSession),
            "INIT_REJECTED" => Some(Self::InitRejected),
            "NO_BACKEND" => Some(Self::NoBackend),
            "NO_SANDBOX" => Some(Self::NoSandbox),
            "NO_SESSION" => Some(Self::NoSession),
            "OWNER_NOT_LIVE" => Some(Self::OwnerNotLive),
            "SEND_ACTIVE" => Some(Self::SendActive),
            "SERVICE_DISPOSING" => Some(Self::ServiceDisposing),
            "SESSION_CLOSING" => Some(Self::SessionClosing),
            "SESSION_EXITED" => Some(Self::SessionExited),
            "STARTUP_EXITED" => Some(Self::StartupExited),
            "STARTUP_TIMEOUT" => Some(Self::StartupTimeout),
            _ => None,
        }
    }

    /// Map onto the workspace [`ErrorCode`] registry.
    pub const fn to_harness_error_code(self) -> ErrorCode {
        match self {
            Self::CleanupFailed => ErrorCode::EffectFailed,
            Self::DuplicateBackend | Self::DuplicateName | Self::InitRejected => {
                ErrorCode::InvalidInput
            }
            Self::ForeignSession | Self::NoSandbox => ErrorCode::CapabilityDenied,
            Self::NoBackend | Self::NoSession => ErrorCode::NotFound,
            Self::OwnerNotLive
            | Self::SendActive
            | Self::ServiceDisposing
            | Self::SessionClosing
            | Self::SessionExited => ErrorCode::InvalidState,
            Self::StartupExited | Self::StartupTimeout => ErrorCode::ProcessFailed,
        }
    }
}

impl fmt::Display for TerminalErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Closed failure discriminator carried by [`TerminalError`].
///
/// Keeps [`TerminalErrorCode`] strictly member-identical to DSH `terminal/src/error.ts:16-31`
/// while routing subprocess (`SUBPROCESS_PTY_UNAVAILABLE`, etc.), abort, input validation, and
/// transport I/O errors with full five-field structured diagnostics.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TerminalErrorKind {
    Terminal(TerminalErrorCode),
    Subprocess(SubprocessErrorCode),
    Aborted,
    InvalidInput,
    IoError,
}

impl TerminalErrorKind {
    /// Stable uppercase code string.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Terminal(code) => code.as_str(),
            Self::Subprocess(code) => code.as_str(),
            Self::Aborted => "ABORTED",
            Self::InvalidInput => "INVALID_INPUT",
            Self::IoError => "IO_ERROR",
        }
    }

    /// Map onto the workspace [`ErrorCode`] registry.
    pub const fn to_harness_error_code(self) -> ErrorCode {
        match self {
            Self::Terminal(code) => code.to_harness_error_code(),
            Self::Subprocess(code) => code.to_harness_error_code(),
            Self::Aborted => ErrorCode::EffectFailed,
            Self::InvalidInput => ErrorCode::InvalidInput,
            Self::IoError => ErrorCode::IoError,
        }
    }
}

impl fmt::Display for TerminalErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Structured five-field terminal failure (`code`, `expected`, `found`, `location`, `fix_hint`)
/// plus safe DSH-compatible diagnostic `message`
/// (`upstream/dsh/packages/terminal/terminal/src/error.ts:34-74`, `AGENTS.md` §6).
///
/// Never embed API keys, tokens, passwords, or raw secrets in any field.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TerminalError {
    pub code: TerminalErrorKind,
    pub message: String,
    pub expected: String,
    pub found: String,
    pub location: String,
    pub fix_hint: String,
    pub cause: Option<String>,
    /// Populated for `CLEANUP_FAILED` (`TerminalBackendCleanupError` parity, `error.ts:55-74`):
    /// `(spawn_error_summary, cleanup_error_summary)`.
    pub cleanup_errors: Option<(String, String)>,
}

impl TerminalError {
    /// Construct a structured error for one of the 15 upstream [`TerminalErrorCode`] values.
    pub fn new(
        code: TerminalErrorCode,
        message: impl Into<String>,
        expected: impl Into<String>,
        found: impl Into<String>,
        location: impl Into<String>,
        fix_hint: impl Into<String>,
    ) -> Self {
        Self {
            code: TerminalErrorKind::Terminal(code),
            message: message.into(),
            expected: expected.into(),
            found: found.into(),
            location: location.into(),
            fix_hint: fix_hint.into(),
            cause: None,
            cleanup_errors: None,
        }
    }

    /// Construct a `CLEANUP_FAILED` error carrying both the setup error and cleanup failure
    /// (`upstream/dsh/packages/terminal/terminal/src/error.ts:55-74`).
    pub fn cleanup_failed(
        spawn_error: impl Into<String>,
        cleanup_error: impl Into<String>,
        location: impl Into<String>,
    ) -> Self {
        let spawn_err = spawn_error.into();
        let cleanup_err = cleanup_error.into();
        let cause = format!("spawn={spawn_err}; cleanup={cleanup_err}");
        Self {
            code: TerminalErrorKind::Terminal(TerminalErrorCode::CleanupFailed),
            message: "PTY backend startup and cleanup both failed".to_owned(),
            expected: "clean teardown of unpublished PTY resources after startup failure"
                .to_owned(),
            found: format!("cleanup failed ({cleanup_err}) after startup failure ({spawn_err})"),
            location: location.into(),
            fix_hint: "inspect backend process teardown and dispose the terminal service/owner"
                .to_owned(),
            cause: Some(cause),
            cleanup_errors: Some((spawn_err, cleanup_err)),
        }
    }

    /// Construct a structured `SUBPROCESS_PTY_UNAVAILABLE` error (non-Unix host or PTY allocation
    /// unsupported; `upstream/dsh/packages/subprocess/subprocess/src/error.ts:22`).
    pub fn pty_unavailable(
        message: impl Into<String>,
        expected: impl Into<String>,
        found: impl Into<String>,
        location: impl Into<String>,
        fix_hint: impl Into<String>,
    ) -> Self {
        Self {
            code: TerminalErrorKind::Subprocess(SubprocessErrorCode::PtyUnavailable),
            message: message.into(),
            expected: expected.into(),
            found: found.into(),
            location: location.into(),
            fix_hint: fix_hint.into(),
            cause: None,
            cleanup_errors: None,
        }
    }

    /// Wrap a [`SubprocessError`] into a five-field [`TerminalError`].
    pub fn from_subprocess(
        err: SubprocessError,
        location: impl Into<String>,
        fix_hint: impl Into<String>,
    ) -> Self {
        let he = err.to_harness_error(location, fix_hint);
        Self {
            code: TerminalErrorKind::Subprocess(err.code),
            message: err.message,
            expected: he.expected,
            found: he.found,
            location: he.location,
            fix_hint: he.fix_hint,
            cause: None,
            cleanup_errors: None,
        }
    }

    /// Construct a structured cancellation error (`AbortError` in `terminal/src/index.ts`).
    pub fn aborted(
        message: impl Into<String>,
        location: impl Into<String>,
    ) -> Self {
        let message = message.into();
        Self {
            code: TerminalErrorKind::Aborted,
            found: message.clone(),
            message,
            expected: "unaborted PTY operation".to_owned(),
            location: location.into(),
            fix_hint: "retry without cancellation if the PTY operation is still needed".to_owned(),
            cause: None,
            cleanup_errors: None,
        }
    }

    /// Construct a structured input/config validation error.
    pub fn invalid_input(
        message: impl Into<String>,
        expected: impl Into<String>,
        found: impl Into<String>,
        location: impl Into<String>,
        fix_hint: impl Into<String>,
    ) -> Self {
        Self {
            code: TerminalErrorKind::InvalidInput,
            message: message.into(),
            expected: expected.into(),
            found: found.into(),
            location: location.into(),
            fix_hint: fix_hint.into(),
            cause: None,
            cleanup_errors: None,
        }
    }

    /// Construct a structured PTY transport/OS I/O error.
    pub fn io_error(
        message: impl Into<String>,
        expected: impl Into<String>,
        found: impl Into<String>,
        location: impl Into<String>,
        fix_hint: impl Into<String>,
    ) -> Self {
        Self {
            code: TerminalErrorKind::IoError,
            message: message.into(),
            expected: expected.into(),
            found: found.into(),
            location: location.into(),
            fix_hint: fix_hint.into(),
            cause: None,
            cleanup_errors: None,
        }
    }

    /// Attach a safe diagnostic cause string.
    pub fn with_cause(mut self, cause: impl Into<String>) -> Self {
        self.cause = Some(cause.into());
        self
    }

    /// Return the upstream [`TerminalErrorCode`] when this error carries one.
    pub const fn terminal_code(&self) -> Option<TerminalErrorCode> {
        match self.code {
            TerminalErrorKind::Terminal(code) => Some(code),
            _ => None,
        }
    }

    /// Return the stable uppercase wire code string.
    pub const fn code_str(&self) -> &'static str {
        self.code.as_str()
    }

    /// Convert into a workspace five-field [`HarnessError`].
    pub fn to_harness_error(&self) -> HarnessError {
        HarnessError::new(
            self.code.to_harness_error_code(),
            self.expected.clone(),
            format!("[{}] {}: {}", self.code.as_str(), self.message, self.found),
            self.location.clone(),
            self.fix_hint.clone(),
        )
    }
}

impl From<TerminalError> for HarnessError {
    fn from(err: TerminalError) -> Self {
        err.to_harness_error()
    }
}

impl fmt::Display for TerminalError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "[{}] {} (expected: {}; found: {}; at: {}; hint: {})",
            self.code.as_str(),
            self.message,
            self.expected,
            self.found,
            self.location,
            self.fix_hint
        )
    }
}

impl std::error::Error for TerminalError {}

/// Backend-owned live session retained by [`TerminalSessionService`]
/// (`upstream/dsh/packages/terminal/terminal/src/types.ts:138-155`).
pub trait TerminalBackendSession: Send + Sync {
    /// Initial bounded terminal output captured during startup.
    fn motd(&self) -> &str;

    /// Top-level process id when one exists.
    fn pid(&self) -> Option<u32>;

    /// Who can write to the session now, when the backend supports user takeover.
    fn control(&self) -> Option<TerminalSessionControl> {
        None
    }

    /// Start one exclusive interactive send operation.
    fn start_send(
        &self,
        request: TerminalSendRequest,
    ) -> Result<Arc<dyn TerminalSendOperation>, TerminalError>;

    /// Read one bounded page from retained scrollback.
    fn read(&self, request: TerminalReadRequest) -> Result<TerminalReadResult, TerminalError>;

    /// Signal the verified foreground process group.
    fn signal(&self, signal: TerminalSignal) -> Result<TerminalSignalResult, TerminalError>;

    /// Observe top-level process status.
    fn status(&self) -> TerminalSessionStatus;

    /// Idempotently close the captured owned process tree and await quiescence.
    fn close_session(&self, reason: &str) -> Result<(), TerminalError>;
}

/// Replaceable provider for one PTY session type
/// (`upstream/dsh/packages/terminal/terminal/src/types.ts:158-162`).
pub trait TerminalBackend: Send + Sync {
    /// Stable non-empty type selected by [`TerminalSpawnRequest::backend_type`].
    fn backend_type(&self) -> &str;

    /// Create an unpublished session or return an error after cleaning partial resources;
    /// cleanup failure uses `TerminalErrorCode::CleanupFailed`.
    fn spawn(
        &self,
        spec: TerminalBackendSpawnSpec,
    ) -> Result<Arc<dyn TerminalBackendSession>, TerminalError>;
}

/// Opaque registration token returned by [`TerminalSessionService::register_backend`] so
/// [`TerminalSessionService::unregister_backend`] removes only the exact contribution
/// (`upstream/dsh/packages/terminal/terminal/src/index.ts:104-116`).
#[derive(Debug, PartialEq, Eq)]
pub struct TerminalBackendToken {
    backend_type: String,
    registration_id: u64,
}

impl TerminalBackendToken {
    /// Backend type name owned by this registration token.
    pub fn backend_type(&self) -> &str {
        &self.backend_type
    }
}

struct RegisteredBackend {
    registration_id: u64,
    backend_type: String,
    backend: Arc<dyn TerminalBackend>,
}

struct CloseFence {
    state: Mutex<Option<Result<(), TerminalError>>>,
    cv: Condvar,
}

impl CloseFence {
    fn new() -> Self {
        Self {
            state: Mutex::new(None),
            cv: Condvar::new(),
        }
    }

    fn complete(&self, result: Result<(), TerminalError>) {
        let mut guard = self.state.lock().expect("close fence mutex poisoned");
        *guard = Some(result);
        self.cv.notify_all();
    }

    fn wait(&self) -> Result<(), TerminalError> {
        let mut guard = self.state.lock().expect("close fence mutex poisoned");
        while guard.is_none() {
            guard = self.cv.wait(guard).expect("close fence condvar poisoned");
        }
        guard.clone().expect("close fence populated")
    }
}

/// Per-session exclusive active-send state (`own-design`, Advisory A5; Blood `style.txt:36-46`
/// closed enum). `Starting(seq)` reserves the slot across `session.start_send` after releasing
/// `TerminalSessionService::state` so a slow backend cannot block unrelated registry operations.
enum ActiveSendSlot {
    Starting(u64),
    Running(Arc<dyn TerminalSendOperation>),
}

impl ActiveSendSlot {
    fn is_active(&self) -> bool {
        match self {
            Self::Starting(_) => true,
            Self::Running(op) => !op.is_settled(),
        }
    }
}

struct SessionRecord {
    id: TerminalSessionId,
    owner: TerminalOwnerId,
    name: Option<String>,
    backend_type: String,
    session: Arc<dyn TerminalBackendSession>,
    active: Option<ActiveSendSlot>,
    closing: Option<Arc<CloseFence>>,
}

/// Scoped RAII bridge mirroring a caller-supplied `abort` flag onto `PendingSpawn::abort`
/// while `backend.spawn` is in flight (`own-design`, Advisory A3; mirrors
/// `AbortSignal.any([signal, spawnReservation.signal])` in `dsh terminal/src/index.ts:139-141`).
///
/// Disposal sets `combined` (`PendingSpawn::abort`) directly with zero latency without mutating
/// `caller`, while this bridge propagates external caller aborts onto `combined` and stops
/// cleanly as soon as `backend.spawn` returns.
struct AbortBridgeGuard {
    stop: Arc<(Mutex<bool>, Condvar)>,
    handle: Option<std::thread::JoinHandle<()>>,
}

impl AbortBridgeGuard {
    fn start(caller: Arc<AtomicBool>, combined: Arc<AtomicBool>) -> Self {
        if caller.load(Ordering::SeqCst) {
            combined.store(true, Ordering::SeqCst);
            return Self {
                stop: Arc::new((Mutex::new(true), Condvar::new())),
                handle: None,
            };
        }
        let stop = Arc::new((Mutex::new(false), Condvar::new()));
        let stop_worker = Arc::clone(&stop);
        let handle = std::thread::spawn(move || {
            let (lock, cv) = &*stop_worker;
            let mut done = lock.lock().expect("abort bridge mutex poisoned");
            while !*done {
                if caller.load(Ordering::SeqCst) {
                    combined.store(true, Ordering::SeqCst);
                    break;
                }
                if combined.load(Ordering::SeqCst) {
                    break;
                }
                let (guard, _) = cv
                    .wait_timeout(done, Duration::from_millis(5))
                    .expect("abort bridge condvar poisoned");
                done = guard;
            }
        });
        Self {
            stop,
            handle: Some(handle),
        }
    }
}

impl Drop for AbortBridgeGuard {
    fn drop(&mut self) {
        {
            let (lock, cv) = &*self.stop;
            let mut done = lock.lock().expect("abort bridge mutex poisoned");
            *done = true;
            cv.notify_all();
        }
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

/// Panic- and error-safe rollback guard for an `ActiveSendSlot::Starting` reservation held
/// while `session.start_send` runs outside `TerminalSessionService::state` (Advisory A5).
struct StartingSendGuard<'a> {
    service: &'a TerminalSessionService,
    session_id: TerminalSessionId,
    send_seq: u64,
    armed: bool,
}

impl Drop for StartingSendGuard<'_> {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        if let Ok(mut st) = self.service.state.lock() {
            if let Some(idx) = st.find_session_index(&self.session_id) {
                if matches!(
                    st.sessions[idx].active,
                    Some(ActiveSendSlot::Starting(seq)) if seq == self.send_seq
                ) {
                    st.sessions[idx].active = None;
                }
            }
        }
    }
}

struct PendingSpawn {
    spawn_seq: u64,
    owner: TerminalOwnerId,
    abort: Arc<AtomicBool>,
    abort_reason: Mutex<Option<TerminalError>>,
    settled: Mutex<bool>,
    settled_cv: Condvar,
    cleanup_failure: Mutex<Option<String>>,
}

impl PendingSpawn {
    fn new(spawn_seq: u64, owner: TerminalOwnerId) -> Self {
        Self {
            spawn_seq,
            owner,
            abort: Arc::new(AtomicBool::new(false)),
            abort_reason: Mutex::new(None),
            settled: Mutex::new(false),
            settled_cv: Condvar::new(),
            cleanup_failure: Mutex::new(None),
        }
    }

    fn trigger_abort(&self, reason: TerminalError) {
        let mut guard = self
            .abort_reason
            .lock()
            .expect("pending spawn abort_reason mutex poisoned");
        if guard.is_none() {
            *guard = Some(reason);
        }
        self.abort.store(true, Ordering::SeqCst);
    }

    fn abort_reason(&self) -> Option<TerminalError> {
        self.abort_reason
            .lock()
            .expect("pending spawn abort_reason mutex poisoned")
            .clone()
    }

    fn mark_settled(&self, cleanup_failure: Option<String>) {
        if let Some(failure) = cleanup_failure {
            *self
                .cleanup_failure
                .lock()
                .expect("pending spawn cleanup_failure mutex poisoned") = Some(failure);
        }
        let mut settled = self
            .settled
            .lock()
            .expect("pending spawn settled mutex poisoned");
        *settled = true;
        self.settled_cv.notify_all();
    }

    fn wait_settled(&self) {
        let mut settled = self
            .settled
            .lock()
            .expect("pending spawn settled mutex poisoned");
        while !*settled {
            settled = self
                .settled_cv
                .wait(settled)
                .expect("pending spawn settled condvar poisoned");
        }
    }

    fn take_cleanup_failure(&self) -> Option<String> {
        self.cleanup_failure
            .lock()
            .expect("pending spawn cleanup_failure mutex poisoned")
            .take()
    }
}

#[derive(Default)]
struct RegistryState {
    backends: Vec<RegisteredBackend>,
    live_owners: BTreeSet<TerminalOwnerId>,
    disposed_owners: BTreeSet<TerminalOwnerId>,
    sessions: Vec<SessionRecord>,
    reserved_names: HashMap<TerminalOwnerId, BTreeSet<String>>,
    pending_spawns: Vec<Arc<PendingSpawn>>,
    retained_cleanup_failures: BTreeMap<TerminalOwnerId, Vec<String>>,
    disposing: bool,
}

impl RegistryState {
    fn is_live_owner(&self, owner: &TerminalOwnerId) -> bool {
        !self.disposed_owners.contains(owner) && self.live_owners.contains(owner)
    }

    fn find_session_index(&self, id: &TerminalSessionId) -> Option<usize> {
        self.sessions.iter().position(|r| r.id == *id)
    }

    fn expect_owned_index(
        &self,
        owner: &TerminalOwnerId,
        id: &TerminalSessionId,
        location: &str,
    ) -> Result<usize, TerminalError> {
        let Some(idx) = self.find_session_index(id) else {
            return Err(TerminalError::new(
                TerminalErrorCode::NoSession,
                format!("unknown PTY session {id}"),
                format!("published PTY session {id}"),
                "no matching session id in registry",
                location,
                "list active sessions for this owner or spawn a new session",
            ));
        };
        if self.sessions[idx].owner != *owner {
            return Err(TerminalError::new(
                TerminalErrorCode::ForeignSession,
                format!("PTY session {id} belongs to another agent"),
                format!("session {id} owned by {owner}"),
                "session owned by a different owner",
                location,
                "operate only on PTY sessions created by this owner",
            ));
        }
        Ok(idx)
    }
}

/// In-process owner-scoped registry for replaceable PTY backends and sessions
/// (`upstream/dsh/packages/terminal/terminal/src/index.ts:87-458`).
///
/// Explicitly consume via [`Self::close`] (Blood Invariant #4); `Drop` performs defensive
/// best-effort teardown to prevent leaked child PTYs if dropped early.
#[must_use = "TerminalSessionService owns live PTY sessions and must be explicitly closed via close(self)"]
pub struct TerminalSessionService {
    state: Mutex<RegistryState>,
    next_session_id: AtomicU64,
    next_registration_id: AtomicU64,
    next_spawn_seq: AtomicU64,
    next_send_seq: AtomicU64,
    closed: AtomicBool,
}

impl Default for TerminalSessionService {
    fn default() -> Self {
        Self::new()
    }
}

impl TerminalSessionService {
    /// Create a fresh empty PTY registry.
    pub fn new() -> Self {
        Self {
            state: Mutex::new(RegistryState::default()),
            next_session_id: AtomicU64::new(0),
            next_registration_id: AtomicU64::new(0),
            next_spawn_seq: AtomicU64::new(0),
            next_send_seq: AtomicU64::new(0),
            closed: AtomicBool::new(false),
        }
    }

    /// Register one backend type and return a token that unregisters only this contribution
    /// (`upstream/dsh/packages/terminal/terminal/src/index.ts:104-116`).
    pub fn register_backend(
        &self,
        backend: Arc<dyn TerminalBackend>,
    ) -> Result<TerminalBackendToken, TerminalError> {
        let backend_type = backend.backend_type().to_owned();
        if backend_type.is_empty() {
            return Err(TerminalError::invalid_input(
                "pty backend type must be non-empty",
                "non-empty backend type string",
                "empty backend type",
                "harness-exec::terminal::TerminalSessionService::register_backend (dsh terminal/src/index.ts:105)",
                "set a non-empty backend_type such as \"shell\"",
            ));
        }

        let mut st = self.state.lock().expect("terminal registry mutex poisoned");
        if st.disposing {
            return Err(TerminalError::new(
                TerminalErrorCode::ServiceDisposing,
                "PTY service is disposing",
                "active TerminalSessionService",
                "service is disposing",
                "harness-exec::terminal::TerminalSessionService::register_backend",
                "do not register backends after closing TerminalSessionService",
            ));
        }
        if st.backends.iter().any(|b| b.backend_type == backend_type) {
            return Err(TerminalError::new(
                TerminalErrorCode::DuplicateBackend,
                format!("a PTY backend named \"{backend_type}\" is already registered"),
                format!("unique backend type not already registered: \"{backend_type}\""),
                format!("backend type \"{backend_type}\" already registered"),
                "harness-exec::terminal::TerminalSessionService::register_backend (dsh terminal/src/index.ts:106-108)",
                "unregister the existing backend or register under a distinct type name",
            ));
        }

        let registration_id = self.next_registration_id.fetch_add(1, Ordering::Relaxed) + 1;
        st.backends.push(RegisteredBackend {
            registration_id,
            backend_type: backend_type.clone(),
            backend,
        });
        Ok(TerminalBackendToken {
            backend_type,
            registration_id,
        })
    }

    /// Unregister the exact backend registration identified by `token`
    /// (`upstream/dsh/packages/terminal/terminal/src/index.ts:111-113`).
    pub fn unregister_backend(&self, token: TerminalBackendToken) -> bool {
        let mut st = self.state.lock().expect("terminal registry mutex poisoned");
        let Some(pos) = st.backends.iter().position(|b| {
            b.backend_type == token.backend_type && b.registration_id == token.registration_id
        }) else {
            return false;
        };
        st.backends.remove(pos);
        true
    }

    /// List registered backend types in registration order
    /// (`upstream/dsh/packages/terminal/terminal/src/index.ts:121-123`).
    pub fn list_backends(&self) -> Vec<String> {
        let st = self.state.lock().expect("terminal registry mutex poisoned");
        st.backends.iter().map(|b| b.backend_type.clone()).collect()
    }

    /// Mark `owner` as live so it may spawn and operate on PTY sessions (`own-design`).
    pub fn register_owner(&self, owner: TerminalOwnerId) -> Result<(), TerminalError> {
        let mut st = self.state.lock().expect("terminal registry mutex poisoned");
        if st.disposing {
            return Err(TerminalError::new(
                TerminalErrorCode::ServiceDisposing,
                "PTY service is disposing",
                "active TerminalSessionService",
                "service is disposing",
                "harness-exec::terminal::TerminalSessionService::register_owner",
                "create a new TerminalSessionService before registering owners",
            ));
        }
        st.disposed_owners.remove(&owner);
        st.live_owners.insert(owner);
        Ok(())
    }

    /// Check whether `owner` is currently live (registered and not disposed).
    pub fn is_live_owner(&self, owner: &TerminalOwnerId) -> bool {
        let st = self.state.lock().expect("terminal registry mutex poisoned");
        st.is_live_owner(owner)
    }

    /// Test whether an exact owner has a published session, unpublished spawn, or retained
    /// startup cleanup failure (`upstream/dsh/packages/terminal/terminal/src/index.ts:201-204`).
    pub fn has_owner_activity(&self, owner: &TerminalOwnerId) -> bool {
        let st = self.state.lock().expect("terminal registry mutex poisoned");
        st.pending_spawns.iter().any(|p| p.owner == *owner)
            || st.sessions.iter().any(|r| r.owner == *owner)
            || st
                .retained_cleanup_failures
                .get(owner)
                .is_some_and(|v| !v.is_empty())
    }

    /// Create and publish one owner-scoped PTY session after backend setup succeeds
    /// (`upstream/dsh/packages/terminal/terminal/src/index.ts:130-195`).
    pub fn spawn(
        &self,
        owner: &TerminalOwnerId,
        request: TerminalSpawnRequest,
        abort: Option<Arc<AtomicBool>>,
    ) -> Result<TerminalSpawnResult, TerminalError> {
        if abort.as_ref().is_some_and(|a| a.load(Ordering::SeqCst)) {
            return Err(TerminalError::aborted(
                "PTY spawn aborted before backend setup",
                "harness-exec::terminal::TerminalSessionService::spawn (dsh terminal/src/index.ts:132)",
            ));
        }

        let (backend, session_id, pending, combined_abort) = {
            let mut st = self.state.lock().expect("terminal registry mutex poisoned");
            if st.disposing {
                return Err(TerminalError::new(
                    TerminalErrorCode::ServiceDisposing,
                    "PTY service is disposing",
                    "active TerminalSessionService",
                    "service is disposing",
                    "harness-exec::terminal::TerminalSessionService::spawn (dsh terminal/src/index.ts:131)",
                    "do not spawn sessions while the terminal service is shutting down",
                ));
            }
            if !st.is_live_owner(owner) {
                return Err(TerminalError::new(
                    TerminalErrorCode::OwnerNotLive,
                    format!("agent \"{owner}\" is not the registered PTY owner"),
                    format!("live registered owner \"{owner}\""),
                    "owner not registered or already disposed",
                    "harness-exec::terminal::TerminalSessionService::spawn (dsh terminal/src/index.ts:276-278)",
                    "register the owner via register_owner before spawning PTY sessions",
                ));
            }
            let Some(backend) = st
                .backends
                .iter()
                .find(|b| b.backend_type == request.backend_type)
                .map(|b| Arc::clone(&b.backend))
            else {
                return Err(TerminalError::new(
                    TerminalErrorCode::NoBackend,
                    format!("no PTY backend registered for \"{}\"", request.backend_type),
                    format!("registered backend for type \"{}\"", request.backend_type),
                    format!("no backend named \"{}\"", request.backend_type),
                    "harness-exec::terminal::TerminalSessionService::spawn (dsh terminal/src/index.ts:135-136)",
                    "register the requested PTY backend via register_backend first",
                ));
            };
            if let Some(ref name) = request.name {
                if name.is_empty() {
                    return Err(TerminalError::invalid_input(
                        "PTY session name must be non-empty",
                        "non-empty optional session name",
                        "empty string name",
                        "harness-exec::terminal::TerminalSessionService::spawn (dsh terminal/src/index.ts:137)",
                        "omit name or supply a non-empty owner-local session name",
                    ));
                }
                let duplicate_published = st
                    .sessions
                    .iter()
                    .any(|r| r.owner == *owner && r.name.as_deref() == Some(name.as_str()));
                let duplicate_reserved = st
                    .reserved_names
                    .get(owner)
                    .is_some_and(|names| names.contains(name.as_str()));
                if duplicate_published || duplicate_reserved {
                    return Err(TerminalError::new(
                        TerminalErrorCode::DuplicateName,
                        format!("PTY session name \"{name}\" already exists for this owner"),
                        format!("unique owner-local name (not \"{name}\")"),
                        format!("name \"{name}\" already active or being created"),
                        "harness-exec::terminal::TerminalSessionService::spawn (dsh terminal/src/index.ts:288-294)",
                        "choose a distinct name or close the existing session with that name",
                    ));
                }
                st.reserved_names
                    .entry(owner.clone())
                    .or_default()
                    .insert(name.clone());
            }

            let id_num = self.next_session_id.fetch_add(1, Ordering::Relaxed) + 1;
            let session_id = TerminalSessionId::from_minted(format!("pty-{id_num}"));
            let spawn_seq = self.next_spawn_seq.fetch_add(1, Ordering::Relaxed) + 1;
            let pending = Arc::new(PendingSpawn::new(spawn_seq, owner.clone()));
            let combined_abort = Arc::clone(&pending.abort);
            st.pending_spawns.push(Arc::clone(&pending));
            (backend, session_id, pending, combined_abort)
        };

        // Advisory A3 (`dsh terminal/src/index.ts:139-141`): expose a single merged abort flag
        // (`combined_abort` == `pending.abort`) to the backend so either owner/service disposal
        // or an external caller abort interrupts `backend.spawn` without mutating `caller`.
        let spec = TerminalBackendSpawnSpec {
            session_id: session_id.clone(),
            owner: owner.clone(),
            backend_type: request.backend_type.clone(),
            name: request.name.clone(),
            cwd: request.cwd.clone(),
            abort: Some(Arc::clone(&combined_abort)),
        };

        let spawn_res = {
            let _abort_bridge = abort
                .as_ref()
                .map(|caller| AbortBridgeGuard::start(Arc::clone(caller), Arc::clone(&combined_abort)));
            backend.spawn(spec)
        };

        let mut cleanup_failure: Option<String> = None;
        let final_result: Result<TerminalSpawnResult, TerminalError> = match spawn_res {
            Ok(session) => {
                let caller_aborted = abort.as_ref().is_some_and(|a| a.load(Ordering::SeqCst));
                let publish_error: Option<TerminalError> = if caller_aborted {
                    Some(TerminalError::aborted(
                        "PTY spawn aborted by caller",
                        "harness-exec::terminal::TerminalSessionService::spawn (dsh terminal/src/index.ts:155)",
                    ))
                } else {
                    let mut st = self.state.lock().expect("terminal registry mutex poisoned");
                    if st.disposing {
                        Some(TerminalError::new(
                            TerminalErrorCode::ServiceDisposing,
                            "PTY service is disposing",
                            "active TerminalSessionService",
                            "service began disposing during spawn",
                            "harness-exec::terminal::TerminalSessionService::spawn (dsh terminal/src/index.ts:156-158)",
                            "do not spawn sessions during service shutdown",
                        ))
                    } else if !st.is_live_owner(owner) {
                        Some(TerminalError::new(
                            TerminalErrorCode::OwnerNotLive,
                            "PTY owner is no longer live",
                            format!("live owner \"{owner}\""),
                            "owner was disposed during spawn",
                            "harness-exec::terminal::TerminalSessionService::spawn (dsh terminal/src/index.ts:159-161)",
                            "ensure owner remains live across spawn",
                        ))
                    } else if let Some(pending_reason) = pending.abort_reason() {
                        Some(pending_reason)
                    } else {
                        let motd = session.motd().to_owned();
                        let record = SessionRecord {
                            id: session_id.clone(),
                            owner: owner.clone(),
                            name: request.name.clone(),
                            backend_type: request.backend_type.clone(),
                            session,
                            active: None,
                            closing: None,
                        };
                        let result = snapshot_with_motd(&record, motd);
                        st.sessions.push(record);
                        // Published successfully: drop guard and return Ok.
                        drop(st);
                        // Clean up reservation below.
                        return self.finish_spawn(
                            owner,
                            request.name.as_deref(),
                            &pending,
                            None,
                            Ok(result),
                        );
                    }
                };

                let err = publish_error.expect("non-published path has error");
                let rollback_err = session.close_session("PTY spawn rolled back").err();
                if let Some(ref rb) = rollback_err {
                    cleanup_failure = Some(rb.to_string());
                }
                let final_err = if caller_aborted {
                    err
                } else if let Some(rb) = rollback_err {
                    TerminalError::cleanup_failed(
                        err.to_string(),
                        rb.to_string(),
                        "harness-exec::terminal::TerminalSessionService::spawn (dsh terminal/src/index.ts:177-191)",
                    )
                } else if let Some(pending_reason) = pending.abort_reason() {
                    pending_reason
                } else {
                    err
                };
                Err(final_err)
            }
            Err(err) => {
                if err.terminal_code() == Some(TerminalErrorCode::CleanupFailed) {
                    cleanup_failure = Some(
                        err.cleanup_errors
                            .as_ref()
                            .map(|(_, c)| c.clone())
                            .unwrap_or_else(|| err.message.clone()),
                    );
                }
                let caller_aborted = abort.as_ref().is_some_and(|a| a.load(Ordering::SeqCst));
                let final_err = if caller_aborted {
                    TerminalError::aborted(
                        "PTY spawn aborted by caller",
                        "harness-exec::terminal::TerminalSessionService::spawn (dsh terminal/src/index.ts:185)",
                    )
                } else if let Some(pending_reason) = pending.abort_reason() {
                    pending_reason
                } else {
                    err
                };
                Err(final_err)
            }
        };

        self.finish_spawn(
            owner,
            request.name.as_deref(),
            &pending,
            cleanup_failure,
            final_result,
        )
    }

    fn finish_spawn(
        &self,
        owner: &TerminalOwnerId,
        reserved_name: Option<&str>,
        pending: &Arc<PendingSpawn>,
        cleanup_failure: Option<String>,
        result: Result<TerminalSpawnResult, TerminalError>,
    ) -> Result<TerminalSpawnResult, TerminalError> {
        {
            let mut st = self.state.lock().expect("terminal registry mutex poisoned");
            if let Some(name) = reserved_name {
                if let Some(set) = st.reserved_names.get_mut(owner) {
                    set.remove(name);
                    if set.is_empty() {
                        st.reserved_names.remove(owner);
                    }
                }
            }
            if let Some(ref failure) = cleanup_failure {
                st.retained_cleanup_failures
                    .entry(owner.clone())
                    .or_default()
                    .push(failure.clone());
            }
            st.pending_spawns
                .retain(|p| p.spawn_seq != pending.spawn_seq);
        }
        pending.mark_settled(cleanup_failure);
        result
    }

    /// Start one exclusive interactive send on an owned session
    /// (`upstream/dsh/packages/terminal/terminal/src/index.ts:212-223`; Advisory A5).
    ///
    /// Reserves the per-session send slot under `self.state` (`ActiveSendSlot::Starting`) and
    /// releases the lock before invoking `session.start_send(request)` so a slow or blocking
    /// backend cannot stall operations on other sessions.
    pub fn start_send(
        &self,
        owner: &TerminalOwnerId,
        id: &TerminalSessionId,
        request: TerminalSendRequest,
    ) -> Result<Arc<dyn TerminalSendOperation>, TerminalError> {
        let (session, send_seq) = {
            let mut st = self.state.lock().expect("terminal registry mutex poisoned");
            let idx = st.expect_owned_index(
                owner,
                id,
                "harness-exec::terminal::TerminalSessionService::start_send (dsh terminal/src/index.ts:213)",
            )?;
            let record = &mut st.sessions[idx];
            if record.closing.is_some() {
                return Err(TerminalError::new(
                    TerminalErrorCode::SessionClosing,
                    format!("PTY session {id} is closing"),
                    format!("open PTY session {id}"),
                    "session close already in flight",
                    "harness-exec::terminal::TerminalSessionService::start_send (dsh terminal/src/index.ts:214)",
                    "spawn a new PTY session instead of sending to a closing session",
                ));
            }
            if record.active.as_ref().is_some_and(ActiveSendSlot::is_active) {
                return Err(TerminalError::new(
                    TerminalErrorCode::SendActive,
                    format!("PTY session {id} already has an active send"),
                    "no unsettled send operation on session",
                    "another send operation is still active",
                    "harness-exec::terminal::TerminalSessionService::start_send (dsh terminal/src/index.ts:215)",
                    "wait for or cancel the active send before starting a new send",
                ));
            }
            let send_seq = self.next_send_seq.fetch_add(1, Ordering::Relaxed) + 1;
            record.active = Some(ActiveSendSlot::Starting(send_seq));
            (Arc::clone(&record.session), send_seq)
        };

        let mut guard = StartingSendGuard {
            service: self,
            session_id: id.clone(),
            send_seq,
            armed: true,
        };

        // Invoked outside `self.state` so unrelated registry operations remain unblocked.
        let op = session.start_send(request)?;

        {
            let mut st = self.state.lock().expect("terminal registry mutex poisoned");
            if let Some(idx) = st.find_session_index(id) {
                if matches!(
                    st.sessions[idx].active,
                    Some(ActiveSendSlot::Starting(seq)) if seq == send_seq
                ) {
                    st.sessions[idx].active = Some(ActiveSendSlot::Running(Arc::clone(&op)));
                }
            }
            guard.armed = false;
        }
        Ok(op)
    }

    /// Read one bounded scrollback page from an owned session
    /// (`upstream/dsh/packages/terminal/terminal/src/index.ts:232-234`).
    pub fn read(
        &self,
        owner: &TerminalOwnerId,
        id: &TerminalSessionId,
        request: TerminalReadRequest,
    ) -> Result<TerminalReadResult, TerminalError> {
        let session = {
            let st = self.state.lock().expect("terminal registry mutex poisoned");
            let idx = st.expect_owned_index(
                owner,
                id,
                "harness-exec::terminal::TerminalSessionService::read (dsh terminal/src/index.ts:233)",
            )?;
            Arc::clone(&st.sessions[idx].session)
        };
        session.read(request)
    }

    /// Deliver an allowed POSIX signal through an owned backend session
    /// (`upstream/dsh/packages/terminal/terminal/src/index.ts:243-245`).
    pub fn signal(
        &self,
        owner: &TerminalOwnerId,
        id: &TerminalSessionId,
        signal: TerminalSignal,
    ) -> Result<TerminalSignalResult, TerminalError> {
        let session = {
            let st = self.state.lock().expect("terminal registry mutex poisoned");
            let idx = st.expect_owned_index(
                owner,
                id,
                "harness-exec::terminal::TerminalSessionService::signal (dsh terminal/src/index.ts:244)",
            )?;
            Arc::clone(&st.sessions[idx].session)
        };
        session.signal(signal)
    }

    /// Close one owned session and remove it only after quiescent backend cleanup
    /// (`upstream/dsh/packages/terminal/terminal/src/index.ts:255-270`).
    ///
    /// Returns `Ok(true)` for a newly closed session, or `Ok(false)` when a concurrent `kill`
    /// for the same session was already in flight and has now finished.
    pub fn kill(
        &self,
        owner: &TerminalOwnerId,
        id: &TerminalSessionId,
        reason: &str,
    ) -> Result<bool, TerminalError> {
        let (session, fence, is_leader) = {
            let mut st = self.state.lock().expect("terminal registry mutex poisoned");
            let idx = st.expect_owned_index(
                owner,
                id,
                "harness-exec::terminal::TerminalSessionService::kill (dsh terminal/src/index.ts:256)",
            )?;
            let record = &mut st.sessions[idx];
            if let Some(existing) = &record.closing {
                (Arc::clone(&record.session), Arc::clone(existing), false)
            } else {
                let fence = Arc::new(CloseFence::new());
                record.closing = Some(Arc::clone(&fence));
                (Arc::clone(&record.session), fence, true)
            }
        };

        if !is_leader {
            fence.wait()?;
            return Ok(false);
        }

        let close_res = session.close_session(reason);
        fence.complete(close_res.clone());
        match close_res {
            Ok(()) => {
                let mut st = self.state.lock().expect("terminal registry mutex poisoned");
                st.sessions.retain(|r| r.id != *id);
                Ok(true)
            }
            Err(err) => {
                let mut st = self.state.lock().expect("terminal registry mutex poisoned");
                if let Some(idx) = st.find_session_index(id) {
                    if st.sessions[idx]
                        .closing
                        .as_ref()
                        .is_some_and(|f| Arc::ptr_eq(f, &fence))
                    {
                        st.sessions[idx].closing = None;
                    }
                }
                Err(err)
            }
        }
    }

    /// List fresh snapshots for exactly one owner in publication order; sessions of other
    /// owners are invisible (`upstream/dsh/packages/terminal/terminal/src/index.ts:277-281`).
    pub fn list(&self, owner: &TerminalOwnerId) -> Vec<TerminalSessionSnapshot> {
        let items: Vec<(
            TerminalSessionId,
            Option<String>,
            String,
            Arc<dyn TerminalBackendSession>,
        )> = {
            let st = self.state.lock().expect("terminal registry mutex poisoned");
            st.sessions
                .iter()
                .filter(|r| r.owner == *owner)
                .map(|r| {
                    (
                        r.id.clone(),
                        r.name.clone(),
                        r.backend_type.clone(),
                        Arc::clone(&r.session),
                    )
                })
                .collect()
        };
        items
            .into_iter()
            .map(|(session_id, name, backend_type, session)| TerminalSessionSnapshot {
                session_id,
                name,
                backend_type,
                pid: session.pid(),
                status: session.status(),
                control: session.control(),
            })
            .collect()
    }

    /// Dispose one owner: mark owner non-live, abort its unpublished spawns, close all its
    /// published sessions, and report any retained/teardown cleanup failures
    /// (`upstream/dsh/packages/terminal/terminal/src/index.ts:413-423`).
    pub fn dispose_owner(&self, owner: &TerminalOwnerId) -> Result<(), TerminalError> {
        {
            let mut st = self.state.lock().expect("terminal registry mutex poisoned");
            st.live_owners.remove(owner);
            st.disposed_owners.insert(owner.clone());
        }
        let reason = TerminalError::new(
            TerminalErrorCode::OwnerNotLive,
            "PTY owner is no longer live",
            format!("live owner \"{owner}\""),
            "owner disposed",
            "harness-exec::terminal::TerminalSessionService::dispose_owner (dsh terminal/src/index.ts:416-420)",
            "register a live owner before spawning new sessions",
        );
        let res = self.abort_and_close(Some(owner), reason, "PTY owner disposed");
        {
            let mut st = self.state.lock().expect("terminal registry mutex poisoned");
            st.reserved_names.remove(owner);
        }
        res
    }

    /// Explicitly consume and shut down the registry, closing all live PTY sessions and clearing
    /// registered backends (Blood Invariant #4; `upstream/dsh/packages/terminal/terminal/src/index.ts:425-445`).
    pub fn close(self) -> Result<(), TerminalError> {
        self.closed.store(true, Ordering::SeqCst);
        self.dispose_all()
    }

    fn dispose_all(&self) -> Result<(), TerminalError> {
        {
            let mut st = self.state.lock().expect("terminal registry mutex poisoned");
            st.disposing = true;
        }
        let reason = TerminalError::new(
            TerminalErrorCode::ServiceDisposing,
            "PTY service is disposing",
            "active TerminalSessionService",
            "service disposed",
            "harness-exec::terminal::TerminalSessionService::dispose_all (dsh terminal/src/index.ts:431-435)",
            "create a new TerminalSessionService for future PTY sessions",
        );
        let res = self.abort_and_close(None, reason, "PTY service disposed");
        {
            let mut st = self.state.lock().expect("terminal registry mutex poisoned");
            st.backends.clear();
            st.reserved_names.clear();
            st.pending_spawns.clear();
            st.retained_cleanup_failures.clear();
            st.live_owners.clear();
        }
        res
    }

    fn abort_and_close(
        &self,
        owner: Option<&TerminalOwnerId>,
        abort_reason: TerminalError,
        close_reason: &str,
    ) -> Result<(), TerminalError> {
        let mut failures: Vec<String> = Vec::new();

        // 1. Abort and await matching pending spawns.
        let pending: Vec<Arc<PendingSpawn>> = {
            let st = self.state.lock().expect("terminal registry mutex poisoned");
            st.pending_spawns
                .iter()
                .filter(|p| owner.is_none_or(|o| p.owner == *o))
                .cloned()
                .collect()
        };
        for p in &pending {
            p.trigger_abort(abort_reason.clone());
        }
        for p in &pending {
            p.wait_settled();
            if let Some(failure) = p.take_cleanup_failure() {
                failures.push(failure);
            }
        }
        // Drain any retained cleanup failures recorded for the disposed scope.
        {
            let mut st = self.state.lock().expect("terminal registry mutex poisoned");
            match owner {
                Some(o) => {
                    if let Some(retained) = st.retained_cleanup_failures.remove(o) {
                        for item in retained {
                            if !failures.contains(&item) {
                                failures.push(item);
                            }
                        }
                    }
                }
                None => {
                    for (_, retained) in std::mem::take(&mut st.retained_cleanup_failures) {
                        for item in retained {
                            if !failures.contains(&item) {
                                failures.push(item);
                            }
                        }
                    }
                }
            }
        }

        // 2. Close all matching published sessions.
        let targets: Vec<(
            TerminalSessionId,
            Arc<dyn TerminalBackendSession>,
            Arc<CloseFence>,
            bool,
        )> = {
            let mut st = self.state.lock().expect("terminal registry mutex poisoned");
            st.sessions
                .iter_mut()
                .filter(|r| owner.is_none_or(|o| r.owner == *o))
                .map(|r| {
                    if let Some(existing) = &r.closing {
                        (
                            r.id.clone(),
                            Arc::clone(&r.session),
                            Arc::clone(existing),
                            false,
                        )
                    } else {
                        let fence = Arc::new(CloseFence::new());
                        r.closing = Some(Arc::clone(&fence));
                        (r.id.clone(), Arc::clone(&r.session), fence, true)
                    }
                })
                .collect()
        };

        for (id, session, fence, is_leader) in targets {
            let close_res = if is_leader {
                let res = session.close_session(close_reason);
                fence.complete(res.clone());
                res
            } else {
                fence.wait()
            };
            match close_res {
                Ok(()) => {
                    let mut st = self.state.lock().expect("terminal registry mutex poisoned");
                    st.sessions.retain(|r| r.id != id);
                }
                Err(err) => {
                    failures.push(err.to_string());
                    let mut st = self.state.lock().expect("terminal registry mutex poisoned");
                    if let Some(idx) = st.find_session_index(&id) {
                        if st.sessions[idx]
                            .closing
                            .as_ref()
                            .is_some_and(|f| Arc::ptr_eq(f, &fence))
                        {
                            st.sessions[idx].closing = None;
                        }
                    }
                }
            }
        }

        if failures.is_empty() {
            Ok(())
        } else {
            Err(TerminalError::cleanup_failed(
                close_reason,
                failures.join("; "),
                "harness-exec::terminal::TerminalSessionService::abort_and_close (dsh terminal/src/index.ts:396-411)",
            ))
        }
    }
}

impl Drop for TerminalSessionService {
    fn drop(&mut self) {
        if !self.closed.swap(true, Ordering::SeqCst) {
            let _ = self.dispose_all();
        }
    }
}

fn snapshot_with_motd(record: &SessionRecord, motd: String) -> TerminalSpawnResult {
    TerminalSpawnResult {
        session_id: record.id.clone(),
        name: record.name.clone(),
        backend_type: record.backend_type.clone(),
        pid: record.session.pid(),
        status: record.session.status(),
        control: record.session.control(),
        motd,
    }
}
