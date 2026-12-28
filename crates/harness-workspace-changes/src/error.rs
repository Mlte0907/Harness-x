//! Structured five-field errors for `harness-workspace-changes`.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/deliverables/workspace-changes/src/index.ts:96-101`
//!     (positive integer config bounds validation)
//!   - `upstream/dsh/packages/deliverables/workspace-changes/src/numstat.ts:22-41`
//!     (NUL-terminated and well-formed numstat record errors)
//!   - `upstream/dsh/packages/deliverables/workspace-changes/src/git.ts:91-95,282,302`
//!     (nonzero git command exit, truncated output cap errors)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/effects.txt:5-23` & `AGENTS.md` §6 (structured five-field error;
//!     redacted `Debug` never leaks file paths, contents, or git stdout/stderr)

use std::fmt;

use harness_types::{ErrorCode, HarnessError};

/// Closed machine-routable error code vocabulary for `harness-workspace-changes`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum WorkspaceChangesErrorCode {
    /// Plugin configuration field is not a positive safe integer within bounds (`index.ts:96-101`).
    InvalidConfig,
    /// Path is empty, contains NUL, has wrong relativity, or exceeds depth/byte limits.
    InvalidPath,
    /// Relative path attempted to escape its confining root (e.g. `..` or absolute path).
    PathEscape,
    /// Malformed, non-NUL-terminated, or overflowed `git diff-tree --numstat -z` record
    /// (`numstat.ts:22-41`).
    MalformedNumstat,
    /// Malformed output from a git plumbing command (`ls-tree`, `rev-parse`, etc.).
    MalformedGitOutput,
    /// Git command exited nonzero (`git.ts:91-95`).
    GitCommandFailed,
    /// Byte, line, file, capture, or record DoS limit exceeded (Bar v2).
    LimitExceeded,
    /// Operation attempted in an invalid recorder lifecycle state.
    InvalidState,
}

/// Complete list of wire error code strings.
pub const WORKSPACE_CHANGES_ERROR_CODES: &[&str] = &[
    "INVALID_CONFIG",
    "INVALID_PATH",
    "PATH_ESCAPE",
    "MALFORMED_NUMSTAT",
    "MALFORMED_GIT_OUTPUT",
    "GIT_COMMAND_FAILED",
    "LIMIT_EXCEEDED",
    "INVALID_STATE",
];

impl WorkspaceChangesErrorCode {
    /// Stable uppercase wire string.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InvalidConfig => "INVALID_CONFIG",
            Self::InvalidPath => "INVALID_PATH",
            Self::PathEscape => "PATH_ESCAPE",
            Self::MalformedNumstat => "MALFORMED_NUMSTAT",
            Self::MalformedGitOutput => "MALFORMED_GIT_OUTPUT",
            Self::GitCommandFailed => "GIT_COMMAND_FAILED",
            Self::LimitExceeded => "LIMIT_EXCEEDED",
            Self::InvalidState => "INVALID_STATE",
        }
    }

    /// Parse a wire error code string.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "INVALID_CONFIG" => Some(Self::InvalidConfig),
            "INVALID_PATH" => Some(Self::InvalidPath),
            "PATH_ESCAPE" => Some(Self::PathEscape),
            "MALFORMED_NUMSTAT" => Some(Self::MalformedNumstat),
            "MALFORMED_GIT_OUTPUT" => Some(Self::MalformedGitOutput),
            "GIT_COMMAND_FAILED" => Some(Self::GitCommandFailed),
            "LIMIT_EXCEEDED" => Some(Self::LimitExceeded),
            "INVALID_STATE" => Some(Self::InvalidState),
            _ => None,
        }
    }

    /// Map to workspace-level [`ErrorCode`].
    pub const fn to_harness_code(self) -> ErrorCode {
        match self {
            Self::InvalidConfig
            | Self::MalformedNumstat
            | Self::MalformedGitOutput
            | Self::LimitExceeded => ErrorCode::InvalidInput,
            Self::InvalidPath | Self::PathEscape => ErrorCode::InvalidPath,
            Self::GitCommandFailed => ErrorCode::ProcessFailed,
            Self::InvalidState => ErrorCode::InvalidState,
        }
    }
}

impl fmt::Display for WorkspaceChangesErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Structured five-field diagnostic error for `harness-workspace-changes`.
#[derive(Clone, PartialEq, Eq)]
pub struct WorkspaceChangesError {
    /// Machine-routable failure class.
    pub code: WorkspaceChangesErrorCode,
    /// Redacted summary message.
    pub message: String,
    /// Expected precondition or input shape.
    pub expected: String,
    /// Observed failure summary (redacted).
    pub found: String,
    /// Module/function provenance location with upstream reference.
    pub location: &'static str,
    /// Actionable remediation hint.
    pub fix_hint: &'static str,
}

impl WorkspaceChangesError {
    /// Construct a structured [`WorkspaceChangesError`].
    pub fn new(
        code: WorkspaceChangesErrorCode,
        message: impl Into<String>,
        expected: impl Into<String>,
        found: impl Into<String>,
        location: &'static str,
        fix_hint: &'static str,
    ) -> Self {
        Self {
            code,
            message: message.into(),
            expected: expected.into(),
            found: found.into(),
            location,
            fix_hint,
        }
    }

    /// Convert into a workspace-standard [`HarnessError`].
    pub fn into_harness_error(self) -> HarnessError {
        HarnessError::new(
            self.code.to_harness_code(),
            self.expected,
            self.found,
            self.location,
            self.fix_hint,
        )
    }
}

impl fmt::Debug for WorkspaceChangesError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WorkspaceChangesError")
            .field("code", &self.code)
            .field("message_bytes", &self.message.len())
            .field("location", &self.location)
            .finish()
    }
}

impl fmt::Display for WorkspaceChangesError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "[{}] {} (expected: {}, found: {}, at: {}, hint: {})",
            self.code, self.message, self.expected, self.found, self.location, self.fix_hint
        )
    }
}

impl std::error::Error for WorkspaceChangesError {}

impl From<WorkspaceChangesError> for HarnessError {
    fn from(value: WorkspaceChangesError) -> Self {
        value.into_harness_error()
    }
}
