//! Closed working-directory-context error codes and structured five-field error type.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/context/working-directory-context/src/index.ts:59-61`
//!     (`WorkingDirectoryError('working-directory context disposed', 'WORKING_DIRECTORY_UNAVAILABLE')`)
//!   - `upstream/dsh/packages/session/working-directory/src/error.ts:12-16`
//!     (`WORKING_DIRECTORY_INVALID`, `WORKING_DIRECTORY_UNAVAILABLE`)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/style.txt:36-46` (closed enum making invalid codes unrepresentable)
//!   - `AGENTS.md` §6 (structured machine-readable five-field diagnostics; raw working directory
//!     paths and host identifiers are redacted from error payloads)

use std::fmt;

/// All closed `WorkingDirectoryContextErrorCode` wire strings.
pub const WORKING_DIRECTORY_CONTEXT_ERROR_CODES: [&str; 3] = [
    "WORKING_DIRECTORY_INVALID",
    "WORKING_DIRECTORY_UNAVAILABLE",
    "WORKING_DIRECTORY_CONTEXT_INVALID_INPUT",
];

/// Closed error codes raised by `harness-working-directory-context`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum WorkingDirectoryContextErrorCode {
    /// Working directory path is empty, relative, contains NUL, exceeds bounds, or config is invalid
    /// (`working-directory/src/error.ts:13`).
    WorkingDirectoryInvalid,
    /// The working-directory-context plugin was disposed during prompt assembly
    /// (`working-directory-context/src/index.ts:60`).
    WorkingDirectoryUnavailable,
    /// Caller-supplied assembly context list or host descriptor violated bounds.
    WorkingDirectoryContextInvalidInput,
}

impl WorkingDirectoryContextErrorCode {
    /// Wire string representation.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::WorkingDirectoryInvalid => "WORKING_DIRECTORY_INVALID",
            Self::WorkingDirectoryUnavailable => "WORKING_DIRECTORY_UNAVAILABLE",
            Self::WorkingDirectoryContextInvalidInput => "WORKING_DIRECTORY_CONTEXT_INVALID_INPUT",
        }
    }

    /// Parse a wire error code string.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "WORKING_DIRECTORY_INVALID" => Some(Self::WorkingDirectoryInvalid),
            "WORKING_DIRECTORY_UNAVAILABLE" => Some(Self::WorkingDirectoryUnavailable),
            "WORKING_DIRECTORY_CONTEXT_INVALID_INPUT" => {
                Some(Self::WorkingDirectoryContextInvalidInput)
            }
            _ => None,
        }
    }
}

impl fmt::Display for WorkingDirectoryContextErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Structured failure returned by `harness-working-directory-context` (`AGENTS.md` §6).
///
/// Raw directory paths, config keys, and host names are never echoed verbatim.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkingDirectoryContextError {
    /// Closed error code.
    pub code: WorkingDirectoryContextErrorCode,
    /// Concise machine- and agent-friendly diagnostic message.
    pub message: String,
    /// Expected precondition or input shape.
    pub expected: String,
    /// Observed invalid state or redacted summary.
    pub found: String,
    /// Module/function location with upstream provenance.
    pub location: &'static str,
    /// Actionable remediation hint.
    pub fix_hint: &'static str,
}

impl WorkingDirectoryContextError {
    /// Construct a structured working-directory-context error.
    pub fn new(
        code: WorkingDirectoryContextErrorCode,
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
}

impl fmt::Display for WorkingDirectoryContextError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}: {} (expected {}, found {} at {}; hint: {})",
            self.code, self.message, self.expected, self.found, self.location, self.fix_hint
        )
    }
}

impl std::error::Error for WorkingDirectoryContextError {}
