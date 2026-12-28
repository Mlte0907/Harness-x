//! Closed file-reference error codes and structured five-field error type.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/context/file-reference-local/src/search.ts:117-127`
//!     (`WorkspaceFileSearch` config validation failures)
//!   - `upstream/dsh/packages/context/file-reference-local/src/index.ts:174-179,213-225`
//!     (`FILE_REFERENCE_HOST_UNAVAILABLE`, `validateConfig`)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/style.txt:36-46` (closed enum making invalid codes unrepresentable)
//!   - `AGENTS.md` §6 (structured machine-readable five-field diagnostics; never embed raw path
//!     or excluded-directory payloads in errors)

use std::fmt;

/// All closed `FileReferenceErrorCode` wire strings.
pub const FILE_REFERENCE_ERROR_CODES: [&str; 3] = [
    "FILE_REFERENCE_INVALID_CONFIG",
    "FILE_REFERENCE_HOST_UNAVAILABLE",
    "FILE_REFERENCE_INVALID_INPUT",
];

/// Closed error codes raised by file-reference validation and services
/// (`search.ts:117-127`, `index.ts:174-179,213-225`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FileReferenceErrorCode {
    /// File-search configuration violated limit or basename invariants
    /// (`search.ts:117-127`, `index.ts:213-225`).
    FileReferenceInvalidConfig,
    /// Execution-host registry is unavailable for remote file-reference lookup
    /// (`index.ts:174-179`).
    FileReferenceHostUnavailable,
    /// Input exceeded bounds or violated structural constraints.
    FileReferenceInvalidInput,
}

impl FileReferenceErrorCode {
    /// Wire string representation.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::FileReferenceInvalidConfig => "FILE_REFERENCE_INVALID_CONFIG",
            Self::FileReferenceHostUnavailable => "FILE_REFERENCE_HOST_UNAVAILABLE",
            Self::FileReferenceInvalidInput => "FILE_REFERENCE_INVALID_INPUT",
        }
    }

    /// Parse a wire error code string.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "FILE_REFERENCE_INVALID_CONFIG" => Some(Self::FileReferenceInvalidConfig),
            "FILE_REFERENCE_HOST_UNAVAILABLE" => Some(Self::FileReferenceHostUnavailable),
            "FILE_REFERENCE_INVALID_INPUT" => Some(Self::FileReferenceInvalidInput),
            _ => None,
        }
    }
}

impl fmt::Display for FileReferenceErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Structured failure returned by `harness-file-reference` (`AGENTS.md` §6).
///
/// Raw file paths, directory names, and query strings are never interpolated into any field.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileReferenceError {
    /// Closed error code.
    pub code: FileReferenceErrorCode,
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

impl FileReferenceError {
    /// Construct a structured file-reference error.
    pub fn new(
        code: FileReferenceErrorCode,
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

impl fmt::Display for FileReferenceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}: {} (expected {}, found {} at {}; hint: {})",
            self.code, self.message, self.expected, self.found, self.location, self.fix_hint
        )
    }
}

impl std::error::Error for FileReferenceError {}
