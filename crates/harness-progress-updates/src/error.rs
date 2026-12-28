//! Closed progress-updates error codes and structured five-field error type.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/context/progress-updates/src/index.ts:1-21`
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/style.txt:36-46` (closed enum making invalid codes unrepresentable)
//!   - `AGENTS.md` §6 (structured machine-readable five-field diagnostics; raw untrusted input
//!     strings are redacted from error payloads)

use std::fmt;

/// All closed `ProgressUpdatesErrorCode` wire strings.
pub const PROGRESS_UPDATES_ERROR_CODES: [&str; 2] = [
    "PROGRESS_UPDATES_INVALID_CONFIG",
    "PROGRESS_UPDATES_INVALID_INPUT",
];

/// Closed error codes raised by `harness-progress-updates`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ProgressUpdatesErrorCode {
    /// Plugin configuration contained unsupported keys, values, or section order names.
    ProgressUpdatesInvalidConfig,
    /// Caller-supplied section collection or section payload violated bounds or invariants.
    ProgressUpdatesInvalidInput,
}

impl ProgressUpdatesErrorCode {
    /// Wire string representation.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ProgressUpdatesInvalidConfig => "PROGRESS_UPDATES_INVALID_CONFIG",
            Self::ProgressUpdatesInvalidInput => "PROGRESS_UPDATES_INVALID_INPUT",
        }
    }

    /// Parse a wire error code string.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "PROGRESS_UPDATES_INVALID_CONFIG" => Some(Self::ProgressUpdatesInvalidConfig),
            "PROGRESS_UPDATES_INVALID_INPUT" => Some(Self::ProgressUpdatesInvalidInput),
            _ => None,
        }
    }
}

impl fmt::Display for ProgressUpdatesErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Structured failure returned by `harness-progress-updates` (`AGENTS.md` §6).
///
/// Untrusted user strings (config keys, order names, section text) are never echoed verbatim.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProgressUpdatesError {
    /// Closed error code.
    pub code: ProgressUpdatesErrorCode,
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

impl ProgressUpdatesError {
    /// Construct a structured progress-updates error.
    pub fn new(
        code: ProgressUpdatesErrorCode,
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

impl fmt::Display for ProgressUpdatesError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}: {} (expected {}, found {} at {}; hint: {})",
            self.code, self.message, self.expected, self.found, self.location, self.fix_hint
        )
    }
}

impl std::error::Error for ProgressUpdatesError {}
