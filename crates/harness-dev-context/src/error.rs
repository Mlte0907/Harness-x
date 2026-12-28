//! Closed error codes and structured five-field error type for `harness-dev-context`.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/context/harness-dev-context/src/index.ts:94-190`
//!     (legacy paragraph extraction, projection fold, section/context assembly)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/style.txt:36-46` (closed enum making invalid codes unrepresentable)
//!   - `AGENTS.md` §6 (structured machine-readable five-field diagnostics; raw checkout paths,
//!     advertised URLs, and prompt text are never echoed verbatim)

use std::fmt;

/// All closed `HarnessDevContextErrorCode` wire strings.
pub const HARNESS_DEV_CONTEXT_ERROR_CODES: [&str; 2] = [
    "HARNESS_DEV_CONTEXT_INVALID_INPUT",
    "HARNESS_DEV_CONTEXT_BUDGET_EXCEEDED",
];

/// Closed error codes raised by `harness-dev-context`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum HarnessDevContextErrorCode {
    /// Caller supplied malformed, empty, NUL-containing, unknown-order, or out-of-bounds input.
    InvalidInput,
    /// Input exceeded configured byte, block, section, or event DoS caps.
    BudgetExceeded,
}

impl HarnessDevContextErrorCode {
    /// Wire string representation.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InvalidInput => "HARNESS_DEV_CONTEXT_INVALID_INPUT",
            Self::BudgetExceeded => "HARNESS_DEV_CONTEXT_BUDGET_EXCEEDED",
        }
    }

    /// Parse a wire error code string.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "HARNESS_DEV_CONTEXT_INVALID_INPUT" => Some(Self::InvalidInput),
            "HARNESS_DEV_CONTEXT_BUDGET_EXCEEDED" => Some(Self::BudgetExceeded),
            _ => None,
        }
    }
}

impl fmt::Display for HarnessDevContextErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Structured failure returned by `harness-dev-context` (`AGENTS.md` §6).
///
/// Checkout paths, Web GUI URLs, and prompt texts are never echoed verbatim in error fields.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HarnessDevContextError {
    /// Closed error code.
    pub code: HarnessDevContextErrorCode,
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

impl HarnessDevContextError {
    /// Construct a structured `harness-dev-context` error.
    pub fn new(
        code: HarnessDevContextErrorCode,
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

impl fmt::Display for HarnessDevContextError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}: {} (expected {}, found {} at {}; hint: {})",
            self.code, self.message, self.expected, self.found, self.location, self.fix_hint
        )
    }
}

impl std::error::Error for HarnessDevContextError {}
