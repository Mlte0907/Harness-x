//! Closed tmux-context error codes and structured five-field error type.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/context/tmux-context/src/index.ts:160-169`
//!     (`validateRefreshInterval`)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/style.txt:36-46` (closed enum making invalid codes unrepresentable)
//!   - `AGENTS.md` §6 (structured machine-readable five-field diagnostics; raw tmux output,
//!     session/window names, and layouts are redacted from error payloads)

use std::fmt;

/// All closed `TmuxContextErrorCode` wire strings.
pub const TMUX_CONTEXT_ERROR_CODES: [&str; 2] = [
    "TMUX_CONTEXT_INVALID_CONFIG",
    "TMUX_CONTEXT_INVALID_INPUT",
];

/// Closed error codes raised by `harness-tmux-context`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TmuxContextErrorCode {
    /// Configured `refreshIntervalMs` is negative, fractional, non-finite, or exceeds safe integer.
    TmuxContextInvalidConfig,
    /// Caller-supplied tmux output, layout nesting depth, PID, or prior text violated bounds.
    TmuxContextInvalidInput,
}

impl TmuxContextErrorCode {
    /// Wire string representation.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::TmuxContextInvalidConfig => "TMUX_CONTEXT_INVALID_CONFIG",
            Self::TmuxContextInvalidInput => "TMUX_CONTEXT_INVALID_INPUT",
        }
    }

    /// Parse a wire error code string.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "TMUX_CONTEXT_INVALID_CONFIG" => Some(Self::TmuxContextInvalidConfig),
            "TMUX_CONTEXT_INVALID_INPUT" => Some(Self::TmuxContextInvalidInput),
            _ => None,
        }
    }
}

impl fmt::Display for TmuxContextErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Structured failure returned by `harness-tmux-context` (`AGENTS.md` §6).
///
/// Raw tmux stdout, session/window names, and layout strings are never echoed verbatim.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TmuxContextError {
    /// Closed error code.
    pub code: TmuxContextErrorCode,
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

impl TmuxContextError {
    /// Construct a structured tmux-context error.
    pub fn new(
        code: TmuxContextErrorCode,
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

impl fmt::Display for TmuxContextError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}: {} (expected {}, found {} at {}; hint: {})",
            self.code, self.message, self.expected, self.found, self.location, self.fix_hint
        )
    }
}

impl std::error::Error for TmuxContextError {}
