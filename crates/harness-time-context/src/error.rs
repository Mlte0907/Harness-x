//! Closed time-context error codes and structured five-field error type.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/context/time-context/src/index.ts:97-130`
//!     (refreshIntervalMs validation, explicit/system timeZone validation)
//!   - `upstream/dsh/packages/context/time-context/src/request-zone.ts:28-49`
//!     (browser timeZone canonicalization and refusal diagnostics)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/style.txt:36-46` (closed enum making invalid codes unrepresentable)
//!   - `AGENTS.md` §6 (structured machine-readable five-field diagnostics; raw untrusted timezone
//!     strings are redacted from error payloads)

use std::fmt;

/// All closed `TimeContextErrorCode` wire strings.
pub const TIME_CONTEXT_ERROR_CODES: [&str; 3] = [
    "TIME_CONTEXT_INVALID_CONFIG",
    "TIME_CONTEXT_INVALID_BROWSER_ZONE",
    "TIME_CONTEXT_INVALID_INPUT",
];

/// Closed error codes raised by `harness-time-context`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TimeContextErrorCode {
    /// Configured `refreshIntervalMs`, explicit `timeZone`, or host fallback `timeZone` is invalid.
    TimeContextInvalidConfig,
    /// A user message reported a blank, padded, non-Area/Location, unsupported, or noncanonical
    /// browser time zone (`request-zone.ts:28-49`).
    TimeContextInvalidBrowserZone,
    /// Caller-supplied timestamp, message count, zone count, or step payload violated bounds.
    TimeContextInvalidInput,
}

impl TimeContextErrorCode {
    /// Wire string representation.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::TimeContextInvalidConfig => "TIME_CONTEXT_INVALID_CONFIG",
            Self::TimeContextInvalidBrowserZone => "TIME_CONTEXT_INVALID_BROWSER_ZONE",
            Self::TimeContextInvalidInput => "TIME_CONTEXT_INVALID_INPUT",
        }
    }

    /// Parse a wire error code string.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "TIME_CONTEXT_INVALID_CONFIG" => Some(Self::TimeContextInvalidConfig),
            "TIME_CONTEXT_INVALID_BROWSER_ZONE" => Some(Self::TimeContextInvalidBrowserZone),
            "TIME_CONTEXT_INVALID_INPUT" => Some(Self::TimeContextInvalidInput),
            _ => None,
        }
    }
}

impl fmt::Display for TimeContextErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Structured failure returned by `harness-time-context` (`AGENTS.md` §6).
///
/// Untrusted strings (raw timezone labels, message text) are never echoed verbatim.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TimeContextError {
    /// Closed error code.
    pub code: TimeContextErrorCode,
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

impl TimeContextError {
    /// Construct a structured time-context error.
    pub fn new(
        code: TimeContextErrorCode,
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

impl fmt::Display for TimeContextError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}: {} (expected {}, found {} at {}; hint: {})",
            self.code, self.message, self.expected, self.found, self.location, self.fix_hint
        )
    }
}

impl std::error::Error for TimeContextError {}
