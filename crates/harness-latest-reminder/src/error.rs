//! Closed latest-reminder error codes and structured five-field error type.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/context/latest-reminder/src/index.ts:72-80`
//!     (`LATEST_REMINDER_INVALID_CONFIG`)
//!   - `upstream/dsh/packages/context/latest-reminder/src/reminder.ts:59-68`
//!     (`RangeError` on invalid timeZone)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/style.txt:36-46` (closed enum making invalid codes unrepresentable)
//!   - `AGENTS.md` §6 (structured machine-readable five-field diagnostics; raw untrusted input
//!     strings are redacted from error payloads)

use std::fmt;

/// All closed `LatestReminderErrorCode` wire strings.
pub const LATEST_REMINDER_ERROR_CODES: [&str; 2] = [
    "LATEST_REMINDER_INVALID_CONFIG",
    "LATEST_REMINDER_INVALID_INPUT",
];

/// Closed error codes raised by `harness-latest-reminder`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LatestReminderErrorCode {
    /// Configured language or IANA time zone is invalid (`index.ts:75`).
    LatestReminderInvalidConfig,
    /// Caller-supplied timestamp, calendar date, or reminder payload violated bounds.
    LatestReminderInvalidInput,
}

impl LatestReminderErrorCode {
    /// Wire string representation.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::LatestReminderInvalidConfig => "LATEST_REMINDER_INVALID_CONFIG",
            Self::LatestReminderInvalidInput => "LATEST_REMINDER_INVALID_INPUT",
        }
    }

    /// Parse a wire error code string.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "LATEST_REMINDER_INVALID_CONFIG" => Some(Self::LatestReminderInvalidConfig),
            "LATEST_REMINDER_INVALID_INPUT" => Some(Self::LatestReminderInvalidInput),
            _ => None,
        }
    }
}

impl fmt::Display for LatestReminderErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Structured failure returned by `harness-latest-reminder` (`AGENTS.md` §6).
///
/// Untrusted user strings (locale, timezone, reminder lines) are never echoed verbatim.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LatestReminderError {
    /// Closed error code.
    pub code: LatestReminderErrorCode,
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

impl LatestReminderError {
    /// Construct a structured latest-reminder error.
    pub fn new(
        code: LatestReminderErrorCode,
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

impl fmt::Display for LatestReminderError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}: {} (expected {}, found {} at {}; hint: {})",
            self.code, self.message, self.expected, self.found, self.location, self.fix_hint
        )
    }
}

impl std::error::Error for LatestReminderError {}
