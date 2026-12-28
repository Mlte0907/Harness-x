//! Closed session-reference error codes and structured five-field error type.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/context/session-reference/src/config.ts:22-43`
//!     (`SessionReferenceErrorCode`, `SessionReferenceError`)
//!   - `upstream/dsh/packages/context/session-reference/src/uri.ts:69-76`
//!     (`SESSION_REFERENCE_INVALID_REFERENCE`)
//!   - `upstream/dsh/packages/context/session-reference/src/index.ts:116-135,360-402,439-441`
//!     (`SESSION_REFERENCE_INVALID_CONFIG`, `SESSION_REFERENCE_SELF_REFERENCE`,
//!     `SESSION_REFERENCE_TOO_MANY`, `SESSION_REFERENCE_READ_FAILED`,
//!     `SESSION_REFERENCE_BUDGET_EXCEEDED`, `SESSION_REFERENCE_CANCELLED`)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/style.txt:36-46` (closed enum making invalid codes unrepresentable)
//!   - `AGENTS.md` §6 (structured machine-readable five-field diagnostics; raw session IDs,
//!     labels, working directories, URIs, and conversation text are never echoed verbatim)

use std::fmt;

/// All closed `SessionReferenceErrorCode` wire strings (`config.ts:23-30`).
pub const SESSION_REFERENCE_ERROR_CODES: [&str; 7] = [
    "SESSION_REFERENCE_INVALID_CONFIG",
    "SESSION_REFERENCE_INVALID_REFERENCE",
    "SESSION_REFERENCE_SELF_REFERENCE",
    "SESSION_REFERENCE_TOO_MANY",
    "SESSION_REFERENCE_READ_FAILED",
    "SESSION_REFERENCE_BUDGET_EXCEEDED",
    "SESSION_REFERENCE_CANCELLED",
];

/// Closed error codes raised by `harness-session-reference` (`config.ts:23-30`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SessionReferenceErrorCode {
    /// Service configuration violated bounds (`index.ts:116-135`).
    SessionReferenceInvalidConfig,
    /// Malformed URI, mention, reference record, or candidate limit (`uri.ts:71`, `index.ts:218,383`).
    SessionReferenceInvalidReference,
    /// Target session attempted to reference itself (`index.ts:390`).
    SessionReferenceSelfReference,
    /// Deduplicated reference count exceeded `maxReferences` (`index.ts:396`).
    SessionReferenceTooMany,
    /// Host failed to read a referenced session snapshot (`index.ts:310`).
    SessionReferenceReadFailed,
    /// Fixed session metadata could not fit within the configured byte budget (`index.ts:365`).
    SessionReferenceBudgetExceeded,
    /// Preparation or candidate discovery was cancelled (`index.ts:440`).
    SessionReferenceCancelled,
}

impl SessionReferenceErrorCode {
    /// Wire string representation (`config.ts:23-30`).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SessionReferenceInvalidConfig => "SESSION_REFERENCE_INVALID_CONFIG",
            Self::SessionReferenceInvalidReference => "SESSION_REFERENCE_INVALID_REFERENCE",
            Self::SessionReferenceSelfReference => "SESSION_REFERENCE_SELF_REFERENCE",
            Self::SessionReferenceTooMany => "SESSION_REFERENCE_TOO_MANY",
            Self::SessionReferenceReadFailed => "SESSION_REFERENCE_READ_FAILED",
            Self::SessionReferenceBudgetExceeded => "SESSION_REFERENCE_BUDGET_EXCEEDED",
            Self::SessionReferenceCancelled => "SESSION_REFERENCE_CANCELLED",
        }
    }

    /// Parse a wire error code string.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "SESSION_REFERENCE_INVALID_CONFIG" => Some(Self::SessionReferenceInvalidConfig),
            "SESSION_REFERENCE_INVALID_REFERENCE" => Some(Self::SessionReferenceInvalidReference),
            "SESSION_REFERENCE_SELF_REFERENCE" => Some(Self::SessionReferenceSelfReference),
            "SESSION_REFERENCE_TOO_MANY" => Some(Self::SessionReferenceTooMany),
            "SESSION_REFERENCE_READ_FAILED" => Some(Self::SessionReferenceReadFailed),
            "SESSION_REFERENCE_BUDGET_EXCEEDED" => Some(Self::SessionReferenceBudgetExceeded),
            "SESSION_REFERENCE_CANCELLED" => Some(Self::SessionReferenceCancelled),
            _ => None,
        }
    }
}

impl fmt::Display for SessionReferenceErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Structured failure returned by `harness-session-reference` (`AGENTS.md` §6).
///
/// Session IDs, labels, URIs, working directories, and conversation text are never echoed
/// verbatim in error fields.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionReferenceError {
    /// Closed error code.
    pub code: SessionReferenceErrorCode,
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

impl SessionReferenceError {
    /// Construct a structured session-reference error.
    pub fn new(
        code: SessionReferenceErrorCode,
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

impl fmt::Display for SessionReferenceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}: {} (expected {}, found {} at {}; hint: {})",
            self.code, self.message, self.expected, self.found, self.location, self.fix_hint
        )
    }
}

impl std::error::Error for SessionReferenceError {}
