//! Closed action-card error codes and structured five-field error type.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/interaction/action-cards/src/index.ts:231,248`
//!     (duplicate action kind registration, recording decision for unregistered action)
//!   - `upstream/dsh/packages/interaction/action-cards/src/projection.ts:15-40`
//!     (card/decision validation & JSON decoding)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/style.txt:36-46` (closed error code enum)
//!   - `AGENTS.md` §6 (structured five-field diagnostics; card titles, briefs, details,
//!     and decision data are never echoed verbatim)

use std::fmt;

/// All closed `ActionCardErrorCode` wire strings.
pub const ACTION_CARD_ERROR_CODES: [&str; 9] = [
    "ACTION_CARD_INVALID_ID",
    "ACTION_CARD_INVALID_ACTION_NAME",
    "ACTION_CARD_INVALID_VERB",
    "ACTION_CARD_INVALID_PHASE",
    "ACTION_CARD_DUPLICATE_KIND",
    "ACTION_CARD_UNREGISTERED_ACTION",
    "ACTION_CARD_INVALID_JSON",
    "ACTION_CARD_JSON_DEPTH_EXCEEDED",
    "ACTION_CARD_LIMIT_EXCEEDED",
];

/// Closed error codes raised by `harness-action-cards`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ActionCardErrorCode {
    /// Branded `ActionCardId` is empty or exceeds maximum byte length.
    InvalidCardId,
    /// Action kind name is empty or exceeds byte cap.
    InvalidActionName,
    /// Verb name is empty or exceeds byte cap.
    InvalidVerb,
    /// Decision phase string is empty or exceeds byte cap.
    InvalidPhase,
    /// Another kind already registered the same action (`index.ts:231`).
    DuplicateKind,
    /// Attempted to record a decision for an action no kind ever registered (`index.ts:248`).
    UnregisteredAction,
    /// JSON payload is syntactically invalid or exceeds byte/node bounds.
    InvalidJson,
    /// JSON container nesting exceeded `MAX_JSON_DEPTH`.
    JsonDepthExceeded,
    /// Structural count, byte, or arithmetic DoS limit was exceeded.
    LimitExceeded,
}

impl ActionCardErrorCode {
    /// Wire string representation.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InvalidCardId => "ACTION_CARD_INVALID_ID",
            Self::InvalidActionName => "ACTION_CARD_INVALID_ACTION_NAME",
            Self::InvalidVerb => "ACTION_CARD_INVALID_VERB",
            Self::InvalidPhase => "ACTION_CARD_INVALID_PHASE",
            Self::DuplicateKind => "ACTION_CARD_DUPLICATE_KIND",
            Self::UnregisteredAction => "ACTION_CARD_UNREGISTERED_ACTION",
            Self::InvalidJson => "ACTION_CARD_INVALID_JSON",
            Self::JsonDepthExceeded => "ACTION_CARD_JSON_DEPTH_EXCEEDED",
            Self::LimitExceeded => "ACTION_CARD_LIMIT_EXCEEDED",
        }
    }

    /// Parse a wire error code string.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "ACTION_CARD_INVALID_ID" => Some(Self::InvalidCardId),
            "ACTION_CARD_INVALID_ACTION_NAME" => Some(Self::InvalidActionName),
            "ACTION_CARD_INVALID_VERB" => Some(Self::InvalidVerb),
            "ACTION_CARD_INVALID_PHASE" => Some(Self::InvalidPhase),
            "ACTION_CARD_DUPLICATE_KIND" => Some(Self::DuplicateKind),
            "ACTION_CARD_UNREGISTERED_ACTION" => Some(Self::UnregisteredAction),
            "ACTION_CARD_INVALID_JSON" => Some(Self::InvalidJson),
            "ACTION_CARD_JSON_DEPTH_EXCEEDED" => Some(Self::JsonDepthExceeded),
            "ACTION_CARD_LIMIT_EXCEEDED" => Some(Self::LimitExceeded),
            _ => None,
        }
    }
}

impl fmt::Display for ActionCardErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Structured five-field failure returned by `harness-action-cards` (`AGENTS.md` §6).
///
/// Card titles, briefs, details, and decision field payloads are never echoed verbatim.
#[derive(Clone, PartialEq, Eq)]
pub struct ActionCardError {
    /// Closed error code.
    pub code: ActionCardErrorCode,
    /// Concise diagnostic message without card field payloads.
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

impl ActionCardError {
    /// Construct a structured five-field action-card error.
    pub fn new(
        code: ActionCardErrorCode,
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

impl fmt::Debug for ActionCardError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ActionCardError")
            .field("code", &self.code)
            .field("message_bytes", &self.message.len())
            .field("expected", &self.expected)
            .field("found", &self.found)
            .field("location", &self.location)
            .field("fix_hint", &self.fix_hint)
            .finish()
    }
}

impl fmt::Display for ActionCardError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}: {} (expected {}, found {} at {}; hint: {})",
            self.code, self.message, self.expected, self.found, self.location, self.fix_hint
        )
    }
}

impl std::error::Error for ActionCardError {}
