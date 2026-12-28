//! Closed agent-instructions error codes and structured five-field error type.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/context/agent-instructions/src/config.ts:40-46`
//!     (`Config` schema validation)
//!   - `upstream/dsh/packages/context/agent-instructions/src/snapshot.ts:264-281`
//!     (`snapshotFileSystem` unavailable / read failure errors)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/style.txt:36-46` (closed enum making invalid codes unrepresentable)
//!   - `AGENTS.md` §6 (structured machine-readable five-field diagnostics; raw instruction text
//!     and raw paths are never interpolated into errors)

use std::fmt;

/// All closed `AgentInstructionsErrorCode` wire strings.
pub const AGENT_INSTRUCTIONS_ERROR_CODES: [&str; 4] = [
    "AGENT_INSTRUCTIONS_INVALID_CONFIG",
    "AGENT_INSTRUCTIONS_INVALID_INPUT",
    "AGENT_INSTRUCTIONS_SNAPSHOT_UNAVAILABLE",
    "AGENT_INSTRUCTIONS_SESSION_CLOSED",
];

/// Closed error codes raised by `harness-agent-instructions`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AgentInstructionsErrorCode {
    /// Configuration violated size, count, or path-segment invariants (`config.ts:40-46`).
    AgentInstructionsInvalidConfig,
    /// Caller-supplied input violated byte, depth, or structural bounds.
    AgentInstructionsInvalidInput,
    /// Snapshot entry or injected provider could not serve metadata or content
    /// (`snapshot.ts:264-281`).
    AgentInstructionsSnapshotUnavailable,
    /// Operation attempted on an already-closed instruction session state.
    AgentInstructionsSessionClosed,
}

impl AgentInstructionsErrorCode {
    /// Wire string representation.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AgentInstructionsInvalidConfig => "AGENT_INSTRUCTIONS_INVALID_CONFIG",
            Self::AgentInstructionsInvalidInput => "AGENT_INSTRUCTIONS_INVALID_INPUT",
            Self::AgentInstructionsSnapshotUnavailable => "AGENT_INSTRUCTIONS_SNAPSHOT_UNAVAILABLE",
            Self::AgentInstructionsSessionClosed => "AGENT_INSTRUCTIONS_SESSION_CLOSED",
        }
    }

    /// Parse a wire error code string.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "AGENT_INSTRUCTIONS_INVALID_CONFIG" => Some(Self::AgentInstructionsInvalidConfig),
            "AGENT_INSTRUCTIONS_INVALID_INPUT" => Some(Self::AgentInstructionsInvalidInput),
            "AGENT_INSTRUCTIONS_SNAPSHOT_UNAVAILABLE" => {
                Some(Self::AgentInstructionsSnapshotUnavailable)
            }
            "AGENT_INSTRUCTIONS_SESSION_CLOSED" => Some(Self::AgentInstructionsSessionClosed),
            _ => None,
        }
    }
}

impl fmt::Display for AgentInstructionsErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Structured failure returned by `harness-agent-instructions` (`AGENTS.md` §6).
///
/// Raw instruction prose, filesystem paths, and host identifiers are never interpolated.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentInstructionsError {
    /// Closed error code.
    pub code: AgentInstructionsErrorCode,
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

impl AgentInstructionsError {
    /// Construct a structured agent-instructions error.
    pub fn new(
        code: AgentInstructionsErrorCode,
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

impl fmt::Display for AgentInstructionsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}: {} (expected {}, found {} at {}; hint: {})",
            self.code, self.message, self.expected, self.found, self.location, self.fix_hint
        )
    }
}

impl std::error::Error for AgentInstructionsError {}
