//! Structured machine-readable errors and stable error-code registry.
//!
//! Provenance:
//! - DSH: `upstream/dsh/packages/util/error/src/index.ts` (`HarnessError` with stable `code`).
//! - Blood: `upstream/blood-guide/effects.txt` & `upstream/blood-guide/traps.txt` (diagnostic codes + fix guidance).
//! - Own design (`own-design`): Closed `ErrorCode` registry enum and five-field `HarnessError`
//!   (`code`, `expected`, `found`, `location`, `fix_hint`) per `AGENTS.md` §6.

use std::fmt;

/// Stable machine-routable error code registry for HarnessX.
///
/// Route error handling on this enum (or [`ErrorCode::as_str`]), never by parsing prose.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ErrorCode {
    /// Branded identifier failed construction validation (e.g. empty string).
    InvalidId,
    /// Relative path failed `SafePath` validation (absolute path, `..` traversal, NUL, or empty).
    InvalidPath,
    /// Caller supplied an invalid or unrecognized input value (e.g. enum parse failure).
    InvalidInput,
    /// Operation attempted without an explicitly granted capability (`CapabilityGate` deny-by-default).
    CapabilityDenied,
    /// Requested path or resource does not exist.
    NotFound,
    /// Filesystem or host I/O failure.
    IoError,
    /// Subprocess execution failed or is unavailable.
    ProcessFailed,
    /// Append-only log sequence number is not strictly contiguous/monotonic.
    SequenceMismatch,
    /// Operation attempted on an already finalized or aborted session.
    SessionClosed,
    /// Stored log line is malformed JSON or missing required schema fields.
    CorruptLog,
    /// Failed to serialize a value into its wire/log representation.
    SerializationError,
    /// Operation attempted in an illegal lifecycle state (e.g. invalid `FiberState` transition or inactive fiber effect).
    InvalidState,
    /// One or more reversible effects, disposables, or event listeners failed during execution/cleanup.
    EffectFailed,
}

impl ErrorCode {
    /// Stable uppercase wire identifier (matches DSH `HarnessError.code` naming style).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InvalidId => "INVALID_ID",
            Self::InvalidPath => "INVALID_PATH",
            Self::InvalidInput => "INVALID_INPUT",
            Self::CapabilityDenied => "CAPABILITY_DENIED",
            Self::NotFound => "NOT_FOUND",
            Self::IoError => "IO_ERROR",
            Self::ProcessFailed => "PROCESS_FAILED",
            Self::SequenceMismatch => "SEQUENCE_MISMATCH",
            Self::SessionClosed => "SESSION_CLOSED",
            Self::CorruptLog => "CORRUPT_LOG",
            Self::SerializationError => "SERIALIZATION_ERROR",
            Self::InvalidState => "INVALID_STATE",
            Self::EffectFailed => "EFFECT_FAILED",
        }
    }
}

impl fmt::Display for ErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Machine-readable structured error carried across HarnessX crates.
///
/// Never embed secrets, API keys, or raw credential values in any field.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HarnessError {
    /// Stable machine-routable failure class from [`ErrorCode`].
    pub code: ErrorCode,
    /// What invariant, input shape, or precondition was expected.
    pub expected: String,
    /// What was actually observed (redacted of any secret material).
    pub found: String,
    /// Module, symbol, or upstream reference location where validation failed.
    pub location: String,
    /// Actionable hint telling an agent/caller how to fix the failure.
    pub fix_hint: String,
}

impl HarnessError {
    /// Construct a structured `HarnessError` with all five mandatory diagnostic fields.
    pub fn new(
        code: ErrorCode,
        expected: impl Into<String>,
        found: impl Into<String>,
        location: impl Into<String>,
        fix_hint: impl Into<String>,
    ) -> Self {
        Self {
            code,
            expected: expected.into(),
            found: found.into(),
            location: location.into(),
            fix_hint: fix_hint.into(),
        }
    }
}

impl fmt::Display for HarnessError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "[{}] at {}: expected {}, found {} (hint: {})",
            self.code, self.location, self.expected, self.found, self.fix_hint
        )
    }
}

impl std::error::Error for HarnessError {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn error_display_includes_all_structured_fields() {
        let err = HarnessError::new(
            ErrorCode::CapabilityDenied,
            "Cap::Fs granted",
            "caps=[]",
            "harness-caps::gate::CapabilityGate::check",
            "add Cap::Fs to Grant",
        );
        let rendered = err.to_string();
        assert!(rendered.contains("CAPABILITY_DENIED"));
        assert!(rendered.contains("Cap::Fs granted"));
        assert!(rendered.contains("caps=[]"));
        assert!(rendered.contains("harness-caps::gate::CapabilityGate::check"));
        assert!(rendered.contains("add Cap::Fs to Grant"));
    }

    #[test]
    fn error_code_strings_are_unique_and_stable() {
        let codes = [
            ErrorCode::InvalidId,
            ErrorCode::InvalidPath,
            ErrorCode::InvalidInput,
            ErrorCode::CapabilityDenied,
            ErrorCode::NotFound,
            ErrorCode::IoError,
            ErrorCode::ProcessFailed,
            ErrorCode::SequenceMismatch,
            ErrorCode::SessionClosed,
            ErrorCode::CorruptLog,
            ErrorCode::SerializationError,
            ErrorCode::InvalidState,
            ErrorCode::EffectFailed,
        ];
        let mut seen = std::collections::BTreeSet::new();
        for code in codes {
            assert!(!code.as_str().is_empty());
            assert!(seen.insert(code.as_str()), "duplicate code: {}", code);
        }
    }
}
