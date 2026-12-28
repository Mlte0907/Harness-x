//! Structured five-field errors for `harness-deliverable-file-references`.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/deliverables/deliverable-file-references/src/index.ts:11-18`
//!     (prompt rules the validated formatting helpers enforce: absolute-path destinations in
//!     angle brackets, `#L24`/`#L24-L30` target suffixes, `:24`/`:24–30` label suffixes)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/effects.txt:5-23` & `AGENTS.md` §6 (structured five-field error;
//!     redacted `Debug` never leaks paths or labels)
//! - Authored by Muse under the batch24 quota-degradation rule (agy quota exhausted after
//!   M2-060/M2-061; see `docs/tasks/M2-batch24.yaml` review_record).

use std::fmt;

use harness_types::{ErrorCode, HarnessError};

/// Closed machine-routable error code vocabulary for `harness-deliverable-file-references`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DeliverableFileReferencesErrorCode {
    /// Path is empty, relative, or contains NUL / newline / angle brackets that would break
    /// the angle-bracket Markdown destination (`index.ts:12-13`).
    InvalidPath,
    /// Label is empty or contains brackets / newlines (`index.ts:18`).
    InvalidLabel,
    /// Line range is zero-based, inverted, or otherwise unusable (`index.ts:17-18`).
    InvalidLineRange,
    /// Path/label/output byte limit exceeded (Bar v2).
    LimitExceeded,
}

/// Complete list of wire error code strings.
pub const DELIVERABLE_FILE_REFERENCES_ERROR_CODES: &[&str] = &[
    "INVALID_PATH",
    "INVALID_LABEL",
    "INVALID_LINE_RANGE",
    "LIMIT_EXCEEDED",
];

impl DeliverableFileReferencesErrorCode {
    /// Stable uppercase wire string.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InvalidPath => "INVALID_PATH",
            Self::InvalidLabel => "INVALID_LABEL",
            Self::InvalidLineRange => "INVALID_LINE_RANGE",
            Self::LimitExceeded => "LIMIT_EXCEEDED",
        }
    }

    /// Parse a wire error code string.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "INVALID_PATH" => Some(Self::InvalidPath),
            "INVALID_LABEL" => Some(Self::InvalidLabel),
            "INVALID_LINE_RANGE" => Some(Self::InvalidLineRange),
            "LIMIT_EXCEEDED" => Some(Self::LimitExceeded),
            _ => None,
        }
    }

    /// Map to workspace-level [`ErrorCode`].
    pub const fn to_harness_code(self) -> ErrorCode {
        match self {
            Self::InvalidPath => ErrorCode::InvalidPath,
            Self::InvalidLabel | Self::InvalidLineRange | Self::LimitExceeded => {
                ErrorCode::InvalidInput
            }
        }
    }
}

impl fmt::Display for DeliverableFileReferencesErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Structured five-field diagnostic error for `harness-deliverable-file-references`.
#[derive(Clone, PartialEq, Eq)]
pub struct DeliverableFileReferencesError {
    /// Machine-routable failure class.
    pub code: DeliverableFileReferencesErrorCode,
    /// Redacted summary message.
    pub message: String,
    /// Expected precondition or input shape.
    pub expected: String,
    /// Observed failure summary (redacted: lengths/classes only, never the raw path/label).
    pub found: String,
    /// Module/function provenance location with upstream reference.
    pub location: &'static str,
    /// Actionable remediation hint.
    pub fix_hint: &'static str,
}

impl DeliverableFileReferencesError {
    /// Construct a structured [`DeliverableFileReferencesError`].
    pub fn new(
        code: DeliverableFileReferencesErrorCode,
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

    /// Convert into a workspace-standard [`HarnessError`].
    pub fn into_harness_error(self) -> HarnessError {
        HarnessError::new(
            self.code.to_harness_code(),
            self.expected,
            self.found,
            self.location,
            self.fix_hint,
        )
    }
}

impl fmt::Debug for DeliverableFileReferencesError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DeliverableFileReferencesError")
            .field("code", &self.code)
            .field("message_bytes", &self.message.len())
            .field("location", &self.location)
            .finish()
    }
}

impl fmt::Display for DeliverableFileReferencesError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "[{}] {} (expected: {}, found: {}, at: {}, hint: {})",
            self.code, self.message, self.expected, self.found, self.location, self.fix_hint
        )
    }
}

impl std::error::Error for DeliverableFileReferencesError {}

impl From<DeliverableFileReferencesError> for HarnessError {
    fn from(value: DeliverableFileReferencesError) -> Self {
        value.into_harness_error()
    }
}
