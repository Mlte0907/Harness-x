//! Structured machine-readable errors for `harness-skill-host`.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/skill/skill-filesystem/src/index.ts:735-750,852-856`
//!     (`resolveWatchConfig`, `assertPositiveInteger`)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/style.txt:36-46` (closed discriminant enum)
//!   - `upstream/blood-guide/traps.txt:19-28` & `AGENTS.md` §6 (structured
//!     five-field errors; full filesystem paths never enter `Debug`, `Display`,
//!     or `found`)

use std::fmt;
use std::io;

use harness_types::{ErrorCode, HarnessError};

/// Closed machine-routable error codes for `harness-skill-host`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SkillHostErrorCode {
    /// Watcher configuration parameter failed positive-integer or minimum-floor validation.
    InvalidConfig,
    /// Caller supplied an empty, NUL-containing, or oversized path.
    InvalidPath,
    /// Configuration value or retained root/entry count exceeded Bar v2 upper bounds.
    LimitExceeded,
    /// Host OS operation failed (e.g. spawning the polling thread).
    IoError,
    /// Assembly or service was already disposed/closed.
    Closed,
}

impl SkillHostErrorCode {
    /// All error code variants in declaration order.
    pub const ALL: [Self; 5] = [
        Self::InvalidConfig,
        Self::InvalidPath,
        Self::LimitExceeded,
        Self::IoError,
        Self::Closed,
    ];

    /// Stable uppercase wire string.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InvalidConfig => "INVALID_CONFIG",
            Self::InvalidPath => "INVALID_PATH",
            Self::LimitExceeded => "LIMIT_EXCEEDED",
            Self::IoError => "IO_ERROR",
            Self::Closed => "CLOSED",
        }
    }

    /// Parse one wire error code string.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "INVALID_CONFIG" => Some(Self::InvalidConfig),
            "INVALID_PATH" => Some(Self::InvalidPath),
            "LIMIT_EXCEEDED" => Some(Self::LimitExceeded),
            "IO_ERROR" => Some(Self::IoError),
            "CLOSED" => Some(Self::Closed),
            _ => None,
        }
    }
}

impl fmt::Display for SkillHostErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Structured five-field error (`AGENTS.md` §6) emitted by `harness-skill-host`.
///
/// Path hygiene: never stores or prints full filesystem paths — only numeric
/// counts, configured bounds, or `io::ErrorKind`.
#[derive(Clone, PartialEq, Eq)]
pub struct SkillHostError {
    /// Machine-routable failure class.
    pub code: SkillHostErrorCode,
    /// Expected precondition or invariant.
    pub expected: String,
    /// Redacted observation (numeric bounds, byte lengths, counts, or IO kind only).
    pub found: String,
    /// Module/function and DSH upstream provenance.
    pub location: &'static str,
    /// Actionable remediation hint.
    pub fix_hint: &'static str,
}

impl SkillHostError {
    /// Construct a structured [`SkillHostError`].
    pub fn new(
        code: SkillHostErrorCode,
        expected: impl Into<String>,
        found: impl Into<String>,
        location: &'static str,
        fix_hint: &'static str,
    ) -> Self {
        Self {
            code,
            expected: expected.into(),
            found: found.into(),
            location,
            fix_hint,
        }
    }

    pub(crate) fn from_io(
        op: &'static str,
        err: &io::Error,
        location: &'static str,
        fix_hint: &'static str,
    ) -> Self {
        Self::new(
            SkillHostErrorCode::IoError,
            format!("successful host {op}"),
            format!("io_error_kind={:?}", err.kind()),
            location,
            fix_hint,
        )
    }

    /// Convert into a workspace-standard five-field [`HarnessError`].
    pub fn into_harness_error(self) -> HarnessError {
        let err_code = match self.code {
            SkillHostErrorCode::InvalidConfig | SkillHostErrorCode::LimitExceeded => {
                ErrorCode::InvalidInput
            }
            SkillHostErrorCode::InvalidPath => ErrorCode::InvalidPath,
            SkillHostErrorCode::IoError => ErrorCode::IoError,
            SkillHostErrorCode::Closed => ErrorCode::InvalidState,
        };
        HarnessError::new(
            err_code,
            self.expected,
            self.found,
            self.location,
            self.fix_hint,
        )
    }
}

impl fmt::Debug for SkillHostError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SkillHostError")
            .field("code", &self.code)
            .field("expected_len", &self.expected.len())
            .field("found", &self.found)
            .field("location", &self.location)
            .finish()
    }
}

impl fmt::Display for SkillHostError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "[{}] at {}: expected {}, found {} (hint: {})",
            self.code, self.location, self.expected, self.found, self.fix_hint
        )
    }
}

impl std::error::Error for SkillHostError {}
