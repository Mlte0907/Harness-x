//! Typed skill failures shared by the registry, providers, and the `skill` tool.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/skill/skill/src/error.ts:1-31` (`SKILL_ERROR_CODES`,
//!     `SkillErrorCode`, `SkillError`)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/style.txt:36-46` (closed enum for skill error codes)
//!   - `AGENTS.md` §6 (structured five-field error: `code`, `expected`, `found`, `location`,
//!     `fix_hint`; never embeds secrets or raw file bodies)
//! - **Own design (`own-design`)**:
//!   - Carries both the exact upstream `SkillErrorCode` and the workspace `ErrorCode` mapping,
//!     converting losslessly into [`HarnessError`].

use std::fmt;

use harness_types::{ErrorCode, HarnessError};

/// Every upstream [`SkillErrorCode`] wire string
/// (`upstream/dsh/packages/skill/skill/src/error.ts:12-17`).
pub const SKILL_ERROR_CODES: [&str; 4] = [
    "SKILL_NOT_FOUND",
    "SKILL_NOT_MODEL_INVOCABLE",
    "SKILL_INVALID_DEFINITION",
    "SKILL_READ_FAILED",
];

/// Typed skill failure code matching DSH `SkillErrorCode`
/// (`upstream/dsh/packages/skill/skill/src/error.ts:12-20`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SkillErrorCode {
    /// No visible skill has the requested name, or it disappeared.
    SkillNotFound,
    /// The skill exists but its invocation policy excludes model calls.
    SkillNotModelInvocable,
    /// A provider returned a candidate, definition, or observation violating the registry contract.
    SkillInvalidDefinition,
    /// Reading a skill file failed for a reason other than its absence.
    SkillReadFailed,
}

impl SkillErrorCode {
    /// Exact uppercase string matching [`SKILL_ERROR_CODES`].
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SkillNotFound => "SKILL_NOT_FOUND",
            Self::SkillNotModelInvocable => "SKILL_NOT_MODEL_INVOCABLE",
            Self::SkillInvalidDefinition => "SKILL_INVALID_DEFINITION",
            Self::SkillReadFailed => "SKILL_READ_FAILED",
        }
    }

    /// Map onto the workspace [`ErrorCode`] registry.
    pub const fn to_harness_error_code(self) -> ErrorCode {
        match self {
            Self::SkillNotFound => ErrorCode::NotFound,
            Self::SkillNotModelInvocable => ErrorCode::CapabilityDenied,
            Self::SkillInvalidDefinition => ErrorCode::InvalidInput,
            Self::SkillReadFailed => ErrorCode::IoError,
        }
    }
}

impl fmt::Display for SkillErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Structured, secret-free skill error (`AGENTS.md` §6).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SkillError {
    /// Exact upstream DSH skill error code.
    pub skill_code: SkillErrorCode,
    /// Workspace-wide stable error code.
    pub code: ErrorCode,
    /// What invariant, name, or policy condition was expected.
    pub expected: String,
    /// What condition was actually observed (redacted of secrets/raw body text).
    pub found: String,
    /// Module, function, and upstream provenance location.
    pub location: String,
    /// Actionable remediation hint.
    pub fix_hint: String,
}

impl SkillError {
    /// Construct a five-field structured [`SkillError`].
    pub fn new(
        skill_code: SkillErrorCode,
        expected: impl Into<String>,
        found: impl Into<String>,
        location: impl Into<String>,
        fix_hint: impl Into<String>,
    ) -> Self {
        Self {
            skill_code,
            code: skill_code.to_harness_error_code(),
            expected: expected.into(),
            found: found.into(),
            location: location.into(),
            fix_hint: fix_hint.into(),
        }
    }

    /// Convenience constructor for `SKILL_NOT_FOUND`.
    pub fn not_found(
        expected: impl Into<String>,
        found: impl Into<String>,
        location: impl Into<String>,
        fix_hint: impl Into<String>,
    ) -> Self {
        Self::new(
            SkillErrorCode::SkillNotFound,
            expected,
            found,
            location,
            fix_hint,
        )
    }

    /// Convenience constructor for `SKILL_NOT_MODEL_INVOCABLE`.
    pub fn not_model_invocable(
        expected: impl Into<String>,
        found: impl Into<String>,
        location: impl Into<String>,
        fix_hint: impl Into<String>,
    ) -> Self {
        Self::new(
            SkillErrorCode::SkillNotModelInvocable,
            expected,
            found,
            location,
            fix_hint,
        )
    }

    /// Convenience constructor for `SKILL_INVALID_DEFINITION`.
    pub fn invalid_definition(
        expected: impl Into<String>,
        found: impl Into<String>,
        location: impl Into<String>,
        fix_hint: impl Into<String>,
    ) -> Self {
        Self::new(
            SkillErrorCode::SkillInvalidDefinition,
            expected,
            found,
            location,
            fix_hint,
        )
    }

    /// Convenience constructor for `SKILL_READ_FAILED`.
    pub fn read_failed(
        expected: impl Into<String>,
        found: impl Into<String>,
        location: impl Into<String>,
        fix_hint: impl Into<String>,
    ) -> Self {
        Self::new(
            SkillErrorCode::SkillReadFailed,
            expected,
            found,
            location,
            fix_hint,
        )
    }

    /// Upstream uppercase wire code string.
    pub const fn as_str(&self) -> &'static str {
        self.skill_code.as_str()
    }

    /// Convert into the workspace-wide five-field [`HarnessError`].
    pub fn to_harness_error(&self) -> HarnessError {
        HarnessError::new(
            self.code,
            self.expected.clone(),
            format!("{}: {}", self.skill_code, self.found),
            self.location.clone(),
            self.fix_hint.clone(),
        )
    }
}

impl fmt::Display for SkillError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "[{} / {}] at {}: expected {}, found {} (hint: {})",
            self.skill_code, self.code, self.location, self.expected, self.found, self.fix_hint
        )
    }
}

impl std::error::Error for SkillError {}

impl From<SkillError> for HarnessError {
    fn from(err: SkillError) -> Self {
        err.to_harness_error()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn skill_error_codes_match_upstream_registry() {
        let variants = [
            SkillErrorCode::SkillNotFound,
            SkillErrorCode::SkillNotModelInvocable,
            SkillErrorCode::SkillInvalidDefinition,
            SkillErrorCode::SkillReadFailed,
        ];
        for (variant, expected) in variants.iter().zip(SKILL_ERROR_CODES.iter()) {
            assert_eq!(variant.as_str(), *expected);
        }

        let err = SkillError::not_model_invocable(
            "model-invocable skill",
            "skill `deploy` has disable-model-invocation=true",
            "harness-skill::tool::execute_skill_load",
            "ask the user to invoke `/deploy` directly",
        );
        assert_eq!(err.as_str(), "SKILL_NOT_MODEL_INVOCABLE");
        assert_eq!(err.code, ErrorCode::CapabilityDenied);
        let he: HarnessError = err.into();
        assert_eq!(he.code, ErrorCode::CapabilityDenied);
        assert!(he.found.contains("SKILL_NOT_MODEL_INVOCABLE"));
    }
}
