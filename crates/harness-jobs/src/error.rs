//! Machine-routable structured errors for the background-jobs domain.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/jobs/jobs/src/error.ts:1-41` (`JOB_ERROR_CODES`, `JobErrorCode`,
//!     `JobError`)
//!   - `upstream/dsh/packages/jobs/jobs-local/src/index.ts:209-231,316-339,356-399` (registry
//!     preflight, isolation, and lifecycle validation failures)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/effects.txt:5-23` & `AGENTS.md` §6 (five-field structured error:
//!     `code`, `expected`, `found`, `location`, `fix_hint`)

use std::fmt;

use harness_types::{ErrorCode, HarnessError};

/// Every stable machine-routable error code in the background-jobs domain.
///
/// Mirrors `JOB_ERROR_CODES` (`upstream/dsh/packages/jobs/jobs/src/error.ts:15-22`) plus
/// structured validation and fail-closed state-transition codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum JobErrorCode {
    /// No attached job controller serves the job's owner (`error.ts:16`).
    JobControllerUnavailable,
    /// Job id names no listed job (`error.ts:17`).
    JobNotFound,
    /// Job belongs to another Session (`error.ts:18`).
    JobForeignSession,
    /// Owning Agent is not currently live (`error.ts:19`).
    JobOwnerNotLive,
    /// Composition has no Agent registry to resolve an owner (`error.ts:20`).
    JobOwnerRegistryUnavailable,
    /// Active job limit reached for this owner or unowned bucket (`error.ts:21`).
    JobLimitReached,
    /// Invalid job spec, read offset, timeout, or tool argument (`jobs-local/src/index.ts:215-221,316`).
    JobInvalidArgument,
    /// Illegal lifecycle state transition or removing a non-terminal job (`jobs-local/src/index.ts:339`).
    JobInvalidTransition,
    /// Producer `cancel()` hook returned an error (`jobs-local/src/index.ts:471`).
    JobCancelFailed,
}

impl JobErrorCode {
    /// Exact uppercase machine-routable code string.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::JobControllerUnavailable => "JOB_CONTROLLER_UNAVAILABLE",
            Self::JobNotFound => "JOB_NOT_FOUND",
            Self::JobForeignSession => "JOB_FOREIGN_SESSION",
            Self::JobOwnerNotLive => "JOB_OWNER_NOT_LIVE",
            Self::JobOwnerRegistryUnavailable => "JOB_OWNER_REGISTRY_UNAVAILABLE",
            Self::JobLimitReached => "JOB_LIMIT_REACHED",
            Self::JobInvalidArgument => "JOB_INVALID_ARGUMENT",
            Self::JobInvalidTransition => "JOB_INVALID_TRANSITION",
            Self::JobCancelFailed => "JOB_CANCEL_FAILED",
        }
    }

    /// Map onto workspace-level [`ErrorCode`].
    pub const fn to_harness_code(self) -> ErrorCode {
        match self {
            Self::JobNotFound => ErrorCode::NotFound,
            Self::JobForeignSession => ErrorCode::CapabilityDenied,
            Self::JobInvalidArgument => ErrorCode::InvalidInput,
            Self::JobControllerUnavailable
            | Self::JobOwnerNotLive
            | Self::JobOwnerRegistryUnavailable
            | Self::JobLimitReached
            | Self::JobInvalidTransition
            | Self::JobCancelFailed => ErrorCode::InvalidState,
        }
    }
}

impl fmt::Display for JobErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Five-field structured error for background jobs (`AGENTS.md` §6).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JobError {
    pub code: JobErrorCode,
    pub expected: String,
    pub found: String,
    pub location: String,
    pub fix_hint: String,
}

impl JobError {
    pub fn new(
        code: JobErrorCode,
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

    pub const fn as_str(&self) -> &'static str {
        self.code.as_str()
    }

    pub fn to_harness_error(&self) -> HarnessError {
        HarnessError::new(
            self.code.to_harness_code(),
            self.expected.clone(),
            format!("{}: {}", self.code.as_str(), self.found),
            self.location.clone(),
            self.fix_hint.clone(),
        )
    }
}

impl fmt::Display for JobError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "[{}] at {}: expected {}, found {} (hint: {})",
            self.code, self.location, self.expected, self.found, self.fix_hint
        )
    }
}

impl std::error::Error for JobError {}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    #[test]
    fn job_error_codes_are_unique_and_structured() {
        let codes = [
            JobErrorCode::JobControllerUnavailable,
            JobErrorCode::JobNotFound,
            JobErrorCode::JobForeignSession,
            JobErrorCode::JobOwnerNotLive,
            JobErrorCode::JobOwnerRegistryUnavailable,
            JobErrorCode::JobLimitReached,
            JobErrorCode::JobInvalidArgument,
            JobErrorCode::JobInvalidTransition,
            JobErrorCode::JobCancelFailed,
        ];
        let mut seen = BTreeSet::new();
        for code in codes {
            assert!(seen.insert(code.as_str()), "duplicate code: {code}");
        }
        let err = JobError::new(
            JobErrorCode::JobNotFound,
            "registered job id",
            "unknown job bash-1",
            "test::error",
            "call job_list",
        );
        assert_eq!(err.to_harness_error().code, ErrorCode::NotFound);
    }
}
