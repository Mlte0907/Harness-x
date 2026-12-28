//! Structured machine-readable errors for the Agent Teams domain.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/team/agent-team/src/error.ts:1-11` (`TeamError`)
//!   - `upstream/dsh/packages/team/agent-team/src/validation.ts:13-32` (`TEAM_INVALID_ARGUMENT`,
//!     `TEAM_INVALID_WRITE_SCOPE`)
//!   - `upstream/dsh/packages/team/agent-team/src/task-board.ts:24-28,43-280` (all task board
//!     error codes)
//!   - `upstream/dsh/packages/team/agent-team/src/journal.ts:34,71` (`TEAM_STATE_CORRUPT`,
//!     `TEAM_TASK_PERSISTENCE_UNCONFIRMED`)
//!   - `upstream/dsh/packages/team/agent-team/src/index.ts:39-44,113` (`TEAM_INVALID_CONFIG`,
//!     `TEAM_LEAD_REQUIRED`)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/effects.txt:5-23` & `AGENTS.md` §6 (five-field structured error)

use std::fmt;

use harness_types::{ErrorCode, HarnessError};

/// Every stable machine-routable error code in the Agent Teams domain.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TeamErrorCode {
    TeamInvalidArgument,
    TeamInvalidWriteScope,
    TeamInvalidConfig,
    TeamDisabled,
    TeamTaskLimit,
    TeamTaskNotFound,
    TeamTaskStaleRevision,
    TeamTaskDeleted,
    TeamTaskUnauthorized,
    TeamTaskAlreadyClaimed,
    TeamTaskBlocked,
    TeamTaskInvalidTransition,
    TeamTaskDependencyCycle,
    TeamTaskHasDependents,
    TeamLeadRequired,
    TeamMemberNotFound,
    TeamStateCorrupt,
    TeamTaskPersistenceUnconfirmed,
}

impl TeamErrorCode {
    /// Exact uppercase DSH Team error code string.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::TeamInvalidArgument => "TEAM_INVALID_ARGUMENT",
            Self::TeamInvalidWriteScope => "TEAM_INVALID_WRITE_SCOPE",
            Self::TeamInvalidConfig => "TEAM_INVALID_CONFIG",
            Self::TeamDisabled => "TEAM_DISABLED",
            Self::TeamTaskLimit => "TEAM_TASK_LIMIT",
            Self::TeamTaskNotFound => "TEAM_TASK_NOT_FOUND",
            Self::TeamTaskStaleRevision => "TEAM_TASK_STALE_REVISION",
            Self::TeamTaskDeleted => "TEAM_TASK_DELETED",
            Self::TeamTaskUnauthorized => "TEAM_TASK_UNAUTHORIZED",
            Self::TeamTaskAlreadyClaimed => "TEAM_TASK_ALREADY_CLAIMED",
            Self::TeamTaskBlocked => "TEAM_TASK_BLOCKED",
            Self::TeamTaskInvalidTransition => "TEAM_TASK_INVALID_TRANSITION",
            Self::TeamTaskDependencyCycle => "TEAM_TASK_DEPENDENCY_CYCLE",
            Self::TeamTaskHasDependents => "TEAM_TASK_HAS_DEPENDENTS",
            Self::TeamLeadRequired => "TEAM_LEAD_REQUIRED",
            Self::TeamMemberNotFound => "TEAM_MEMBER_NOT_FOUND",
            Self::TeamStateCorrupt => "TEAM_STATE_CORRUPT",
            Self::TeamTaskPersistenceUnconfirmed => "TEAM_TASK_PERSISTENCE_UNCONFIRMED",
        }
    }

    /// Map onto the workspace-level [`ErrorCode`] taxonomy.
    pub const fn to_harness_code(self) -> ErrorCode {
        match self {
            Self::TeamTaskNotFound | Self::TeamMemberNotFound => ErrorCode::NotFound,
            Self::TeamInvalidWriteScope => ErrorCode::InvalidPath,
            Self::TeamInvalidArgument | Self::TeamInvalidConfig => ErrorCode::InvalidInput,
            Self::TeamTaskUnauthorized | Self::TeamLeadRequired => ErrorCode::CapabilityDenied,
            Self::TeamStateCorrupt => ErrorCode::CorruptLog,
            Self::TeamDisabled
            | Self::TeamTaskLimit
            | Self::TeamTaskStaleRevision
            | Self::TeamTaskDeleted
            | Self::TeamTaskAlreadyClaimed
            | Self::TeamTaskBlocked
            | Self::TeamTaskInvalidTransition
            | Self::TeamTaskDependencyCycle
            | Self::TeamTaskHasDependents
            | Self::TeamTaskPersistenceUnconfirmed => ErrorCode::InvalidState,
        }
    }
}

impl fmt::Display for TeamErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Five-field structured error for Agent Teams (`AGENTS.md` §6).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TeamError {
    pub code: TeamErrorCode,
    pub expected: String,
    pub found: String,
    pub location: String,
    pub fix_hint: String,
}

impl TeamError {
    pub fn new(
        code: TeamErrorCode,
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

impl fmt::Display for TeamError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "[{}] at {}: expected {}, found {} (hint: {})",
            self.code, self.location, self.expected, self.found, self.fix_hint
        )
    }
}

impl std::error::Error for TeamError {}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    #[test]
    fn team_error_codes_are_unique_and_structured() {
        let codes = [
            TeamErrorCode::TeamInvalidArgument,
            TeamErrorCode::TeamInvalidWriteScope,
            TeamErrorCode::TeamInvalidConfig,
            TeamErrorCode::TeamDisabled,
            TeamErrorCode::TeamTaskLimit,
            TeamErrorCode::TeamTaskNotFound,
            TeamErrorCode::TeamTaskStaleRevision,
            TeamErrorCode::TeamTaskDeleted,
            TeamErrorCode::TeamTaskUnauthorized,
            TeamErrorCode::TeamTaskAlreadyClaimed,
            TeamErrorCode::TeamTaskBlocked,
            TeamErrorCode::TeamTaskInvalidTransition,
            TeamErrorCode::TeamTaskDependencyCycle,
            TeamErrorCode::TeamTaskHasDependents,
            TeamErrorCode::TeamLeadRequired,
            TeamErrorCode::TeamMemberNotFound,
            TeamErrorCode::TeamStateCorrupt,
            TeamErrorCode::TeamTaskPersistenceUnconfirmed,
        ];
        let mut seen = BTreeSet::new();
        for c in codes {
            assert!(seen.insert(c.as_str()), "duplicate code: {c}");
        }
    }
}
