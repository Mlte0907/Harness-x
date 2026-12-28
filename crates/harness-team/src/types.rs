//! Public Agent Teams branded identities, durable task records, config, and event payloads.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/team/agent-team/src/types.ts:1-192` (`TeamId`, `TeamTaskId`,
//!     `TeamMessageId`, `TeamMemberPhase`, `TeamMemberSnapshot`, `TeamTaskStatus`,
//!     `TeamTaskSnapshot`, `TeamTaskView`, `TeamProjection`, `Config`, `CreateTeamTaskRequest`,
//!     `TeamTaskAction`, `UpdateTeamTaskRequest`, `SessionEventMap` events)
//!   - `upstream/dsh/packages/team/agent-team/src/index.ts:33-45` (`DEFAULT_MAX_TASKS`,
//!     `REMOVED_CONFIG_KEYS`, `positiveLimit`)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/style.txt:36-46` (closed enums [`TeamTaskStatus`], [`TeamTaskAction`],
//!     [`TeamEvent`]; non-empty validated branded IDs)

use std::fmt;

use harness_types::SessionId;

use crate::error::{TeamError, TeamErrorCode};

/// Default maximum non-deleted tasks retained by one Team (`agent-team/src/index.ts:33`).
pub const DEFAULT_MAX_TASKS: usize = 256;

/// Current Team task event schema version (`types.ts:179`, `projection.ts:110`).
pub const TEAM_EVENT_VERSION: u32 = 2;

/// Removed legacy config keys rejected fail-closed (`agent-team/src/index.ts:36`).
pub const REMOVED_TEAM_CONFIG_KEYS: &[&str] =
    &["maxMembers", "maxMessageBytes", "disposalTimeoutMs"];

/// Identifies the implicit team rooted at one top-level Session (`types.ts:8-16`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TeamId(String);

impl TeamId {
    pub fn new(id: impl Into<String>) -> Result<Self, TeamError> {
        let s = id.into();
        if s.trim().is_empty() {
            return Err(TeamError::new(
                TeamErrorCode::TeamInvalidArgument,
                "non-empty TeamId",
                "empty TeamId",
                "harness-team::types::TeamId::new (upstream: packages/team/agent-team/src/types.ts:8-16)",
                "pass a non-empty root session id",
            ));
        }
        Ok(Self(s))
    }

    pub fn from_session(id: &SessionId) -> Self {
        Self(id.as_str().to_owned())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for TeamId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Stable identifier for one task in a Team (`types.ts:19-27`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TeamTaskId(String);

impl TeamTaskId {
    pub fn new(id: impl Into<String>) -> Result<Self, TeamError> {
        let s = id.into();
        if s.trim().is_empty() {
            return Err(TeamError::new(
                TeamErrorCode::TeamInvalidArgument,
                "non-empty TeamTaskId",
                "empty TeamTaskId",
                "harness-team::types::TeamTaskId::new (upstream: packages/team/agent-team/src/types.ts:19-27)",
                "pass a non-empty task id such as `task-1`",
            ));
        }
        Ok(Self(s))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for TeamTaskId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Stable identifier for one durable peer message (`types.ts:30-38`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TeamMessageId(String);

impl TeamMessageId {
    pub fn new(id: impl Into<String>) -> Result<Self, TeamError> {
        let s = id.into();
        if s.trim().is_empty() {
            return Err(TeamError::new(
                TeamErrorCode::TeamInvalidArgument,
                "non-empty TeamMessageId",
                "empty TeamMessageId",
                "harness-team::types::TeamMessageId::new (upstream: packages/team/agent-team/src/types.ts:30-38)",
                "pass a non-empty team message id",
            ));
        }
        Ok(Self(s))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for TeamMessageId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Historical teammate lifecycle (`types.ts:44`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TeamMemberPhase {
    Provisioning,
    Active,
    Failed,
}

/// Durable task lifecycle status (`types.ts:58`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TeamTaskStatus {
    Pending,
    InProgress,
    Completed,
    Deleted,
}

impl TeamTaskStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::InProgress => "in_progress",
            Self::Completed => "completed",
            Self::Deleted => "deleted",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "pending" => Some(Self::Pending),
            "in_progress" => Some(Self::InProgress),
            "completed" => Some(Self::Completed),
            "deleted" => Some(Self::Deleted),
            _ => None,
        }
    }
}

impl fmt::Display for TeamTaskStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Whole durable task snapshot; every mutation increments `revision` (`types.ts:61-72`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TeamTaskSnapshot {
    pub id: TeamTaskId,
    pub revision: u64,
    pub subject: String,
    pub description: String,
    pub status: TeamTaskStatus,
    pub owner_id: Option<SessionId>,
    pub owner_name: Option<String>,
    pub blocked_by: Vec<TeamTaskId>,
    pub write_scopes: Vec<String>,
}

/// Runtime-enriched task view returned to tools and hosts (`types.ts:75-88`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TeamTaskView {
    pub id: TeamTaskId,
    pub revision: u64,
    pub subject: String,
    pub description: String,
    pub status: TeamTaskStatus,
    pub blocked_by: Vec<TeamTaskId>,
    pub write_scopes: Vec<String>,
    pub owner_id: Option<SessionId>,
    pub owner_name: Option<String>,
    pub ready: bool,
    pub write_scope_warnings: Vec<String>,
}

/// Durable Team state published through the Lead Session's `agentTeam` projection (`types.ts:95-99`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TeamProjection {
    pub enabled: bool,
    pub tasks: Vec<TeamTaskView>,
    pub failure: Option<String>,
}

/// Plain Team service options (`types.ts:135-140`, `index.ts:33-45`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TeamConfig {
    pub default_enabled: bool,
    pub max_tasks: usize,
}

impl Default for TeamConfig {
    fn default() -> Self {
        Self {
            default_enabled: false,
            max_tasks: DEFAULT_MAX_TASKS,
        }
    }
}

impl TeamConfig {
    /// Validate positive `max_tasks` (`agent-team/src/index.ts:39-45`).
    pub fn validate(&self) -> Result<(), TeamError> {
        if self.max_tasks < 1 {
            return Err(TeamError::new(
                TeamErrorCode::TeamInvalidConfig,
                "maxTasks >= 1",
                "maxTasks == 0",
                "harness-team::types::TeamConfig::validate (upstream: packages/team/agent-team/src/index.ts:39-45)",
                "set max_tasks to a positive integer (default 256)",
            ));
        }
        Ok(())
    }

    /// Reject removed legacy configuration keys fail-closed (`agent-team/src/index.ts:62-69`).
    pub fn reject_removed_keys(keys: &[&str]) -> Result<(), TeamError> {
        for &key in keys {
            if REMOVED_TEAM_CONFIG_KEYS.contains(&key) {
                return Err(TeamError::new(
                    TeamErrorCode::TeamInvalidConfig,
                    "supported TeamConfig keys (`defaultEnabled`, `maxTasks`)",
                    format!("agent-team: {key} is no longer supported; teammates are subagents, so subagent limits and inbox delivery apply"),
                    "harness-team::types::TeamConfig::reject_removed_keys (upstream: packages/team/agent-team/src/index.ts:62-69)",
                    "remove legacy config key and configure limits via subagent settings",
                ));
            }
        }
        Ok(())
    }
}

/// Input for creating one shared task (`types.ts:143-148`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CreateTeamTaskRequest {
    pub subject: String,
    pub description: String,
    pub blocked_by: Vec<TeamTaskId>,
    pub write_scopes: Vec<String>,
}

/// Supported task mutation actions (`types.ts:151-159`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TeamTaskAction {
    Claim,
    Release,
    Edit,
    SetDependencies,
    Complete,
    Reopen,
    Reassign,
    Delete,
}

impl TeamTaskAction {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Claim => "claim",
            Self::Release => "release",
            Self::Edit => "edit",
            Self::SetDependencies => "set_dependencies",
            Self::Complete => "complete",
            Self::Reopen => "reopen",
            Self::Reassign => "reassign",
            Self::Delete => "delete",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "claim" => Some(Self::Claim),
            "release" => Some(Self::Release),
            "edit" => Some(Self::Edit),
            "set_dependencies" => Some(Self::SetDependencies),
            "complete" => Some(Self::Complete),
            "reopen" => Some(Self::Reopen),
            "reassign" => Some(Self::Reassign),
            "delete" => Some(Self::Delete),
            _ => None,
        }
    }
}

/// Compare-and-set mutation of one shared task (`types.ts:162-171`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpdateTeamTaskRequest {
    pub task_id: TeamTaskId,
    pub expected_revision: u64,
    pub action: TeamTaskAction,
    pub subject: Option<String>,
    pub description: Option<String>,
    pub blocked_by: Option<Vec<TeamTaskId>>,
    pub write_scopes: Option<Vec<String>>,
    pub owner: Option<SessionId>,
}

/// Append-only Lead Session events folded by [`crate::projection`] (`types.ts:173-191`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TeamEvent {
    /// `team/mode` selection toggle.
    Mode { seq: u64, enabled: bool },
    /// `team/task` whole task snapshot event.
    Task {
        seq: u64,
        version: u32,
        team_id: TeamId,
        task: TeamTaskSnapshot,
    },
    /// Any non-team session event ignored by the Team projection.
    Other { seq: u64, event_type: String },
}

impl TeamEvent {
    pub const fn seq(&self) -> u64 {
        match self {
            Self::Mode { seq, .. } | Self::Task { seq, .. } | Self::Other { seq, .. } => *seq,
        }
    }
}
