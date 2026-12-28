//! Durable and model-facing Schedule value types.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/schedule/schedule/src/types.ts:1-650` (`ScheduleId`,
//!     `AfterScheduleRecord`, `AtScheduleRecord`, `EveryScheduleRecord`, `DailyScheduleRecord`,
//!     `WeeklyScheduleRecord`, `CronScheduleRecord`, `RRuleScheduleRecord`, `ScheduleRecord`,
//!     `ScheduleTiming`, `AtInput`, `LocalAtInput`, `DailyInput`, `WeeklyInput`, `CronInput`,
//!     `ScheduleTarget`, `ScheduleTargetRequest`, `ScheduleSessionCreateSpec`,
//!     `ScheduleCatalogEntry`, `ScheduleCreateRequest`, `ScheduleListRequest`, `SchedulePatch`,
//!     `ScheduleEditRequest`, `ScheduleDeliveryReceipt`, `DeliveryRetentionBounds`)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/style.txt:36-46` (discriminated enums for records, timings, targets,
//!     status, and edit outcomes)

use std::fmt;

use harness_types::{MessageId, SessionId};

use crate::error::{ScheduleError, ScheduleErrorCode};

/// Stable globally unique reminder identity (`types.ts:14`, `domain.ts:154-160`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ScheduleId(String);

impl ScheduleId {
    pub fn new(raw: impl Into<String>) -> Result<Self, ScheduleError> {
        let s = raw.into();
        if s.is_empty() || s.trim() != s {
            return Err(ScheduleError::new(
                ScheduleErrorCode::CorruptScheduleLog,
                "non-empty schedule id without surrounding whitespace",
                format!("invalid schedule id {s:?}"),
                "harness-schedule::types::ScheduleId::new (upstream: packages/schedule/schedule/src/domain.ts:154-160)",
                "supply a trimmed non-empty schedule id",
            ));
        }
        Ok(Self(s))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for ScheduleId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Structured local-calendar absolute selector (`types.ts:137-144`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalAtInput {
    pub date: String,
    pub time: String,
    pub time_zone: String,
}

/// Absolute one-shot selector (`types.ts:147`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AtInput {
    OffsetInstant(String),
    Local(LocalAtInput),
}

/// Daily local-time selector (`types.ts:112-117`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DailyInput {
    pub time: String,
    pub time_zone: String,
}

/// Weekly local-time + ISO weekday selector (`types.ts:120-127`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WeeklyInput {
    pub time: String,
    pub time_zone: String,
    pub weekdays: Vec<u8>,
}

/// Five-field cron selector (`types.ts:130-135`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CronInput {
    pub expression: String,
    pub time_zone: String,
}

/// Authoritative typed timing selector (`types.ts:310-317`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScheduleTiming {
    After { after_seconds: i64 },
    At { at: AtInput },
    Every { every_seconds: i64 },
    Daily { daily: DailyInput },
    Weekly { weekly: WeeklyInput },
    Cron { cron: CronInput },
    /// Deferred full RFC 5545 evaluator (see `known_differences`); represented for wire parity.
    RRule { rrule: String },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AfterScheduleRecord {
    pub id: ScheduleId,
    pub title: String,
    pub prompt: String,
    pub after_seconds: u64,
    pub scheduled_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AtScheduleRecord {
    pub id: ScheduleId,
    pub title: String,
    pub prompt: String,
    pub scheduled_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EveryScheduleRecord {
    pub id: ScheduleId,
    pub title: String,
    pub prompt: String,
    pub every_seconds: u64,
    pub scheduled_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DailyScheduleRecord {
    pub id: ScheduleId,
    pub title: String,
    pub prompt: String,
    pub time: String,
    pub time_zone: String,
    pub scheduled_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WeeklyScheduleRecord {
    pub id: ScheduleId,
    pub title: String,
    pub prompt: String,
    pub time: String,
    pub time_zone: String,
    pub weekdays: Vec<u8>,
    pub scheduled_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CronScheduleRecord {
    pub id: ScheduleId,
    pub title: String,
    pub prompt: String,
    pub expression: String,
    pub time_zone: String,
    pub scheduled_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RRuleScheduleRecord {
    pub id: ScheduleId,
    pub title: String,
    pub prompt: String,
    pub rrule: String,
    pub scheduled_at: String,
}

/// Discriminated Schedule record union (`types.ts:307`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScheduleRecord {
    After(AfterScheduleRecord),
    At(AtScheduleRecord),
    Every(EveryScheduleRecord),
    Daily(DailyScheduleRecord),
    Weekly(WeeklyScheduleRecord),
    Cron(CronScheduleRecord),
    RRule(RRuleScheduleRecord),
}

impl ScheduleRecord {
    pub fn id(&self) -> &ScheduleId {
        match self {
            Self::After(r) => &r.id,
            Self::At(r) => &r.id,
            Self::Every(r) => &r.id,
            Self::Daily(r) => &r.id,
            Self::Weekly(r) => &r.id,
            Self::Cron(r) => &r.id,
            Self::RRule(r) => &r.id,
        }
    }

    pub fn kind(&self) -> &'static str {
        match self {
            Self::After(_) => "after",
            Self::At(_) => "at",
            Self::Every(_) => "every",
            Self::Daily(_) => "daily",
            Self::Weekly(_) => "weekly",
            Self::Cron(_) => "cron",
            Self::RRule(_) => "rrule",
        }
    }

    pub fn title(&self) -> &str {
        match self {
            Self::After(r) => &r.title,
            Self::At(r) => &r.title,
            Self::Every(r) => &r.title,
            Self::Daily(r) => &r.title,
            Self::Weekly(r) => &r.title,
            Self::Cron(r) => &r.title,
            Self::RRule(r) => &r.title,
        }
    }

    pub fn prompt(&self) -> &str {
        match self {
            Self::After(r) => &r.prompt,
            Self::At(r) => &r.prompt,
            Self::Every(r) => &r.prompt,
            Self::Daily(r) => &r.prompt,
            Self::Weekly(r) => &r.prompt,
            Self::Cron(r) => &r.prompt,
            Self::RRule(r) => &r.prompt,
        }
    }

    pub fn scheduled_at(&self) -> &str {
        match self {
            Self::After(r) => &r.scheduled_at,
            Self::At(r) => &r.scheduled_at,
            Self::Every(r) => &r.scheduled_at,
            Self::Daily(r) => &r.scheduled_at,
            Self::Weekly(r) => &r.scheduled_at,
            Self::Cron(r) => &r.scheduled_at,
            Self::RRule(r) => &r.scheduled_at,
        }
    }

    pub fn time_zone(&self) -> &str {
        match self {
            Self::Daily(r) => &r.time_zone,
            Self::Weekly(r) => &r.time_zone,
            Self::Cron(r) => &r.time_zone,
            Self::After(_) | Self::At(_) | Self::Every(_) | Self::RRule(_) => "UTC",
        }
    }

    /// True for recurring variants (`domain.ts:810-812`).
    pub fn is_recurring(&self) -> bool {
        matches!(
            self,
            Self::Every(_) | Self::Daily(_) | Self::Weekly(_) | Self::Cron(_) | Self::RRule(_)
        )
    }
}

/// One latest-only recurring decision (`domain.ts:91-96`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecurringOccurrence {
    pub occurrence_at: String,
    pub next_scheduled_at: Option<String>,
}

/// Lifecycle status of a Host scheduled task (`types.ts:476`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ScheduleStatus {
    Active,
    Paused,
    Ended,
}

impl ScheduleStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Paused => "paused",
            Self::Ended => "ended",
        }
    }
}

/// Session creation values for `new_once` / `new` targets (`types.ts:320-335`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ScheduleSessionCreateSpec {
    pub workspace_id: Option<String>,
    pub cwd: Option<String>,
    pub agent_preset: Option<String>,
}

/// Stored delivery destination (`types.ts:338-365`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScheduleTarget {
    Session {
        session_id: SessionId,
    },
    NewOnce {
        session_id: SessionId,
        create: ScheduleSessionCreateSpec,
    },
    New {
        create: ScheduleSessionCreateSpec,
    },
}

/// Destination accepted by create/edit requests (`types.ts:368-388`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScheduleTargetRequest {
    Session {
        session_id: SessionId,
    },
    NewOnce {
        create: ScheduleSessionCreateSpec,
    },
    New {
        create: ScheduleSessionCreateSpec,
    },
}

/// Durable Session inbox delivery receipt (`types.ts:391-404`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScheduleDeliveryReceipt {
    pub scheduled_at: String,
    pub delivered_at: String,
    pub message_id: MessageId,
    pub target_session_id: SessionId,
}

/// Delivery retention bounds (`types.ts:285-290`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeliveryRetentionBounds {
    pub days: u32,
    pub records: usize,
}

/// Host task catalog entry (`types.ts:466-491`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScheduleCatalogEntry {
    pub record: ScheduleRecord,
    pub target: ScheduleTarget,
    pub involved_session_ids: Vec<SessionId>,
    pub status: ScheduleStatus,
    pub created_at: Option<String>,
    pub updated_at: Option<String>,
    pub last_delivery: Option<ScheduleDeliveryReceipt>,
}

/// Host task creation request (`types.ts:494-503`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScheduleCreateRequest {
    pub title: String,
    pub prompt: String,
    pub timing: ScheduleTiming,
    pub target: Option<ScheduleTargetRequest>,
}

/// Host-wide task list request (`types.ts:506-513`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ScheduleListRequest {
    pub active: Option<bool>,
    pub limit: Option<i64>,
    pub offset: Option<i64>,
}

/// One page of Host tasks (`types.ts:516-527`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScheduleListResult {
    pub items: Vec<ScheduleCatalogEntry>,
    pub shown: usize,
    pub total: usize,
    pub limit: usize,
    pub offset: usize,
}

/// Atomic patch fields for `schedule_edit` update (`types.ts:547-558`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SchedulePatch {
    pub title: Option<String>,
    pub prompt: Option<String>,
    pub timing: Option<ScheduleTiming>,
    pub target: Option<ScheduleTargetRequest>,
    pub active: Option<bool>,
}

impl SchedulePatch {
    pub fn is_empty(&self) -> bool {
        self.title.is_none()
            && self.prompt.is_none()
            && self.timing.is_none()
            && self.target.is_none()
            && self.active.is_none()
    }
}

/// Closed edit operation (`types.ts:561-580`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScheduleEditRequest {
    Update {
        id: ScheduleId,
        patch: SchedulePatch,
        expected_updated_at: Option<String>,
    },
    Delete {
        id: ScheduleId,
        expected_updated_at: Option<String>,
    },
}

/// Result of `schedule_edit` (`types.ts:590-595`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScheduleEditResult {
    Updated(ScheduleCatalogEntry),
    Deleted { id: ScheduleId },
    NotFound { id: ScheduleId },
    Conflict { id: ScheduleId },
}

/// Append-only audit entry emitted by the pure in-memory store (Invariant #1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScheduleAuditEvent {
    Created { id: ScheduleId, at: String },
    Updated { id: ScheduleId, at: String },
    Deleted { id: ScheduleId, at: String },
}
