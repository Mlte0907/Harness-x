//! `harness-schedule` — Pure-`std` schedule domain validation, deterministic occurrence
//! resolution, five-field Vixie cron, and `tool-schedule` pure logic.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/schedule/schedule/src/types.ts:1-650`
//!   - `upstream/dsh/packages/schedule/schedule/src/domain.ts:1-1320`
//!   - `upstream/dsh/packages/schedule/schedule/src/update.ts:1-100`
//!   - `upstream/dsh/packages/schedule/schedule/src/source-types.ts:1-18`
//!   - `upstream/dsh/packages/schedule/schedule/src/source-error.ts:1-13`
//!   - `upstream/dsh/packages/schedule/schedule/src/index.ts:116-195,436-625`
//!   - `upstream/dsh/packages/schedule/tool-schedule/src/index.ts:1-501`
//!   - `upstream/dsh/packages/util/time/src/instant.ts:1-305`
//!   - `upstream/dsh/packages/util/time/src/cron.ts:1-492`
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `AGENTS.md` §4 Invariant #1 (append-only `ScheduleAuditEvent` log)
//!   - `upstream/blood-guide/packages.txt:15-30` & `AGENTS.md` §4 Invariant #2 (`declared_caps = []`
//!     by default for pure in-memory schedule tools; delegated subagents refused)
//!   - `upstream/blood-guide/effects.txt:5-23` & `AGENTS.md` §4 Invariant #3 (`#![forbid(unsafe_code)]`,
//!     zero `SystemTime::now()`, injected clock and `TimeZoneResolver`)
//!   - `upstream/blood-guide/ownership.txt:42-48` & `AGENTS.md` §4 Invariant #4 (`#[must_use]`
//!     consuming `ScheduleStoreGuard::close`)
//!   - `AGENTS.md` §6 (structured five-field `ScheduleError`)
//! - **Deferred Scope (recorded in `docs/tasks/M2-batch12.yaml`)**:
//!   - Live `ScheduleRuntime` timer/delivery/storage wiring (`runtime.ts`, `storage.ts`,
//!     `time-source.ts`, `workspace-targets.ts`), full IANA/Temporal DST database, and full RFC 5545
//!     RRULE evaluator.

#![forbid(unsafe_code)]

pub mod cron;
pub mod domain;
pub mod error;
pub mod time;
pub mod tools;
pub mod types;

pub use cron::{
    cron_date_matches, latest_cron_occurrence, next_cron_target, parse_cron_expression,
    resolve_cron_decision, CronFields, CRON_SEARCH_HORIZON_YEARS,
};
pub use domain::{
    compare_entries, create_after_schedule_record, create_at_schedule_record,
    create_cron_schedule_record, create_daily_schedule_record, create_every_schedule_record,
    create_schedule_record, create_weekly_schedule_record, format_schedule_local_time,
    future_instant, normalize_weekdays, parse_at_input, render_recurring_reminder_batch_framing,
    render_reminder_framing, resolve_cron_occurrence, resolve_daily_occurrence,
    resolve_every_occurrence, resolve_list_page, resolve_recurring_occurrence,
    resolve_weekly_occurrence, schedule_prompt, schedule_title, validate_session_create_spec,
    InMemoryScheduleStore, ScheduleStoreGuard, DEFAULT_LIST_LIMIT, MAX_LIST_LIMIT,
    MAX_TITLE_LENGTH, MIN_EVERY_INTERVAL_SECONDS, REQUIRED_TITLE_MESSAGE,
};
pub use error::{ScheduleError, ScheduleErrorCode};
pub use time::{
    days_in_month, format_four_digit_year_instant, format_local_with_offset,
    is_four_digit_year_instant, is_leap_year, parse_canonical_utc_instant,
    parse_fixed_iana_offset_seconds, parse_local_calendar, parse_local_clock_time,
    parse_offset_instant, validate_time_zone_syntax, CivilDate, FixedTimeZoneResolver,
    LocalClockTime, LocalDateTime, TimeZoneResolver, MAX_FOUR_DIGIT_YEAR_MS,
    MIN_FOUR_DIGIT_YEAR_MS,
};
pub use tools::{
    parse_timing_from_map, render_list_page_json, render_model_task_json,
    render_schedule_error_json, schedule_create_tool, schedule_edit_tool, schedule_list_tool,
    schedule_view_tool, target_help, ScheduleToolContext, MANAGEMENT_AUTHORIZATION,
};
pub use types::{
    AfterScheduleRecord, AtInput, AtScheduleRecord, CronInput, CronScheduleRecord, DailyInput,
    DailyScheduleRecord, DeliveryRetentionBounds, EveryScheduleRecord, LocalAtInput,
    RRuleScheduleRecord, RecurringOccurrence, ScheduleAuditEvent, ScheduleCatalogEntry,
    ScheduleCreateRequest, ScheduleDeliveryReceipt, ScheduleEditRequest, ScheduleEditResult,
    ScheduleId, ScheduleListRequest, ScheduleListResult, SchedulePatch, ScheduleRecord,
    ScheduleSessionCreateSpec, ScheduleStatus, ScheduleTarget, ScheduleTargetRequest,
    ScheduleTiming, WeeklyInput, WeeklyScheduleRecord,
};
