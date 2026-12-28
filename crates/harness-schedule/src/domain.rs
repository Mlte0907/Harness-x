//! Schedule domain validation, deterministic occurrence resolution, reminder framing, and
//! pure in-memory store.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/schedule/schedule/src/domain.ts:42-1320` (`MIN_EVERY_INTERVAL_SECONDS`,
//!     `MAX_TITLE_LENGTH`, `scheduleTitle`, `futureInstant`, `normalizeWeekdays`,
//!     `createAfterScheduleRecord`, `createAtScheduleRecord`, `createEveryScheduleRecord`,
//!     `createDailyScheduleRecord`, `createWeeklyScheduleRecord`, `createCronScheduleRecord`,
//!     `resolveEveryOccurrence`, `resolveDailyOccurrence`, `resolveWeeklyOccurrence`,
//!     `resolveCronOccurrence`, `resolveRecurringOccurrence`, `renderReminderFraming`,
//!     `renderRecurringReminderBatchFraming`, `formatScheduleLocalTime`)
//!   - `upstream/dsh/packages/schedule/schedule/src/update.ts:1-100` (`createScheduleRecord`,
//!     `updateScheduleRecord`)
//!   - `upstream/dsh/packages/schedule/schedule/src/index.ts:116-195,436-578` (`DEFAULT_LIST_LIMIT`,
//!     `MAX_LIST_LIMIT`, `compareEntries`, `resolveListPage`, `ScheduleService` CRUD & CAS)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `AGENTS.md` §4 Invariant #1 (append-only `ScheduleAuditEvent` log on every store write)
//!   - `AGENTS.md` §4 Invariant #3 (pure `std`, explicit `now_ms`/`accepted_at_ms` & injected clock
//!     closure; NEVER calls `SystemTime::now()`)
//!   - `upstream/blood-guide/ownership.txt:42-48` & `AGENTS.md` §4 Invariant #4 (`#[must_use]`
//!     [`ScheduleWriteBatch`] consuming transaction on the pure store)

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};

use harness_types::SessionId;

use crate::cron::{next_cron_target, parse_cron_expression, resolve_cron_decision};
use crate::error::{ScheduleError, ScheduleErrorCode};
use crate::time::{
    format_four_digit_year_instant, format_local_with_offset, is_four_digit_year_instant,
    parse_canonical_utc_instant, parse_local_calendar, parse_local_clock_time,
    parse_offset_instant, CivilDate, LocalClockTime, LocalDateTime, TimeZoneResolver,
    MAX_FOUR_DIGIT_YEAR_MS, MIN_FOUR_DIGIT_YEAR_MS,
};
use crate::types::{
    AfterScheduleRecord, AtInput, AtScheduleRecord, CronInput, CronScheduleRecord, DailyInput,
    DailyScheduleRecord, EveryScheduleRecord, RecurringOccurrence, ScheduleAuditEvent,
    ScheduleCatalogEntry, ScheduleCreateRequest, ScheduleEditRequest, ScheduleEditResult,
    ScheduleId, ScheduleListRequest, ScheduleListResult, ScheduleRecord,
    ScheduleSessionCreateSpec, ScheduleStatus, ScheduleTarget, ScheduleTargetRequest,
    ScheduleTiming, WeeklyInput, WeeklyScheduleRecord,
};

/// Minimum supported fixed-rate interval in seconds (`domain.ts:42`).
pub const MIN_EVERY_INTERVAL_SECONDS: u64 = 60;
/// Maximum stored task title length in characters (`domain.ts:45`).
pub const MAX_TITLE_LENGTH: usize = 120;
/// Default list page size (`index.ts:116`).
pub const DEFAULT_LIST_LIMIT: usize = 100;
/// Maximum list page size (`index.ts:119`).
pub const MAX_LIST_LIMIT: usize = 500;
/// Stable diagnostic for missing/blank title (`domain.ts:121`).
pub const REQUIRED_TITLE_MESSAGE: &str = "title is required and must be non-empty after trimming.";

const SCHEDULED_MESSAGE_FRAMING: &str = "This is a scheduled message from the user";

/// Validate and normalize the title supplied at creation (`domain.ts:131-140`).
pub fn schedule_title(title: &str) -> Result<String, ScheduleError> {
    let location =
        "harness-schedule::domain::schedule_title (upstream: packages/schedule/schedule/src/domain.ts:131-140)";
    let trimmed = title.trim();
    if trimmed.is_empty() {
        return Err(ScheduleError::new(
            ScheduleErrorCode::InvalidPrompt,
            "non-empty trimmed title",
            REQUIRED_TITLE_MESSAGE,
            location,
            "supply a non-empty task title",
        ));
    }
    if trimmed.chars().count() > MAX_TITLE_LENGTH {
        return Err(ScheduleError::new(
            ScheduleErrorCode::InvalidPrompt,
            format!("title length <= {MAX_TITLE_LENGTH} characters"),
            format!("title must be at most {MAX_TITLE_LENGTH} characters."),
            location,
            format!("shorten the title to at most {MAX_TITLE_LENGTH} characters"),
        ));
    }
    Ok(trimmed.to_owned())
}

/// Validate a non-empty prompt after trimming.
pub fn schedule_prompt(prompt: &str) -> Result<String, ScheduleError> {
    let trimmed = prompt.trim();
    if trimmed.is_empty() {
        return Err(ScheduleError::new(
            ScheduleErrorCode::InvalidPrompt,
            "non-empty trimmed prompt",
            "prompt must be non-empty after trimming.",
            "harness-schedule::domain::schedule_prompt (upstream: packages/schedule/schedule/src/domain.ts:843-846)",
            "supply a non-empty reminder prompt",
        ));
    }
    Ok(trimmed.to_owned())
}

/// Require a representable four-digit-year instant strictly after `now_ms` (`domain.ts:281-293`).
pub fn future_instant(epoch_ms: i64, now_ms: i64) -> Result<String, ScheduleError> {
    let location =
        "harness-schedule::domain::future_instant (upstream: packages/schedule/schedule/src/domain.ts:281-293)";
    let Some(instant) = format_four_digit_year_instant(epoch_ms) else {
        return Err(ScheduleError::new(
            ScheduleErrorCode::TimeOutOfRange,
            "four-digit-year RFC 3339 UTC instant",
            "The scheduled time must be representable as a four-digit-year RFC 3339 UTC instant.",
            location,
            "choose a time between 0001-01-01T00:00:00.000Z and 9999-12-31T23:59:59.999Z",
        ));
    };
    if epoch_ms <= now_ms {
        return Err(ScheduleError::new(
            ScheduleErrorCode::NotFuture,
            format!("scheduled time strictly after now ({now_ms})"),
            "The scheduled time must be strictly in the future.",
            location,
            "specify a target strictly after the current time",
        ));
    }
    Ok(instant)
}

/// Validate and sort unique ISO weekdays `1..=7` (`domain.ts:587-605`).
pub fn normalize_weekdays(weekdays: &[u8]) -> Result<Vec<u8>, ScheduleError> {
    let location =
        "harness-schedule::domain::normalize_weekdays (upstream: packages/schedule/schedule/src/domain.ts:587-605)";
    if weekdays.is_empty() {
        return Err(ScheduleError::new(
            ScheduleErrorCode::InvalidRule,
            "non-empty ISO weekday list (1..=7)",
            "weekly.weekdays must be a non-empty array of ISO weekday numbers.",
            location,
            "supply at least one ISO weekday (1 = Monday .. 7 = Sunday)",
        ));
    }
    let mut unique = BTreeSet::new();
    for &w in weekdays {
        if !(1..=7).contains(&w) {
            return Err(ScheduleError::new(
                ScheduleErrorCode::InvalidRule,
                "ISO weekday in 1..=7",
                "Each weekly.weekdays entry must be an integer from 1 (Monday) through 7 (Sunday).",
                location,
                "use integers 1..=7",
            ));
        }
        if !unique.insert(w) {
            return Err(ScheduleError::new(
                ScheduleErrorCode::InvalidRule,
                "unique weekdays without duplicates",
                format!("weekly.weekdays must not repeat weekday {w}."),
                location,
                "remove duplicate weekday numbers",
            ));
        }
    }
    Ok(unique.into_iter().collect())
}

/// Parse an `AtInput` without requiring it to be future (`domain.ts:897-925`).
pub fn parse_at_input(at: &AtInput, resolver: &dyn TimeZoneResolver) -> Result<i64, ScheduleError> {
    match at {
        AtInput::OffsetInstant(s) => parse_offset_instant(s),
        AtInput::Local(local) => {
            let parts = parse_local_calendar(&local.date, &local.time)?;
            let tz = resolver.canonicalize(&local.time_zone)?;
            resolver
                .resolve_local_instant(parts, &tz)?
                .ok_or_else(|| {
                    ScheduleError::new(
                        ScheduleErrorCode::InvalidRule,
                        "existing local wall-clock instant",
                        "The local at time does not exist in the selected time zone.",
                        "harness-schedule::domain::parse_at_input (upstream: packages/schedule/schedule/src/domain.ts:266-272)",
                        "choose a wall-clock time outside a DST spring-forward gap",
                    )
                })
        }
    }
}

/// Create a delayed one-shot `after` record (`domain.ts:836-861`).
pub fn create_after_schedule_record(
    id: ScheduleId,
    prompt: &str,
    after_seconds: i64,
    now_ms: i64,
    title: &str,
) -> Result<AfterScheduleRecord, ScheduleError> {
    let norm_prompt = schedule_prompt(prompt)?;
    if after_seconds <= 0 {
        return Err(ScheduleError::new(
            ScheduleErrorCode::InvalidRule,
            "positive integer after_seconds",
            "after_seconds must be a positive safe integer.",
            "harness-schedule::domain::create_after_schedule_record (upstream: packages/schedule/schedule/src/domain.ts:847-849)",
            "pass after_seconds >= 1",
        ));
    }
    let delay_ms = after_seconds.checked_mul(1_000).ok_or_else(|| {
        ScheduleError::new(
            ScheduleErrorCode::TimeOutOfRange,
            "delay within i64 millisecond range",
            "after_seconds overflowed millisecond arithmetic",
            "harness-schedule::domain::create_after_schedule_record",
            "use a smaller delay",
        )
    })?;
    let target = now_ms.checked_add(delay_ms).ok_or_else(|| {
        ScheduleError::new(
            ScheduleErrorCode::TimeOutOfRange,
            "target within i64 millisecond range",
            "after target overflowed",
            "harness-schedule::domain::create_after_schedule_record",
            "use a smaller delay",
        )
    })?;
    Ok(AfterScheduleRecord {
        id,
        title: schedule_title(title)?,
        prompt: norm_prompt,
        after_seconds: after_seconds as u64,
        scheduled_at: future_instant(target, now_ms)?,
    })
}

/// Create an absolute one-shot `at` record (`domain.ts:873-889`).
pub fn create_at_schedule_record(
    id: ScheduleId,
    prompt: &str,
    at: &AtInput,
    now_ms: i64,
    title: &str,
    resolver: &dyn TimeZoneResolver,
) -> Result<AtScheduleRecord, ScheduleError> {
    let norm_prompt = schedule_prompt(prompt)?;
    let epoch = parse_at_input(at, resolver)?;
    Ok(AtScheduleRecord {
        id,
        title: schedule_title(title)?,
        prompt: norm_prompt,
        scheduled_at: future_instant(epoch, now_ms)?,
    })
}

/// Create a fixed-rate `every` record enforcing `MIN_EVERY_INTERVAL_SECONDS` (`domain.ts:937-969`).
pub fn create_every_schedule_record(
    id: ScheduleId,
    prompt: &str,
    every_seconds: i64,
    now_ms: i64,
    title: &str,
) -> Result<EveryScheduleRecord, ScheduleError> {
    let norm_prompt = schedule_prompt(prompt)?;
    if every_seconds < MIN_EVERY_INTERVAL_SECONDS as i64 {
        return Err(ScheduleError::new(
            ScheduleErrorCode::FrequencyTooHigh,
            format!("every_seconds >= {MIN_EVERY_INTERVAL_SECONDS}"),
            format!("every_seconds must be at least {MIN_EVERY_INTERVAL_SECONDS}."),
            "harness-schedule::domain::create_every_schedule_record (upstream: packages/schedule/schedule/src/domain.ts:951-956)",
            format!("set every_seconds to at least {MIN_EVERY_INTERVAL_SECONDS}"),
        ));
    }
    let interval_ms = every_seconds.checked_mul(1_000).ok_or_else(|| {
        ScheduleError::new(
            ScheduleErrorCode::TimeOutOfRange,
            "interval within i64 millisecond range",
            "every_seconds overflowed millisecond arithmetic",
            "harness-schedule::domain::create_every_schedule_record",
            "use a smaller interval",
        )
    })?;
    let target = now_ms.checked_add(interval_ms).ok_or_else(|| {
        ScheduleError::new(
            ScheduleErrorCode::TimeOutOfRange,
            "target within i64 millisecond range",
            "every target overflowed",
            "harness-schedule::domain::create_every_schedule_record",
            "use a smaller interval",
        )
    })?;
    Ok(EveryScheduleRecord {
        id,
        title: schedule_title(title)?,
        prompt: norm_prompt,
        every_seconds: every_seconds as u64,
        scheduled_at: future_instant(target, now_ms)?,
    })
}

/// Next matching wall-clock target for daily/weekly rules (`domain.ts:716-733`).
fn next_matching_target<F>(
    time: LocalClockTime,
    time_zone: &str,
    now_ms: i64,
    matches: F,
    after_date: Option<CivilDate>,
    resolver: &dyn TimeZoneResolver,
) -> Result<Option<String>, ScheduleError>
where
    F: Fn(CivilDate) -> bool,
{
    let (local_now, _) = resolver.utc_to_local(now_ms, time_zone)?;
    let mut date = local_now.date;
    let last_date = LocalDateTime::from_utc_epoch_ms(MAX_FOUR_DIGIT_YEAR_MS)
        .date
        .add_days(1);
    if let Some(after) = after_date {
        if date <= after {
            date = after.add_days(1);
        }
    }
    while date <= last_date {
        if matches(date) {
            if let Some(target) =
                resolver.resolve_local_instant(LocalDateTime { date, time }, time_zone)?
            {
                if target > MAX_FOUR_DIGIT_YEAR_MS {
                    return Ok(None);
                }
                if target >= MIN_FOUR_DIGIT_YEAR_MS && target > now_ms {
                    return Ok(format_four_digit_year_instant(target));
                }
            }
        }
        date = date.add_days(1);
    }
    Ok(None)
}

/// Latest actual occurrence at or before `accepted_at_ms`, floored by `saved_target_ms`
/// (`domain.ts:736-751`).
fn latest_due_occurrence<F>(
    time_zone: &str,
    matches: F,
    time: LocalClockTime,
    accepted_at_ms: i64,
    saved_target_ms: i64,
    resolver: &dyn TimeZoneResolver,
) -> Result<i64, ScheduleError>
where
    F: Fn(CivilDate) -> bool,
{
    let mut date = LocalDateTime::from_utc_epoch_ms(accepted_at_ms)
        .date
        .add_days(1);
    let floor_date = CivilDate {
        year: 1,
        month: 1,
        day: 1,
    };
    while date >= floor_date {
        if matches(date) {
            if let Some(cand) =
                resolver.resolve_local_instant(LocalDateTime { date, time }, time_zone)?
            {
                if cand <= accepted_at_ms {
                    return Ok(cand.max(saved_target_ms));
                }
            }
        }
        if date == floor_date {
            break;
        }
        date = date.add_days(-1);
    }
    Ok(saved_target_ms)
}

/// Create a `daily` wall-clock record (`domain.ts:980-1000`).
pub fn create_daily_schedule_record(
    id: ScheduleId,
    prompt: &str,
    daily: &DailyInput,
    now_ms: i64,
    title: &str,
    resolver: &dyn TimeZoneResolver,
) -> Result<DailyScheduleRecord, ScheduleError> {
    let norm_prompt = schedule_prompt(prompt)?;
    let clock = parse_local_clock_time(&daily.time, "daily")?;
    let tz = resolver.canonicalize(&daily.time_zone)?;
    if !is_four_digit_year_instant(now_ms) {
        return Err(ScheduleError::new(
            ScheduleErrorCode::TimeOutOfRange,
            "four-digit-year creation time",
            "Daily creation time must be a representable four-digit-year UTC instant.",
            "harness-schedule::domain::create_daily_schedule_record (upstream: packages/schedule/schedule/src/domain.ts:992-994)",
            "supply a four-digit-year reference time",
        ));
    }
    let scheduled_at = next_matching_target(clock, &tz, now_ms, |_| true, None, resolver)?
        .ok_or_else(|| {
            ScheduleError::new(
                ScheduleErrorCode::TimeOutOfRange,
                "future daily occurrence within 0001-9999",
                "No future daily occurrence is representable as a four-digit-year UTC instant.",
                "harness-schedule::domain::create_daily_schedule_record",
                "choose an earlier reference time",
            )
        })?;
    Ok(DailyScheduleRecord {
        id,
        title: schedule_title(title)?,
        prompt: norm_prompt,
        time: clock.format_hms_ms(),
        time_zone: tz,
        scheduled_at,
    })
}

/// Create a `weekly` wall-clock record (`domain.ts:1030-1052`).
pub fn create_weekly_schedule_record(
    id: ScheduleId,
    prompt: &str,
    weekly: &WeeklyInput,
    now_ms: i64,
    title: &str,
    resolver: &dyn TimeZoneResolver,
) -> Result<WeeklyScheduleRecord, ScheduleError> {
    let norm_prompt = schedule_prompt(prompt)?;
    let clock = parse_local_clock_time(&weekly.time, "weekly")?;
    let tz = resolver.canonicalize(&weekly.time_zone)?;
    let weekdays = normalize_weekdays(&weekly.weekdays)?;
    if !is_four_digit_year_instant(now_ms) {
        return Err(ScheduleError::new(
            ScheduleErrorCode::TimeOutOfRange,
            "four-digit-year creation time",
            "Weekly creation time must be a representable four-digit-year UTC instant.",
            "harness-schedule::domain::create_weekly_schedule_record (upstream: packages/schedule/schedule/src/domain.ts:1042-1044)",
            "supply a four-digit-year reference time",
        ));
    }
    let scheduled_at = next_matching_target(
        clock,
        &tz,
        now_ms,
        |d| weekdays.contains(&d.iso_weekday()),
        None,
        resolver,
    )?
    .ok_or_else(|| {
        ScheduleError::new(
            ScheduleErrorCode::TimeOutOfRange,
            "future weekly occurrence within 0001-9999",
            "No future weekly occurrence is representable as a four-digit-year UTC instant.",
            "harness-schedule::domain::create_weekly_schedule_record",
            "choose an earlier reference time",
        )
    })?;
    Ok(WeeklyScheduleRecord {
        id,
        title: schedule_title(title)?,
        prompt: norm_prompt,
        time: clock.format_hms_ms(),
        time_zone: tz,
        weekdays,
        scheduled_at,
    })
}

/// Create a `cron` wall-clock record (`domain.ts:1064-1084`).
pub fn create_cron_schedule_record(
    id: ScheduleId,
    prompt: &str,
    cron: &CronInput,
    now_ms: i64,
    title: &str,
    resolver: &dyn TimeZoneResolver,
) -> Result<CronScheduleRecord, ScheduleError> {
    let norm_prompt = schedule_prompt(prompt)?;
    let parsed = parse_cron_expression(&cron.expression)?;
    let tz = resolver.canonicalize(&cron.time_zone)?;
    if !is_four_digit_year_instant(now_ms) {
        return Err(ScheduleError::new(
            ScheduleErrorCode::TimeOutOfRange,
            "four-digit-year creation time",
            "Cron creation time must be a representable four-digit-year UTC instant.",
            "harness-schedule::domain::create_cron_schedule_record (upstream: packages/schedule/schedule/src/domain.ts:1075-1077)",
            "supply a four-digit-year reference time",
        ));
    }
    let scheduled_at = next_cron_target(&parsed, &tz, now_ms, resolver)?.ok_or_else(|| {
        ScheduleError::new(
            ScheduleErrorCode::TimeOutOfRange,
            "future cron occurrence within 400-year horizon and 0001-9999",
            "No future cron occurrence is representable as a four-digit-year UTC instant.",
            "harness-schedule::domain::create_cron_schedule_record",
            "verify the cron expression matches a real calendar date",
        )
    })?;
    Ok(CronScheduleRecord {
        id,
        title: schedule_title(title)?,
        prompt: norm_prompt,
        expression: parsed.expression,
        time_zone: tz,
        scheduled_at,
    })
}

/// Dispatch typed [`ScheduleTiming`] into the matching record constructor (`update.ts:28-39`).
pub fn create_schedule_record(
    id: ScheduleId,
    title: &str,
    prompt: &str,
    timing: &ScheduleTiming,
    now_ms: i64,
    resolver: &dyn TimeZoneResolver,
) -> Result<ScheduleRecord, ScheduleError> {
    match timing {
        ScheduleTiming::After { after_seconds } => {
            create_after_schedule_record(id, prompt, *after_seconds, now_ms, title)
                .map(ScheduleRecord::After)
        }
        ScheduleTiming::At { at } => {
            create_at_schedule_record(id, prompt, at, now_ms, title, resolver)
                .map(ScheduleRecord::At)
        }
        ScheduleTiming::Every { every_seconds } => {
            create_every_schedule_record(id, prompt, *every_seconds, now_ms, title)
                .map(ScheduleRecord::Every)
        }
        ScheduleTiming::Daily { daily } => {
            create_daily_schedule_record(id, prompt, daily, now_ms, title, resolver)
                .map(ScheduleRecord::Daily)
        }
        ScheduleTiming::Weekly { weekly } => {
            create_weekly_schedule_record(id, prompt, weekly, now_ms, title, resolver)
                .map(ScheduleRecord::Weekly)
        }
        ScheduleTiming::Cron { cron } => {
            create_cron_schedule_record(id, prompt, cron, now_ms, title, resolver)
                .map(ScheduleRecord::Cron)
        }
        ScheduleTiming::RRule { .. } => Err(ScheduleError::new(
            ScheduleErrorCode::InvalidSelector,
            "supported timing kind (after, at, every, daily, weekly, cron)",
            "full RFC 5545 rrule evaluation is deferred in pure-std M2-031",
            "harness-schedule::domain::create_schedule_record",
            "use after, at, every, daily, weekly, or cron timing",
        )),
    }
}

/// Resolve one due fixed-rate `every` decision without enumerating missed occurrences
/// (`domain.ts:678-702`).
pub fn resolve_every_occurrence(
    record: &EveryScheduleRecord,
    accepted_at_ms: i64,
) -> Result<RecurringOccurrence, ScheduleError> {
    let location =
        "harness-schedule::domain::resolve_every_occurrence (upstream: packages/schedule/schedule/src/domain.ts:678-702)";
    if !is_four_digit_year_instant(accepted_at_ms) {
        return Err(ScheduleError::new(
            ScheduleErrorCode::CorruptScheduleLog,
            "four-digit-year acceptedAt",
            "every acceptedAt must be a representable four-digit-year instant",
            location,
            "supply a four-digit-year epoch timestamp",
        ));
    }
    let target = parse_canonical_utc_instant(&record.scheduled_at)?;
    let interval = i64::try_from(record.every_seconds)
        .ok()
        .and_then(|s| s.checked_mul(1_000))
        .filter(|&ms| ms > 0)
        .ok_or_else(|| {
            ScheduleError::new(
                ScheduleErrorCode::CorruptScheduleLog,
                "positive i64 interval milliseconds",
                "every interval milliseconds overflowed or non-positive",
                location,
                "use a bounded every_seconds value",
            )
        })?;
    if accepted_at_ms < target {
        return Err(ScheduleError::new(
            ScheduleErrorCode::CorruptScheduleLog,
            format!("acceptedAt >= scheduledAt ({})", record.scheduled_at),
            "every dispatch cannot precede the active scheduledAt",
            location,
            "dispatch only once acceptedAt reaches scheduledAt",
        ));
    }
    let steps = (accepted_at_ms - target) / interval;
    let occurrence = target
        .checked_add(steps.checked_mul(interval).unwrap_or(i64::MAX))
        .ok_or_else(|| {
            ScheduleError::new(
                ScheduleErrorCode::CorruptScheduleLog,
                "bounded occurrence timestamp",
                "every occurrence arithmetic overflowed",
                location,
                "check record interval and timestamps",
            )
        })?;
    let occurrence_at = format_four_digit_year_instant(occurrence).ok_or_else(|| {
        ScheduleError::new(
            ScheduleErrorCode::CorruptScheduleLog,
            "four-digit-year occurrence",
            "occurrence outside four-digit-year bounds",
            location,
            "keep schedule inside 0001-9999",
        )
    })?;
    let next_scheduled_at = occurrence
        .checked_add(interval)
        .and_then(format_four_digit_year_instant);
    Ok(RecurringOccurrence {
        occurrence_at,
        next_scheduled_at,
    })
}

/// Resolve one due `daily` decision (`domain.ts:781-790`).
pub fn resolve_daily_occurrence(
    record: &DailyScheduleRecord,
    accepted_at_ms: i64,
    resolver: &dyn TimeZoneResolver,
) -> Result<RecurringOccurrence, ScheduleError> {
    let location =
        "harness-schedule::domain::resolve_daily_occurrence (upstream: packages/schedule/schedule/src/domain.ts:781-790)";
    if !is_four_digit_year_instant(accepted_at_ms) {
        return Err(ScheduleError::new(
            ScheduleErrorCode::CorruptScheduleLog,
            "four-digit-year acceptedAt",
            "daily acceptedAt must be a representable four-digit-year instant",
            location,
            "supply a four-digit-year epoch timestamp",
        ));
    }
    let saved_target = parse_canonical_utc_instant(&record.scheduled_at)?;
    if accepted_at_ms < saved_target {
        return Err(ScheduleError::new(
            ScheduleErrorCode::CorruptScheduleLog,
            format!("acceptedAt >= scheduledAt ({})", record.scheduled_at),
            "daily dispatch cannot precede the active scheduledAt",
            location,
            "dispatch only once acceptedAt reaches scheduledAt",
        ));
    }
    let clock = parse_local_clock_time(&record.time, "daily")?;
    let occ = latest_due_occurrence(
        &record.time_zone,
        |_| true,
        clock,
        accepted_at_ms,
        saved_target,
        resolver,
    )?;
    let occurrence_at = format_four_digit_year_instant(occ).ok_or_else(|| {
        ScheduleError::new(
            ScheduleErrorCode::TimeOutOfRange,
            "four-digit-year occurrence",
            "daily occurrence out of bounds",
            location,
            "keep schedule inside 0001-9999",
        )
    })?;
    let (occ_local, _) = resolver.utc_to_local(occ, &record.time_zone)?;
    let next_scheduled_at = next_matching_target(
        clock,
        &record.time_zone,
        accepted_at_ms,
        |_| true,
        Some(occ_local.date),
        resolver,
    )?;
    Ok(RecurringOccurrence {
        occurrence_at,
        next_scheduled_at,
    })
}

/// Resolve one due `weekly` decision (`domain.ts:814-824`).
pub fn resolve_weekly_occurrence(
    record: &WeeklyScheduleRecord,
    accepted_at_ms: i64,
    resolver: &dyn TimeZoneResolver,
) -> Result<RecurringOccurrence, ScheduleError> {
    let location =
        "harness-schedule::domain::resolve_weekly_occurrence (upstream: packages/schedule/schedule/src/domain.ts:814-824)";
    if !is_four_digit_year_instant(accepted_at_ms) {
        return Err(ScheduleError::new(
            ScheduleErrorCode::CorruptScheduleLog,
            "four-digit-year acceptedAt",
            "weekly acceptedAt must be a representable four-digit-year instant",
            location,
            "supply a four-digit-year epoch timestamp",
        ));
    }
    let saved_target = parse_canonical_utc_instant(&record.scheduled_at)?;
    if accepted_at_ms < saved_target {
        return Err(ScheduleError::new(
            ScheduleErrorCode::CorruptScheduleLog,
            format!("acceptedAt >= scheduledAt ({})", record.scheduled_at),
            "weekly dispatch cannot precede the active scheduledAt",
            location,
            "dispatch only once acceptedAt reaches scheduledAt",
        ));
    }
    let clock = parse_local_clock_time(&record.time, "weekly")?;
    let weekdays = normalize_weekdays(&record.weekdays)?;
    let occ = latest_due_occurrence(
        &record.time_zone,
        |d| weekdays.contains(&d.iso_weekday()),
        clock,
        accepted_at_ms,
        saved_target,
        resolver,
    )?;
    let occurrence_at = format_four_digit_year_instant(occ).ok_or_else(|| {
        ScheduleError::new(
            ScheduleErrorCode::TimeOutOfRange,
            "four-digit-year occurrence",
            "weekly occurrence out of bounds",
            location,
            "keep schedule inside 0001-9999",
        )
    })?;
    let (occ_local, _) = resolver.utc_to_local(occ, &record.time_zone)?;
    let next_scheduled_at = next_matching_target(
        clock,
        &record.time_zone,
        accepted_at_ms,
        |d| weekdays.contains(&d.iso_weekday()),
        Some(occ_local.date),
        resolver,
    )?;
    Ok(RecurringOccurrence {
        occurrence_at,
        next_scheduled_at,
    })
}

/// Resolve one due `cron` decision (`domain.ts:832-836`).
pub fn resolve_cron_occurrence(
    record: &CronScheduleRecord,
    accepted_at_ms: i64,
    resolver: &dyn TimeZoneResolver,
) -> Result<RecurringOccurrence, ScheduleError> {
    let parsed = parse_cron_expression(&record.expression)?;
    let (occurrence_at, next_scheduled_at) = resolve_cron_decision(
        &parsed,
        &record.time_zone,
        &record.scheduled_at,
        accepted_at_ms,
        resolver,
    )?;
    Ok(RecurringOccurrence {
        occurrence_at,
        next_scheduled_at,
    })
}

/// Dispatch any recurring [`ScheduleRecord`] to its occurrence resolver (`domain.ts:848-856`).
pub fn resolve_recurring_occurrence(
    record: &ScheduleRecord,
    accepted_at_ms: i64,
    resolver: &dyn TimeZoneResolver,
) -> Result<RecurringOccurrence, ScheduleError> {
    match record {
        ScheduleRecord::Every(r) => resolve_every_occurrence(r, accepted_at_ms),
        ScheduleRecord::Daily(r) => resolve_daily_occurrence(r, accepted_at_ms, resolver),
        ScheduleRecord::Weekly(r) => resolve_weekly_occurrence(r, accepted_at_ms, resolver),
        ScheduleRecord::Cron(r) => resolve_cron_occurrence(r, accepted_at_ms, resolver),
        ScheduleRecord::After(_) | ScheduleRecord::At(_) => Err(ScheduleError::new(
            ScheduleErrorCode::InvalidRule,
            "recurring schedule record",
            format!("record kind `{}` is one-shot, not recurring", record.kind()),
            "harness-schedule::domain::resolve_recurring_occurrence",
            "resolve only every, daily, weekly, or cron records",
        )),
        ScheduleRecord::RRule(_) => Err(ScheduleError::new(
            ScheduleErrorCode::InvalidSelector,
            "supported recurring schedule record",
            "full RFC 5545 rrule evaluation is deferred in M2-031",
            "harness-schedule::domain::resolve_recurring_occurrence",
            "use every, daily, weekly, or cron",
        )),
    }
}

/// Render an instant in the record's authoritative time zone (`domain.ts:1314-1319`).
pub fn format_schedule_local_time(
    record: &ScheduleRecord,
    instant: &str,
    resolver: &dyn TimeZoneResolver,
) -> Result<String, ScheduleError> {
    let epoch_ms = parse_canonical_utc_instant(instant)?;
    let (local, offset_sec) = resolver.utc_to_local(epoch_ms, record.time_zone())?;
    Ok(format_local_with_offset(local, offset_sec))
}

pub(crate) fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Render model-visible single reminder framing (`domain.ts:1166-1176`).
pub fn render_reminder_framing(id: &ScheduleId, prompt: &str, scheduled_at: &str) -> String {
    [
        "[SCHEDULE REMINDER]".to_owned(),
        SCHEDULED_MESSAGE_FRAMING.to_owned(),
        format!("schedule_id_json: {}", json_escape(id.as_str())),
        format!("occurrence_at: {scheduled_at}"),
        format!("reminder_prompt_json: {}", json_escape(prompt)),
    ]
    .join("\n")
}

/// Render model-visible recurring reminder batch framing (`domain.ts:1183-1201`).
pub fn render_recurring_reminder_batch_framing(
    reminders: &[(&ScheduleId, &str, &str)],
) -> String {
    let items: Vec<String> = reminders
        .iter()
        .map(|(id, prompt, occ)| {
            format!(
                "{{\"schedule_id\":{},\"occurrence_at\":{},\"reminder_prompt\":{}}}",
                json_escape(id.as_str()),
                json_escape(occ),
                json_escape(prompt)
            )
        })
        .collect();
    [
        "[SCHEDULE REMINDER BATCH]".to_owned(),
        SCHEDULED_MESSAGE_FRAMING.to_owned(),
        format!("reminders_json: [{}]", items.join(",")),
    ]
    .join("\n")
}

/// Validate `ScheduleSessionCreateSpec` (`schedule/src/index.ts:169-179`).
pub fn validate_session_create_spec(spec: &ScheduleSessionCreateSpec) -> Result<(), ScheduleError> {
    let location =
        "harness-schedule::domain::validate_session_create_spec (upstream: packages/schedule/schedule/src/index.ts:169-179)";
    if spec.workspace_id.as_deref() == Some("")
        || spec.cwd.as_deref() == Some("")
        || spec.agent_preset.as_deref() == Some("")
    {
        return Err(ScheduleError::new(
            ScheduleErrorCode::InvalidRule,
            "non-empty workspaceId, cwd, and agentPreset when present",
            "target create workspaceId, cwd, and agentPreset must be non-empty when present.",
            location,
            "omit empty fields or provide non-empty values",
        ));
    }
    if spec.workspace_id.is_some() && spec.cwd.is_some() {
        return Err(ScheduleError::new(
            ScheduleErrorCode::InvalidRule,
            "at most one of workspaceId or cwd",
            "target create accepts workspaceId or cwd, not both.",
            location,
            "specify either workspaceId or cwd, not both",
        ));
    }
    Ok(())
}

/// Validate list pagination (`schedule/src/index.ts:144-151`).
pub fn resolve_list_page(request: &ScheduleListRequest) -> Result<(usize, usize), ScheduleError> {
    let limit = request.limit.unwrap_or(DEFAULT_LIST_LIMIT as i64);
    let offset = request.offset.unwrap_or(0);
    if !(1..=MAX_LIST_LIMIT as i64).contains(&limit) || offset < 0 {
        return Err(ScheduleError::new(
            ScheduleErrorCode::InvalidRule,
            format!("limit in 1..={MAX_LIST_LIMIT} and offset >= 0"),
            format!("limit must be 1-{MAX_LIST_LIMIT} and offset must be a non-negative integer."),
            "harness-schedule::domain::resolve_list_page (upstream: packages/schedule/schedule/src/index.ts:144-151)",
            format!("pass limit in 1..={MAX_LIST_LIMIT} and non-negative offset"),
        ));
    }
    Ok((limit as usize, offset as usize))
}

/// Deterministic catalog ordering (`schedule/src/index.ts:127-136`):
/// active first ordered ascending by `scheduled_at` then `id`; inactive ordered descending by
/// recency then ascending by `id`.
pub fn compare_entries(left: &ScheduleCatalogEntry, right: &ScheduleCatalogEntry) -> std::cmp::Ordering {
    let left_inactive = left.status != ScheduleStatus::Active;
    let right_inactive = right.status != ScheduleStatus::Active;
    left_inactive.cmp(&right_inactive).then_with(|| {
        if !left_inactive {
            left.record
                .scheduled_at()
                .cmp(right.record.scheduled_at())
                .then_with(|| left.record.id().cmp(right.record.id()))
        } else {
            let lr = left
                .last_delivery
                .as_ref()
                .map(|d| d.delivered_at.as_str())
                .or(left.updated_at.as_deref())
                .or(left.created_at.as_deref())
                .unwrap_or(left.record.scheduled_at());
            let rr = right
                .last_delivery
                .as_ref()
                .map(|d| d.delivered_at.as_str())
                .or(right.updated_at.as_deref())
                .or(right.created_at.as_deref())
                .unwrap_or(right.record.scheduled_at());
            rr.cmp(lr)
                .then_with(|| left.record.id().cmp(right.record.id()))
        }
    })
}

/// Pure in-memory Host task store with injected clock & time-zone resolver, CAS `expectedUpdatedAt`,
/// and append-only audit log (Invariants #1 & #3).
pub struct InMemoryScheduleStore {
    inner: Mutex<StoreInner>,
    clock: Arc<dyn Fn() -> i64 + Send + Sync>,
    resolver: Arc<dyn TimeZoneResolver>,
    new_session_interval_seconds: u64,
}

struct StoreInner {
    next_seq: u64,
    next_session_seq: u64,
    tasks: BTreeMap<ScheduleId, ScheduleCatalogEntry>,
    audit: Vec<ScheduleAuditEvent>,
}

/// Explicit consuming handle to close a pure schedule store and inspect its audit trail (Invariant #4).
#[must_use = "hold or explicitly call `.close()` on ScheduleStoreGuard"]
pub struct ScheduleStoreGuard {
    store: Arc<InMemoryScheduleStore>,
}

impl ScheduleStoreGuard {
    pub fn store(&self) -> &Arc<InMemoryScheduleStore> {
        &self.store
    }

    /// Consume this guard and return a snapshot of all recorded append-only audit events.
    pub fn close(self) -> Vec<ScheduleAuditEvent> {
        self.store.audit_events()
    }
}

impl InMemoryScheduleStore {
    pub fn new(
        clock: Arc<dyn Fn() -> i64 + Send + Sync>,
        resolver: Arc<dyn TimeZoneResolver>,
        new_session_interval_seconds: u64,
    ) -> ScheduleStoreGuard {
        let store = Arc::new(Self {
            inner: Mutex::new(StoreInner {
                next_seq: 0,
                next_session_seq: 0,
                tasks: BTreeMap::new(),
                audit: Vec::new(),
            }),
            clock,
            resolver,
            new_session_interval_seconds: new_session_interval_seconds.max(MIN_EVERY_INTERVAL_SECONDS),
        });
        ScheduleStoreGuard { store }
    }

    pub fn resolver(&self) -> &dyn TimeZoneResolver {
        self.resolver.as_ref()
    }

    pub fn new_session_interval_seconds(&self) -> u64 {
        self.new_session_interval_seconds
    }

    pub fn audit_events(&self) -> Vec<ScheduleAuditEvent> {
        self.inner
            .lock()
            .expect("InMemoryScheduleStore mutex poisoned")
            .audit
            .clone()
    }

    /// Create one scheduled task using the injected clock (`schedule/src/index.ts:436-463`).
    pub fn create(
        &self,
        request: ScheduleCreateRequest,
        actor_session_id: Option<&SessionId>,
    ) -> Result<ScheduleCatalogEntry, ScheduleError> {
        let now_ms = (self.clock)();
        let created_at = format_four_digit_year_instant(now_ms).ok_or_else(|| {
            ScheduleError::new(
                ScheduleErrorCode::TimeOutOfRange,
                "four-digit-year clock instant",
                format!("clock returned out-of-range epoch {now_ms}"),
                "harness-schedule::domain::InMemoryScheduleStore::create",
                "inject a valid four-digit-year epoch-ms clock",
            )
        })?;

        let mut g = self.inner.lock().expect("InMemoryScheduleStore mutex poisoned");
        g.next_seq = g.next_seq.saturating_add(1);
        let id = ScheduleId::new(format!("schedule-{}", g.next_seq))?;
        let record = create_schedule_record(
            id.clone(),
            &request.title,
            &request.prompt,
            &request.timing,
            now_ms,
            self.resolver.as_ref(),
        )?;
        let target_req = request.target.unwrap_or_else(|| ScheduleTargetRequest::NewOnce {
            create: ScheduleSessionCreateSpec::default(),
        });
        let target = materialize_target(&mut g, target_req)?;
        let mut involved = Vec::new();
        if let Some(actor) = actor_session_id {
            involved.push(actor.clone());
        }
        if let ScheduleTarget::Session { ref session_id }
        | ScheduleTarget::NewOnce { ref session_id, .. } = target
        {
            if !involved.contains(session_id) {
                involved.push(session_id.clone());
            }
        }
        let entry = ScheduleCatalogEntry {
            record,
            target,
            involved_session_ids: involved,
            status: ScheduleStatus::Active,
            created_at: Some(created_at.clone()),
            updated_at: Some(created_at.clone()),
            last_delivery: None,
        };
        g.tasks.insert(id.clone(), entry.clone());
        g.audit.push(ScheduleAuditEvent::Created { id, at: created_at });
        Ok(entry)
    }

    /// List one sorted page of tasks (`schedule/src/index.ts:471-477`).
    pub fn list(&self, request: &ScheduleListRequest) -> Result<ScheduleListResult, ScheduleError> {
        let (limit, offset) = resolve_list_page(request)?;
        let g = self.inner.lock().expect("InMemoryScheduleStore mutex poisoned");
        let mut entries: Vec<ScheduleCatalogEntry> = g
            .tasks
            .values()
            .filter(|e| {
                request
                    .active
                    .is_none_or(|want| (e.status == ScheduleStatus::Active) == want)
            })
            .cloned()
            .collect();
        entries.sort_by(compare_entries);
        let total = entries.len();
        let start = offset.min(total);
        let end = start.saturating_add(limit).min(total);
        let items = entries[start..end].to_vec();
        let shown = items.len();
        Ok(ScheduleListResult {
            items,
            shown,
            total,
            limit,
            offset,
        })
    }

    /// View one task by id (`schedule/src/index.ts:505-509`).
    pub fn view(&self, id: &ScheduleId) -> Option<ScheduleCatalogEntry> {
        self.inner
            .lock()
            .expect("InMemoryScheduleStore mutex poisoned")
            .tasks
            .get(id)
            .cloned()
    }

    /// Update or delete one task with optimistic `expectedUpdatedAt` CAS (`schedule/src/index.ts:588-625`).
    pub fn edit(
        &self,
        request: ScheduleEditRequest,
        actor_session_id: Option<&SessionId>,
    ) -> Result<ScheduleEditResult, ScheduleError> {
        let now_ms = (self.clock)();
        let mut g = self.inner.lock().expect("InMemoryScheduleStore mutex poisoned");
        match request {
            ScheduleEditRequest::Delete {
                id,
                expected_updated_at,
            } => {
                let Some(current) = g.tasks.get(&id) else {
                    return Ok(ScheduleEditResult::NotFound { id });
                };
                if let Some(expected) = expected_updated_at {
                    if current.updated_at.as_deref() != Some(expected.as_str()) {
                        return Ok(ScheduleEditResult::Conflict { id });
                    }
                }
                // A5 (batch12 Advisory): out-of-range clock fails closed —
                // never delete with an empty audit timestamp.
                let at = format_four_digit_year_instant(now_ms).ok_or_else(|| {
                    ScheduleError::new(
                        ScheduleErrorCode::TimeOutOfRange,
                        "four-digit-year clock instant",
                        format!("clock returned out-of-range epoch {now_ms}"),
                        "harness-schedule::domain::InMemoryScheduleStore::edit (delete)",
                        "inject a valid four-digit-year epoch-ms clock",
                    )
                })?;
                g.tasks.remove(&id);
                g.audit.push(ScheduleAuditEvent::Deleted {
                    id: id.clone(),
                    at,
                });
                Ok(ScheduleEditResult::Deleted { id })
            }
            ScheduleEditRequest::Update {
                id,
                patch,
                expected_updated_at,
            } => {
                if patch.is_empty() {
                    return Err(ScheduleError::new(
                        ScheduleErrorCode::InvalidRule,
                        "non-empty update patch",
                        "An update patch requires at least one field.",
                        "harness-schedule::domain::InMemoryScheduleStore::edit",
                        "provide at least one of title, prompt, timing, target, or active",
                    ));
                }
                let Some(current) = g.tasks.get(&id).cloned() else {
                    return Ok(ScheduleEditResult::NotFound { id });
                };
                if let Some(expected) = expected_updated_at {
                    if current.updated_at.as_deref() != Some(expected.as_str()) {
                        return Ok(ScheduleEditResult::Conflict { id });
                    }
                }
                let next_title = schedule_title(
                    patch.title.as_deref().unwrap_or(current.record.title()),
                )?;
                let next_prompt = schedule_prompt(
                    patch.prompt.as_deref().unwrap_or(current.record.prompt()),
                )?;
                let resume = patch.active == Some(true);
                let next_record = if let Some(ref timing) = patch.timing {
                    create_schedule_record(
                        id.clone(),
                        &next_title,
                        &next_prompt,
                        timing,
                        now_ms,
                        self.resolver.as_ref(),
                    )?
                } else if resume {
                    let current_timing = timing_of(&current.record);
                    create_schedule_record(
                        id.clone(),
                        &next_title,
                        &next_prompt,
                        &current_timing,
                        now_ms,
                        self.resolver.as_ref(),
                    )
                    .map_err(|e| {
                        if e.code == ScheduleErrorCode::NotFuture {
                            ScheduleError::new(
                                ScheduleErrorCode::NotFuture,
                                "future occurrence to resume",
                                "This task has no future occurrence. Set a future schedule before resuming it.",
                                "harness-schedule::domain::InMemoryScheduleStore::edit",
                                "supply a new future timing when resuming",
                            )
                        } else {
                            e
                        }
                    })?
                } else {
                    with_title_and_prompt(&current.record, next_title, next_prompt)
                };
                let next_target = match patch.target {
                    Some(req) => materialize_target(&mut g, req)?,
                    None => current.target.clone(),
                };
                let next_status = match patch.active {
                    Some(false) => ScheduleStatus::Paused,
                    Some(true) => ScheduleStatus::Active,
                    None if patch.timing.is_some() && current.status == ScheduleStatus::Ended => {
                        ScheduleStatus::Active
                    }
                    None => current.status,
                };
                // Strictly advance updatedAt even across clock rollback (`schedule/src/index.ts:199-201`)
                let prev_ms = current
                    .updated_at
                    .as_deref()
                    .and_then(|s| parse_canonical_utc_instant(s).ok())
                    .map(|m| m + 1)
                    .unwrap_or(now_ms);
                let updated_at = format_four_digit_year_instant(now_ms.max(prev_ms)).ok_or_else(
                    || {
                        ScheduleError::new(
                            ScheduleErrorCode::TimeOutOfRange,
                            "four-digit-year updatedAt",
                            "updatedAt overflowed four-digit-year range",
                            "harness-schedule::domain::InMemoryScheduleStore::edit",
                            "use a valid clock instant",
                        )
                    },
                )?;
                let mut involved = current.involved_session_ids.clone();
                if let Some(actor) = actor_session_id {
                    if !involved.contains(actor) {
                        involved.push(actor.clone());
                    }
                }
                if let ScheduleTarget::Session { ref session_id }
                | ScheduleTarget::NewOnce { ref session_id, .. } = next_target
                {
                    if !involved.contains(session_id) {
                        involved.push(session_id.clone());
                    }
                }
                let updated = ScheduleCatalogEntry {
                    record: next_record,
                    target: next_target,
                    involved_session_ids: involved,
                    status: next_status,
                    created_at: current.created_at,
                    updated_at: Some(updated_at.clone()),
                    last_delivery: current.last_delivery,
                };
                g.tasks.insert(id.clone(), updated.clone());
                g.audit.push(ScheduleAuditEvent::Updated {
                    id,
                    at: updated_at,
                });
                Ok(ScheduleEditResult::Updated(updated))
            }
        }
    }
}

fn materialize_target(
    g: &mut StoreInner,
    request: ScheduleTargetRequest,
) -> Result<ScheduleTarget, ScheduleError> {
    match request {
        ScheduleTargetRequest::Session { session_id } => Ok(ScheduleTarget::Session { session_id }),
        ScheduleTargetRequest::NewOnce { create } => {
            validate_session_create_spec(&create)?;
            g.next_session_seq = g.next_session_seq.saturating_add(1);
            let session_id = SessionId::new(format!("session-schedule-{}", g.next_session_seq))
                .expect("non-empty synthetic session id");
            Ok(ScheduleTarget::NewOnce { session_id, create })
        }
        ScheduleTargetRequest::New { create } => {
            validate_session_create_spec(&create)?;
            Ok(ScheduleTarget::New { create })
        }
    }
}

fn timing_of(record: &ScheduleRecord) -> ScheduleTiming {
    match record {
        ScheduleRecord::After(r) => ScheduleTiming::At {
            at: AtInput::OffsetInstant(r.scheduled_at.clone()),
        },
        ScheduleRecord::At(r) => ScheduleTiming::At {
            at: AtInput::OffsetInstant(r.scheduled_at.clone()),
        },
        ScheduleRecord::Every(r) => ScheduleTiming::Every {
            every_seconds: r.every_seconds as i64,
        },
        ScheduleRecord::Daily(r) => ScheduleTiming::Daily {
            daily: DailyInput {
                time: r.time.clone(),
                time_zone: r.time_zone.clone(),
            },
        },
        ScheduleRecord::Weekly(r) => ScheduleTiming::Weekly {
            weekly: WeeklyInput {
                time: r.time.clone(),
                time_zone: r.time_zone.clone(),
                weekdays: r.weekdays.clone(),
            },
        },
        ScheduleRecord::Cron(r) => ScheduleTiming::Cron {
            cron: CronInput {
                expression: r.expression.clone(),
                time_zone: r.time_zone.clone(),
            },
        },
        ScheduleRecord::RRule(r) => ScheduleTiming::RRule {
            rrule: r.rrule.clone(),
        },
    }
}

fn with_title_and_prompt(record: &ScheduleRecord, title: String, prompt: String) -> ScheduleRecord {
    match record.clone() {
        ScheduleRecord::After(mut r) => {
            r.title = title;
            r.prompt = prompt;
            ScheduleRecord::After(r)
        }
        ScheduleRecord::At(mut r) => {
            r.title = title;
            r.prompt = prompt;
            ScheduleRecord::At(r)
        }
        ScheduleRecord::Every(mut r) => {
            r.title = title;
            r.prompt = prompt;
            ScheduleRecord::Every(r)
        }
        ScheduleRecord::Daily(mut r) => {
            r.title = title;
            r.prompt = prompt;
            ScheduleRecord::Daily(r)
        }
        ScheduleRecord::Weekly(mut r) => {
            r.title = title;
            r.prompt = prompt;
            ScheduleRecord::Weekly(r)
        }
        ScheduleRecord::Cron(mut r) => {
            r.title = title;
            r.prompt = prompt;
            ScheduleRecord::Cron(r)
        }
        ScheduleRecord::RRule(mut r) => {
            r.title = title;
            r.prompt = prompt;
            ScheduleRecord::RRule(r)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::time::{parse_offset_instant, FixedTimeZoneResolver};
    use crate::types::LocalAtInput;

    #[test]
    fn validates_all_six_timing_kinds_with_injected_now() {
        let resolver = FixedTimeZoneResolver::new();
        // 2026-09-01 is Tuesday (ISO weekday 2)
        let now = parse_offset_instant("2026-09-01T08:00:00Z").unwrap();
        let id = ScheduleId::new("sched-1").unwrap();

        // Title validation
        assert_eq!(
            schedule_title("   ").unwrap_err().code,
            ScheduleErrorCode::InvalidPrompt
        );
        assert_eq!(
            schedule_title(&"a".repeat(121)).unwrap_err().code,
            ScheduleErrorCode::InvalidPrompt
        );

        // after
        let after = create_after_schedule_record(id.clone(), "ping", 90, now, "Ping").unwrap();
        assert_eq!(after.scheduled_at, "2026-09-01T08:01:30.000Z");
        assert_eq!(
            create_after_schedule_record(id.clone(), "ping", 0, now, "Ping")
                .unwrap_err()
                .code,
            ScheduleErrorCode::InvalidRule
        );

        // at (offset & local; past rejected with NotFuture)
        let at_past = AtInput::OffsetInstant("2026-09-01T08:00:00Z".to_owned());
        assert_eq!(
            create_at_schedule_record(id.clone(), "past", &at_past, now, "Past", &resolver)
                .unwrap_err()
                .code,
            ScheduleErrorCode::NotFuture
        );
        let at_local = AtInput::Local(LocalAtInput {
            date: "2026-09-01".to_owned(),
            time: "17:00:00".to_owned(),
            time_zone: "Etc/GMT-8".to_owned(), // UTC+8 -> 09:00:00Z
        });
        let at_rec =
            create_at_schedule_record(id.clone(), "later", &at_local, now, "Later", &resolver)
                .unwrap();
        assert_eq!(at_rec.scheduled_at, "2026-09-01T09:00:00.000Z");

        // every (below 60s -> FrequencyTooHigh)
        assert_eq!(
            create_every_schedule_record(id.clone(), "fast", 59, now, "Fast")
                .unwrap_err()
                .code,
            ScheduleErrorCode::FrequencyTooHigh
        );
        let every = create_every_schedule_record(id.clone(), "poll", 300, now, "Poll").unwrap();
        assert_eq!(every.scheduled_at, "2026-09-01T08:05:00.000Z");

        // daily (same day if strictly after now, else next day)
        let daily = create_daily_schedule_record(
            id.clone(),
            "standup",
            &DailyInput {
                time: "07:30:00".to_owned(),
                time_zone: "UTC".to_owned(),
            },
            now,
            "Standup",
            &resolver,
        )
        .unwrap();
        assert_eq!(daily.time, "07:30:00.000");
        assert_eq!(daily.scheduled_at, "2026-09-02T07:30:00.000Z");

        // weekly (duplicates rejected; next Thu = 2026-09-03)
        assert_eq!(
            create_weekly_schedule_record(
                id.clone(),
                "dup",
                &WeeklyInput {
                    time: "09:00:00".to_owned(),
                    time_zone: "UTC".to_owned(),
                    weekdays: vec![4, 4],
                },
                now,
                "Dup",
                &resolver,
            )
            .unwrap_err()
            .code,
            ScheduleErrorCode::InvalidRule
        );
        let weekly = create_weekly_schedule_record(
            id.clone(),
            "sync",
            &WeeklyInput {
                time: "09:00:00".to_owned(),
                time_zone: "UTC".to_owned(),
                weekdays: vec![4, 1],
            },
            now,
            "Weekly Sync",
            &resolver,
        )
        .unwrap();
        assert_eq!(weekly.weekdays, vec![1, 4]);
        assert_eq!(weekly.scheduled_at, "2026-09-03T09:00:00.000Z");

        // cron
        let cron = create_cron_schedule_record(
            id,
            "report",
            &CronInput {
                expression: "0 9 * * 1-5".to_owned(),
                time_zone: "UTC".to_owned(),
            },
            now,
            "Report",
            &resolver,
        )
        .unwrap();
        assert_eq!(cron.scheduled_at, "2026-09-01T09:00:00.000Z");
    }

    #[test]
    fn occurrence_resolvers_skip_backlogs_deterministically() {
        let resolver = FixedTimeZoneResolver::new();
        let now = parse_offset_instant("2026-09-01T08:00:00Z").unwrap();
        let id = ScheduleId::new("sched-occ").unwrap();

        // every: 5-min cadence starting 08:05, resolved at 08:17 -> latest due 08:15, next 08:20
        let every = create_every_schedule_record(id.clone(), "tick", 300, now, "Tick").unwrap();
        let at_0817 = parse_offset_instant("2026-09-01T08:17:00Z").unwrap();
        let ev_occ = resolve_every_occurrence(&every, at_0817).unwrap();
        assert_eq!(ev_occ.occurrence_at, "2026-09-01T08:15:00.000Z");
        assert_eq!(
            ev_occ.next_scheduled_at.as_deref(),
            Some("2026-09-01T08:20:00.000Z")
        );

        // daily: missed 3 days -> delivers latest due only (Sep 4) and schedules Sep 5
        let daily = create_daily_schedule_record(
            id.clone(),
            "daily",
            &DailyInput {
                time: "09:00:00".to_owned(),
                time_zone: "UTC".to_owned(),
            },
            now,
            "Daily",
            &resolver,
        )
        .unwrap();
        let sep4_10am = parse_offset_instant("2026-09-04T10:00:00Z").unwrap();
        let d_occ = resolve_daily_occurrence(&daily, sep4_10am, &resolver).unwrap();
        assert_eq!(d_occ.occurrence_at, "2026-09-04T09:00:00.000Z");
        assert_eq!(
            d_occ.next_scheduled_at.as_deref(),
            Some("2026-09-05T09:00:00.000Z")
        );

        // weekly: Mon & Thu at 09:00, resolved on Tue Sep 8 -> latest due Mon Sep 7, next Thu Sep 10
        let weekly = create_weekly_schedule_record(
            id,
            "weekly",
            &WeeklyInput {
                time: "09:00:00".to_owned(),
                time_zone: "UTC".to_owned(),
                weekdays: vec![1, 4],
            },
            now,
            "Weekly",
            &resolver,
        )
        .unwrap();
        let sep8_noon = parse_offset_instant("2026-09-08T12:00:00Z").unwrap();
        let w_occ = resolve_weekly_occurrence(&weekly, sep8_noon, &resolver).unwrap();
        assert_eq!(w_occ.occurrence_at, "2026-09-07T09:00:00.000Z");
        assert_eq!(
            w_occ.next_scheduled_at.as_deref(),
            Some("2026-09-10T09:00:00.000Z")
        );
    }

    #[test]
    fn reminder_framing_matches_upstream_json_escaped_format() {
        let id = ScheduleId::new("sched-1").unwrap();
        let single = render_reminder_framing(&id, "Check \"build\"", "2026-09-01T09:00:00.000Z");
        assert!(single.starts_with("[SCHEDULE REMINDER]\nThis is a scheduled message from the user\n"));
        assert!(single.contains(r#"reminder_prompt_json: "Check \"build\"""#));

        let batch =
            render_recurring_reminder_batch_framing(&[(&id, "Check", "2026-09-01T09:00:00.000Z")]);
        assert!(batch.starts_with("[SCHEDULE REMINDER BATCH]\n"));
        assert!(batch.contains(r#""schedule_id":"sched-1""#));
    }

    #[test]
    fn delete_with_out_of_range_clock_fails_closed_and_keeps_task() {
        // A5: Delete must not swallow an out-of-range timestamp into an
        // empty audit `at` while still deleting the task.
        use std::sync::atomic::{AtomicI64, Ordering};
        let now = parse_offset_instant("2026-09-01T08:00:00Z").unwrap();
        let clock = Arc::new(AtomicI64::new(now));
        let clock_c = Arc::clone(&clock);
        let guard = InMemoryScheduleStore::new(
            Arc::new(move || clock_c.load(Ordering::SeqCst)),
            Arc::new(FixedTimeZoneResolver::new()),
            120,
        );
        let store = guard.store();
        let entry = store
            .create(
                ScheduleCreateRequest {
                    title: "Morning check".to_owned(),
                    prompt: "Summarize".to_owned(),
                    timing: ScheduleTiming::Daily { daily: DailyInput {
                        time: "09:00:00".to_owned(),
                        time_zone: "UTC".to_owned(),
                    } },
                    target: None,
                },
                None,
            )
            .unwrap();
        let id = entry.record.id().clone();
        let audit_before = store.audit_events().len();

        // Clock jumps out of four-digit-year range: delete fails closed.
        clock.store(crate::time::MAX_FOUR_DIGIT_YEAR_MS + 1, Ordering::SeqCst);
        let err = store
            .edit(
                ScheduleEditRequest::Delete {
                    id: id.clone(),
                    expected_updated_at: None,
                },
                None,
            )
            .unwrap_err();
        assert_eq!(err.code, ScheduleErrorCode::TimeOutOfRange);
        assert!(store.view(&id).is_some(), "task must survive failed delete");
        assert_eq!(store.audit_events().len(), audit_before, "no audit entry on failure");

        // Back in range: delete succeeds with a real audit timestamp.
        clock.store(now, Ordering::SeqCst);
        let deleted = store
            .edit(
                ScheduleEditRequest::Delete {
                    id: id.clone(),
                    expected_updated_at: None,
                },
                None,
            )
            .unwrap();
        assert_eq!(deleted, ScheduleEditResult::Deleted { id });
        assert!(matches!(
            store.audit_events().last(),
            Some(ScheduleAuditEvent::Deleted { at, .. }) if !at.is_empty()
        ));
    }
}
