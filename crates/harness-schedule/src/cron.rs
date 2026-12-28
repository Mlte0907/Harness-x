//! Strict five-field Vixie Cron parsing, canonicalization, and bounded occurrence arithmetic.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/util/time/src/cron.ts:1-492` (`CRON_SEARCH_HORIZON_YEARS`,
//!     `parseCronField`, `encodeCronField`, `encodeStarCronField`, `parseCronExpression`,
//!     `cronDateMatch`, `nextCronTarget`, `latestCronOccurrence`, `Cron`)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `AGENTS.md` §4 Invariant #3 (pure `std`, injected `now`/`accepted_at` & `TimeZoneResolver`,
//!     bounded 400-year search horizon)

use std::collections::BTreeSet;

use crate::error::{ScheduleError, ScheduleErrorCode};
use crate::time::{
    format_four_digit_year_instant, is_four_digit_year_instant, parse_canonical_utc_instant,
    CivilDate, LocalClockTime, LocalDateTime, TimeZoneResolver, MAX_FOUR_DIGIT_YEAR_MS,
    MIN_FOUR_DIGIT_YEAR_MS,
};

/// Gregorian calendar repetition horizon bounding forward and backward searches (`cron.ts:8`).
pub const CRON_SEARCH_HORIZON_YEARS: i32 = 400;

#[derive(Debug, Clone, Copy)]
struct CronFieldSpec {
    name: &'static str,
    min: u8,
    max: u8,
    canonical_max: u8,
}

const CRON_FIELDS: [CronFieldSpec; 5] = [
    CronFieldSpec {
        name: "minute",
        min: 0,
        max: 59,
        canonical_max: 59,
    },
    CronFieldSpec {
        name: "hour",
        min: 0,
        max: 23,
        canonical_max: 23,
    },
    CronFieldSpec {
        name: "day-of-month",
        min: 1,
        max: 31,
        canonical_max: 31,
    },
    CronFieldSpec {
        name: "month",
        min: 1,
        max: 12,
        canonical_max: 12,
    },
    CronFieldSpec {
        name: "day-of-week",
        min: 0,
        max: 7,
        canonical_max: 6,
    },
];

struct ParsedField {
    values: Vec<u8>,
    canonical: String,
    star: bool,
}

/// Parsed five-field Vixie Cron rule (`cron.ts:242-259`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CronFields {
    pub expression: String,
    pub minutes: Vec<u8>,
    pub hours: Vec<u8>,
    pub days_of_month: Vec<u8>,
    pub months: Vec<u8>,
    pub days_of_week: Vec<u8>,
    pub day_of_month_star: bool,
    pub day_of_week_star: bool,
}

fn syntax_err(found: impl Into<String>) -> ScheduleError {
    ScheduleError::new(
        ScheduleErrorCode::InvalidRule,
        "valid five-field Vixie cron expression",
        found,
        "harness-schedule::cron::parse_cron_expression (upstream: packages/util/time/src/cron.ts:261-289)",
        "supply five fields: `minute hour day-of-month month day-of-week`",
    )
}

fn parse_u8_val(text: &str, spec: CronFieldSpec) -> Result<u8, ScheduleError> {
    if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
        return Err(syntax_err(format!(
            "cron.expression {} field value {text:?} is not an integer",
            spec.name
        )));
    }
    let val = text
        .parse::<u16>()
        .map_err(|_| syntax_err(format!("cron.expression {} value {text} overflowed", spec.name)))?;
    if val < spec.min as u16 || val > spec.max as u16 {
        return Err(syntax_err(format!(
            "cron.expression {} field value {text} is outside {}-{}.",
            spec.name, spec.min, spec.max
        )));
    }
    Ok(val as u8)
}

fn parse_step(text: &str, spec: CronFieldSpec) -> Result<u8, ScheduleError> {
    if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
        return Err(syntax_err(format!(
            "cron.expression {} field step must be a positive integer.",
            spec.name
        )));
    }
    let step = text.parse::<u16>().map_err(|_| {
        syntax_err(format!(
            "cron.expression {} field step must be a positive integer.",
            spec.name
        ))
    })?;
    if step < 1 {
        return Err(syntax_err(format!(
            "cron.expression {} field step must be a positive integer.",
            spec.name
        )));
    }
    Ok(step.min(255) as u8)
}

fn cron_field_values(raw: &str, spec: CronFieldSpec) -> Result<Vec<u8>, ScheduleError> {
    let mut matched = BTreeSet::new();
    for element in raw.split(',') {
        if element.is_empty() {
            return Err(syntax_err(format!(
                "cron.expression {} field must not contain an empty list element.",
                spec.name
            )));
        }
        if element == "*" {
            for v in spec.min..=spec.max {
                matched.insert(v);
            }
            continue;
        }
        if let Some(step_text) = element.strip_prefix("*/") {
            let step = parse_step(step_text, spec)?;
            let mut v = spec.min as u16;
            while v <= spec.max as u16 {
                matched.insert(v as u8);
                v += step as u16;
            }
            continue;
        }
        if element.starts_with('*') {
            return Err(syntax_err(format!(
                "cron.expression {} field element {element:?} is invalid",
                spec.name
            )));
        }
        let (range_part, step_part) = match element.split_once('/') {
            Some((r, s)) => (r, Some(s)),
            None => (element, None),
        };
        if let Some((start_s, end_s)) = range_part.split_once('-') {
            let start = parse_u8_val(start_s, spec)?;
            let end = parse_u8_val(end_s, spec)?;
            if start > end {
                return Err(syntax_err(format!(
                    "cron.expression {} field range {start}-{end} is inverted.",
                    spec.name
                )));
            }
            let step = match step_part {
                Some(s) => parse_step(s, spec)?,
                None => 1,
            };
            let mut v = start as u16;
            while v <= end as u16 {
                matched.insert(v as u8);
                v += step as u16;
            }
        } else {
            if step_part.is_some() {
                return Err(syntax_err(format!(
                    "cron.expression {} field element {element:?} cannot step a single value",
                    spec.name
                )));
            }
            let v = parse_u8_val(range_part, spec)?;
            matched.insert(v);
        }
    }

    let mut folded = BTreeSet::new();
    for v in matched {
        if spec.canonical_max != spec.max && v == spec.max {
            folded.insert(spec.min);
        } else {
            folded.insert(v);
        }
    }
    Ok(folded.into_iter().collect())
}

fn encode_cron_field(values: &[u8]) -> String {
    if values.len() == 1 {
        return values[0].to_string();
    }
    let first = values[0];
    let last = *values.last().expect("non-empty");
    let step = values[1] - first;
    let uniform = values.windows(2).all(|w| w[1] - w[0] == step);
    if uniform {
        return if step == 1 {
            format!("{first}-{last}")
        } else {
            format!("{first}-{last}/{step}")
        };
    }
    let mut parts = Vec::new();
    let mut run_start = first;
    for i in 1..values.len() {
        let curr = values[i];
        let prev = values[i - 1];
        if curr == prev + 1 {
            continue;
        }
        parts.push(if run_start == prev {
            run_start.to_string()
        } else {
            format!("{run_start}-{prev}")
        });
        run_start = curr;
    }
    let final_v = *values.last().expect("non-empty");
    parts.push(if run_start == final_v {
        run_start.to_string()
    } else {
        format!("{run_start}-{final_v}")
    });
    parts.join(",")
}

fn star_walk(spec: CronFieldSpec, step: u8) -> Vec<u8> {
    let mut walked = BTreeSet::new();
    let mut v = spec.min as u16;
    while v <= spec.max as u16 {
        let u = v as u8;
        if spec.canonical_max != spec.max && u == spec.max {
            walked.insert(spec.min);
        } else {
            walked.insert(u);
        }
        v += step as u16;
    }
    walked.into_iter().collect()
}

fn encode_star_cron_field(values: &[u8], spec: CronFieldSpec) -> String {
    if values.len() == (spec.canonical_max - spec.min + 1) as usize {
        return "*".to_owned();
    }
    let present: BTreeSet<u8> = values.iter().copied().collect();
    let mut best_step = 1u8;
    let mut best_walk: Vec<u8> = Vec::new();
    for step in 1..=(spec.max - spec.min + 1) {
        let walk = star_walk(spec, step);
        if walk.len() > best_walk.len() && walk.iter().all(|v| present.contains(v)) {
            best_step = step;
            best_walk = walk;
        }
    }
    let walked_set: BTreeSet<u8> = best_walk.iter().copied().collect();
    let remaining: Vec<u8> = values
        .iter()
        .copied()
        .filter(|v| !walked_set.contains(v))
        .collect();
    let walk_text = format!("*/{best_step}");
    if remaining.is_empty() {
        walk_text
    } else {
        format!("{walk_text},{}", encode_cron_field(&remaining))
    }
}

fn parse_cron_field(raw: &str, spec: CronFieldSpec) -> Result<ParsedField, ScheduleError> {
    let values = cron_field_values(raw, spec)?;
    let star = raw.starts_with('*');
    let canonical = if star {
        encode_star_cron_field(&values, spec)
    } else {
        encode_cron_field(&values)
    };
    Ok(ParsedField {
        values,
        canonical,
        star,
    })
}

/// Parse and canonicalize one strict five-field Vixie cron expression (`cron.ts:261-289`).
pub fn parse_cron_expression(expression: &str) -> Result<CronFields, ScheduleError> {
    if expression.is_empty() || expression.trim() != expression {
        return Err(syntax_err(
            "cron.expression must be a non-empty trimmed string.",
        ));
    }
    let fields: Vec<&str> = expression.split_whitespace().collect();
    if fields.len() != 5 {
        return Err(syntax_err(
            "cron.expression must contain exactly five whitespace-separated fields: minute hour day-of-month month day-of-week.",
        ));
    }
    let m = parse_cron_field(fields[0], CRON_FIELDS[0])?;
    let h = parse_cron_field(fields[1], CRON_FIELDS[1])?;
    let dom = parse_cron_field(fields[2], CRON_FIELDS[2])?;
    let mon = parse_cron_field(fields[3], CRON_FIELDS[3])?;
    let dow = parse_cron_field(fields[4], CRON_FIELDS[4])?;
    Ok(CronFields {
        expression: format!(
            "{} {} {} {} {}",
            m.canonical, h.canonical, dom.canonical, mon.canonical, dow.canonical
        ),
        minutes: m.values,
        hours: h.values,
        days_of_month: dom.values,
        months: mon.values,
        days_of_week: dow.values,
        day_of_month_star: dom.star,
        day_of_week_star: dow.star,
    })
}

/// Vixie DOM/DOW matching (`cron.ts:302-316`): AND if either starts with `*`, OR if both restricted.
pub fn cron_date_matches(parsed: &CronFields, date: CivilDate) -> bool {
    if !parsed.months.contains(&date.month) {
        return false;
    }
    let dom_hit = parsed.days_of_month.contains(&date.day);
    let dow_hit = parsed.days_of_week.contains(&date.cron_weekday());
    if !parsed.day_of_month_star && !parsed.day_of_week_star {
        dom_hit || dow_hit
    } else {
        dom_hit && dow_hit
    }
}

/// First strictly future cron occurrence within `[MIN_FOUR_DIGIT_YEAR_MS, MAX_FOUR_DIGIT_YEAR_MS]`
/// and [`CRON_SEARCH_HORIZON_YEARS`] (`cron.ts:336-365`).
pub fn next_cron_target(
    parsed: &CronFields,
    time_zone: &str,
    floor_ms: i64,
    resolver: &dyn TimeZoneResolver,
) -> Result<Option<String>, ScheduleError> {
    if !is_four_digit_year_instant(floor_ms) {
        return Err(ScheduleError::new(
            ScheduleErrorCode::TimeOutOfRange,
            "four-digit-year floor instant",
            format!("floor {floor_ms} out of range"),
            "harness-schedule::cron::next_cron_target (upstream: packages/util/time/src/cron.ts:471)",
            "use a four-digit-year epoch timestamp",
        ));
    }
    let (local_floor, _) = resolver.utc_to_local(floor_ms, time_zone)?;
    let first_date = local_floor.date;
    let floor_minute = (local_floor.time.hour as u16) * 60 + (local_floor.time.minute as u16);

    let ceiling = LocalDateTime::from_utc_epoch_ms(MAX_FOUR_DIGIT_YEAR_MS)
        .date
        .add_days(1);
    let horizon_year = (first_date.year + CRON_SEARCH_HORIZON_YEARS).min(9999);
    let horizon_day = first_date.day.min(crate::time::days_in_month(horizon_year, first_date.month));
    let horizon = CivilDate {
        year: horizon_year,
        month: first_date.month,
        day: horizon_day,
    };
    let last_date = if horizon < ceiling { horizon } else { ceiling };

    let mut date = first_date;
    while date <= last_date {
        if !parsed.months.contains(&date.month) {
            date = date.next_month_first();
            continue;
        }
        if cron_date_matches(parsed, date) {
            for &hour in &parsed.hours {
                for &minute in &parsed.minutes {
                    let m_of_day = (hour as u16) * 60 + (minute as u16);
                    if date == first_date && m_of_day < floor_minute {
                        continue;
                    }
                    let candidate_local = LocalDateTime {
                        date,
                        time: LocalClockTime {
                            hour,
                            minute,
                            second: 0,
                            millisecond: 0,
                        },
                    };
                    let Some(target) = resolver.resolve_local_instant(candidate_local, time_zone)?
                    else {
                        continue;
                    };
                    if target > MAX_FOUR_DIGIT_YEAR_MS {
                        return Ok(None);
                    }
                    if target >= MIN_FOUR_DIGIT_YEAR_MS && target > floor_ms {
                        return Ok(format_four_digit_year_instant(target));
                    }
                }
            }
        }
        date = date.add_days(1);
    }
    Ok(None)
}

/// Latest matching cron occurrence at or before `decision_ms` without falling below `saved_target_ms`
/// (`cron.ts:378-433`).
pub fn latest_cron_occurrence(
    parsed: &CronFields,
    time_zone: &str,
    decision_ms: i64,
    saved_target_ms: i64,
    resolver: &dyn TimeZoneResolver,
) -> Result<i64, ScheduleError> {
    let mut date = LocalDateTime::from_utc_epoch_ms(decision_ms)
        .date
        .add_days(1);
    let (floor_local, _) = resolver.utc_to_local(MIN_FOUR_DIGIT_YEAR_MS, time_zone)?;
    let floor_date = floor_local.date;
    let horizon_year = (date.year - CRON_SEARCH_HORIZON_YEARS).max(1);
    let horizon_day = date.day.min(crate::time::days_in_month(horizon_year, date.month));
    let horizon = CivilDate {
        year: horizon_year,
        month: date.month,
        day: horizon_day,
    };
    let first_date = if horizon > floor_date {
        horizon
    } else {
        floor_date
    };

    while date >= first_date {
        if !parsed.months.contains(&date.month) {
            if date.year == 1 && date.month == 1 {
                break;
            }
            date = date.prev_month_last();
            continue;
        }
        if cron_date_matches(parsed, date) {
            let mut earliest: Option<i64> = None;
            'early: for &hour in &parsed.hours {
                for &minute in &parsed.minutes {
                    let local = LocalDateTime {
                        date,
                        time: LocalClockTime {
                            hour,
                            minute,
                            second: 0,
                            millisecond: 0,
                        },
                    };
                    if let Some(t) = resolver.resolve_local_instant(local, time_zone)? {
                        earliest = Some(t);
                        break 'early;
                    }
                }
            }
            if let Some(e) = earliest {
                if e > decision_ms {
                    date = date.add_days(-1);
                    continue;
                }
            }
            for &hour in parsed.hours.iter().rev() {
                for &minute in parsed.minutes.iter().rev() {
                    let local = LocalDateTime {
                        date,
                        time: LocalClockTime {
                            hour,
                            minute,
                            second: 0,
                            millisecond: 0,
                        },
                    };
                    let Some(cand) = resolver.resolve_local_instant(local, time_zone)? else {
                        continue;
                    };
                    if cand > decision_ms || cand < MIN_FOUR_DIGIT_YEAR_MS {
                        continue;
                    }
                    return Ok(cand.max(saved_target_ms));
                }
            }
        }
        date = date.add_days(-1);
    }
    Ok(saved_target_ms)
}

/// Resolve a due cron rule (`cron.ts:483-489`).
pub fn resolve_cron_decision(
    parsed: &CronFields,
    time_zone: &str,
    scheduled_at: &str,
    accepted_at_ms: i64,
    resolver: &dyn TimeZoneResolver,
) -> Result<(String, Option<String>), ScheduleError> {
    if !is_four_digit_year_instant(accepted_at_ms) {
        return Err(ScheduleError::new(
            ScheduleErrorCode::CorruptScheduleLog,
            "representable four-digit-year acceptedAt",
            format!("cron acceptedAt {accepted_at_ms} out of range"),
            "harness-schedule::cron::resolve_cron_decision",
            "use a four-digit-year decision instant",
        ));
    }
    let saved_target = parse_canonical_utc_instant(scheduled_at)?;
    if accepted_at_ms < saved_target {
        return Err(ScheduleError::new(
            ScheduleErrorCode::CorruptScheduleLog,
            format!("acceptedAt >= scheduledAt ({scheduled_at})"),
            "cron dispatch cannot precede the active scheduledAt",
            "harness-schedule::cron::resolve_cron_decision",
            "dispatch only once acceptedAt reaches scheduledAt",
        ));
    }
    let occ_ms = latest_cron_occurrence(parsed, time_zone, accepted_at_ms, saved_target, resolver)?;
    let occ_str = format_four_digit_year_instant(occ_ms).ok_or_else(|| {
        ScheduleError::new(
            ScheduleErrorCode::TimeOutOfRange,
            "four-digit-year occurrence",
            format!("occurrence {occ_ms} out of range"),
            "harness-schedule::cron::resolve_cron_decision",
            "keep schedule inside 0001-9999",
        )
    })?;
    let next_str = next_cron_target(parsed, time_zone, accepted_at_ms, resolver)?;
    Ok((occ_str, next_str))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::time::{parse_offset_instant, FixedTimeZoneResolver};

    #[test]
    fn cron_canonicalizes_vixie_star_and_folds_sunday_7() {
        let p = parse_cron_expression("0,30 9-17/2 */2 * 7").unwrap();
        assert_eq!(p.expression, "0-30/30 9-17/2 */2 * 0");
        assert!(p.day_of_month_star);
        assert!(!p.day_of_week_star);
        assert_eq!(p.days_of_week, vec![0]);

        // Re-parsing canonical form is idempotent
        let p2 = parse_cron_expression(&p.expression).unwrap();
        assert_eq!(p, p2);

        // Inverted range and invalid field count rejected
        assert_eq!(
            parse_cron_expression("5-1 * * * *").unwrap_err().code,
            ScheduleErrorCode::InvalidRule
        );
        assert_eq!(
            parse_cron_expression("* * * *").unwrap_err().code,
            ScheduleErrorCode::InvalidRule
        );
    }

    #[test]
    fn cron_next_and_resolve_are_deterministic_without_system_clock() {
        let resolver = FixedTimeZoneResolver::new();
        let parsed = parse_cron_expression("15 10 * * 1-5").unwrap();
        // 2026-09-05 is Saturday -> next weekday is Monday 2026-09-07T10:15:00.000Z
        let sat = parse_offset_instant("2026-09-05T12:00:00Z").unwrap();
        let next = next_cron_target(&parsed, "UTC", sat, &resolver).unwrap();
        assert_eq!(next.as_deref(), Some("2026-09-07T10:15:00.000Z"));

        // Downtime across Mon+Tue resolved at Wed 2026-09-09T11:00:00Z -> latest due is Wed 10:15, next is Thu 10:15
        let wed = parse_offset_instant("2026-09-09T11:00:00Z").unwrap();
        let (occ, after) = resolve_cron_decision(
            &parsed,
            "UTC",
            "2026-09-07T10:15:00.000Z",
            wed,
            &resolver,
        )
        .unwrap();
        assert_eq!(occ, "2026-09-09T10:15:00.000Z");
        assert_eq!(after.as_deref(), Some("2026-09-10T10:15:00.000Z"));
    }
}
