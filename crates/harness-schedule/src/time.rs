//! Pure-`std` Gregorian calendar arithmetic, four-digit-year RFC 3339 instant parsing/formatting,
//! strict IANA time-zone syntax validation, and pluggable [`TimeZoneResolver`].
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/util/time/src/instant.ts:1-305` (`MIN_FOUR_DIGIT_YEAR_MS`,
//!     `MAX_FOUR_DIGIT_YEAR_MS`, `parseLocalCalendar`, `parseOffsetInstant`, `fourDigitYearEpoch`,
//!     `isFourDigitYearInstant`, `formatFourDigitYearInstant`, `canonicalizeTimeZone`,
//!     `resolveLocalInstant`)
//!   - `upstream/dsh/packages/schedule/schedule/src/domain.ts:47,169-316,527-553`
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `AGENTS.md` §4 Invariant #3 (pure `std`, zero `SystemTime::now()`, zero external tz crate;
//!     full IANA tzdb/Temporal transition tables are deferred and explicitly registered in
//!     `known_differences`)

use std::collections::BTreeMap;

use crate::error::{ScheduleError, ScheduleErrorCode};

/// Inclusive lower epoch-ms bound (`0001-01-01T00:00:00.000Z`, `instant.ts:11`).
pub const MIN_FOUR_DIGIT_YEAR_MS: i64 = -62_135_596_800_000;
/// Inclusive upper epoch-ms bound (`9999-12-31T23:59:59.999Z`, `instant.ts:14`).
pub const MAX_FOUR_DIGIT_YEAR_MS: i64 = 253_402_300_799_999;

const MS_PER_DAY: i64 = 86_400_000;

/// Exact proleptic Gregorian calendar date.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CivilDate {
    pub year: i32,
    pub month: u8,
    pub day: u8,
}

impl CivilDate {
    pub fn new(year: i32, month: u8, day: u8) -> Option<Self> {
        if !(1..=9999).contains(&year) || !(1..=12).contains(&month) {
            return None;
        }
        if day < 1 || day > days_in_month(year, month) {
            return None;
        }
        Some(Self { year, month, day })
    }

    /// Days since Unix epoch `1970-01-01` (Howard Hinnant's exact Gregorian algorithm).
    pub fn days_since_epoch(self) -> i64 {
        let y = self.year as i64 - if self.month <= 2 { 1 } else { 0 };
        let era = if y >= 0 { y } else { y - 399 } / 400;
        let yoe = (y - era * 400) as u64;
        let m = self.month as u64;
        let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + (self.day as u64) - 1;
        let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
        era * 146_097 + (doe as i64) - 719_468
    }

    /// Inverse of [`Self::days_since_epoch`].
    pub fn from_days_since_epoch(days: i64) -> Self {
        let z = days + 719_468;
        let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
        let doe = (z - era * 146_097) as u64;
        let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
        let y = (yoe as i64) + era * 400;
        let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
        let mp = (5 * doy + 2) / 153;
        let d = doy - (153 * mp + 2) / 5 + 1;
        let m = if mp < 10 { mp + 3 } else { mp - 9 };
        let year = (y + if m <= 2 { 1 } else { 0 }) as i32;
        Self {
            year,
            month: m as u8,
            day: d as u8,
        }
    }

    /// ISO weekday: Monday = 1 ..= Sunday = 7 (`1970-01-01` was Thursday = 4).
    pub fn iso_weekday(self) -> u8 {
        let d = self.days_since_epoch();
        ((d + 3).rem_euclid(7) + 1) as u8
    }

    /// Cron weekday: Sunday = 0, Monday = 1 ..= Saturday = 6.
    pub fn cron_weekday(self) -> u8 {
        self.iso_weekday() % 7
    }

    pub fn add_days(self, delta: i64) -> Self {
        Self::from_days_since_epoch(self.days_since_epoch() + delta)
    }

    /// First day of the next calendar month.
    pub fn next_month_first(self) -> Self {
        if self.month == 12 {
            Self {
                year: self.year + 1,
                month: 1,
                day: 1,
            }
        } else {
            Self {
                year: self.year,
                month: self.month + 1,
                day: 1,
            }
        }
    }

    /// Last day of the previous calendar month.
    pub fn prev_month_last(self) -> Self {
        let (y, m) = if self.month == 1 {
            (self.year - 1, 12)
        } else {
            (self.year, self.month - 1)
        };
        Self {
            year: y,
            month: m,
            day: days_in_month(y, m),
        }
    }
}

/// Local wall-clock time (`HH:mm:ss.SSS`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LocalClockTime {
    pub hour: u8,
    pub minute: u8,
    pub second: u8,
    pub millisecond: u16,
}

impl LocalClockTime {
    pub fn new(hour: u8, minute: u8, second: u8, millisecond: u16) -> Option<Self> {
        if hour > 23 || minute > 59 || second > 59 || millisecond > 999 {
            return None;
        }
        Some(Self {
            hour,
            minute,
            second,
            millisecond,
        })
    }

    pub fn millis_of_day(self) -> i64 {
        (self.hour as i64) * 3_600_000
            + (self.minute as i64) * 60_000
            + (self.second as i64) * 1_000
            + (self.millisecond as i64)
    }

    /// Canonical `HH:mm:ss.SSS` formatting (`domain.ts:557`).
    pub fn format_hms_ms(self) -> String {
        format!(
            "{:02}:{:02}:{:02}.{:03}",
            self.hour, self.minute, self.second, self.millisecond
        )
    }
}

/// Complete local calendar date + wall-clock time (`instant.ts:37-56`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LocalDateTime {
    pub date: CivilDate,
    pub time: LocalClockTime,
}

impl LocalDateTime {
    /// Epoch milliseconds if interpreted in UTC.
    pub fn to_utc_epoch_ms(self) -> i64 {
        self.date
            .days_since_epoch()
            .saturating_mul(MS_PER_DAY)
            .saturating_add(self.time.millis_of_day())
    }

    /// Project a UTC epoch-ms value into UTC civil fields.
    pub fn from_utc_epoch_ms(epoch_ms: i64) -> Self {
        let days = epoch_ms.div_euclid(MS_PER_DAY);
        let rem = epoch_ms.rem_euclid(MS_PER_DAY);
        let hour = (rem / 3_600_000) as u8;
        let rem = rem % 3_600_000;
        let minute = (rem / 60_000) as u8;
        let rem = rem % 60_000;
        let second = (rem / 1_000) as u8;
        let millisecond = (rem % 1_000) as u16;
        Self {
            date: CivilDate::from_days_since_epoch(days),
            time: LocalClockTime {
                hour,
                minute,
                second,
                millisecond,
            },
        }
    }
}

pub const fn is_leap_year(year: i32) -> bool {
    (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0)
}

pub const fn days_in_month(year: i32, month: u8) -> u8 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(year) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

/// True when `epoch_ms` falls within `[0001-01-01T00:00:00.000Z, 9999-12-31T23:59:59.999Z]`
/// (`instant.ts:238-240`).
pub const fn is_four_digit_year_instant(epoch_ms: i64) -> bool {
    epoch_ms >= MIN_FOUR_DIGIT_YEAR_MS && epoch_ms <= MAX_FOUR_DIGIT_YEAR_MS
}

/// Format an epoch-ms timestamp as canonical `YYYY-MM-DDTHH:mm:ss.SSSZ` (`instant.ts:250-256`).
pub fn format_four_digit_year_instant(epoch_ms: i64) -> Option<String> {
    if !is_four_digit_year_instant(epoch_ms) {
        return None;
    }
    let dt = LocalDateTime::from_utc_epoch_ms(epoch_ms);
    Some(format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:03}Z",
        dt.date.year,
        dt.date.month,
        dt.date.day,
        dt.time.hour,
        dt.time.minute,
        dt.time.second,
        dt.time.millisecond,
    ))
}

fn parse_ascii_digits(s: &str, expected_len: usize) -> Option<u32> {
    if s.len() != expected_len || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse::<u32>().ok()
}

fn parse_fraction_ms(frac: &str) -> Option<u16> {
    if frac.is_empty() || frac.len() > 3 || !frac.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let v = frac.parse::<u16>().ok()?;
    Some(match frac.len() {
        1 => v * 100,
        2 => v * 10,
        3 => v,
        _ => unreachable!(),
    })
}

/// Parse strict `HH:mm:ss` with optional 1-3 fractional digits (`domain.ts:47, 527-535`).
pub fn parse_local_clock_time(value: &str, selector: &str) -> Result<LocalClockTime, ScheduleError> {
    let location =
        "harness-schedule::time::parse_local_clock_time (upstream: packages/schedule/schedule/src/domain.ts:527-535)";
    let err = || {
        ScheduleError::new(
            ScheduleErrorCode::InvalidRule,
            format!("{selector}.time matching HH:mm:ss(.f{{1,3}})?"),
            format!("{selector}.time must use HH:mm:ss with optional 1-3 fractional digits, without leap seconds or 24:00."),
            location,
            "pass a valid 24-hour clock time like `09:30:00` or `09:30:00.500`",
        )
    };
    let (hms, ms) = match value.split_once('.') {
        Some((left, frac)) => (left, parse_fraction_ms(frac).ok_or_else(err)?),
        None => (value, 0),
    };
    let bytes = hms.as_bytes();
    if bytes.len() != 8 || bytes[2] != b':' || bytes[5] != b':' {
        return Err(err());
    }
    let hour = parse_ascii_digits(&hms[0..2], 2).ok_or_else(err)? as u8;
    let minute = parse_ascii_digits(&hms[3..5], 2).ok_or_else(err)? as u8;
    let second = parse_ascii_digits(&hms[6..8], 2).ok_or_else(err)? as u8;
    LocalClockTime::new(hour, minute, second, ms).ok_or_else(err)
}

/// Parse strict `YYYY-MM-DD` and `HH:mm:ss(.f{1,3})?` (`instant.ts:154-174`).
pub fn parse_local_calendar(date: &str, time: &str) -> Result<LocalDateTime, ScheduleError> {
    let location =
        "harness-schedule::time::parse_local_calendar (upstream: packages/util/time/src/instant.ts:154-174)";
    let dbytes = date.as_bytes();
    if dbytes.len() != 10 || dbytes[4] != b'-' || dbytes[7] != b'-' {
        return Err(ScheduleError::new(
            ScheduleErrorCode::InvalidRule,
            "date YYYY-MM-DD and time HH:mm:ss(.f{1,3})?",
            "Local at requires date YYYY-MM-DD and time HH:mm:ss with optional one-to-three digit milliseconds.",
            location,
            "use ISO date YYYY-MM-DD and 24-hour time HH:mm:ss",
        ));
    }
    let year = parse_ascii_digits(&date[0..4], 4).ok_or_else(|| {
        ScheduleError::new(
            ScheduleErrorCode::InvalidRule,
            "4-digit year",
            format!("invalid date {date:?}"),
            location,
            "use four-digit year 0001-9999",
        )
    })? as i32;
    let month = parse_ascii_digits(&date[5..7], 2).ok_or_else(|| {
        ScheduleError::new(
            ScheduleErrorCode::InvalidRule,
            "2-digit month",
            format!("invalid date {date:?}"),
            location,
            "use month 01-12",
        )
    })? as u8;
    let day = parse_ascii_digits(&date[8..10], 2).ok_or_else(|| {
        ScheduleError::new(
            ScheduleErrorCode::InvalidRule,
            "2-digit day",
            format!("invalid date {date:?}"),
            location,
            "use valid day of month",
        )
    })? as u8;
    let clock = parse_local_clock_time(time, "local at")?;
    let civil = CivilDate::new(year, month, day).ok_or_else(|| {
        ScheduleError::new(
            ScheduleErrorCode::InvalidRule,
            "real ISO calendar date",
            "The at value must be a real ISO calendar date and time.",
            location,
            "supply an existing calendar date (year 0001-9999)",
        )
    })?;
    Ok(LocalDateTime {
        date: civil,
        time: clock,
    })
}

/// Parse strict RFC 3339 instant with mandatory `Z` or `±HH:mm` offset (`instant.ts:184-214`).
///
/// Rejects `-00:00`, out-of-range offsets, year 0, nonexistent calendar dates, and leap seconds.
pub fn parse_offset_instant(value: &str) -> Result<i64, ScheduleError> {
    let location =
        "harness-schedule::time::parse_offset_instant (upstream: packages/util/time/src/instant.ts:184-214)";
    let not_rfc = || {
        ScheduleError::new(
            ScheduleErrorCode::InvalidRule,
            "RFC 3339 YYYY-MM-DDTHH:mm:ss(.f{1,3})?(Z|±HH:mm)",
            "at must use YYYY-MM-DDTHH:mm:ss with optional 1-3 digit fractional seconds and an explicit Z or numeric offset.",
            location,
            "format instant like `2026-09-01T08:00:00Z` or `2026-09-01T16:00:00+08:00`",
        )
    };
    let (date_str, rest) = value.split_once('T').ok_or_else(not_rfc)?;
    let (time_str, offset_ms): (&str, i64) = if let Some(t) = rest.strip_suffix('Z') {
        (t, 0)
    } else if rest.len() >= 6 {
        let split_at = rest.len() - 6;
        let sign_byte = rest.as_bytes()[split_at];
        if sign_byte != b'+' && sign_byte != b'-' {
            return Err(not_rfc());
        }
        let off = &rest[split_at + 1..];
        let ob = off.as_bytes();
        if ob.len() != 5 || ob[2] != b':' {
            return Err(not_rfc());
        }
        let oh = parse_ascii_digits(&off[0..2], 2).ok_or_else(not_rfc)?;
        let om = parse_ascii_digits(&off[3..5], 2).ok_or_else(not_rfc)?;
        if oh > 23 || om > 59 || (sign_byte == b'-' && oh == 0 && om == 0) {
            return Err(ScheduleError::new(
                ScheduleErrorCode::InvalidRule,
                "valid numeric UTC offset (not -00:00, hours 00-23, minutes 00-59)",
                "The at numeric offset is invalid.",
                location,
                "use `Z`, `+00:00`, or a valid `±HH:mm` offset",
            ));
        }
        let dir = if sign_byte == b'+' { 1_i64 } else { -1_i64 };
        let ms = dir * ((oh as i64) * 60 + (om as i64)) * 60_000;
        (&rest[..split_at], ms)
    } else {
        return Err(not_rfc());
    };

    // Strict check on date + time syntax before calendar range
    if date_str.len() != 10 {
        return Err(not_rfc());
    }
    let dt = parse_local_calendar(date_str, time_str)?;
    Ok(dt.to_utc_epoch_ms() - offset_ms)
}

/// Validate one canonical four-digit-year RFC 3339 UTC instant with mandatory 3 ms digits and `Z`
/// (`instant.ts:224-230`).
pub fn parse_canonical_utc_instant(value: &str) -> Result<i64, ScheduleError> {
    let location =
        "harness-schedule::time::parse_canonical_utc_instant (upstream: packages/util/time/src/instant.ts:224-230)";
    let bytes = value.as_bytes();
    if bytes.len() != 24 || bytes[10] != b'T' || bytes[19] != b'.' || bytes[23] != b'Z' {
        return Err(ScheduleError::new(
            ScheduleErrorCode::CorruptScheduleLog,
            "canonical YYYY-MM-DDTHH:mm:ss.SSSZ instant",
            format!("scheduledAt {value:?} is not a canonical four-digit-year RFC 3339 UTC instant"),
            location,
            "format UTC instant with four-digit year, 3 fractional digits, and trailing Z",
        ));
    }
    let epoch = parse_offset_instant(value).map_err(|e| {
        ScheduleError::new(
            ScheduleErrorCode::CorruptScheduleLog,
            "valid UTC calendar instant",
            e.found,
            location,
            e.fix_hint,
        )
    })?;
    if !is_four_digit_year_instant(epoch) {
        return Err(ScheduleError::new(
            ScheduleErrorCode::CorruptScheduleLog,
            "four-digit-year UTC instant",
            format!("instant {value} out of four-digit-year bounds"),
            location,
            "use year 0001-9999",
        ));
    }
    Ok(epoch)
}

/// Validate raw time-zone syntax against DSH `IANA_TIME_ZONE` profile (`instant.ts:34, 266-283`):
/// accepts `"UTC"` or `Area/Location(/Sublocation)*` matching
/// `^[A-Za-z][A-Za-z0-9_+.-]*(?:/[A-Za-z0-9_+.-]+)+$`, rejecting blanks, padding, abbreviations,
/// single-segment names, and numeric offsets.
pub fn validate_time_zone_syntax(value: &str) -> Result<String, ScheduleError> {
    let location =
        "harness-schedule::time::validate_time_zone_syntax (upstream: packages/util/time/src/instant.ts:266-283)";
    let invalid = |found: String| {
        ScheduleError::new(
            ScheduleErrorCode::InvalidTimeZone,
            "UTC or valid IANA Area/Location name",
            found,
            location,
            "pass `UTC` or a canonical IANA zone such as `Etc/GMT-8` or `Asia/Singapore`",
        )
    };
    if value.is_empty() {
        return Err(invalid("time_zone is blank".to_owned()));
    }
    if value.trim() != value {
        return Err(invalid(format!("time_zone {value:?} has surrounding whitespace")));
    }
    if value == "UTC" {
        return Ok("UTC".to_owned());
    }
    let segments: Vec<&str> = value.split('/').collect();
    if segments.len() < 2 {
        return Err(invalid(format!(
            "time_zone {value:?} must be UTC or an IANA Area/Location name"
        )));
    }
    let valid_char = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'+' | b'.' | b'-');
    for (idx, seg) in segments.iter().enumerate() {
        if seg.is_empty() {
            return Err(invalid(format!("time_zone {value:?} has empty segment")));
        }
        let bytes = seg.as_bytes();
        if idx == 0 && !bytes[0].is_ascii_alphabetic() {
            return Err(invalid(format!(
                "time_zone {value:?} area must start with ASCII letter"
            )));
        }
        if !bytes.iter().all(|&b| valid_char(b)) {
            return Err(invalid(format!(
                "time_zone {value:?} contains invalid characters"
            )));
        }
    }
    Ok(value.to_owned())
}

/// Pluggable pure-`std` time-zone resolver (`instant.ts:266-304`).
///
/// Full IANA/Temporal DST database is deferred (see `known_differences`); this trait lets the
/// pure-`std` domain handle `UTC`/`Etc/GMT±N` natively and test DST gap/overlap semantics
/// deterministically without external tzdata dependencies.
pub trait TimeZoneResolver: Send + Sync {
    /// Validate and canonicalize `raw` zone string.
    fn canonicalize(&self, raw: &str) -> Result<String, ScheduleError>;

    /// Resolve a local wall-clock datetime to UTC epoch milliseconds.
    ///
    /// Returns `Ok(None)` when `local` falls inside a forward DST gap (nonexistent wall time),
    /// and chooses the earlier instant inside a backward overlap (`instant.ts:294-304`).
    fn resolve_local_instant(
        &self,
        local: LocalDateTime,
        time_zone: &str,
    ) -> Result<Option<i64>, ScheduleError>;

    /// Project a UTC epoch-ms instant into `(local_date_time, offset_seconds)` in `time_zone`.
    fn utc_to_local(
        &self,
        epoch_ms: i64,
        time_zone: &str,
    ) -> Result<(LocalDateTime, i32), ScheduleError>;
}

/// Parse fixed offset in seconds for `UTC`, `Etc/UTC`, `Etc/GMT`, `Etc/GMT+N` (POSIX reversed ->
/// `-N*3600`), `Etc/GMT-N` (POSIX reversed -> `+N*3600`).
pub fn parse_fixed_iana_offset_seconds(tz: &str) -> Option<i32> {
    if tz == "UTC" || tz == "Etc/UTC" || tz == "Etc/GMT" || tz == "Etc/GMT+0" || tz == "Etc/GMT-0" {
        return Some(0);
    }
    if let Some(rest) = tz.strip_prefix("Etc/GMT+") {
        if rest.len() <= 2 && rest.bytes().all(|b| b.is_ascii_digit()) {
            let h = rest.parse::<i32>().ok()?;
            if (1..=12).contains(&h) && !(rest.len() == 2 && rest.starts_with('0')) {
                return Some(-h * 3600);
            }
        }
    }
    if let Some(rest) = tz.strip_prefix("Etc/GMT-") {
        if rest.len() <= 2 && rest.bytes().all(|b| b.is_ascii_digit()) {
            let h = rest.parse::<i32>().ok()?;
            if (1..=14).contains(&h) && !(rest.len() == 2 && rest.starts_with('0')) {
                return Some(h * 3600);
            }
        }
    }
    None
}

/// Built-in pure-`std` resolver supporting `UTC`, `Etc/UTC`, `Etc/GMT±N`, plus optional custom
/// fixed offsets registered by tests/hosts. Unknown IANA zones fail closed with `invalid_time_zone`.
#[derive(Debug, Default, Clone)]
pub struct FixedTimeZoneResolver {
    custom_offsets_sec: BTreeMap<String, i32>,
}

impl FixedTimeZoneResolver {
    pub fn new() -> Self {
        Self::default()
    }

    /// Register a fixed-offset IANA zone (e.g. `"Asia/Singapore"` -> `+8 * 3600`) for
    /// deterministic pure-`std` tests.
    pub fn with_fixed_zone(mut self, name: impl Into<String>, offset_seconds: i32) -> Self {
        self.custom_offsets_sec.insert(name.into(), offset_seconds);
        self
    }

    fn lookup_offset(&self, tz: &str) -> Result<i32, ScheduleError> {
        if let Some(&sec) = self.custom_offsets_sec.get(tz) {
            return Ok(sec);
        }
        if let Some(sec) = parse_fixed_iana_offset_seconds(tz) {
            return Ok(sec);
        }
        Err(ScheduleError::new(
            ScheduleErrorCode::InvalidTimeZone,
            "UTC, Etc/GMT±N, or registered IANA time zone",
            format!("time_zone {tz:?} is unsupported in pure-std FixedTimeZoneResolver (full IANA tzdb deferred)"),
            "harness-schedule::time::FixedTimeZoneResolver::lookup_offset",
            "use `UTC`, `Etc/GMT±N`, or register/inject a TimeZoneResolver for this zone",
        ))
    }
}

impl TimeZoneResolver for FixedTimeZoneResolver {
    fn canonicalize(&self, raw: &str) -> Result<String, ScheduleError> {
        let valid = validate_time_zone_syntax(raw)?;
        let _ = self.lookup_offset(&valid)?;
        if valid == "Etc/UTC" {
            return Ok("UTC".to_owned());
        }
        Ok(valid)
    }

    fn resolve_local_instant(
        &self,
        local: LocalDateTime,
        time_zone: &str,
    ) -> Result<Option<i64>, ScheduleError> {
        let offset_sec = self.lookup_offset(time_zone)?;
        Ok(Some(local.to_utc_epoch_ms() - (offset_sec as i64) * 1_000))
    }

    fn utc_to_local(
        &self,
        epoch_ms: i64,
        time_zone: &str,
    ) -> Result<(LocalDateTime, i32), ScheduleError> {
        let offset_sec = self.lookup_offset(time_zone)?;
        let local = LocalDateTime::from_utc_epoch_ms(epoch_ms + (offset_sec as i64) * 1_000);
        Ok((local, offset_sec))
    }
}

/// Format `(local, offset_seconds)` with second precision and numeric offset matching
/// `formatScheduleLocalTime` (`domain.ts:1314-1319`).
pub fn format_local_with_offset(local: LocalDateTime, offset_seconds: i32) -> String {
    let sign = if offset_seconds < 0 { '-' } else { '+' };
    let abs = offset_seconds.abs();
    let oh = abs / 3600;
    let om = (abs % 3600) / 60;
    let offset = if offset_seconds == 0 {
        "+00:00".to_owned()
    } else {
        format!("{sign}{oh:02}:{om:02}")
    };
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}{offset}",
        local.date.year,
        local.date.month,
        local.date.day,
        local.time.hour,
        local.time.minute,
        local.time.second,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn four_digit_year_bounds_and_rfc3339_roundtrip() {
        assert_eq!(
            format_four_digit_year_instant(MIN_FOUR_DIGIT_YEAR_MS).as_deref(),
            Some("0001-01-01T00:00:00.000Z")
        );
        assert_eq!(
            format_four_digit_year_instant(MAX_FOUR_DIGIT_YEAR_MS).as_deref(),
            Some("9999-12-31T23:59:59.999Z")
        );
        assert_eq!(format_four_digit_year_instant(MIN_FOUR_DIGIT_YEAR_MS - 1), None);
        assert_eq!(format_four_digit_year_instant(MAX_FOUR_DIGIT_YEAR_MS + 1), None);

        // Epoch 0 = 1970-01-01T00:00:00.000Z (Thursday = ISO 4)
        assert_eq!(
            format_four_digit_year_instant(0).as_deref(),
            Some("1970-01-01T00:00:00.000Z")
        );
        assert_eq!(CivilDate::new(1970, 1, 1).unwrap().iso_weekday(), 4);

        // Offset instant with +08:00 converts to UTC
        let epoch = parse_offset_instant("2026-09-01T08:00:00+08:00").unwrap();
        assert_eq!(
            format_four_digit_year_instant(epoch).as_deref(),
            Some("2026-09-01T00:00:00.000Z")
        );
        // Reject -00:00 and nonexistent Feb 29 2025
        assert_eq!(
            parse_offset_instant("2026-09-01T08:00:00-00:00").unwrap_err().code,
            ScheduleErrorCode::InvalidRule
        );
        assert_eq!(
            parse_offset_instant("2025-02-29T08:00:00Z").unwrap_err().code,
            ScheduleErrorCode::InvalidRule
        );
    }

    #[test]
    fn timezone_syntax_and_etc_gmt_sign_reversal() {
        assert_eq!(validate_time_zone_syntax("UTC").unwrap(), "UTC");
        assert_eq!(validate_time_zone_syntax("Etc/GMT-8").unwrap(), "Etc/GMT-8");
        assert_eq!(
            validate_time_zone_syntax("PST").unwrap_err().code,
            ScheduleErrorCode::InvalidTimeZone
        );
        assert_eq!(
            validate_time_zone_syntax(" UTC ").unwrap_err().code,
            ScheduleErrorCode::InvalidTimeZone
        );
        assert_eq!(parse_fixed_iana_offset_seconds("Etc/GMT-8"), Some(8 * 3600));
        assert_eq!(parse_fixed_iana_offset_seconds("Etc/GMT+5"), Some(-5 * 3600));
    }
}
