//! Pure-`std` language selection, calendar date projection, timezone offset resolution, and
//! reminder line formatting.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/context/latest-reminder/src/reminder.ts:1-68`
//!     (`REMINDER_LANGUAGES`, `ReminderLanguage`, `VOCABULARY`, `PLATFORM`,
//!     `reminderLanguage`, `renderReminder`)
//!   - `upstream/dsh/packages/context/latest-reminder/tests/reminder.spec.ts:1-47`
//!     (exact weekday & language tables across all 8 languages, midnight zone boundaries,
//!     unknown zone rejection)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/style.txt:36-46` (closed enums `ReminderLanguage`, `Weekday`)
//!   - `upstream/blood-guide/effects.txt:5-23` (zero direct FS/OS/Env/Clock I/O; caller injects
//!     timestamps and optional `TimeZoneOffsetResolver`)
//!   - `upstream/blood-guide/traps.txt:19-28` (checked/i128 calendar arithmetic, bounded locale &
//!     timezone parsing, zero panics on all public APIs)

use std::fmt;

use crate::error::{LatestReminderError, LatestReminderErrorCode};

/// Supported ISO 639-1 language codes in exact upstream order (`reminder.ts:4`).
pub const REMINDER_LANGUAGES: [&str; 8] = ["zh", "en", "ja", "es", "fr", "de", "ru", "pt"];

/// Platform segment emitted in the reminder line (`reminder.ts:41`).
pub const PLATFORM: &str = "Web";

/// Maximum UTF-8 bytes accepted for a BCP 47 locale tag (DoS cap).
pub const MAX_LOCALE_BYTES: usize = 256;

/// Maximum subtags inspected when parsing a BCP 47 locale tag (nesting/depth cap).
pub const MAX_LOCALE_SUBTAGS: usize = 32;

/// Maximum UTF-8 bytes accepted for a time zone identifier (DoS cap).
pub const MAX_TIME_ZONE_BYTES: usize = 128;

/// Minimum epoch milliseconds representable by ECMAScript `Date` (`-8.64e15`).
pub const JS_MIN_EPOCH_MS: i64 = -8_640_000_000_000_000;

/// Maximum epoch milliseconds representable by ECMAScript `Date` (`+8.64e15`).
pub const JS_MAX_EPOCH_MS: i64 = 8_640_000_000_000_000;

/// Maximum absolute UTC offset in seconds (`±18:00`).
pub const MAX_UTC_OFFSET_SECONDS: i32 = 18 * 3_600;

/// Closed enumeration of languages supported by the reminder formatter (`reminder.ts:4-7`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub enum ReminderLanguage {
    /// Chinese (`zh`, `中文`).
    Zh,
    /// English (`en`, `English`).
    #[default]
    En,
    /// Japanese (`ja`, `日本語`).
    Ja,
    /// Spanish (`es`, `español`).
    Es,
    /// French (`fr`, `français`).
    Fr,
    /// German (`de`, `Deutsch`).
    De,
    /// Russian (`ru`, `русский`).
    Ru,
    /// Portuguese (`pt`, `português`).
    Pt,
}

impl ReminderLanguage {
    /// All supported variants in exact upstream order.
    pub const ALL: [Self; 8] = [
        Self::Zh,
        Self::En,
        Self::Ja,
        Self::Es,
        Self::Fr,
        Self::De,
        Self::Ru,
        Self::Pt,
    ];

    /// ISO 639-1 wire code.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Zh => "zh",
            Self::En => "en",
            Self::Ja => "ja",
            Self::Es => "es",
            Self::Fr => "fr",
            Self::De => "de",
            Self::Ru => "ru",
            Self::Pt => "pt",
        }
    }

    /// Parse an exact ISO 639-1 wire code (strict lowercase match, matching `z.union([...REMINDER_LANGUAGES])`).
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "zh" => Some(Self::Zh),
            "en" => Some(Self::En),
            "ja" => Some(Self::Ja),
            "es" => Some(Self::Es),
            "fr" => Some(Self::Fr),
            "de" => Some(Self::De),
            "ru" => Some(Self::Ru),
            "pt" => Some(Self::Pt),
            _ => None,
        }
    }

    /// Language's own display name as written by the chat application (`reminder.ts:24-38`).
    pub const fn display_name(self) -> &'static str {
        match self {
            Self::Zh => "中文",
            Self::En => "English",
            Self::Ja => "日本語",
            Self::Es => "español",
            Self::Fr => "français",
            Self::De => "Deutsch",
            Self::Ru => "русский",
            Self::Pt => "português",
        }
    }

    /// Weekday name in this language (`reminder.ts:24-38`).
    pub const fn weekday_name(self, weekday: Weekday) -> &'static str {
        let idx = weekday.index();
        match self {
            Self::Zh => ["星期一", "星期二", "星期三", "星期四", "星期五", "星期六", "星期日"][idx],
            Self::En => [
                "Monday",
                "Tuesday",
                "Wednesday",
                "Thursday",
                "Friday",
                "Saturday",
                "Sunday",
            ][idx],
            Self::Ja => ["月曜日", "火曜日", "水曜日", "木曜日", "金曜日", "土曜日", "日曜日"][idx],
            Self::Es => [
                "Lunes",
                "Martes",
                "Miércoles",
                "Jueves",
                "Viernes",
                "Sábado",
                "Domingo",
            ][idx],
            Self::Fr => [
                "Lundi",
                "Mardi",
                "Mercredi",
                "Jeudi",
                "Vendredi",
                "Samedi",
                "Dimanche",
            ][idx],
            Self::De => [
                "Montag",
                "Dienstag",
                "Mittwoch",
                "Donnerstag",
                "Freitag",
                "Samstag",
                "Sonntag",
            ][idx],
            Self::Ru => [
                "Понедельник",
                "Вторник",
                "Среда",
                "Четверг",
                "Пятница",
                "Суббота",
                "Воскресенье",
            ][idx],
            Self::Pt => [
                "Segunda-feira",
                "Terça-feira",
                "Quarta-feira",
                "Quinta-feira",
                "Sexta-feira",
                "Sábado",
                "Domingo",
            ][idx],
        }
    }
}

impl fmt::Display for ReminderLanguage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Closed weekday enumeration (Monday first, matching `reminder.ts:10,19-22`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Weekday {
    Monday,
    Tuesday,
    Wednesday,
    Thursday,
    Friday,
    Saturday,
    Sunday,
}

impl Weekday {
    /// Zero-based index with Monday = 0 .. Sunday = 6.
    pub const fn index(self) -> usize {
        match self {
            Self::Monday => 0,
            Self::Tuesday => 1,
            Self::Wednesday => 2,
            Self::Thursday => 3,
            Self::Friday => 4,
            Self::Saturday => 5,
            Self::Sunday => 6,
        }
    }

    /// Construct from zero-based Monday index (`0..=6`).
    pub const fn from_index(idx: usize) -> Option<Self> {
        match idx {
            0 => Some(Self::Monday),
            1 => Some(Self::Tuesday),
            2 => Some(Self::Wednesday),
            3 => Some(Self::Thursday),
            4 => Some(Self::Friday),
            5 => Some(Self::Saturday),
            6 => Some(Self::Sunday),
            _ => None,
        }
    }
}

/// Resolved civil calendar date and weekday in a target time zone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CalendarDate {
    /// Proleptic Gregorian year.
    pub year: i32,
    /// Month in `1..=12`.
    pub month: u8,
    /// Day of month in `1..=31`.
    pub day: u8,
    /// Day of week.
    pub weekday: Weekday,
}

/// Select the reminder language for a BCP 47 locale tag (`reminder.ts:48-51`).
///
/// Extracts the primary language subtag (case-insensitive, bounded by `MAX_LOCALE_BYTES` and
/// `MAX_LOCALE_SUBTAGS`) and returns [`ReminderLanguage::En`] when no supported entry matches
/// or when the locale is empty/malformed. Never panics.
pub fn reminder_language(locale: &str) -> ReminderLanguage {
    if locale.is_empty() || locale.len() > MAX_LOCALE_BYTES {
        return ReminderLanguage::En;
    }
    let mut parts = locale.split(['-', '_']);
    let Some(primary) = parts.next() else {
        return ReminderLanguage::En;
    };
    // Enforce bounded subtag depth while validating ASCII alphanumeric BCP 47 subtags.
    if !(2..=8).contains(&primary.len()) || !primary.bytes().all(|b| b.is_ascii_alphabetic()) {
        return ReminderLanguage::En;
    }
    for (idx, subtag) in parts.enumerate() {
        if idx >= MAX_LOCALE_SUBTAGS || subtag.is_empty() {
            return ReminderLanguage::En;
        }
        if !subtag.bytes().all(|b| b.is_ascii_alphanumeric()) {
            return ReminderLanguage::En;
        }
    }
    let lower = primary.to_ascii_lowercase();
    ReminderLanguage::parse(&lower).unwrap_or(ReminderLanguage::En)
}

/// Pure seam for resolving UTC offsets (seconds east of UTC) for an IANA time zone at an instant.
///
/// The host-wiring batch can plug an OS/tzdb-backed resolver here while pure logic remains
/// zero-I/O and dependency-free.
pub trait TimeZoneOffsetResolver {
    /// Return UTC offset in seconds east of UTC for `time_zone` at `epoch_ms`, or `None` if
    /// `time_zone` is unknown or invalid.
    fn offset_seconds(&self, time_zone: &str, epoch_ms: i64) -> Option<i32>;
}

/// Pure-`std` built-in time zone resolver supporting UTC, fixed ISO/POSIX offsets, and common
/// IANA zones (including DST rules for US/Canada, EU/UK, Australia, and New Zealand).
#[derive(Debug, Default, Clone, Copy)]
pub struct BuiltinTimeZoneResolver;

impl TimeZoneOffsetResolver for BuiltinTimeZoneResolver {
    fn offset_seconds(&self, time_zone: &str, epoch_ms: i64) -> Option<i32> {
        resolve_builtin_time_zone_offset(time_zone, epoch_ms)
    }
}

/// Convert Unix epoch milliseconds and a UTC offset (seconds east of UTC) to a proleptic
/// Gregorian [`CalendarDate`] using checked integer arithmetic (zero overflow, zero panic).
pub fn calendar_date_from_epoch_ms(
    now_ms: i64,
    utc_offset_seconds: i32,
) -> Result<CalendarDate, LatestReminderError> {
    let location =
        "harness-latest-reminder::reminder::calendar_date_from_epoch_ms (upstream: reminder.ts:62-68)";
    if !(JS_MIN_EPOCH_MS..=JS_MAX_EPOCH_MS).contains(&now_ms) {
        return Err(LatestReminderError::new(
            LatestReminderErrorCode::LatestReminderInvalidInput,
            "epoch timestamp is outside ECMAScript Date range",
            format!("{JS_MIN_EPOCH_MS}..={JS_MAX_EPOCH_MS} ms"),
            format!("{now_ms} ms"),
            location,
            "pass a valid Unix epoch millisecond timestamp within ECMAScript Date bounds",
        ));
    }
    if !(-MAX_UTC_OFFSET_SECONDS..=MAX_UTC_OFFSET_SECONDS).contains(&utc_offset_seconds) {
        return Err(LatestReminderError::new(
            LatestReminderErrorCode::LatestReminderInvalidConfig,
            "UTC offset seconds is outside valid bounds",
            format!("-{MAX_UTC_OFFSET_SECONDS}..={MAX_UTC_OFFSET_SECONDS} seconds"),
            format!("{utc_offset_seconds} seconds"),
            location,
            "provide a valid timezone UTC offset within ±18 hours",
        ));
    }

    let local_ms = i128::from(now_ms)
        .checked_add(i128::from(utc_offset_seconds).saturating_mul(1_000))
        .ok_or_else(|| {
            LatestReminderError::new(
                LatestReminderErrorCode::LatestReminderInvalidInput,
                "timestamp arithmetic overflow",
                "in-range local epoch milliseconds",
                "overflow",
                location,
                "pass a timestamp within ECMAScript Date bounds",
            )
        })?;

    let days = local_ms.div_euclid(86_400_000) as i64;
    let (year, month, day) = civil_from_days(days);
    // 1970-01-01 was Thursday (index 3 in Monday=0..Sunday=6).
    let weekday_idx = (days.rem_euclid(7) + 3).rem_euclid(7) as usize;
    let weekday = Weekday::from_index(weekday_idx).unwrap_or(Weekday::Monday);

    Ok(CalendarDate {
        year,
        month,
        day,
        weekday,
    })
}

/// Render `<date>,<weekday>,,Web,<language>` for an already-resolved [`CalendarDate`]
/// (`reminder.ts:62-68`).
pub fn render_reminder_for_date(
    date: CalendarDate,
    language: ReminderLanguage,
) -> Result<String, LatestReminderError> {
    let location =
        "harness-latest-reminder::reminder::render_reminder_for_date (upstream: reminder.ts:62-68)";
    if !(1..=12).contains(&date.month) || !(1..=31).contains(&date.day) {
        return Err(LatestReminderError::new(
            LatestReminderErrorCode::LatestReminderInvalidInput,
            "calendar date month or day is out of range",
            "month in 1..=12 and day in 1..=31",
            format!("month={}, day={}", date.month, date.day),
            location,
            "supply a valid Gregorian calendar date",
        ));
    }
    let year_str = if date.year < 0 {
        format!("-{:04}", date.year.unsigned_abs())
    } else {
        format!("{:04}", date.year)
    };
    Ok(format!(
        "{year_str}-{:02}-{:02},{},,{PLATFORM},{}",
        date.month,
        date.day,
        language.weekday_name(date.weekday),
        language.display_name(),
    ))
}

/// Render `<date>,<weekday>,,Web,<language>` for one instant using [`BuiltinTimeZoneResolver`]
/// (`reminder.ts:62-68`).
///
/// Fails closed with [`LatestReminderErrorCode::LatestReminderInvalidConfig`] if `time_zone`
/// is unknown or malformed.
pub fn render_reminder(
    now_ms: i64,
    time_zone: &str,
    language: ReminderLanguage,
) -> Result<String, LatestReminderError> {
    render_reminder_with_resolver(now_ms, time_zone, language, &BuiltinTimeZoneResolver)
}

/// Render `<date>,<weekday>,,Web,<language>` using a caller-supplied [`TimeZoneOffsetResolver`].
pub fn render_reminder_with_resolver(
    now_ms: i64,
    time_zone: &str,
    language: ReminderLanguage,
    resolver: &dyn TimeZoneOffsetResolver,
) -> Result<String, LatestReminderError> {
    let location =
        "harness-latest-reminder::reminder::render_reminder_with_resolver (upstream: reminder.ts:62-68)";
    if time_zone.is_empty()
        || time_zone.len() > MAX_TIME_ZONE_BYTES
        || !time_zone
            .bytes()
            .all(|b| b.is_ascii() && !b.is_ascii_control())
    {
        return Err(LatestReminderError::new(
            LatestReminderErrorCode::LatestReminderInvalidConfig,
            "latest-reminder: invalid IANA timeZone",
            format!("non-empty printable ASCII IANA timeZone (<= {MAX_TIME_ZONE_BYTES} bytes)"),
            format!("{} bytes", time_zone.len()),
            location,
            "configure a valid IANA time zone such as \"UTC\" or \"Asia/Shanghai\"",
        ));
    }
    let Some(offset_seconds) = resolver.offset_seconds(time_zone, now_ms) else {
        return Err(LatestReminderError::new(
            LatestReminderErrorCode::LatestReminderInvalidConfig,
            "latest-reminder: invalid or unsupported IANA timeZone",
            "known IANA timeZone or fixed UTC offset",
            format!("unrecognized timeZone ({} bytes)", time_zone.len()),
            location,
            "configure a supported IANA time zone or supply a host TimeZoneOffsetResolver",
        ));
    };
    let date = calendar_date_from_epoch_ms(now_ms, offset_seconds)?;
    render_reminder_for_date(date, language)
}

// --- Pure-std civil calendar & timezone offset helpers ----------------------

/// Howard Hinnant's proleptic Gregorian algorithm: days since 1970-01-01 -> (year, month, day).
fn civil_from_days(days: i64) -> (i32, u8, u8) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = (y + i64::from(m <= 2)) as i32;
    (year, m as u8, d as u8)
}

/// Inverse of `civil_from_days`: (year, month, day) -> days since 1970-01-01.
fn days_from_civil(year: i32, month: u8, day: u8) -> i64 {
    let y = i64::from(year) - i64::from(month <= 2);
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let m = u64::from(month);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + u64::from(day) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + (doe as i64) - 719_468
}

/// Day-of-month of the `nth` Sunday (1-indexed) in `(year, month)`.
fn nth_sunday_of_month(year: i32, month: u8, nth: u8) -> u8 {
    let first_days = days_from_civil(year, month, 1);
    // Weekday 0=Mon..6=Sun
    let first_wd = (first_days.rem_euclid(7) + 3).rem_euclid(7) as u8;
    let offset_to_sun = (6 + 7 - first_wd) % 7;
    1 + offset_to_sun + (nth - 1) * 7
}

/// Day-of-month of the last Sunday in `(year, month)`.
fn last_sunday_of_month(year: i32, month: u8) -> u8 {
    let days_in_month = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31u8,
        4 | 6 | 9 | 11 => 30u8,
        2 => {
            if (year % 4 == 0 && year % 100 != 0) || year % 400 == 0 {
                29
            } else {
                28
            }
        }
        _ => 30,
    };
    let last_days = days_from_civil(year, month, days_in_month);
    let last_wd = (last_days.rem_euclid(7) + 3).rem_euclid(7) as u8;
    // Sunday is 6; if last_wd == 6, subtract 0; if Mon (0), subtract 1, etc.
    let back = if last_wd == 6 { 0 } else { last_wd + 1 };
    days_in_month - back
}

#[derive(Clone, Copy)]
enum DstRule {
    None,
    UsCanada,
    EuropeUtc1,
    AustraliaSoutheast,
    NewZealand,
}

fn dst_offset_for_rule(
    epoch_ms: i64,
    std_offset_secs: i32,
    dst_offset_secs: i32,
    rule: DstRule,
) -> i32 {
    if matches!(rule, DstRule::None) {
        return std_offset_secs;
    }
    let approx_days = i128::from(epoch_ms)
        .saturating_add(i128::from(std_offset_secs).saturating_mul(1_000))
        .div_euclid(86_400_000) as i64;
    let (year, _, _) = civil_from_days(approx_days);
    let utc_ms = i128::from(epoch_ms);

    let in_dst = match rule {
        DstRule::None => false,
        DstRule::UsCanada => {
            // 2nd Sunday of March 02:00 local std -> 1st Sunday of November 02:00 local dst
            let start_day = nth_sunday_of_month(year, 3, 2);
            let end_day = nth_sunday_of_month(year, 11, 1);
            let start_utc = (i128::from(days_from_civil(year, 3, start_day)) * 86_400
                + 2 * 3_600
                - i128::from(std_offset_secs))
                * 1_000;
            let end_utc = (i128::from(days_from_civil(year, 11, end_day)) * 86_400
                + 2 * 3_600
                - i128::from(dst_offset_secs))
                * 1_000;
            utc_ms >= start_utc && utc_ms < end_utc
        }
        DstRule::EuropeUtc1 => {
            // Last Sunday of March 01:00 UTC -> Last Sunday of October 01:00 UTC
            let start_day = last_sunday_of_month(year, 3);
            let end_day = last_sunday_of_month(year, 10);
            let start_utc =
                (i128::from(days_from_civil(year, 3, start_day)) * 86_400 + 3_600) * 1_000;
            let end_utc =
                (i128::from(days_from_civil(year, 10, end_day)) * 86_400 + 3_600) * 1_000;
            utc_ms >= start_utc && utc_ms < end_utc
        }
        DstRule::AustraliaSoutheast => {
            // 1st Sunday of October 02:00 local std -> 1st Sunday of April 03:00 local dst
            let oct_day = nth_sunday_of_month(year, 10, 1);
            let apr_day = nth_sunday_of_month(year, 4, 1);
            let start_utc = (i128::from(days_from_civil(year, 10, oct_day)) * 86_400
                + 2 * 3_600
                - i128::from(std_offset_secs))
                * 1_000;
            let end_utc = (i128::from(days_from_civil(year, 4, apr_day)) * 86_400
                + 3 * 3_600
                - i128::from(dst_offset_secs))
                * 1_000;
            utc_ms >= start_utc || utc_ms < end_utc
        }
        DstRule::NewZealand => {
            // Last Sunday of September 02:00 local std -> 1st Sunday of April 03:00 local dst
            let sep_day = last_sunday_of_month(year, 9);
            let apr_day = nth_sunday_of_month(year, 4, 1);
            let start_utc = (i128::from(days_from_civil(year, 9, sep_day)) * 86_400
                + 2 * 3_600
                - i128::from(std_offset_secs))
                * 1_000;
            let end_utc = (i128::from(days_from_civil(year, 4, apr_day)) * 86_400
                + 3 * 3_600
                - i128::from(dst_offset_secs))
                * 1_000;
            utc_ms >= start_utc || utc_ms < end_utc
        }
    };
    if in_dst {
        dst_offset_secs
    } else {
        std_offset_secs
    }
}

fn parse_fixed_offset(spec: &str) -> Option<i32> {
    if let Some(rest) = spec.strip_prefix("Etc/GMT") {
        if rest.is_empty() {
            return Some(0);
        }
        let sign = match rest.as_bytes().first()? {
            // POSIX Etc/GMT sign convention is inverted: Etc/GMT-8 is UTC+8.
            b'+' => -1i32,
            b'-' => 1i32,
            _ => return None,
        };
        let digits = &rest[1..];
        if digits.is_empty() || digits.len() > 2 || !digits.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let hours: i32 = digits.parse().ok()?;
        let max_h = if sign > 0 { 14 } else { 12 };
        if hours > max_h {
            return None;
        }
        return Some(sign * hours * 3_600);
    }

    let raw = spec.strip_prefix("UTC").unwrap_or(spec);
    let sign = match raw.as_bytes().first()? {
        b'+' => 1i32,
        b'-' => -1i32,
        _ => return None,
    };
    let rest = &raw[1..];
    let (h_str, m_str) = if let Some((h, m)) = rest.split_once(':') {
        (h, m)
    } else if rest.len() == 4 {
        (&rest[..2], &rest[2..])
    } else {
        return None;
    };
    if h_str.len() != 2
        || m_str.len() != 2
        || !h_str.bytes().all(|b| b.is_ascii_digit())
        || !m_str.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    let hours: i32 = h_str.parse().ok()?;
    let minutes: i32 = m_str.parse().ok()?;
    if hours > 18 || minutes >= 60 || (hours == 18 && minutes > 0) {
        return None;
    }
    Some(sign * (hours * 3_600 + minutes * 60))
}

fn resolve_builtin_time_zone_offset(time_zone: &str, epoch_ms: i64) -> Option<i32> {
    if time_zone.is_empty() || time_zone.len() > MAX_TIME_ZONE_BYTES {
        return None;
    }
    if let Some(fixed) = parse_fixed_offset(time_zone) {
        return Some(fixed);
    }
    let (std_h, std_m, dst_delta_h, rule) = match time_zone {
        "UTC" | "Etc/UTC" | "Etc/UCT" | "Etc/Universal" | "GMT" | "Etc/GMT0" | "Z" => {
            (0, 0, 0, DstRule::None)
        }
        // Asia (fixed offset, no DST)
        "Asia/Shanghai" | "Asia/Chongqing" | "Asia/Harbin" | "Asia/Urumqi" | "PRC"
        | "Asia/Hong_Kong" | "Asia/Taipei" | "Asia/Singapore" | "Asia/Manila"
        | "Asia/Kuala_Lumpur" | "Asia/Macau" | "Australia/Perth" => (8, 0, 0, DstRule::None),
        "Asia/Tokyo" | "Asia/Seoul" | "Japan" => (9, 0, 0, DstRule::None),
        "Asia/Bangkok" | "Asia/Jakarta" | "Asia/Ho_Chi_Minh" | "Asia/Saigon" => {
            (7, 0, 0, DstRule::None)
        }
        "Asia/Kolkata" | "Asia/Calcutta" => (5, 30, 0, DstRule::None),
        "Asia/Kathmandu" => (5, 45, 0, DstRule::None),
        "Asia/Karachi" | "Asia/Tashkent" => (5, 0, 0, DstRule::None),
        "Asia/Dubai" | "Asia/Muscat" => (4, 0, 0, DstRule::None),
        "Asia/Riyadh" | "Europe/Moscow" | "Europe/Istanbul" | "Africa/Nairobi" => {
            (3, 0, 0, DstRule::None)
        }
        "Africa/Johannesburg" | "Africa/Cairo" => (2, 0, 0, DstRule::None),
        "Africa/Lagos" => (1, 0, 0, DstRule::None),
        // Americas (fixed)
        "America/Sao_Paulo" | "America/Argentina/Buenos_Aires" => (-3, 0, 0, DstRule::None),
        "America/Bogota" | "America/Lima" => (-5, 0, 0, DstRule::None),
        "America/Mexico_City" => (-6, 0, 0, DstRule::None),
        "America/Phoenix" => (-7, 0, 0, DstRule::None),
        "Pacific/Honolulu" => (-10, 0, 0, DstRule::None),
        // Americas (US/Canada DST)
        "America/New_York" | "America/Toronto" | "America/Detroit" | "US/Eastern" => {
            (-5, 0, 1, DstRule::UsCanada)
        }
        "America/Chicago" | "America/Winnipeg" | "US/Central" => (-6, 0, 1, DstRule::UsCanada),
        "America/Denver" | "America/Edmonton" | "US/Mountain" => (-7, 0, 1, DstRule::UsCanada),
        "America/Los_Angeles" | "America/Vancouver" | "US/Pacific" => {
            (-8, 0, 1, DstRule::UsCanada)
        }
        "America/Anchorage" => (-9, 0, 1, DstRule::UsCanada),
        // Europe / UK (EU DST)
        "Europe/London" | "Europe/Dublin" | "Europe/Lisbon" => (0, 0, 1, DstRule::EuropeUtc1),
        "Europe/Berlin" | "Europe/Paris" | "Europe/Madrid" | "Europe/Rome" | "Europe/Amsterdam"
        | "Europe/Brussels" | "Europe/Zurich" | "Europe/Vienna" | "Europe/Warsaw"
        | "Europe/Prague" | "Europe/Stockholm" | "Europe/Oslo" | "Europe/Copenhagen" => {
            (1, 0, 1, DstRule::EuropeUtc1)
        }
        "Europe/Athens" | "Europe/Helsinki" | "Europe/Bucharest" | "Europe/Sofia"
        | "Europe/Kyiv" | "Europe/Kiev" => (2, 0, 1, DstRule::EuropeUtc1),
        // Oceania (Southern Hemisphere DST)
        "Australia/Sydney" | "Australia/Melbourne" | "Australia/Canberra" => {
            (10, 0, 1, DstRule::AustraliaSoutheast)
        }
        "Australia/Brisbane" => (10, 0, 0, DstRule::None),
        "Pacific/Auckland" => (12, 0, 1, DstRule::NewZealand),
        _ => return None,
    };
    let sign = if std_h < 0 { -1 } else { 1 };
    let std_secs = std_h * 3_600 + sign * std_m * 60;
    let dst_secs = std_secs + dst_delta_h * 3_600;
    Some(dst_offset_for_rule(epoch_ms, std_secs, dst_secs, rule))
}
