//! Pure-`std` ISO-shaped timestamp formatting and compact elapsed duration decomposition.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/context/time-context/src/timestamp.ts:1-37`
//!     (`createTimestampFormatter`, `formatTimestamp`)
//!   - `upstream/dsh/packages/context/time-context/src/index.ts:69-80`
//!     (`formatDuration`: backward-clock clamping to 0 and compact `Xd Xh Xm Xs` formatting)
//!   - `upstream/dsh/packages/util/time/src/duration.ts:84-109`
//!     (`Duration.decompose`)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/effects.txt:5-23` (reuses `harness-latest-reminder` timezone resolver
//!     and calendar projection; zero direct clock/OS I/O)
//!   - `upstream/blood-guide/traps.txt:19-28` (checked/i128 arithmetic; zero overflow or panic)

use harness_latest_reminder::{
    calendar_date_from_epoch_ms, BuiltinTimeZoneResolver, TimeZoneOffsetResolver, JS_MAX_EPOCH_MS,
    JS_MIN_EPOCH_MS, MAX_TIME_ZONE_BYTES, MAX_UTC_OFFSET_SECONDS,
};

use crate::error::{TimeContextError, TimeContextErrorCode};

/// Format a signed elapsed millisecond count as compact whole-second units (`index.ts:69-80`,
/// `duration.ts:84-109`).
///
/// Negative values (backward wall-clock movement) clamp to `0` (`"0s"`). Never panics.
pub fn format_duration(elapsed_ms: i64) -> String {
    let clamped_ms: u64 = if elapsed_ms <= 0 {
        0
    } else {
        elapsed_ms as u64
    };
    format_duration_u64(clamped_ms)
}

/// Format a non-negative `u64` millisecond span as compact whole-second units.
pub fn format_duration_u64(elapsed_ms: u64) -> String {
    let mut seconds = elapsed_ms / 1_000;
    let days = seconds / 86_400;
    seconds %= 86_400;
    let hours = seconds / 3_600;
    seconds %= 3_600;
    let minutes = seconds / 60;
    seconds %= 60;

    let mut parts = Vec::with_capacity(4);
    if days > 0 {
        parts.push(format!("{days}d"));
    }
    if hours > 0 {
        parts.push(format!("{hours}h"));
    }
    if minutes > 0 {
        parts.push(format!("{minutes}m"));
    }
    parts.push(format!("{seconds}s"));
    parts.join(" ")
}

/// Compute non-negative elapsed milliseconds between `previous_ms` and `now_ms` without `i64`
/// overflow (`index.ts:89`: backward clock clamps to `0`).
pub(crate) fn checked_elapsed_ms(now_ms: i64, previous_ms: i64) -> u64 {
    let diff = i128::from(now_ms) - i128::from(previous_ms);
    if diff <= 0 {
        0
    } else if diff > i128::from(u64::MAX) {
        u64::MAX
    } else {
        diff as u64
    }
}

/// Format an epoch millisecond instant as `YYYY-MM-DDTHH:MM:SS±HH:MM[timeZone]` using
/// [`BuiltinTimeZoneResolver`] (`timestamp.ts:29-36`).
pub fn format_timestamp(now_ms: i64, time_zone: &str) -> Result<String, TimeContextError> {
    format_timestamp_with_resolver(now_ms, time_zone, &BuiltinTimeZoneResolver)
}

/// Format an epoch millisecond instant as `YYYY-MM-DDTHH:MM:SS±HH:MM[timeZone]` using a
/// caller-supplied [`TimeZoneOffsetResolver`] (`timestamp.ts:29-36`).
pub fn format_timestamp_with_resolver(
    now_ms: i64,
    time_zone: &str,
    resolver: &dyn TimeZoneOffsetResolver,
) -> Result<String, TimeContextError> {
    let location =
        "harness-time-context::timestamp::format_timestamp_with_resolver (upstream: timestamp.ts:29-36)";
    if !(JS_MIN_EPOCH_MS..=JS_MAX_EPOCH_MS).contains(&now_ms) {
        return Err(TimeContextError::new(
            TimeContextErrorCode::TimeContextInvalidInput,
            "epoch timestamp is outside ECMAScript Date range",
            format!("{JS_MIN_EPOCH_MS}..={JS_MAX_EPOCH_MS} ms"),
            format!("{now_ms} ms"),
            location,
            "pass a valid Unix epoch millisecond timestamp within ECMAScript Date bounds",
        ));
    }
    if time_zone.is_empty()
        || time_zone.len() > MAX_TIME_ZONE_BYTES
        || !time_zone
            .bytes()
            .all(|b| b.is_ascii() && !b.is_ascii_control() && b != b'[' && b != b']')
    {
        return Err(TimeContextError::new(
            TimeContextErrorCode::TimeContextInvalidConfig,
            "time-context: invalid IANA timeZone",
            format!(
                "non-empty printable ASCII IANA timeZone without brackets (<= {MAX_TIME_ZONE_BYTES} bytes)"
            ),
            format!("{} bytes", time_zone.len()),
            location,
            "configure a valid IANA time zone such as \"UTC\" or \"Asia/Shanghai\"",
        ));
    }

    let Some(offset_seconds) = resolver.offset_seconds(time_zone, now_ms) else {
        return Err(TimeContextError::new(
            TimeContextErrorCode::TimeContextInvalidConfig,
            "time-context: invalid or unsupported IANA timeZone",
            "known IANA timeZone",
            format!("unrecognized timeZone ({} bytes)", time_zone.len()),
            location,
            "configure a supported IANA time zone or supply a host TimeZoneOffsetResolver",
        ));
    };
    if !(-MAX_UTC_OFFSET_SECONDS..=MAX_UTC_OFFSET_SECONDS).contains(&offset_seconds) {
        return Err(TimeContextError::new(
            TimeContextErrorCode::TimeContextInvalidConfig,
            "UTC offset seconds is outside valid bounds",
            format!("-{MAX_UTC_OFFSET_SECONDS}..={MAX_UTC_OFFSET_SECONDS} seconds"),
            format!("{offset_seconds} seconds"),
            location,
            "return a valid UTC offset within ±18 hours from TimeZoneOffsetResolver",
        ));
    }

    let date = calendar_date_from_epoch_ms(now_ms, offset_seconds).map_err(|_| {
        TimeContextError::new(
            TimeContextErrorCode::TimeContextInvalidInput,
            "timestamp calendar projection failed",
            "valid in-range epoch millisecond timestamp",
            "out-of-range timestamp",
            location,
            "pass a timestamp within ECMAScript Date bounds",
        )
    })?;

    let offset_ms = i128::from(offset_seconds).checked_mul(1_000).ok_or_else(|| {
        TimeContextError::new(
            TimeContextErrorCode::TimeContextInvalidInput,
            "UTC offset arithmetic overflow",
            "in-range offset milliseconds",
            "overflow",
            location,
            "provide a valid UTC offset",
        )
    })?;
    let local_ms = i128::from(now_ms).checked_add(offset_ms).ok_or_else(|| {
        TimeContextError::new(
            TimeContextErrorCode::TimeContextInvalidInput,
            "local timestamp arithmetic overflow",
            "in-range local epoch milliseconds",
            "overflow",
            location,
            "pass a timestamp within ECMAScript Date bounds",
        )
    })?;

    let secs_of_day = (local_ms.rem_euclid(86_400_000) / 1_000) as u32;
    let hour = secs_of_day / 3_600;
    let minute = (secs_of_day % 3_600) / 60;
    let second = secs_of_day % 60;

    let sign = if offset_seconds < 0 { '-' } else { '+' };
    let abs_offset = offset_seconds.unsigned_abs();
    let offset_hours = abs_offset / 3_600;
    let offset_minutes = (abs_offset % 3_600) / 60;

    let year_str = if date.year < 0 {
        format!("-{:04}", date.year.unsigned_abs())
    } else {
        format!("{:04}", date.year)
    };

    Ok(format!(
        "{year_str}-{:02}-{:02}T{hour:02}:{minute:02}:{second:02}{sign}{offset_hours:02}:{offset_minutes:02}[{time_zone}]",
        date.month, date.day
    ))
}
