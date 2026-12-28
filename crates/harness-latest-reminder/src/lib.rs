//! `harness-latest-reminder` — Pure-`std` DeepSeek chat reminder language selection, date/weekday
//! formatting, fail-closed configuration validation, and `<system-reminder>` framing.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/context/latest-reminder/src/reminder.ts:1-68`
//!     (`REMINDER_LANGUAGES`, `ReminderLanguage`, `VOCABULARY`, `PLATFORM`,
//!     `reminderLanguage`, `renderReminder`)
//!   - `upstream/dsh/packages/context/latest-reminder/src/index.ts:30-94`
//!     (`name`, `Config`, `LATEST_REMINDER_INVALID_CONFIG`, `reportedTimeZone`,
//!     `reminderMessage`, `apply` validation and last-user-message selection)
//!   - `upstream/dsh/packages/context/latest-reminder/tests/reminder.spec.ts:1-47`
//!     (8-language weekday tables, midnight timezone boundaries, unknown zone rejection)
//!   - `upstream/dsh/packages/context/latest-reminder/tests/latest-reminder.spec.ts:70-190`
//!     (framing, durable source shape, browser zone override, last-user precedence, non-user skip,
//!     invalid config rejection)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/packages.txt:15-30` & `AGENTS.md` §4 Invariant #2
//!     (`declared_caps() -> vec![]`: pure logic declares zero host capabilities)
//!   - `upstream/blood-guide/style.txt:36-46` (closed enums `ReminderLanguage`, `Weekday`,
//!     `LatestReminderErrorCode`)
//!   - `upstream/blood-guide/effects.txt:5-23` & `AGENTS.md` §4 Invariant #3 (pure `std`, zero
//!     filesystem/network/process/env/clock I/O; caller injects `HostDefaults`, timestamp, and
//!     `TimeZoneOffsetResolver`)
//!   - `upstream/blood-guide/traps.txt:19-28` (checked/i128 calendar arithmetic, bounded locale &
//!     timezone parsing, DoS caps, zero panics on all public APIs)
//!   - `AGENTS.md` §6 (structured five-field errors; raw locale, timezone, and reminder text
//!     redacted from `Debug` and error messages)
//! - **Known Differences & Deferred (`docs/tasks/M2-batch17.yaml`)**:
//!   - Per-turn Cordis / agent-loop `agent/pre-step` live wiring, `Date.now()` clock access, and
//!     process `Intl.DateTimeFormat().resolvedOptions()` locale/timezone probing are deferred to
//!     the host-wiring batch; this crate exposes pure `HostDefaults`, `select_reminder_for_step`,
//!     `render_reminder`, and `format_reminder_message`.
//!   - Pure-`std` zero-I/O time zone resolution: without third-party tzdb crates or direct reads
//!     of `/usr/share/zoneinfo`, [`BuiltinTimeZoneResolver`] covers UTC, fixed ISO/POSIX offsets,
//!     and common IANA zones (including all zones exercised by upstream tests and modern DST rules
//!     for US/Canada, EU/UK, Australia, and New Zealand). Full historical IANA tzdb resolution can
//!     be plugged into [`TimeZoneOffsetResolver`] during the host-wiring batch without changing
//!     this crate's API.
//!   - `reminder_language` parses BCP 47 primary language subtags directly (bounded by
//!     `MAX_LOCALE_BYTES` / `MAX_LOCALE_SUBTAGS`) and falls back to `ReminderLanguage::En` for
//!     malformed tags rather than throwing `RangeError` like `new Intl.Locale(...)`, ensuring
//!     public APIs never panic on malformed input.

#![forbid(unsafe_code)]

use harness_caps::Cap;

pub mod config;
pub mod error;
pub mod reminder;

pub use config::{
    format_reminder_message, select_reminder_for_step, FramedReminder, HostDefaults,
    LatestReminderConfig, ReminderSection, ReminderSource, ResolvedReminderConfig, StepMessageMeta,
    MAX_REMINDER_LINE_BYTES, MAX_STEP_MESSAGES, PLUGIN_NAME, REMINDER_SOURCE_FORM,
    SYSTEM_REMINDER_CLOSE, SYSTEM_REMINDER_OPEN,
};
pub use error::{LatestReminderError, LatestReminderErrorCode, LATEST_REMINDER_ERROR_CODES};
pub use reminder::{
    calendar_date_from_epoch_ms, reminder_language, render_reminder, render_reminder_for_date,
    render_reminder_with_resolver, BuiltinTimeZoneResolver, CalendarDate, ReminderLanguage,
    TimeZoneOffsetResolver, Weekday, JS_MAX_EPOCH_MS, JS_MIN_EPOCH_MS, MAX_LOCALE_BYTES,
    MAX_LOCALE_SUBTAGS, MAX_TIME_ZONE_BYTES, MAX_UTC_OFFSET_SECONDS, PLATFORM, REMINDER_LANGUAGES,
};

/// `harness-latest-reminder` pure logic declares zero host capabilities
/// (`AGENTS.md` §4 Invariant #2: deny-by-default).
pub fn declared_caps() -> Vec<Cap> {
    Vec::new()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 2026-11-23T12:00:00.000Z is Monday (matching upstream `reminder.spec.ts:5`).
    const MONDAY_2026_11_23: i64 = 1_795_435_200_000;
    const DAY_MS: i64 = 24 * 60 * 60 * 1_000;
    /// 2026-12-31T16:30:00.000Z (matching upstream `reminder.spec.ts:23`).
    const NEW_YEARS_EVE_2026: i64 = 1_798_734_600_000;
    /// 2026-07-14T23:30:00.000Z (matching upstream `latest-reminder.spec.ts:22`).
    const JULY_2026_NOW: i64 = 1_784_071_800_000;

    #[test]
    fn declared_caps_is_empty_deny_by_default() {
        assert!(declared_caps().is_empty());
    }

    #[test]
    fn error_codes_and_languages_closed_roundtrip() {
        let codes = [
            LatestReminderErrorCode::LatestReminderInvalidConfig,
            LatestReminderErrorCode::LatestReminderInvalidInput,
        ];
        assert_eq!(LATEST_REMINDER_ERROR_CODES.len(), codes.len());
        for (variant, wire) in codes.into_iter().zip(LATEST_REMINDER_ERROR_CODES.iter()) {
            assert_eq!(variant.as_str(), *wire);
            assert_eq!(variant.to_string(), *wire);
            assert_eq!(LatestReminderErrorCode::parse(wire), Some(variant));
        }
        assert_eq!(LatestReminderErrorCode::parse("UNKNOWN"), None);

        assert_eq!(REMINDER_LANGUAGES.len(), ReminderLanguage::ALL.len());
        for (lang, wire) in ReminderLanguage::ALL
            .into_iter()
            .zip(REMINDER_LANGUAGES.iter())
        {
            assert_eq!(lang.as_str(), *wire);
            assert_eq!(lang.to_string(), *wire);
            assert_eq!(ReminderLanguage::parse(wire), Some(lang));
        }
        assert_eq!(ReminderLanguage::parse("ko"), None);
        assert_eq!(ReminderLanguage::parse("ZH"), None);
    }

    #[test]
    fn reminder_language_matches_upstream_reminder_spec() {
        assert_eq!(reminder_language("zh-Hans-SG"), ReminderLanguage::Zh);
        assert_eq!(reminder_language("pt-BR"), ReminderLanguage::Pt);
        assert_eq!(reminder_language("en-US"), ReminderLanguage::En);
        assert_eq!(reminder_language("ko-KR"), ReminderLanguage::En);
        assert_eq!(reminder_language("ja-JP"), ReminderLanguage::Ja);
        assert_eq!(reminder_language("DE_DE"), ReminderLanguage::De);
        // Empty, non-ASCII, overlong, and over-deep tags fall back safely without panic
        assert_eq!(reminder_language(""), ReminderLanguage::En);
        assert_eq!(reminder_language("中文-CN"), ReminderLanguage::En);
        assert_eq!(
            reminder_language(&"a".repeat(MAX_LOCALE_BYTES + 1)),
            ReminderLanguage::En
        );
        let deep = format!("zh{}", "-x".repeat(MAX_LOCALE_SUBTAGS + 5));
        assert_eq!(reminder_language(&deep), ReminderLanguage::En);
    }

    #[test]
    fn render_reminder_matches_upstream_all_eight_languages_and_midnight_zones() {
        // Exact upstream test: reminder.spec.ts:19
        assert_eq!(
            render_reminder(MONDAY_2026_11_23 + 2 * DAY_MS, "UTC", ReminderLanguage::Zh)
                .expect("UTC zh"),
            "2026-11-25,星期三,,Web,中文"
        );

        // Exact upstream test: reminder.spec.ts:22-25 (both sides of midnight)
        assert_eq!(
            render_reminder(NEW_YEARS_EVE_2026, "Asia/Shanghai", ReminderLanguage::En)
                .expect("Asia/Shanghai"),
            "2027-01-01,Friday,,Web,English"
        );
        assert_eq!(
            render_reminder(NEW_YEARS_EVE_2026, "America/New_York", ReminderLanguage::En)
                .expect("America/New_York"),
            "2026-12-31,Thursday,,Web,English"
        );

        // Exact upstream test: reminder.spec.ts:28-41 (every weekday in every language)
        let expected: [(ReminderLanguage, [&str; 7], &str); 8] = [
            (
                ReminderLanguage::Zh,
                ["星期一", "星期二", "星期三", "星期四", "星期五", "星期六", "星期日"],
                "中文",
            ),
            (
                ReminderLanguage::En,
                ["Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday"],
                "English",
            ),
            (
                ReminderLanguage::Ja,
                ["月曜日", "火曜日", "水曜日", "木曜日", "金曜日", "土曜日", "日曜日"],
                "日本語",
            ),
            (
                ReminderLanguage::Es,
                ["Lunes", "Martes", "Miércoles", "Jueves", "Viernes", "Sábado", "Domingo"],
                "español",
            ),
            (
                ReminderLanguage::Fr,
                ["Lundi", "Mardi", "Mercredi", "Jeudi", "Vendredi", "Samedi", "Dimanche"],
                "français",
            ),
            (
                ReminderLanguage::De,
                ["Montag", "Dienstag", "Mittwoch", "Donnerstag", "Freitag", "Samstag", "Sonntag"],
                "Deutsch",
            ),
            (
                ReminderLanguage::Ru,
                [
                    "Понедельник",
                    "Вторник",
                    "Среда",
                    "Четверг",
                    "Пятница",
                    "Суббота",
                    "Воскресенье",
                ],
                "русский",
            ),
            (
                ReminderLanguage::Pt,
                [
                    "Segunda-feira",
                    "Terça-feira",
                    "Quarta-feira",
                    "Quinta-feira",
                    "Sexta-feira",
                    "Sábado",
                    "Domingo",
                ],
                "português",
            ),
        ];

        for (lang, days, lang_name) in expected {
            for (offset, day_name) in days.iter().enumerate() {
                let ts = MONDAY_2026_11_23 + (offset as i64) * DAY_MS;
                let line = render_reminder(ts, "UTC", lang).expect("weekday renders");
                let suffix = line.split_once(',').map(|(_, rest)| rest).unwrap_or("");
                assert_eq!(suffix, format!("{day_name},,Web,{lang_name}"));
            }
        }
    }

    #[test]
    fn config_validation_step_selection_and_framing_match_upstream_spec() {
        // Unknown zone rejected fail-closed with LATEST_REMINDER_INVALID_CONFIG (spec.ts:165)
        let bad_cfg = LatestReminderConfig {
            language: None,
            time_zone: Some("Mars/Olympus".to_owned()),
        };
        let err = bad_cfg
            .resolve(&HostDefaults::default())
            .expect_err("Mars/Olympus must fail");
        assert_eq!(
            err.code,
            LatestReminderErrorCode::LatestReminderInvalidConfig
        );
        assert!(!err.to_string().contains("Mars/Olympus"));

        // Unsupported raw language rejected fail-closed (spec.ts:176)
        assert_eq!(
            LatestReminderConfig::from_raw(Some("ko"), None)
                .err()
                .map(|e| e.code),
            Some(LatestReminderErrorCode::LatestReminderInvalidConfig)
        );

        // Host defaults used when config omits both (spec.ts:154)
        let resolved = LatestReminderConfig::default()
            .resolve(&HostDefaults::new("ja-JP", "Asia/Tokyo"))
            .expect("valid host defaults");
        assert_eq!(resolved.language, ReminderLanguage::Ja);
        let tokyo = select_reminder_for_step(
            &resolved,
            &[StepMessageMeta::user(None::<String>)],
            JULY_2026_NOW,
            &BuiltinTimeZoneResolver,
        )
        .expect("tokyo step")
        .expect("reminder produced");
        assert_eq!(
            tokyo.text,
            "<system-reminder>\n2026-07-15,水曜日,,Web,日本語\n</system-reminder>"
        );
        assert_eq!(tokyo.source.kind, "latest-reminder");
        assert_eq!(tokyo.source.form, "snapshot");
        assert_eq!(tokyo.source.sections.len(), 1);
        assert_eq!(tokyo.source.sections[0].name, "latest-reminder");
        assert_eq!(tokyo.source.sections[0].text, "2026-07-15,水曜日,,Web,日本語");

        // Europe/Berlin summer DST (CEST = UTC+2) on July 14 23:30Z -> July 15 Wednesday (spec.ts:116)
        let berlin_cfg = LatestReminderConfig {
            language: Some(ReminderLanguage::De),
            time_zone: Some("Europe/Berlin".to_owned()),
        }
        .resolve(&HostDefaults::default())
        .expect("berlin resolves");
        let berlin = select_reminder_for_step(
            &berlin_cfg,
            &[StepMessageMeta::user(None::<String>)],
            JULY_2026_NOW,
            &BuiltinTimeZoneResolver,
        )
        .expect("berlin step")
        .expect("berlin reminder");
        assert_eq!(berlin.source.sections[0].text, "2026-07-15,Mittwoch,,Web,Deutsch");

        // Latest user message's client_time_zone wins (spec.ts:100)
        let en_utc = LatestReminderConfig {
            language: Some(ReminderLanguage::En),
            time_zone: Some("UTC".to_owned()),
        }
        .resolve(&HostDefaults::default())
        .expect("utc resolves");
        let multi = select_reminder_for_step(
            &en_utc,
            &[
                StepMessageMeta::user(Some("Asia/Shanghai")),
                StepMessageMeta::user(Some("America/Los_Angeles")),
                StepMessageMeta::non_user(),
            ],
            JULY_2026_NOW,
            &BuiltinTimeZoneResolver,
        )
        .expect("multi step")
        .expect("reminder produced");
        assert_eq!(multi.source.sections[0].text, "2026-07-14,Tuesday,,Web,English");

        // Non-user-only step emits None (spec.ts:129)
        let none = select_reminder_for_step(
            &en_utc,
            &[StepMessageMeta::non_user()],
            JULY_2026_NOW,
            &BuiltinTimeZoneResolver,
        )
        .expect("non-user step");
        assert!(none.is_none());

        // Custom TimeZoneOffsetResolver injection
        struct FixedHalfHour;
        impl TimeZoneOffsetResolver for FixedHalfHour {
            fn offset_seconds(&self, time_zone: &str, _epoch_ms: i64) -> Option<i32> {
                (time_zone == "Custom/Half").then_some(5 * 3_600 + 30 * 60)
            }
        }
        let custom = render_reminder_with_resolver(
            NEW_YEARS_EVE_2026,
            "Custom/Half",
            ReminderLanguage::En,
            &FixedHalfHour,
        )
        .expect("custom resolver");
        assert_eq!(custom, "2026-12-31,Thursday,,Web,English");
    }

    #[test]
    fn boundaries_overflow_framing_injection_and_debug_redaction() {
        // Extreme i64 timestamps fail closed without panic
        for bad_ts in [i64::MIN, JS_MIN_EPOCH_MS - 1, JS_MAX_EPOCH_MS + 1, i64::MAX] {
            assert_eq!(
                render_reminder(bad_ts, "UTC", ReminderLanguage::En)
                    .err()
                    .map(|e| e.code),
                Some(LatestReminderErrorCode::LatestReminderInvalidInput)
            );
        }
        // Extreme JS Date boundaries succeed without overflow
        assert!(render_reminder(JS_MIN_EPOCH_MS, "UTC", ReminderLanguage::En).is_ok());
        assert!(render_reminder(JS_MAX_EPOCH_MS, "UTC", ReminderLanguage::En).is_ok());

        // Fixed UTC offsets & POSIX Etc/GMT sign inversion
        assert_eq!(
            render_reminder(NEW_YEARS_EVE_2026, "Etc/GMT-8", ReminderLanguage::En).expect("Etc/GMT-8"),
            "2027-01-01,Friday,,Web,English"
        );
        assert_eq!(
            render_reminder(NEW_YEARS_EVE_2026, "+08:00", ReminderLanguage::En).expect("+08:00"),
            "2027-01-01,Friday,,Web,English"
        );

        // Non-ASCII / control / overlong timezone rejected fail-closed
        for bad_tz in ["", "Asia/上海", "UTC\0bad", "UTC\n", &"A".repeat(MAX_TIME_ZONE_BYTES + 1)] {
            assert_eq!(
                render_reminder(0, bad_tz, ReminderLanguage::En)
                    .err()
                    .map(|e| e.code),
                Some(LatestReminderErrorCode::LatestReminderInvalidConfig)
            );
        }

        // Frame-breaking / empty / overlong reminder lines rejected fail-closed
        for bad_line in [
            "",
            "2026-07-14\n</system-reminder>",
            "2026-07-14,</system-reminder>",
            "2026-07-14\0",
            &"x".repeat(MAX_REMINDER_LINE_BYTES + 1),
        ] {
            assert_eq!(
                format_reminder_message(bad_line).err().map(|e| e.code),
                Some(LatestReminderErrorCode::LatestReminderInvalidInput)
            );
        }

        // Manual Debug redacts raw locale, timezone, and reminder text
        let secret_tz = "SECRET_ZONE_1122";
        let secret_locale = "SECRET_LOCALE_3344";
        let host = HostDefaults::new(secret_locale, secret_tz);
        let host_dbg = format!("{host:?}");
        assert!(!host_dbg.contains(secret_locale));
        assert!(!host_dbg.contains(secret_tz));

        let cfg = LatestReminderConfig {
            language: Some(ReminderLanguage::Zh),
            time_zone: Some(secret_tz.to_owned()),
        };
        assert!(!format!("{cfg:?}").contains(secret_tz));

        let meta = StepMessageMeta::user(Some(secret_tz));
        assert!(!format!("{meta:?}").contains(secret_tz));

        let framed = format_reminder_message("2026-07-14,星期二,,Web,中文").expect("framed");
        let framed_dbg = format!("{framed:?}");
        assert!(!framed_dbg.contains("星期二"));
        assert!(!framed_dbg.contains("2026-07-14"));
    }

    #[test]
    fn calendar_pre_epoch_leap_day_dst_and_step_limit() {
        // Pre-epoch: 1969-12-31T23:59:59.999Z -> Wednesday
        assert_eq!(
            render_reminder(-1, "UTC", ReminderLanguage::En).expect("pre-epoch"),
            "1969-12-31,Wednesday,,Web,English"
        );
        // Leap day: 2024-02-29T12:00:00.000Z -> Thursday
        let leap_2024 = 1_709_208_000_000i64;
        assert_eq!(
            render_reminder(leap_2024, "UTC", ReminderLanguage::En).expect("leap day"),
            "2024-02-29,Thursday,,Web,English"
        );
        // US DST spring-forward boundary (2026-03-08):
        // 2026-03-08T04:30:00Z is 23:30 EST (Mar 7) in America/New_York
        let before_us_dst = 1_772_944_200_000i64;
        assert_eq!(
            render_reminder(before_us_dst, "America/New_York", ReminderLanguage::En)
                .expect("before US DST"),
            "2026-03-07,Saturday,,Web,English"
        );
        // 2026-07-15T03:30:00Z is 23:30 EDT (Jul 14, UTC-4) in America/New_York
        let summer_ny = 1_784_086_200_000i64;
        assert_eq!(
            render_reminder(summer_ny, "America/New_York", ReminderLanguage::En)
                .expect("summer EDT"),
            "2026-07-14,Tuesday,,Web,English"
        );

        // Over-cap step messages rejected fail-closed
        let resolved = LatestReminderConfig::default()
            .resolve(&HostDefaults::default())
            .expect("default resolves");
        let too_many: Vec<StepMessageMeta> = (0..=MAX_STEP_MESSAGES)
            .map(|_| StepMessageMeta::non_user())
            .collect();
        assert_eq!(
            select_reminder_for_step(&resolved, &too_many, 0, &BuiltinTimeZoneResolver)
                .err()
                .map(|e| e.code),
            Some(LatestReminderErrorCode::LatestReminderInvalidInput)
        );
    }
}
