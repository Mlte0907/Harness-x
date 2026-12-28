//! `harness-time-context` — Pure-`std` DeepSeek request clock formatting, browser request-zone
//! canonicalization and policy rendering, durable projection folding, and throttling.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/context/time-context/src/index.ts:1-227`
//!     (`name`, `inject`, `Config`, `timeContextStateSchema`, `formatDuration`, `renderText`,
//!     `validateRefreshInterval`, projection fold, throttling, `<system-reminder>` framing)
//!   - `upstream/dsh/packages/context/time-context/src/request-zone.ts:1-95`
//!     (`BrowserTimeZoneContext`, `reportedBrowserTimeZone`, `browserTimeZone`,
//!     `deriveBrowserTimeZoneContext`, `renderBrowserTimeZoneContext`)
//!   - `upstream/dsh/packages/context/time-context/src/timestamp.ts:1-37`
//!     (`createTimestampFormatter`, `formatTimestamp`)
//!   - `upstream/dsh/packages/util/time/src/duration.ts:84-109`
//!     (`Duration.decompose`)
//!   - `upstream/dsh/packages/util/time/src/instant.ts:36,75-97,265-280`
//!     (`IANA_TIME_ZONE`, `TimeZoneRejection`, `canonicalizeTimeZone`)
//!   - `upstream/dsh/packages/context/time-context/tests/request-zone.spec.ts:1-111`
//!   - `upstream/dsh/packages/context/time-context/tests/time-context.spec.ts:1-705`
//!   - `upstream/dsh/packages/context/time-context/tests/initialization.spec.ts:1-69`
//!   - `upstream/dsh/packages/context/time-context/tests/time-context.e2e.ts:1-80`
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/packages.txt:15-30` & `AGENTS.md` §4 Invariant #2
//!     (`declared_caps() -> vec![]`: pure logic declares zero host capabilities)
//!   - `upstream/blood-guide/style.txt:36-46` (closed enums `TimeContextErrorCode`,
//!     `TimeZoneRejection`, `BrowserTimeZoneContext`, `TimeContextEvent`)
//!   - `upstream/blood-guide/effects.txt:5-23` & `AGENTS.md` §4 Invariant #3 (pure `std`, zero
//!     filesystem/network/process/env/clock/Cordis I/O; reuses
//!     `harness-latest-reminder::TimeZoneOffsetResolver` without duplicating offset tables)
//!   - `upstream/blood-guide/traps.txt:19-28` (checked/i128 arithmetic, bounded IANA segment depth,
//!     message count, and zone count caps; zero panics on all public APIs)
//!   - `AGENTS.md` §6 (structured five-field errors; raw timezones and reading prose redacted from
//!     `Debug` and error messages)
//! - **Known Differences & Deferred (`docs/tasks/M2-batch18.yaml`)**:
//!   - Live Cordis `agent/pre-step` & `sessionProjections` wiring, `Date.now()` clock access, and
//!     process `TZ` / `Intl.DateTimeFormat().resolvedOptions()` probing are deferred to the
//!     host-wiring batch.
//!   - Time zone offset/DST resolution reuses [`harness_latest_reminder::BuiltinTimeZoneResolver`]
//!     and [`harness_latest_reminder::TimeZoneOffsetResolver`] without copying offset tables; full
//!     historical IANA tzdb and alias link tables remain deferred to the host-wiring batch (per
//!     M2-batch17 Advisory A2).

#![forbid(unsafe_code)]

use harness_caps::Cap;

pub mod config;
pub mod error;
pub mod request_zone;
pub mod timestamp;

pub use config::{
    prepare_time_context_step, render_time_context_text, should_throttle,
    validate_refresh_interval_f64, validate_refresh_interval_u64, FramedTimeContext,
    ResolvedTimeContextConfig, TimeContextConfig, TimeContextEvent, TimeContextProjectionState,
    TimeContextSection, TimeContextSource, TimeContextStepRequest, DEFAULT_REFRESH_INTERVAL_MS,
    INJECT_SERVICES, JS_MAX_SAFE_INTEGER, PLUGIN_NAME, PROJECTION_KEY, PROJECTION_STATE_VERSION,
    SOURCE_FORM, SYSTEM_REMINDER_CLOSE, SYSTEM_REMINDER_OPEN,
};
pub use error::{TimeContextError, TimeContextErrorCode, TIME_CONTEXT_ERROR_CODES};
pub use harness_latest_reminder::{
    BuiltinTimeZoneResolver, TimeZoneOffsetResolver, JS_MAX_EPOCH_MS, JS_MIN_EPOCH_MS,
    MAX_TIME_ZONE_BYTES, MAX_UTC_OFFSET_SECONDS,
};
pub use request_zone::{
    canonical_iana_alias, canonicalize_time_zone, derive_browser_time_zone_context,
    is_iana_area_location, render_browser_time_zone_context, reported_browser_time_zone,
    validate_browser_time_zone, BrowserTimeZoneContext, StepMessageSource, TimeZoneRejection,
    MAX_BROWSER_ZONES, MAX_STEP_MESSAGES, MAX_TIME_ZONE_SEGMENTS,
};
pub use timestamp::{
    format_duration, format_duration_u64, format_timestamp, format_timestamp_with_resolver,
};

/// `harness-time-context` pure logic declares zero host capabilities
/// (`AGENTS.md` §4 Invariant #2: deny-by-default).
pub fn declared_caps() -> Vec<Cap> {
    Vec::new()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 2026-07-14T00:00:00.000Z (matching upstream `time-context.spec.ts:31`).
    const BASE_MS: i64 = 1_783_987_200_000;

    #[test]
    fn declared_caps_is_empty_deny_by_default() {
        assert!(declared_caps().is_empty());
    }

    #[test]
    fn error_codes_closed_roundtrip() {
        let codes = [
            TimeContextErrorCode::TimeContextInvalidConfig,
            TimeContextErrorCode::TimeContextInvalidBrowserZone,
            TimeContextErrorCode::TimeContextInvalidInput,
        ];
        assert_eq!(TIME_CONTEXT_ERROR_CODES.len(), codes.len());
        for (variant, wire) in codes.into_iter().zip(TIME_CONTEXT_ERROR_CODES.iter()) {
            assert_eq!(variant.as_str(), *wire);
            assert_eq!(variant.to_string(), *wire);
            assert_eq!(TimeContextErrorCode::parse(wire), Some(variant));
        }
        assert_eq!(TimeContextErrorCode::parse("UNKNOWN"), None);
    }

    #[test]
    fn request_zone_derivation_validation_and_rendering_match_upstream_spec() {
        let r = &BuiltinTimeZoneResolver;

        // Missing, resolved, mixed (request-zone.spec.ts:24-40)
        assert_eq!(
            derive_browser_time_zone_context(&[StepMessageSource::non_user(None::<String>)], &[], r)
                .expect("missing"),
            BrowserTimeZoneContext::Missing
        );
        assert_eq!(
            derive_browser_time_zone_context(
                &[
                    StepMessageSource::user(Some("Asia/Shanghai")),
                    StepMessageSource::user(Some("Asia/Shanghai")),
                ],
                &[],
                r
            )
            .expect("resolved"),
            BrowserTimeZoneContext::Resolved {
                time_zone: "Asia/Shanghai".to_owned(),
            }
        );
        assert_eq!(
            derive_browser_time_zone_context(
                &[
                    StepMessageSource::user(Some("Asia/Shanghai")),
                    StepMessageSource::user(Some("America/New_York")),
                ],
                &[],
                r
            )
            .expect("mixed"),
            BrowserTimeZoneContext::Mixed {
                time_zones: vec!["America/New_York".to_owned(), "Asia/Shanghai".to_owned()],
            }
        );

        // Non-user message with clientTimeZone ignored (request-zone.spec.ts:51)
        assert_eq!(
            reported_browser_time_zone(&StepMessageSource::non_user(Some("Asia/Shanghai"))),
            None
        );
        assert_eq!(
            reported_browser_time_zone(&StepMessageSource::user(Some("Europe/London"))),
            Some("Europe/London")
        );

        // Exact refusal reasons (request-zone.spec.ts:59-97)
        for bad in ["", "+08:00", " UTC", "Etc/UTC", "Asia/Chongqing", "Not/A_Real_Zone"] {
            let err = derive_browser_time_zone_context(
                &[StepMessageSource::user(Some(bad))],
                &[],
                r,
            )
            .expect_err("must reject invalid/noncanonical browser zone");
            assert_eq!(err.code, TimeContextErrorCode::TimeContextInvalidBrowserZone);
            if bad == "Not/A_Real_Zone" {
                assert!(err.message.contains("unsupported"));
                assert!(!err.to_string().contains("Not/A_Real_Zone"));
            } else if bad == "Etc/UTC" || bad == "Asia/Chongqing" {
                assert!(err.message.contains("must be canonical"));
                assert!(!err.to_string().contains(bad));
            } else {
                assert!(err.message.contains("canonical UTC or IANA Area/Location"));
            }
        }

        // Combined committed + proposed zones (request-zone.spec.ts:71-76)
        assert_eq!(
            derive_browser_time_zone_context(
                &[StepMessageSource::user(Some("America/New_York"))],
                &["Asia/Shanghai".to_owned()],
                r
            )
            .expect("combined mixed"),
            BrowserTimeZoneContext::Mixed {
                time_zones: vec!["America/New_York".to_owned(), "Asia/Shanghai".to_owned()],
            }
        );

        // Policy line rendering (request-zone.spec.ts:100-110)
        assert_eq!(
            render_browser_time_zone_context(&BrowserTimeZoneContext::Resolved {
                time_zone: "Asia/Shanghai".to_owned(),
            }),
            "Browser time zone for this request: Asia/Shanghai. Interpret otherwise-unqualified dates and times in this zone."
        );
        assert_eq!(
            render_browser_time_zone_context(&BrowserTimeZoneContext::Mixed {
                time_zones: vec!["America/New_York".to_owned(), "Asia/Shanghai".to_owned()],
            }),
            "Browser time zone for this request: mixed [\"America/New_York\",\"Asia/Shanghai\"]. Ask the user to clarify otherwise-unqualified dates and times."
        );
        assert_eq!(
            render_browser_time_zone_context(&BrowserTimeZoneContext::Missing),
            "Browser time zone for this request: unavailable. Ask the user to clarify otherwise-unqualified dates and times."
        );
    }

    #[test]
    fn durable_step_context_formatting_baselines_and_throttling_match_upstream_spec() {
        let r = &BuiltinTimeZoneResolver;

        // First step with Asia/Shanghai and 1d 1h 1m 1s elapsed (time-context.spec.ts:181-215)
        let cfg = TimeContextConfig {
            time_zone: Some("Asia/Shanghai".to_owned()),
            refresh_interval_ms: None,
        }
        .resolve(Some("UTC"))
        .expect("resolve config");
        let mut state = TimeContextProjectionState::default();
        state
            .apply_event(&TimeContextEvent::TurnStart { turn: 1 })
            .expect("turn start");
        state
            .apply_event(&TimeContextEvent::UserMessage {
                time_ms: BASE_MS,
                is_time_context: false,
                client_time_zone: Some("Asia/Shanghai".to_owned()),
            })
            .expect("user msg");

        let reading = prepare_time_context_step(
            &cfg,
            &state,
            &TimeContextStepRequest {
                turn: 1,
                step: 1,
                now_ms: BASE_MS + 90_061_000,
                decision_rejected: false,
                aborted: false,
                proposed_messages: &[],
            },
            r,
        )
        .expect("step 1")
        .expect("framed");
        assert_eq!(
            reading.text,
            "<system-reminder>\nTime sampled while preparing turn 1, step 1: 2026-07-15T09:01:01+08:00[Asia/Shanghai]\nBrowser time zone for this request: Asia/Shanghai. Interpret otherwise-unqualified dates and times in this zone.\nElapsed since the preceding model-visible message: 1d 1h 1m 1s.\n</system-reminder>"
        );
        assert_eq!(reading.source.kind, "time-context");
        assert_eq!(reading.source.form, "snapshot");
        assert_eq!(reading.source.sections.len(), 1);
        assert_eq!(reading.source.sections[0].name, "time-context");
        assert!(!reading.source.sections[0].text.contains("<system-reminder>"));

        // Step 2 with refreshIntervalMs = 0 uses last_turn_injection_time (spec.ts:242-259)
        let zero_cfg = TimeContextConfig {
            time_zone: Some("UTC".to_owned()),
            refresh_interval_ms: Some(0),
        }
        .resolve(Some("UTC"))
        .expect("zero interval");
        let mut s2 = TimeContextProjectionState::default();
        s2.apply_event(&TimeContextEvent::TurnStart { turn: 3 })
            .expect("t3");
        s2.apply_event(&TimeContextEvent::UserMessage {
            time_ms: BASE_MS,
            is_time_context: true,
            client_time_zone: None,
        })
        .expect("inj");
        let step2 = prepare_time_context_step(
            &zero_cfg,
            &s2,
            &TimeContextStepRequest {
                turn: 3,
                step: 2,
                now_ms: BASE_MS + 61_000,
                decision_rejected: false,
                aborted: false,
                proposed_messages: &[],
            },
            r,
        )
        .expect("step 2")
        .expect("framed");
        assert_eq!(
            step2.text,
            "<system-reminder>\nTime sampled while preparing turn 3, step 2: 2026-07-14T00:01:01+00:00[UTC]\nBrowser time zone for this request: unavailable. Ask the user to clarify otherwise-unqualified dates and times.\nElapsed since the preceding step context: 1m 1s.\n</system-reminder>"
        );

        // America/New_York EDT (UTC-4) on July 14 00:00Z -> 2026-07-13T20:00:00-04:00 (spec.ts:261-269)
        assert_eq!(
            format_timestamp(BASE_MS, "America/New_York").expect("NY summer"),
            "2026-07-13T20:00:00-04:00[America/New_York]"
        );

        // Backward wall clock is NOT throttled and clamps elapsed to 0s (spec.ts:288-300)
        let throttled_cfg = TimeContextConfig {
            time_zone: Some("UTC".to_owned()),
            refresh_interval_ms: Some(60_000),
        }
        .resolve(Some("UTC"))
        .expect("60s");
        assert!(should_throttle(Some(BASE_MS), BASE_MS + 59_999, 60_000));
        assert!(!should_throttle(Some(BASE_MS), BASE_MS + 60_000, 60_000));
        assert!(!should_throttle(Some(BASE_MS), BASE_MS - 5_000, 60_000));
        let backward = prepare_time_context_step(
            &throttled_cfg,
            &s2,
            &TimeContextStepRequest {
                turn: 3,
                step: 2,
                now_ms: BASE_MS - 5_000,
                decision_rejected: false,
                aborted: false,
                proposed_messages: &[],
            },
            r,
        )
        .expect("backward")
        .expect("emits");
        assert!(backward
            .text
            .contains("Elapsed since the preceding step context: 0s."));

        // Throttled / rejected / aborted steps return Ok(None) even when state holds an invalid zone
        // (spec.ts:462-486)
        s2.apply_event(&TimeContextEvent::UserMessage {
            time_ms: BASE_MS + 100,
            is_time_context: false,
            client_time_zone: Some("+08:00".to_owned()),
        })
        .expect("stores invalid zone raw at fold time");
        assert!(prepare_time_context_step(
            &throttled_cfg,
            &s2,
            &TimeContextStepRequest {
                turn: 3,
                step: 2,
                now_ms: BASE_MS + 500,
                decision_rejected: false,
                aborted: false,
                proposed_messages: &[],
            },
            r,
        )
        .expect("throttled does not validate")
        .is_none());
        assert!(prepare_time_context_step(
            &throttled_cfg,
            &s2,
            &TimeContextStepRequest {
                turn: 3,
                step: 2,
                now_ms: BASE_MS + 60_000,
                decision_rejected: true,
                aborted: false,
                proposed_messages: &[],
            },
            r,
        )
        .expect("rejected does not validate")
        .is_none());
        assert_eq!(
            prepare_time_context_step(
                &throttled_cfg,
                &s2,
                &TimeContextStepRequest {
                    turn: 3,
                    step: 2,
                    now_ms: BASE_MS + 60_000,
                    decision_rejected: false,
                    aborted: false,
                    proposed_messages: &[],
                },
                r,
            )
            .err()
            .map(|e| e.code),
            Some(TimeContextErrorCode::TimeContextInvalidBrowserZone)
        );
    }

    #[test]
    fn config_boundaries_overflow_depth_non_ascii_and_debug_redaction() {
        // Invalid f64 refresh intervals fail closed (spec.ts:390-397)
        for bad in [
            -1.0,
            0.5,
            (JS_MAX_SAFE_INTEGER as f64) + 2.0,
            f64::INFINITY,
            f64::NEG_INFINITY,
            f64::NAN,
        ] {
            assert_eq!(
                TimeContextConfig::from_raw(None, Some(bad))
                    .err()
                    .map(|e| e.code),
                Some(TimeContextErrorCode::TimeContextInvalidConfig)
            );
        }
        assert_eq!(
            validate_refresh_interval_u64(JS_MAX_SAFE_INTEGER + 1)
                .err()
                .map(|e| e.code),
            Some(TimeContextErrorCode::TimeContextInvalidConfig)
        );

        // Missing host zone & unknown explicit zone fail closed (spec.ts:372-388)
        assert_eq!(
            TimeContextConfig::default()
                .resolve(None)
                .err()
                .map(|e| e.code),
            Some(TimeContextErrorCode::TimeContextInvalidConfig)
        );
        assert_eq!(
            TimeContextConfig {
                time_zone: Some("Not/A_Real_Zone".to_owned()),
                refresh_interval_ms: None,
            }
            .resolve(Some("UTC"))
            .err()
            .map(|e| e.code),
            Some(TimeContextErrorCode::TimeContextInvalidConfig)
        );

        // Deeply nested slash segments, non-ASCII, and overlong timezone rejected without panic
        let deep_tz = format!("A{}", "/B".repeat(MAX_TIME_ZONE_SEGMENTS + 2));
        assert!(!is_iana_area_location(&deep_tz));
        assert!(!is_iana_area_location("Asia/上海"));
        assert!(!is_iana_area_location(&format!(
            "Asia/{}",
            "x".repeat(MAX_TIME_ZONE_BYTES)
        )));

        // Extreme i64 timestamps & duration overflow never panic
        assert_eq!(format_duration(i64::MIN), "0s");
        assert_eq!(format_duration(0), "0s");
        assert!(!format_duration(i64::MAX).is_empty());
        for bad_ts in [i64::MIN, JS_MIN_EPOCH_MS - 1, JS_MAX_EPOCH_MS + 1, i64::MAX] {
            assert_eq!(
                format_timestamp(bad_ts, "UTC").err().map(|e| e.code),
                Some(TimeContextErrorCode::TimeContextInvalidInput)
            );
        }
        assert!(format_timestamp(JS_MIN_EPOCH_MS, "UTC").is_ok());
        assert!(format_timestamp(JS_MAX_EPOCH_MS, "UTC").is_ok());
        assert!(!should_throttle(Some(i64::MIN), i64::MAX, 1_000));
        assert!(!should_throttle(Some(i64::MAX), i64::MIN, 1_000));

        // Debug redacts raw time zones and rendered text
        let secret_tz = "Secret/Zone_9876";
        let cfg = TimeContextConfig {
            time_zone: Some(secret_tz.to_owned()),
            refresh_interval_ms: Some(0),
        };
        assert!(!format!("{cfg:?}").contains(secret_tz));

        let ctx = BrowserTimeZoneContext::Resolved {
            time_zone: secret_tz.to_owned(),
        };
        assert!(!format!("{ctx:?}").contains(secret_tz));

        let resolved = TimeContextConfig {
            time_zone: Some("UTC".to_owned()),
            refresh_interval_ms: Some(0),
        }
        .resolve(Some("UTC"))
        .expect("utc");
        let framed = prepare_time_context_step(
            &resolved,
            &TimeContextProjectionState::default(),
            &TimeContextStepRequest {
                turn: 1,
                step: 1,
                now_ms: BASE_MS,
                decision_rejected: false,
                aborted: false,
                proposed_messages: &[],
            },
            &BuiltinTimeZoneResolver,
        )
        .expect("ok")
        .expect("some");
        let framed_dbg = format!("{framed:?}");
        assert!(!framed_dbg.contains("Time sampled"));
        assert!(!framed_dbg.contains("2026-07-14"));
    }

    #[test]
    fn projection_fold_turn_boundaries_and_non_user_events_match_upstream_spec() {
        let mut state = TimeContextProjectionState::default();

        // turn/end before turn/start keeps last_turn_injection_time None (spec.ts:532-537)
        state.apply_event(&TimeContextEvent::TurnEnd).expect("end");
        assert_eq!(state.last_turn_injection_time, None);

        // User message before any turn/start records last_message_time but NOT browser_time_zones (spec.ts:491-497)
        state
            .apply_event(&TimeContextEvent::UserMessage {
                time_ms: BASE_MS,
                is_time_context: false,
                client_time_zone: Some("Europe/London".to_owned()),
            })
            .expect("before turn");
        assert_eq!(state.last_message_time, Some(BASE_MS));
        assert_eq!(state.browser_turn, None);
        assert!(state.browser_time_zones.is_empty());

        // Turn 1 deduplicates repeated zones and tracks injection times
        state
            .apply_event(&TimeContextEvent::TurnStart { turn: 1 })
            .expect("t1");
        state
            .apply_event(&TimeContextEvent::UserMessage {
                time_ms: BASE_MS + 100,
                is_time_context: false,
                client_time_zone: Some("Asia/Shanghai".to_owned()),
            })
            .expect("u1");
        state
            .apply_event(&TimeContextEvent::UserMessage {
                time_ms: BASE_MS + 200,
                is_time_context: false,
                client_time_zone: Some("Asia/Shanghai".to_owned()),
            })
            .expect("u1 dup");
        assert_eq!(state.browser_turn, Some(1));
        assert_eq!(state.browser_time_zones, vec!["Asia/Shanghai".to_owned()]);

        // assistant/message and tool/result update last_message_time only
        state
            .apply_event(&TimeContextEvent::AssistantMessage {
                time_ms: BASE_MS + 300,
            })
            .expect("asst");
        state
            .apply_event(&TimeContextEvent::ToolResult {
                time_ms: BASE_MS + 400,
            })
            .expect("tool");
        assert_eq!(state.last_message_time, Some(BASE_MS + 400));
        assert_eq!(state.last_injection_time, None);

        // Next turn/start resets browser_time_zones and last_turn_injection_time (spec.ts:505-529)
        state
            .apply_event(&TimeContextEvent::UserMessage {
                time_ms: BASE_MS + 500,
                is_time_context: true,
                client_time_zone: None,
            })
            .expect("inj");
        assert_eq!(state.last_turn_injection_time, Some(BASE_MS + 500));
        state
            .apply_event(&TimeContextEvent::TurnStart { turn: 2 })
            .expect("t2");
        assert_eq!(state.browser_turn, Some(2));
        assert!(state.browser_time_zones.is_empty());
        assert_eq!(state.last_turn_injection_time, None);
        assert_eq!(state.last_injection_time, Some(BASE_MS + 500));
    }
}
