//! `harness-progress-updates` — Pure-`std` DeepSeek progress-updates prompt section definition,
//! fail-closed configuration validation, and deterministic mount/unmount projection.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/context/progress-updates/src/index.ts:1-21`
//!     (`name`, `inject`, `apply` registering `behavior:progress-updates` at
//!     `BEHAVIOR_PROGRESS_UPDATES`)
//!   - `upstream/dsh/packages/core/system-prompt/src/index.ts:195`
//!     (`SECTION_ORDERS.BEHAVIOR_PROGRESS_UPDATES = 100`)
//!   - `upstream/dsh/packages/context/progress-updates/tests/progress-updates.spec.ts:1-24`
//!     (section present while mounted, exact guidance text, restored to initial upon dispose)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/packages.txt:15-30` & `AGENTS.md` §4 Invariant #2
//!     (`declared_caps() -> vec![]`: pure logic declares zero host capabilities)
//!   - `upstream/blood-guide/style.txt:36-46` (closed enums `ProgressUpdatesErrorCode`,
//!     `ProgressUpdatesMountState`)
//!   - `upstream/blood-guide/effects.txt:5-23` & `AGENTS.md` §4 Invariant #3 (pure `std`, zero
//!     filesystem/network/process/env/clock/Cordis I/O)
//!   - `upstream/blood-guide/traps.txt:19-28` (checked arithmetic, DoS caps on config keys, section
//!     counts, and text bytes; zero panics on all public APIs)
//!   - `AGENTS.md` §6 (structured five-field errors; prompt prose and section names redacted from
//!     `Debug` and error messages)
//! - **Known Differences & Deferred (`docs/tasks/M2-batch18.yaml`)**:
//!   - Cordis `systemPrompt.section(...)` live registration and fiber disposal wiring are deferred
//!     to the host-wiring batch; this crate exposes pure `ProgressUpdatesConfig`,
//!     `progress_updates_section`, `should_inject_progress_guidance`, and
//!     `apply_progress_updates_sections`.

#![forbid(unsafe_code)]

use harness_caps::Cap;

pub mod error;
pub mod section;

pub use error::{
    ProgressUpdatesError, ProgressUpdatesErrorCode, PROGRESS_UPDATES_ERROR_CODES,
};
pub use section::{
    apply_progress_updates_sections, progress_updates_section, resolve_section_order,
    should_inject_progress_guidance, validate_section, ProgressUpdatesConfig,
    ProgressUpdatesMountState, PromptSection, GUIDANCE_TEXT, INJECT_SERVICES, MAX_CONFIG_KEYS,
    MAX_PROMPT_SECTIONS, MAX_SECTION_NAME_BYTES, MAX_SECTION_TEXT_BYTES, PLUGIN_NAME,
    SECTION_NAME, SECTION_ORDER, SECTION_ORDER_NAME,
};

/// `harness-progress-updates` pure logic declares zero host capabilities
/// (`AGENTS.md` §4 Invariant #2: deny-by-default).
pub fn declared_caps() -> Vec<Cap> {
    Vec::new()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn declared_caps_is_empty_deny_by_default() {
        assert!(declared_caps().is_empty());
    }

    #[test]
    fn error_codes_closed_roundtrip() {
        let codes = [
            ProgressUpdatesErrorCode::ProgressUpdatesInvalidConfig,
            ProgressUpdatesErrorCode::ProgressUpdatesInvalidInput,
        ];
        assert_eq!(PROGRESS_UPDATES_ERROR_CODES.len(), codes.len());
        for (variant, wire) in codes.into_iter().zip(PROGRESS_UPDATES_ERROR_CODES.iter()) {
            assert_eq!(variant.as_str(), *wire);
            assert_eq!(variant.to_string(), *wire);
            assert_eq!(ProgressUpdatesErrorCode::parse(wire), Some(variant));
        }
        assert_eq!(ProgressUpdatesErrorCode::parse("UNKNOWN"), None);
    }

    #[test]
    fn section_matches_upstream_progress_updates_spec() {
        assert_eq!(PLUGIN_NAME, "progress-updates");
        assert_eq!(INJECT_SERVICES, ["systemPrompt"]);
        assert_eq!(
            resolve_section_order("BEHAVIOR_PROGRESS_UPDATES").expect("known order"),
            100
        );

        let initial = vec![
            PromptSection::new("identity", -1000, "Identity text").expect("identity"),
            PromptSection::new("plan:policy", 500, "Plan text").expect("plan"),
        ];

        assert!(should_inject_progress_guidance(
            ProgressUpdatesMountState::Mounted,
            false
        ));
        assert!(!should_inject_progress_guidance(
            ProgressUpdatesMountState::Mounted,
            true
        ));
        assert!(!should_inject_progress_guidance(
            ProgressUpdatesMountState::Unmounted,
            false
        ));

        let mounted =
            apply_progress_updates_sections(&initial, ProgressUpdatesMountState::Mounted)
                .expect("mount");
        assert_eq!(mounted.len(), 3);
        assert_eq!(mounted[1].name, "behavior:progress-updates");
        assert_eq!(mounted[1].order, 100);
        // Exact upstream guidance text including U+2013 en-dash (progress-updates.spec.ts:18)
        assert_eq!(
            mounted[1].text,
            "Send the user a 1\u{2013}2 sentence update before starting and at natural checkpoints so they can follow along. Say what you just found or finished, and what you're doing next."
        );

        // Re-mounting is idempotent (no duplicate section)
        let remounted =
            apply_progress_updates_sections(&mounted, ProgressUpdatesMountState::Mounted)
                .expect("remount");
        assert_eq!(remounted, mounted);

        // Disposing restores exact initial sections (progress-updates.spec.ts:19-20)
        let disposed =
            apply_progress_updates_sections(&mounted, ProgressUpdatesMountState::Unmounted)
                .expect("unmount");
        assert_eq!(disposed, initial);
    }

    #[test]
    fn config_validation_boundaries_non_ascii_and_debug_redaction() {
        assert!(ProgressUpdatesConfig::validate_raw_keys(&[]).is_ok());

        // Unexpected keys fail closed without echoing the key
        let secret_key = "SECRET_PROGRESS_KEY_99";
        let err = ProgressUpdatesConfig::validate_raw_keys(&[secret_key])
            .expect_err("unexpected key must fail");
        assert_eq!(
            err.code,
            ProgressUpdatesErrorCode::ProgressUpdatesInvalidConfig
        );
        assert!(!err.to_string().contains(secret_key));

        // Over-cap keys fail closed
        let too_many_keys: Vec<&str> = vec!["k"; MAX_CONFIG_KEYS + 1];
        assert_eq!(
            ProgressUpdatesConfig::validate_raw_keys(&too_many_keys)
                .err()
                .map(|e| e.code),
            Some(ProgressUpdatesErrorCode::ProgressUpdatesInvalidConfig)
        );

        // Unknown / empty / non-ASCII / overlong order token rejected without echoing
        for bad_order in ["", "未知", "SECRET_ORDER", &"X".repeat(512)] {
            let err = resolve_section_order(bad_order).expect_err("bad order");
            assert_eq!(
                err.code,
                ProgressUpdatesErrorCode::ProgressUpdatesInvalidConfig
            );
            assert!(!err.to_string().contains("SECRET_ORDER"));
        }

        // Section validation boundaries: empty, control chars, NUL, overlong
        assert_eq!(
            PromptSection::new("", 0, "ok").err().map(|e| e.code),
            Some(ProgressUpdatesErrorCode::ProgressUpdatesInvalidInput)
        );
        assert_eq!(
            PromptSection::new("bad\nname", 0, "ok").err().map(|e| e.code),
            Some(ProgressUpdatesErrorCode::ProgressUpdatesInvalidInput)
        );
        assert_eq!(
            PromptSection::new("ok", 0, "").err().map(|e| e.code),
            Some(ProgressUpdatesErrorCode::ProgressUpdatesInvalidInput)
        );
        assert_eq!(
            PromptSection::new("ok", 0, "has\0nul").err().map(|e| e.code),
            Some(ProgressUpdatesErrorCode::ProgressUpdatesInvalidInput)
        );
        assert_eq!(
            PromptSection::new("ok", 0, "a".repeat(MAX_SECTION_TEXT_BYTES + 1))
                .err()
                .map(|e| e.code),
            Some(ProgressUpdatesErrorCode::ProgressUpdatesInvalidInput)
        );
        // Non-ASCII valid UTF-8 section succeeds
        let utf8_sec = PromptSection::new("行为:进度", i32::MIN, "进度更新测试").expect("utf8");
        let applied =
            apply_progress_updates_sections(&[utf8_sec], ProgressUpdatesMountState::Mounted)
                .expect("apply utf8");
        assert_eq!(applied.len(), 2);

        // Over-cap sections rejected fail-closed
        let full: Vec<PromptSection> = (0..MAX_PROMPT_SECTIONS)
            .map(|i| PromptSection::new(format!("s{i}"), i as i32, "body").expect("sec"))
            .collect();
        assert_eq!(
            apply_progress_updates_sections(&full, ProgressUpdatesMountState::Mounted)
                .err()
                .map(|e| e.code),
            Some(ProgressUpdatesErrorCode::ProgressUpdatesInvalidInput)
        );

        // Manual Debug redacts section name and prose
        let secret_sec =
            PromptSection::new("SECRET_SECTION_NAME", 1, "SECRET_PROGRESS_PROSE").expect("sec");
        let dbg = format!("{secret_sec:?}");
        assert!(!dbg.contains("SECRET_SECTION_NAME"));
        assert!(!dbg.contains("SECRET_PROGRESS_PROSE"));

        // Empty initial list mounts and unmounts cleanly; extreme i32 orders stay sorted
        let from_empty = apply_progress_updates_sections(&[], ProgressUpdatesMountState::Mounted)
            .expect("empty mount");
        assert_eq!(from_empty, vec![progress_updates_section()]);
        assert!(
            apply_progress_updates_sections(&from_empty, ProgressUpdatesMountState::Unmounted)
                .expect("empty unmount")
                .is_empty()
        );
        let extreme = vec![
            PromptSection::new("min", i32::MIN, "a").expect("min"),
            PromptSection::new("max", i32::MAX, "b").expect("max"),
        ];
        let ordered = apply_progress_updates_sections(&extreme, ProgressUpdatesMountState::Mounted)
            .expect("extreme mount");
        assert_eq!(ordered[0].name, "min");
        assert_eq!(ordered[1].name, SECTION_NAME);
        assert_eq!(ordered[2].name, "max");
    }
}
