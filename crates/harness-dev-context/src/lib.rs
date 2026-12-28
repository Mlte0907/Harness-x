//! `harness-dev-context` — Pure-`std` DeepSeek harness-dev-context prompt-section assembly,
//! frozen legacy-paragraph projection fold, execution-host locality gating, and UTF-8-bounded
//! runtime-context rendering.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/context/harness-dev-context/src/index.ts:1-190`
//!     (`name`, `inject`, `HARNESS_SOURCE`, `WEB_SURFACE`, `HARNESS_SOURCE_GUIDANCE`,
//!     `HARNESS_SOURCE_PROMPT`, `WEB_SURFACE_GUIDANCE`, `WEB_SURFACE_PROMPT`, `LEGACY_SOURCE`,
//!     `LEGACY_WEB_SURFACE`, `LEGACY_PROMPT`, `legacyParagraph`, `foldLegacyPrompt`,
//!     `ADMITS_NOTHING`, `onThisMachine`, section & context registrations)
//!   - `upstream/dsh/packages/core/system-prompt/src/index.ts:224-225,240-241`
//!     (`SECTION_ORDERS.HARNESS_SOURCE = 10000`, `SECTION_ORDERS.WEB_SURFACE = 10100`,
//!     `CONTEXT_ORDERS.HARNESS_SOURCE = 200`, `CONTEXT_ORDERS.WEB_SURFACE = 210`)
//!   - Tests mirrored:
//!     `upstream/dsh/packages/context/harness-dev-context/tests/harness-dev-context.spec.ts:1-312`
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/packages.txt:15-30` & `AGENTS.md` §4 Invariant #2
//!     (`declared_caps() -> vec![]`: pure logic declares zero host capabilities)
//!   - `upstream/blood-guide/style.txt:36-46` (closed enums `HarnessDevContextErrorCode`,
//!     `ExecHostSwitchPolicy`, `SystemMessageBlock`, `SectionRecordState`,
//!     `DevContextSessionEvent`)
//!   - `upstream/blood-guide/effects.txt:5-23` & `AGENTS.md` §4 Invariant #3 (pure `std`, zero
//!     filesystem/network/process/env/clock/Cordis I/O; checkout root, advertised URL, host
//!     policy, and session events are caller-injected)
//!   - `upstream/blood-guide/traps.txt:19-28` (byte/block/section/event DoS caps, checked
//!     arithmetic, UTF-8 char-boundary truncation, zero panics on all public APIs)
//!   - `AGENTS.md` §6 (structured five-field `HarnessDevContextError`; checkout paths, Web GUI
//!     URLs, and prompt texts are redacted from `Debug` and error messages)
//! - **Known Differences & Deferred (`docs/tasks/M2-batch20.yaml`)**:
//!   - Live Cordis plugin registration (`ctx.systemPrompt.section` / `ctx.systemPrompt.context`),
//!     live `ctx.sessionProjections.register`, `import.meta.url` checkout path resolution, and
//!     `ctx.webApp.getAdvertisedUrl()` / `ctx.execHostPolicy` / `ctx.workingDirectory` wiring are
//!     deferred to the host-wiring batch.
//!   - `render_runtime_contexts` / `truncate_utf8_bytes` adds a pure UTF-8-safe byte-budget
//!     helper (`M2-050` budget truncation acceptance) alongside the verbatim DSH assembly logic.

#![forbid(unsafe_code)]

use harness_caps::Cap;

pub mod context;
pub mod error;

pub use context::{
    assemble_dev_context, extract_legacy_paragraph, fold_legacy_prompt, fold_legacy_prompt_event,
    format_harness_source_context, format_web_surface_context, render_runtime_contexts,
    resolve_context_order, resolve_section_order, truncate_utf8_bytes, DevContextAssembly,
    DevContextInputs, DevContextSessionEvent, ExecHostSwitchPolicy, LegacyPromptState,
    MachineLocality, PromptSectionEntry, RuntimeContextEntry, SectionRecordState,
    SystemMessageBlock, SystemMessageMetadata, SystemPromptSectionRecord,
    CONTEXT_ORDER_HARNESS_SOURCE, CONTEXT_ORDER_HARNESS_SOURCE_NAME, CONTEXT_ORDER_WEB_SURFACE,
    CONTEXT_ORDER_WEB_SURFACE_NAME, HARNESS_SOURCE_GUIDANCE, HARNESS_SOURCE_NAME,
    HARNESS_SOURCE_PROMPT, HARNESS_SOURCE_RETIREMENT, INJECT_SERVICES,
    LEGACY_PROMPT_PROJECTION_KEY, LEGACY_PROMPT_STATE_VERSION, LEGACY_SOURCE_PREFIX,
    LEGACY_SOURCE_SUFFIX, LEGACY_WEB_SURFACE_PREFIX, LEGACY_WEB_SURFACE_SUFFIX,
    MAX_ADVERTISED_URL_BYTES, MAX_ASSEMBLY_ENTRIES, MAX_CONTENT_BLOCKS, MAX_EVENTS_PER_FOLD,
    MAX_PROMPT_TEXT_BYTES, MAX_SECTION_RECORDS, MAX_SOURCE_ROOT_BYTES, PLUGIN_NAME,
    SECTION_ORDER_HARNESS_SOURCE, SECTION_ORDER_HARNESS_SOURCE_NAME, SECTION_ORDER_WEB_SURFACE,
    SECTION_ORDER_WEB_SURFACE_NAME, WEB_SURFACE_GUIDANCE, WEB_SURFACE_NAME, WEB_SURFACE_PROMPT,
    WEB_SURFACE_RETIREMENT,
};
pub use error::{
    HarnessDevContextError, HarnessDevContextErrorCode, HARNESS_DEV_CONTEXT_ERROR_CODES,
};

/// `harness-dev-context` pure logic declares zero host capabilities
/// (`AGENTS.md` §4 Invariant #2: deny-by-default).
pub fn declared_caps() -> Vec<Cap> {
    Vec::new()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn legacy_source_paragraph(path: &str) -> String {
        format!("{LEGACY_SOURCE_PREFIX}{path}{LEGACY_SOURCE_SUFFIX}")
    }

    fn legacy_web_paragraph(url: &str) -> String {
        format!("{LEGACY_WEB_SURFACE_PREFIX}{url}{LEGACY_WEB_SURFACE_SUFFIX}")
    }

    #[test]
    fn declared_caps_is_empty_deny_by_default() {
        assert!(declared_caps().is_empty());
    }

    #[test]
    fn error_codes_closed_roundtrip() {
        let codes = [
            HarnessDevContextErrorCode::InvalidInput,
            HarnessDevContextErrorCode::BudgetExceeded,
        ];
        assert_eq!(HARNESS_DEV_CONTEXT_ERROR_CODES.len(), codes.len());
        for (variant, wire) in codes
            .into_iter()
            .zip(HARNESS_DEV_CONTEXT_ERROR_CODES.iter())
        {
            assert_eq!(variant.as_str(), *wire);
            assert_eq!(variant.to_string(), *wire);
            assert_eq!(HarnessDevContextErrorCode::parse(wire), Some(variant));
        }
        assert_eq!(HarnessDevContextErrorCode::parse("UNKNOWN"), None);
    }

    #[test]
    fn constants_orders_and_value_free_assembly_match_upstream_spec() {
        assert_eq!(PLUGIN_NAME, "harness-dev-context");
        assert_eq!(
            INJECT_SERVICES,
            ["systemPrompt", "sessionProjections", "webApp"]
        );
        assert_eq!(LEGACY_PROMPT_PROJECTION_KEY, "harnessDevLegacyPrompt");
        assert_eq!(LEGACY_PROMPT_STATE_VERSION, 2);
        assert_eq!(resolve_section_order("HARNESS_SOURCE").expect("s1"), 10_000);
        assert_eq!(resolve_section_order("WEB_SURFACE").expect("s2"), 10_100);
        assert_eq!(resolve_context_order("HARNESS_SOURCE").expect("c1"), 200);
        assert_eq!(resolve_context_order("WEB_SURFACE").expect("c2"), 210);
        assert_eq!(
            resolve_section_order("UNKNOWN").err().map(|e| e.code),
            Some(HarnessDevContextErrorCode::InvalidInput)
        );
        assert_eq!(
            resolve_context_order("UNKNOWN").err().map(|e| e.code),
            Some(HarnessDevContextErrorCode::InvalidInput)
        );

        // Fresh session: value-free sections + process values only in runtime context (spec.ts:135-156)
        let assembly = assemble_dev_context(&DevContextInputs {
            source_root: "/repo/dsh/".to_owned(),
            advertised_url: "http://127.0.0.1:4567".to_owned(),
            locality: MachineLocality::default(),
            admitted: LegacyPromptState::default(),
        })
        .expect("assemble");

        assert_eq!(assembly.sections.len(), 2);
        assert_eq!(assembly.sections[0].name, HARNESS_SOURCE_NAME);
        assert_eq!(assembly.sections[0].order, 10_000);
        assert!(!assembly.sections[0].interpolate);
        assert_eq!(assembly.sections[0].text, HARNESS_SOURCE_PROMPT);
        assert!(!assembly.sections[0].text.contains("127.0.0.1"));
        assert!(!assembly.sections[0].text.contains("/repo/dsh/"));

        assert_eq!(assembly.sections[1].name, WEB_SURFACE_NAME);
        assert_eq!(assembly.sections[1].order, 10_100);
        assert!(!assembly.sections[1].interpolate);
        assert_eq!(assembly.sections[1].text, WEB_SURFACE_PROMPT);
        assert!(!assembly.sections[1].text.contains("127.0.0.1"));

        let rendered_ctx = render_runtime_contexts(&assembly.contexts, None).expect("render");
        assert_eq!(
            rendered_ctx,
            "Current DeepSeek Harness implementation checkout: \"/repo/dsh/\".\n\nCurrent DeepSeek Harness Web GUI URL: \"http://127.0.0.1:4567\"."
        );
    }

    #[test]
    fn locality_gating_matrix_matches_upstream_spec() {
        // Mirrors harness-dev-context.spec.ts:158-177
        let cases = [
            (
                ExecHostSwitchPolicy::CannotSwitch,
                true,
                false,
                Vec::<&str>::new(),
            ),
            (
                ExecHostSwitchPolicy::CanSwitch,
                true,
                true,
                vec![HARNESS_SOURCE_NAME, WEB_SURFACE_NAME],
            ),
            (
                ExecHostSwitchPolicy::Unavailable,
                true,
                true,
                vec![HARNESS_SOURCE_NAME, WEB_SURFACE_NAME],
            ),
            (
                ExecHostSwitchPolicy::CannotSwitch,
                false,
                true,
                vec![HARNESS_SOURCE_NAME, WEB_SURFACE_NAME],
            ),
        ];

        for (policy, selected_host, expected_local, expected_names) in cases {
            let locality = MachineLocality {
                has_agent: true,
                exec_host_policy: policy,
                has_selected_execution_host: selected_host,
            };
            assert_eq!(locality.is_on_this_machine(), expected_local);
            let assembly = assemble_dev_context(&DevContextInputs {
                source_root: "/repo/dsh/".to_owned(),
                advertised_url: "http://127.0.0.1:4567".to_owned(),
                locality,
                admitted: LegacyPromptState::default(),
            })
            .expect("assemble");
            let active_names: Vec<&str> = assembly
                .contexts
                .iter()
                .filter(|c| !c.text.is_empty())
                .map(|c| c.name)
                .collect();
            assert_eq!(active_names, expected_names);
            // System-prompt sections remain unchanged regardless of execution host.
            assert_eq!(assembly.sections.len(), 2);
            assert_eq!(assembly.sections[0].text, HARNESS_SOURCE_PROMPT);
            assert_eq!(assembly.sections[1].text, WEB_SURFACE_PROMPT);
        }
    }

    #[test]
    fn legacy_prompt_projection_fold_matches_upstream_spec() {
        let legacy_src = legacy_source_paragraph("/old/checkout/");
        let legacy_web = legacy_web_paragraph("http://127.0.0.1:3100");

        // Mirrors harness-dev-context.spec.ts:207-257
        let mut state = LegacyPromptState::default();

        // Non-system event is a no-op
        state = fold_legacy_prompt_event(&state, &DevContextSessionEvent::Other).expect("other");
        assert_eq!(state, LegacyPromptState::default());

        // Whole-prompt system message with mixed text + non-text blocks
        state = fold_legacy_prompt_event(
            &state,
            &DevContextSessionEvent::SystemMessage {
                content: vec![
                    SystemMessageBlock::Text(legacy_src.clone()),
                    SystemMessageBlock::NonText,
                    SystemMessageBlock::Text(format!("\n\n{legacy_web}")),
                ],
                metadata: SystemMessageMetadata::default(),
            },
        )
        .expect("initial");
        assert_eq!(state.source.as_deref(), Some(legacy_src.as_str()));
        assert_eq!(state.web.as_deref(), Some(legacy_web.as_str()));

        // Repeated whole-prompt addition retains both paragraphs
        state = fold_legacy_prompt_event(
            &state,
            &DevContextSessionEvent::SystemMessage {
                content: vec![SystemMessageBlock::Text(format!(
                    "{legacy_src}\n\n{legacy_web}\n\nA later whole-prompt addition."
                ))],
                metadata: SystemMessageMetadata::default(),
            },
        )
        .expect("repeated");
        assert_eq!(state.source.as_deref(), Some(legacy_src.as_str()));
        assert_eq!(state.web.as_deref(), Some(legacy_web.as_str()));

        // Empty content preserves legacy paragraphs
        state = fold_legacy_prompt_event(
            &state,
            &DevContextSessionEvent::SystemMessage {
                content: vec![],
                metadata: SystemMessageMetadata::default(),
            },
        )
        .expect("empty");
        assert_eq!(state.source.as_deref(), Some(legacy_src.as_str()));
        assert_eq!(state.web.as_deref(), Some(legacy_web.as_str()));

        // Retiring harness:source clears only source
        state = fold_legacy_prompt_event(
            &state,
            &DevContextSessionEvent::SystemMessage {
                content: vec![SystemMessageBlock::Text(
                    "The checkout instructions no longer apply.".to_owned(),
                )],
                metadata: SystemMessageMetadata {
                    reset: false,
                    sections: Some(vec![SystemPromptSectionRecord {
                        name: HARNESS_SOURCE_NAME.to_owned(),
                        state: SectionRecordState::Retired,
                    }]),
                },
            },
        )
        .expect("retire source");
        assert_eq!(state.source, None);
        assert_eq!(state.web.as_deref(), Some(legacy_web.as_str()));

        // Retiring app:web-surface clears web
        state = fold_legacy_prompt_event(
            &state,
            &DevContextSessionEvent::SystemMessage {
                content: vec![SystemMessageBlock::Text(
                    "The Web instructions no longer apply.".to_owned(),
                )],
                metadata: SystemMessageMetadata {
                    reset: false,
                    sections: Some(vec![SystemPromptSectionRecord {
                        name: WEB_SURFACE_NAME.to_owned(),
                        state: SectionRecordState::Retired,
                    }]),
                },
            },
        )
        .expect("retire web");
        assert_eq!(state.source, None);
        assert_eq!(state.web, None);

        // Active section at content_index = 1 re-admits legacy web paragraph
        state = fold_legacy_prompt_event(
            &state,
            &DevContextSessionEvent::SystemMessage {
                content: vec![
                    SystemMessageBlock::Text("Replacement notice.\n\n".to_owned()),
                    SystemMessageBlock::Text(legacy_web.clone()),
                ],
                metadata: SystemMessageMetadata {
                    reset: false,
                    sections: Some(vec![SystemPromptSectionRecord {
                        name: WEB_SURFACE_NAME.to_owned(),
                        state: SectionRecordState::Active { content_index: 1 },
                    }]),
                },
            },
        )
        .expect("re-admit web");
        assert_eq!(state.web.as_deref(), Some(legacy_web.as_str()));

        // Resumed assembly keeps legacy web verbatim and uses current source prompt + updated port
        let resumed = assemble_dev_context(&DevContextInputs {
            source_root: "/new/checkout/".to_owned(),
            advertised_url: "http://127.0.0.1:4569".to_owned(),
            locality: MachineLocality::default(),
            admitted: state.clone(),
        })
        .expect("resumed");
        assert_eq!(resumed.sections[0].text, HARNESS_SOURCE_PROMPT);
        assert_eq!(resumed.sections[1].text, legacy_web);
        assert!(resumed.contexts[1].text.contains("http://127.0.0.1:4569"));

        // Reset clears all admitted legacy paragraphs
        state = fold_legacy_prompt_event(
            &state,
            &DevContextSessionEvent::SystemMessage {
                content: vec![SystemMessageBlock::Text(
                    "No earlier sections apply.".to_owned(),
                )],
                metadata: SystemMessageMetadata {
                    reset: true,
                    sections: Some(vec![]),
                },
            },
        )
        .expect("reset");
        assert_eq!(state, LegacyPromptState::default());

        // Resembling paragraphs without fixed ending or broken across lines do NOT match (spec.ts:280-291)
        assert_eq!(
            extract_legacy_paragraph(
                "The DeepSeek Harness implementation checkout is at /old/checkout/.",
                LEGACY_SOURCE_PREFIX,
                LEGACY_SOURCE_SUFFIX,
            ),
            None
        );
        assert_eq!(
            extract_legacy_paragraph(
                &legacy_src.replace("/old/checkout/", "/old/\ncheckout/"),
                LEGACY_SOURCE_PREFIX,
                LEGACY_SOURCE_SUFFIX,
            ),
            None
        );
    }

    #[test]
    fn boundaries_budget_truncation_non_ascii_and_debug_redaction() {
        // UTF-8 char-boundary-safe budget truncation never panics or splits multi-byte chars
        let utf8_ctx = render_runtime_contexts(
            &[
                RuntimeContextEntry {
                    name: HARNESS_SOURCE_NAME,
                    order: 200,
                    interpolate: false,
                    text: "路径: \"/工作/项目\"".to_owned(),
                },
                RuntimeContextEntry {
                    name: WEB_SURFACE_NAME,
                    order: 210,
                    interpolate: false,
                    text: "地址: \"http://127.0.0.1:4567/测试😀\"".to_owned(),
                },
            ],
            Some(10),
        )
        .expect("bounded");
        assert!(utf8_ctx.len() <= 10);
        assert!(std::str::from_utf8(utf8_ctx.as_bytes()).is_ok());

        // Zero budget returns empty string cleanly
        assert_eq!(truncate_utf8_bytes("你好世界😀", 0), "");
        assert_eq!(truncate_utf8_bytes("你好世界😀", 1), "");
        assert_eq!(truncate_utf8_bytes("你好世界😀", 3), "你");
        assert_eq!(truncate_utf8_bytes("你好世界😀", 5), "你");
        assert_eq!(truncate_utf8_bytes("你好世界😀", 6), "你好");

        // Invalid inputs fail closed without panicking
        let bad_events = vec![DevContextSessionEvent::SystemMessage {
            content: vec![SystemMessageBlock::NonText],
            metadata: SystemMessageMetadata {
                reset: false,
                sections: Some(vec![SystemPromptSectionRecord {
                    name: HARNESS_SOURCE_NAME.to_owned(),
                    state: SectionRecordState::Active { content_index: 5 },
                }]),
            },
        }];
        assert_eq!(
            fold_legacy_prompt(&bad_events).err().map(|e| e.code),
            Some(HarnessDevContextErrorCode::InvalidInput)
        );
        let non_text_section = DevContextSessionEvent::SystemMessage {
            content: vec![SystemMessageBlock::NonText],
            metadata: SystemMessageMetadata {
                reset: false,
                sections: Some(vec![SystemPromptSectionRecord {
                    name: HARNESS_SOURCE_NAME.to_owned(),
                    state: SectionRecordState::Active { content_index: 0 },
                }]),
            },
        };
        assert_eq!(
            fold_legacy_prompt_event(&LegacyPromptState::default(), &non_text_section)
                .err()
                .map(|e| e.code),
            Some(HarnessDevContextErrorCode::InvalidInput)
        );

        // NUL bytes, blank values, and overlong paths/URLs fail closed
        for bad in ["", "   ", "/bad\0path"] {
            assert_eq!(
                format_harness_source_context(bad, &MachineLocality::default())
                    .err()
                    .map(|e| e.code),
                Some(HarnessDevContextErrorCode::InvalidInput)
            );
            assert_eq!(
                format_web_surface_context(bad, &MachineLocality::default())
                    .err()
                    .map(|e| e.code),
                Some(HarnessDevContextErrorCode::InvalidInput)
            );
        }
        let huge = "a".repeat(MAX_SOURCE_ROOT_BYTES + 1);
        assert_eq!(
            format_harness_source_context(&huge, &MachineLocality::default())
                .err()
                .map(|e| e.code),
            Some(HarnessDevContextErrorCode::BudgetExceeded)
        );
        assert_eq!(
            format_web_surface_context(&huge, &MachineLocality::default())
                .err()
                .map(|e| e.code),
            Some(HarnessDevContextErrorCode::BudgetExceeded)
        );

        // Non-ASCII checkout path formatted via json_escape without interpolation
        let line = format_harness_source_context(
            "/工作/{{project}}/\"dsh\"",
            &MachineLocality::default(),
        )
        .expect("utf8 path");
        assert_eq!(
            line,
            "Current DeepSeek Harness implementation checkout: \"/工作/{{project}}/\\\"dsh\\\"\"."
        );

        // Debug redacts checkout paths, URLs, and prompt text
        let secret_inputs = DevContextInputs {
            source_root: "/SECRET_CHECKOUT_99".to_owned(),
            advertised_url: "http://127.0.0.1:9999/SECRET_TOKEN_88".to_owned(),
            locality: MachineLocality::default(),
            admitted: LegacyPromptState {
                source: Some("SECRET_LEGACY_SRC_77".to_owned()),
                web: Some("SECRET_LEGACY_WEB_66".to_owned()),
            },
        };
        let inputs_dbg = format!("{secret_inputs:?}");
        assert!(!inputs_dbg.contains("SECRET_CHECKOUT_99"));
        assert!(!inputs_dbg.contains("SECRET_TOKEN_88"));
        assert!(!inputs_dbg.contains("SECRET_LEGACY_SRC_77"));
        assert!(!inputs_dbg.contains("SECRET_LEGACY_WEB_66"));

        let assembly = assemble_dev_context(&secret_inputs).expect("secret assembly");
        let asm_dbg = format!("{assembly:?}");
        assert!(!asm_dbg.contains("SECRET_CHECKOUT_99"));
        assert!(!asm_dbg.contains("SECRET_TOKEN_88"));
        assert!(!asm_dbg.contains("SECRET_LEGACY_SRC_77"));
        assert!(!asm_dbg.contains("SECRET_LEGACY_WEB_66"));

        // Error messages never echo raw secret paths or URLs
        let err = format_harness_source_context("/SECRET_NUL_PATH\0", &MachineLocality::default())
            .expect_err("nul");
        assert!(!err.to_string().contains("SECRET_NUL_PATH"));
    }
}
