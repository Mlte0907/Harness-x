//! `harness-permission-presets` — Pure-`std` DeepSeek permission-presets vocabulary, preset
//! table, session knob projection fold, switch/initialization planning, and `/permission`
//! command evaluation.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/interaction/permission-presets/src/types.ts:1-77`
//!     (`PresetOption`, `PermissionCatalog`, `PermissionSelection`, `PermissionPresetSetRequest`,
//!     `'permission-presets/catalog-changed'`, `'permissions'` projection key)
//!   - `upstream/dsh/packages/interaction/permission-presets/src/client.ts:1-10`
//!     (client namespace type projection)
//!   - `upstream/dsh/packages/interaction/permission-presets/src/index.ts:1-566`
//!     (`PresetSpec`, `CUSTOM_PRESET`, `AUTO_PRESET`, `AUTO_PRESET_SPEC`, `KnobState`,
//!     `PermissionProjectionState`, `applyPermissionEvent`, `PermissionPresetService`:
//!     constructor validation, `names`, `catalog`, `setPreset`, `registerAuto`, `defaultPreset`,
//!     `current`, `derive`, `resolve`, `optionOf`, `set`, `apply`, `pinInitialPermission`,
//!     `/permission` command handler)
//!   - `upstream/dsh/packages/sandbox/sandbox-policy/src/session-mode.ts:29` (`SANDBOX_MODES`)
//!   - Tests mirrored:
//!     - `upstream/dsh/packages/interaction/permission-presets/tests/permission-presets.spec.ts:1-558`
//!     - `upstream/dsh/packages/interaction/permission-presets/tests/projection.spec.ts:1-222`
//!     - `upstream/dsh/packages/interaction/permission-presets/tests/initialization.spec.ts:1-106`
//!     - `upstream/dsh/packages/interaction/permission-presets/tests/resources.host.spec.ts:1-92`
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/packages.txt:15-30` & `AGENTS.md` §4 Invariant #2
//!     (`declared_caps() -> vec![]`: produces preset decisions/plans only, never self-grants host
//!     capabilities or mutates `CapabilityGate`/`Grant`)
//!   - `upstream/blood-guide/effects.txt:5-23` & `AGENTS.md` §4 Invariant #3
//!     (zero FS/Net/Process/Env/Clock/Cordis I/O; Auto admission callback is caller-injected)
//!   - `upstream/blood-guide/traps.txt:19-28` (bounded table/input/fold DoS caps, zero panics)
//!   - `AGENTS.md` §6 (structured five-field [`PermissionPresetError`]; all preset keys, labels,
//!     descriptions, session IDs, and command inputs redacted in `Debug`)
//! - **Comparison with `crates/harness-caps/src/permission_presets.rs` (M1-011 seam)**:
//!   - `harness-caps::permission_presets` retains its minimal M1 wire-validation types
//!     (`PresetOption`, `PermissionCatalog`, `PermissionSelection` with derived `Debug` and
//!     `HarnessError`) so existing M1 callers remain unaffected.
//!   - `harness-permission-presets` reuses `harness_caps::ApprovalPolicy` and `harness_caps::Cap`,
//!     adds redacted-`Debug` domain types with `to_caps_*` / `From` interop converters, and
//!     implements the full DSH `permission-presets` pure logic (`SandboxMode`, `PresetSpec`,
//!     `KnobState`/`PermissionProjectionState` fold, `PermissionPresetEngine` derivation/catalog/
//!     Auto lifecycle/switch & initialization planning, and `/permission` command evaluation).
//! - **Known Differences & Deferred (`docs/tasks/M2-batch23.yaml`)**:
//!   - Cordis `TypertRemoteService` registration, `sessionProjections`/`sessions`/`agents`/
//!     `commands`/`settings` live service wiring, `permission-presets/catalog-changed` event
//!     dispatch with observer error containment, and Gateway `session` resource resolution are
//!     deferred to the host-wiring batch.

#![forbid(unsafe_code)]

use harness_caps::Cap;

pub mod engine;
pub mod error;
pub mod projection;
pub mod types;

pub use engine::{
    format_failure_messages, InitialPermissionPlan, PermissionCommandOutcome,
    PermissionPresetConfig, PermissionPresetEngine, PlannedKnobEvent, SwitchPlan,
};
pub use error::{
    PermissionPresetError, PermissionPresetErrorCode, PERMISSION_PRESET_ERROR_CODES,
};
pub use projection::{
    apply_permission_event, fold_permission_events, validate_projection_selection, KnobState,
    PermissionProjectionEvent, PermissionProjectionState,
};
pub use types::{
    auto_preset_spec, default_presets, PermissionCatalog, PermissionPresetSetRequest,
    PermissionSelection, PresetOption, PresetSpec, SandboxMode, AUTO_PRESET,
    CATALOG_CHANGED_EVENT, COMMAND_DESCRIPTION, COMMAND_DEFINITION_ID, COMMAND_INPUT_HINT,
    COMMAND_NAME, CUSTOM_PRESET, MAX_COMMAND_INPUT_BYTES, MAX_DESCRIPTION_BYTES,
    MAX_DISPLAY_NAME_BYTES, MAX_FOLD_EVENTS, MAX_PRESETS, MAX_PRESET_NAME_BYTES, PROJECTION_KEY,
    PROJECTION_STATE_VERSION, SANDBOX_MODES, SERVICE_NAME,
};

/// `harness-permission-presets` pure logic declares zero host capabilities and never
/// self-grants permissions (`AGENTS.md` §4 Invariant #2).
pub fn declared_caps() -> Vec<Cap> {
    Vec::new()
}

#[cfg(test)]
mod tests {
    use harness_caps::ApprovalPolicy;
    use harness_types::SessionId;

    use super::*;

    fn ok_admit() -> Result<(), PermissionPresetError> {
        Ok(())
    }

    fn deny_admit(msg: &str) -> Result<(), PermissionPresetError> {
        Err(PermissionPresetError::new(
            PermissionPresetErrorCode::AutoAdmissionDenied,
            msg,
            "auto admission accepted",
            "auto admission denied",
            "test::deny_admit",
            "retry when auto integration is open",
        ))
    }

    #[test]
    fn declared_caps_constants_sandbox_modes_and_error_codes_roundtrip() {
        assert!(declared_caps().is_empty());
        assert_eq!(CUSTOM_PRESET, "custom");
        assert_eq!(AUTO_PRESET, "auto");
        assert_eq!(PROJECTION_KEY, "permissions");
        assert_eq!(PROJECTION_STATE_VERSION, 2);
        assert_eq!(SERVICE_NAME, "permissionPresets");
        assert_eq!(COMMAND_NAME, "permission");
        assert_eq!(CATALOG_CHANGED_EVENT, "permission-presets/catalog-changed");

        for mode in SANDBOX_MODES {
            assert_eq!(SandboxMode::parse(mode.as_str()), Some(mode));
            assert_eq!(mode.as_str().parse::<SandboxMode>().unwrap(), mode);
            assert_eq!(mode.to_string(), mode.as_str());
        }
        assert_eq!(SandboxMode::parse("invalid"), None);
        assert_eq!(
            "invalid".parse::<SandboxMode>().unwrap_err().code,
            PermissionPresetErrorCode::InvalidInput
        );

        assert_eq!(PERMISSION_PRESET_ERROR_CODES.len(), 11);
        for &wire in PERMISSION_PRESET_ERROR_CODES {
            let parsed = PermissionPresetErrorCode::parse(wire).expect("known code");
            assert_eq!(parsed.as_str(), wire);
            assert_eq!(parsed.to_string(), wire);
        }
        assert_eq!(PermissionPresetErrorCode::parse("NOPE"), None);
    }

    #[test]
    fn constructor_validation_matches_upstream_spec() {
        // Rejects unconfined executor (permission-presets.spec.ts:268)
        let mut unconfined = PermissionPresetConfig::default_workspace();
        unconfined.composition_sandbox_default = None;
        assert_eq!(
            PermissionPresetEngine::new(unconfined).unwrap_err().code,
            PermissionPresetErrorCode::UnconfinedExecutor
        );

        // Rejects reserved "custom" (permission-presets.spec.ts:281)
        let mut with_custom = PermissionPresetConfig::default_workspace();
        with_custom.presets.push((
            CUSTOM_PRESET.to_owned(),
            PresetSpec::new(SandboxMode::ReadOnly, ApprovalPolicy::Ask),
        ));
        assert_eq!(
            PermissionPresetEngine::new(with_custom).unwrap_err().code,
            PermissionPresetErrorCode::ReservedPresetName
        );

        // Rejects reserved "auto" (permission-presets.spec.ts:286)
        let mut with_auto = PermissionPresetConfig::default_workspace();
        with_auto.presets.push((
            AUTO_PRESET.to_owned(),
            PresetSpec::new(SandboxMode::DangerFullAccess, ApprovalPolicy::Never),
        ));
        assert_eq!(
            PermissionPresetEngine::new(with_auto).unwrap_err().code,
            PermissionPresetErrorCode::ReservedPresetName
        );

        // Requires explicit default when composition defaults match no preset (spec.ts:291)
        let mut unmatched = PermissionPresetConfig::default_workspace();
        unmatched.composition_approval_default = Some(ApprovalPolicy::Never);
        assert_eq!(
            PermissionPresetEngine::new(unmatched.clone()).unwrap_err().code,
            PermissionPresetErrorCode::MissingDefaultPreset
        );
        // Succeeds when explicit defaultPreset is supplied, and empty session still derives custom
        unmatched.default_preset = Some("workspace-write".to_owned());
        let eng = PermissionPresetEngine::new(unmatched).unwrap();
        assert_eq!(eng.current(&PermissionProjectionState::init()), CUSTOM_PRESET);

        // Omitted approval default falls back to Ask (spec.ts:296)
        let mut omitted_approval = PermissionPresetConfig::default_workspace();
        omitted_approval.composition_approval_default = None;
        let eng2 = PermissionPresetEngine::new(omitted_approval).unwrap();
        assert_eq!(
            eng2.current(&PermissionProjectionState::init()),
            "workspace-write"
        );
    }

    #[test]
    fn fold_derive_auto_lifecycle_and_switch_planning_match_upstream_spec() {
        let mut engine =
            PermissionPresetEngine::new(PermissionPresetConfig::default_workspace()).unwrap();
        assert_eq!(
            engine.names(),
            vec!["workspace-write", "danger-full-access"]
        );
        assert_eq!(
            engine.resolve("danger-full-access").unwrap().approval,
            ApprovalPolicy::Never
        );
        assert_eq!(
            engine.resolve("plan").unwrap_err().code,
            PermissionPresetErrorCode::UnknownPreset
        );

        // optionOf presentation & fallback to key & custom fixed copy
        let custom_opt = engine.option_of(CUSTOM_PRESET).unwrap();
        assert_eq!(custom_opt.value, CUSTOM_PRESET);
        assert_eq!(custom_opt.name, "Custom");
        assert!(custom_opt.description.is_some());
        assert!(engine.catalog(None).unwrap().to_caps_catalog().validate().is_ok());

        // Fold steps over unrelated events and marks seeded on session/end-seed
        let folded = fold_permission_events(&[
            PermissionProjectionEvent::PermissionPreset {
                preset: "danger-full-access".to_owned(),
            },
            PermissionProjectionEvent::PermissionPreset {
                preset: "workspace-write".to_owned(),
            },
            PermissionProjectionEvent::Other,
            PermissionProjectionEvent::SandboxMode {
                mode: SandboxMode::ReadOnly,
            },
            PermissionProjectionEvent::SessionEndSeed,
        ])
        .unwrap();
        assert_eq!(folded.knobs.preset.as_deref(), Some("workspace-write"));
        assert!(folded.seeded);
        assert_eq!(engine.current(&folded), CUSTOM_PRESET);
        let (_, changed) = apply_permission_event(&folded, &PermissionProjectionEvent::Other).unwrap();
        assert!(!changed);

        // Switch writes preset + both changed knobs; re-selecting same preset is no-op
        let empty = PermissionProjectionState::init();
        let noop = engine.plan_set(&empty, "workspace-write", ok_admit).unwrap();
        assert!(noop.events.is_empty());

        let switched = engine
            .plan_set(&empty, "danger-full-access", ok_admit)
            .unwrap();
        assert_eq!(
            switched.events,
            vec![
                PlannedKnobEvent::PermissionPreset("danger-full-access".to_owned()),
                PlannedKnobEvent::SandboxMode(SandboxMode::DangerFullAccess),
                PlannedKnobEvent::ApprovalPolicy(ApprovalPolicy::Never),
            ]
        );
        assert_eq!(
            switched.resulting_selection.current_value,
            "danger-full-access"
        );

        // Re-asserting from drifted custom state re-records preset and repairs only drifted knob
        let (drifted, _) = apply_permission_event(
            &switched.resulting_state,
            &PermissionProjectionEvent::SandboxMode {
                mode: SandboxMode::ReadOnly,
            },
        )
        .unwrap();
        assert_eq!(engine.current(&drifted), CUSTOM_PRESET);
        let repaired = engine
            .plan_set(&drifted, "danger-full-access", ok_admit)
            .unwrap();
        assert_eq!(
            repaired.events,
            vec![
                PlannedKnobEvent::PermissionPreset("danger-full-access".to_owned()),
                PlannedKnobEvent::SandboxMode(SandboxMode::DangerFullAccess),
            ]
        );

        // Auto lifecycle: register, reject duplicate, catalog excludes Auto from default_options
        assert!(engine.register_auto().unwrap());
        assert_eq!(
            engine.register_auto().unwrap_err().code,
            PermissionPresetErrorCode::AutoAlreadyRegistered
        );
        assert_eq!(
            engine.names(),
            vec!["workspace-write", "danger-full-access", AUTO_PRESET]
        );
        let cat = engine.catalog(None).unwrap();
        assert_eq!(cat.options.len(), 3);
        assert_eq!(cat.default_options.len(), 2);
        assert!(cat.to_caps_catalog().validate().is_ok());

        // Auto admission runs even on no-op and blocks writes when denied
        let mut admissions = 0u32;
        let auto_plan = engine
            .plan_set(&empty, AUTO_PRESET, || {
                admissions += 1;
                Ok(())
            })
            .unwrap();
        assert_eq!(admissions, 1);
        assert_eq!(
            auto_plan.events,
            vec![
                PlannedKnobEvent::PermissionPreset(AUTO_PRESET.to_owned()),
                PlannedKnobEvent::SandboxMode(SandboxMode::DangerFullAccess),
            ]
        );
        let auto_noop = engine
            .plan_set(&auto_plan.resulting_state, AUTO_PRESET, || {
                admissions += 1;
                Ok(())
            })
            .unwrap();
        assert_eq!(admissions, 2);
        assert!(auto_noop.events.is_empty());
        assert_eq!(
            engine
                .plan_set(&empty, AUTO_PRESET, || deny_admit("auto review is closing"))
                .unwrap_err()
                .code,
            PermissionPresetErrorCode::AutoAdmissionDenied
        );

        // Stored Auto also matches ApprovalPolicy::Never (delegated child pin)
        let (child_state, _) = apply_permission_event(
            &auto_plan.resulting_state,
            &PermissionProjectionEvent::ApprovalPolicy {
                policy: ApprovalPolicy::Never,
            },
        )
        .unwrap();
        assert_eq!(engine.current(&child_state), AUTO_PRESET);

        // Unregister removes Auto; default_preset rejects Auto as default
        assert_eq!(
            engine.default_preset(Some(AUTO_PRESET)).unwrap_err().code,
            PermissionPresetErrorCode::UnknownPreset
        );
        assert!(engine.unregister_auto());
        assert_eq!(
            engine.resolve(AUTO_PRESET).unwrap_err().code,
            PermissionPresetErrorCode::UnknownPreset
        );
    }

    #[test]
    fn tie_breaking_initial_pinning_remote_set_and_command_match_upstream_spec() {
        // Shared-bundle tie broken by folded preset (spec.ts:227)
        let tie_cfg = PermissionPresetConfig {
            presets: vec![
                (
                    "workspace-write".to_owned(),
                    PresetSpec::new(SandboxMode::WorkspaceWrite, ApprovalPolicy::Ask),
                ),
                (
                    "agentish".to_owned(),
                    PresetSpec::new(SandboxMode::WorkspaceWrite, ApprovalPolicy::Ask),
                ),
                (
                    "danger-full-access".to_owned(),
                    PresetSpec::new(SandboxMode::DangerFullAccess, ApprovalPolicy::Never),
                ),
            ],
            composition_sandbox_default: Some(SandboxMode::WorkspaceWrite),
            composition_approval_default: Some(ApprovalPolicy::Ask),
            default_preset: None,
        };
        let tie_engine = PermissionPresetEngine::new(tie_cfg).unwrap();
        let agentish = tie_engine
            .plan_set(&PermissionProjectionState::init(), "agentish", ok_admit)
            .unwrap();
        assert_eq!(tie_engine.current(&agentish.resulting_state), "agentish");
        let after_drift = fold_permission_events(&[
            PermissionProjectionEvent::PermissionPreset {
                preset: "agentish".to_owned(),
            },
            PermissionProjectionEvent::ApprovalPolicy {
                policy: ApprovalPolicy::Never,
            },
            PermissionProjectionEvent::SandboxMode {
                mode: SandboxMode::DangerFullAccess,
            },
        ])
        .unwrap();
        assert_eq!(tie_engine.current(&after_drift), "danger-full-access");

        // Initial pinning: fresh, seeded legacy, partial, custom, persisted Auto
        let mut engine =
            PermissionPresetEngine::new(PermissionPresetConfig::default_workspace()).unwrap();
        let fresh = engine
            .plan_initial_permission(
                &PermissionProjectionState::init(),
                Some("danger-full-access"),
                ok_admit,
            )
            .unwrap();
        assert_eq!(fresh.events.len(), 3);
        assert_eq!(fresh.resulting_selection.current_value, "danger-full-access");

        // Seeded legacy preserves composition defaults rather than latest user default
        let seeded_legacy = fold_permission_events(&[PermissionProjectionEvent::SessionEndSeed]).unwrap();
        let pinned_legacy = engine
            .plan_initial_permission(&seeded_legacy, Some("danger-full-access"), ok_admit)
            .unwrap();
        assert_eq!(
            pinned_legacy.resulting_selection.current_value,
            "workspace-write"
        );
        assert_eq!(pinned_legacy.events.len(), 3);

        // Unmatched seeded knobs remain custom and append nothing
        let unmatched = fold_permission_events(&[
            PermissionProjectionEvent::SandboxMode {
                mode: SandboxMode::ReadOnly,
            },
            PermissionProjectionEvent::ApprovalPolicy {
                policy: ApprovalPolicy::Never,
            },
            PermissionProjectionEvent::SessionEndSeed,
        ])
        .unwrap();
        let pinned_custom = engine
            .plan_initial_permission(&unmatched, None, ok_admit)
            .unwrap();
        assert!(pinned_custom.events.is_empty());
        assert_eq!(pinned_custom.resulting_selection.current_value, CUSTOM_PRESET);

        // Persisted Auto fails without live integration, passes with live integration
        let persisted_auto = fold_permission_events(&[
            PermissionProjectionEvent::PermissionPreset {
                preset: AUTO_PRESET.to_owned(),
            },
            PermissionProjectionEvent::SandboxMode {
                mode: SandboxMode::DangerFullAccess,
            },
            PermissionProjectionEvent::ApprovalPolicy {
                policy: ApprovalPolicy::Never,
            },
            PermissionProjectionEvent::SessionEndSeed,
        ])
        .unwrap();
        assert_eq!(
            engine
                .plan_initial_permission(&persisted_auto, None, ok_admit)
                .unwrap_err()
                .code,
            PermissionPresetErrorCode::AutoUnavailable
        );
        engine.register_auto().unwrap();
        let restored = engine
            .plan_initial_permission(&persisted_auto, None, ok_admit)
            .unwrap();
        assert!(restored.events.is_empty());
        assert_eq!(restored.resulting_selection.current_value, AUTO_PRESET);

        // Remote set refuses non-live session and unknown preset
        let req = PermissionPresetSetRequest::new(SessionId::new("sess-1").unwrap(), "workspace-write");
        assert_eq!(
            engine.plan_remote_set(None, &req, ok_admit).unwrap_err().code,
            PermissionPresetErrorCode::SessionNotLive
        );
        let ok_remote = engine
            .plan_remote_set(Some(&PermissionProjectionState::init()), &req, ok_admit)
            .unwrap();
        assert_eq!(ok_remote.resulting_selection.current_value, "workspace-write");

        // /permission command evaluation (projection.spec.ts:144-215)
        let listed = engine.evaluate_command(&PermissionProjectionState::init(), "   ", ok_admit);
        assert!(matches!(
            listed,
            PermissionCommandOutcome::Success { ref text, plan: None }
                if text == "current preset workspace-write (available: workspace-write, danger-full-access, auto)"
        ));
        let bad_cmd = engine.evaluate_command(&PermissionProjectionState::init(), "yolo", ok_admit);
        assert!(matches!(
            bad_cmd,
            PermissionCommandOutcome::Error { ref text }
                if text == "unknown preset \"yolo\" (available: workspace-write, danger-full-access, auto)"
        ));
        let good_cmd = engine.evaluate_command(
            &PermissionProjectionState::init(),
            " danger-full-access ",
            ok_admit,
        );
        assert!(matches!(
            good_cmd,
            PermissionCommandOutcome::Success { ref text, plan: Some(_) }
                if text == "preset danger-full-access"
        ));
        assert_eq!(format_failure_messages(&["veto A", "veto B"]), "veto A; veto B");
    }

    #[test]
    fn boundaries_limits_non_ascii_and_debug_redaction() {
        // Empty, non-ASCII, and oversized inputs never panic
        let non_ascii_cfg = PermissionPresetConfig {
            presets: vec![(
                "安全模式🔒".to_owned(),
                PresetSpec::new(SandboxMode::WorkspaceWrite, ApprovalPolicy::Ask)
                    .with_name("安全模式")
                    .with_description("仅允许工作区内写入。"),
            )],
            composition_sandbox_default: Some(SandboxMode::WorkspaceWrite),
            composition_approval_default: Some(ApprovalPolicy::Ask),
            default_preset: None,
        };
        let eng = PermissionPresetEngine::new(non_ascii_cfg).unwrap();
        assert_eq!(eng.current(&PermissionProjectionState::init()), "安全模式🔒");

        // Exceeding MAX_PRESETS fails closed
        let mut too_many = PermissionPresetConfig::default_workspace();
        too_many.presets = (0..=MAX_PRESETS)
            .map(|i| {
                (
                    format!("p-{i}"),
                    PresetSpec::new(SandboxMode::WorkspaceWrite, ApprovalPolicy::Ask),
                )
            })
            .collect();
        assert_eq!(
            PermissionPresetEngine::new(too_many).unwrap_err().code,
            PermissionPresetErrorCode::LimitExceeded
        );

        // Oversized preset key / command input / empty selection fail closed
        let oversized = "x".repeat(MAX_PRESET_NAME_BYTES + 1);
        assert_eq!(
            apply_permission_event(
                &PermissionProjectionState::init(),
                &PermissionProjectionEvent::PermissionPreset {
                    preset: oversized.clone(),
                },
            )
            .unwrap_err()
            .code,
            PermissionPresetErrorCode::LimitExceeded
        );
        let long_cmd = "a".repeat(MAX_COMMAND_INPUT_BYTES + 1);
        assert!(matches!(
            eng.evaluate_command(&PermissionProjectionState::init(), &long_cmd, ok_admit),
            PermissionCommandOutcome::Error { .. }
        ));
        assert_eq!(
            validate_projection_selection(&PermissionSelection::new("")).unwrap_err().code,
            PermissionPresetErrorCode::InvalidInput
        );

        // Full-field Debug redaction across all public types
        let spec = PresetSpec::new(SandboxMode::WorkspaceWrite, ApprovalPolicy::Ask)
            .with_name("SECRET_NAME_01")
            .with_description("SECRET_DESC_02");
        let opt = PresetOption::new("SECRET_VAL_03", "SECRET_LABEL_04")
            .with_description("SECRET_OPT_DESC_05");
        let sel = PermissionSelection::new("SECRET_CUR_06");
        let req = PermissionPresetSetRequest::new(
            SessionId::new("SECRET_SESS_07").unwrap(),
            "SECRET_REQ_PRESET_08",
        );
        let ev = PermissionProjectionEvent::PermissionPreset {
            preset: "SECRET_EV_09".to_owned(),
        };
        let (st, _) = apply_permission_event(&PermissionProjectionState::init(), &ev).unwrap();
        let planned = PlannedKnobEvent::PermissionPreset("SECRET_PLAN_10".to_owned());
        let err = PermissionPresetError::new(
            PermissionPresetErrorCode::SwitchVetoed,
            "SECRET_VETO_11",
            "expected",
            "found",
            "test",
            "hint",
        );
        let cmd = PermissionCommandOutcome::Error {
            text: "SECRET_CMD_ERR_12".to_owned(),
        };
        let dbg = format!(
            "{spec:?} {opt:?} {sel:?} {req:?} {ev:?} {st:?} {planned:?} {err:?} {cmd:?}"
        );
        for secret in [
            "SECRET_NAME_01",
            "SECRET_DESC_02",
            "SECRET_VAL_03",
            "SECRET_LABEL_04",
            "SECRET_OPT_DESC_05",
            "SECRET_CUR_06",
            "SECRET_SESS_07",
            "SECRET_REQ_PRESET_08",
            "SECRET_EV_09",
            "SECRET_PLAN_10",
            "SECRET_VETO_11",
            "SECRET_CMD_ERR_12",
        ] {
            assert!(!dbg.contains(secret), "leaked {secret} in Debug: {dbg}");
        }
    }
}
