//! `harness-preset` — Pure-`std` agent preset display resolution, session preset
//! projections, composition inventory validation/flattening/mounted projection,
//! and persona configuration decision planning.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/preset/agent-preset-registry/src/types.ts:5-30,75-97`
//!     (`BuiltInPresetCopyKey`, `PresetDisplaySource`, `PresetDisplayText`,
//!     `SessionProjectionMap`, `agent-preset/selected` event)
//!   - `upstream/dsh/packages/preset/agent-preset-registry/src/display.ts:11-51`
//!     (`BUILT_IN_PRESET_KEYS`, `isBuiltInPreset`, `presetDisplayText`)
//!   - `upstream/dsh/packages/preset/agent-preset-registry/src/session.ts:10-62`
//!     (`agentPresetProjectionDefinition`, `agentPresetSelectableProjectionDefinition`,
//!     `agentPresetCommitmentSchema`, `turn/start` lock)
//!   - `upstream/dsh/packages/preset/agent-preset-registry/src/definition.ts:17-39`
//!     (`entryListProblem`)
//!   - `upstream/dsh/packages/preset/agent-preset-registry/src/composition-inventory.ts:11-205`
//!     (`CompositionRowEnablement`, `disabledContribution`, `combineDisabled`,
//!     `flattenRows`, `definitionComposition`, `mountedCompositionRows`,
//!     `activeCompositionModules`)
//!   - `upstream/dsh/packages/preset/persona/src/index.ts:12-67`
//!     (`PERSONA_PREFIX_SECTION`, `PERSONA_SUFFIX_SECTION`, `name`, `inject`,
//!     `Config`, `apply` section/context suppression decision)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/packages.txt:27-30` & `AGENTS.md` §4 Invariant #2
//!     (`declared_caps() -> vec![]`)
//!   - `upstream/blood-guide/effects.txt:5-23` & Invariant #3 (pure `std`, zero direct
//!     FS/Net/Process/Env/Clock IO; locale lookup, expression evaluator, and mounted
//!     entry snapshots are caller-injected)
//!   - `upstream/blood-guide/style.txt:36-46` (closed enums with `as_str`/`FromStr`)
//!   - `upstream/blood-guide/traps.txt:19-28` (Bar v2 depth/count/byte caps, checked
//!     arithmetic, zero panics on public APIs, structured five-field [`PresetError`]
//!     per `AGENTS.md` §6; persona text and untrusted strings redacted in `Debug` to
//!     byte lengths only)
//! - **Known differences** (`docs/tasks/M2-batch33.yaml`):
//!   - Cordis `AgentPresetRegistry` / mount services and live `ctx.systemPrompt.section`
//!     wiring are deferred to the host batch; existing `harness-cordis::preset` is untouched.
//!   - `mounted_composition_rows` strips `<owner_entry_id>:` using UTF-8-safe
//!     `str::strip_prefix` rather than raw UTF-16 `slice(prefix.length)`, guaranteeing zero
//!     panics on unprefixed or non-ASCII injected entry ids.

#![forbid(unsafe_code)]

use std::fmt;

use harness_caps::Cap;
use harness_types::{ErrorCode, HarnessError};

pub mod composition;
pub mod display;
pub mod persona;
pub mod session;

pub use composition::{
    active_composition_modules, combine_disabled, definition_composition, disabled_contribution,
    entry_list_problem, js_to_boolean, mounted_composition_rows, ActiveCompositionModule,
    AgentPresetCompositionRow, CompositionFiberState, CompositionRowEnablement,
    DefinitionCompositionResult, DisabledState, MountedEntrySnapshot, RawCompositionNode,
    RawDisabledValue, RawEntryRow, MAX_BASE_URL_BYTES, MAX_COMPOSITION_DEPTH,
    MAX_COMPOSITION_NODES, MAX_COMPOSITION_ROWS, MAX_ENTRY_ID_BYTES, MAX_EXPRESSION_BYTES,
    MAX_MODULE_NAME_BYTES,
};
pub use display::{
    built_in_preset_keys, is_built_in_preset, preset_display_text, BuiltInPresetCopyKey,
    PresetDisplaySource, PresetDisplayText, PresetLocaleKeys, BUILT_IN_PRESET_KEYS,
    MAX_LOCALE_TEXT_BYTES, MAX_PRESET_DESCRIPTION_BYTES, MAX_PRESET_ID_BYTES,
    MAX_PRESET_NAME_BYTES,
};
pub use harness_system_prompt::{PERSONA_PREFIX_SECTION, PERSONA_SUFFIX_SECTION};
pub use persona::{
    plan_persona_apply, plan_persona_apply_from_input, PersonaApplyPlan, PersonaConfig,
    PersonaConfigInput, PersonaSectionPlan, MAX_PERSONA_TEXT_BYTES, PERSONA_INJECT,
    PERSONA_PLUGIN_NAME, PERSONA_PREFIX_ORDER_KEY, PERSONA_SUFFIX_ORDER_KEY,
};
pub use session::{
    agent_preset_selectable_view, agent_preset_view, apply_agent_preset,
    apply_agent_preset_selectable, fold_agent_preset, fold_agent_preset_selectable,
    init_agent_preset, init_agent_preset_selectable, AgentPresetCommitment, SessionHeaderPreset,
    SessionPresetEvent, AGENT_PRESET_PROJECTION_KEY, AGENT_PRESET_SELECTABLE_PROJECTION_KEY,
    AGENT_PRESET_SELECTABLE_STATE_VERSION, AGENT_PRESET_STATE_VERSION,
    EVENT_AGENT_PRESET_SELECTED, EVENT_TURN_START, MAX_SESSION_EVENTS,
};

/// Zero host capabilities: pure logic declares none (Invariant #2).
pub fn declared_caps() -> Vec<Cap> {
    Vec::new()
}

/// Closed machine-routable error code enum for `harness-preset`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PresetErrorCode {
    /// Wire vocabulary string was not recognized.
    InvalidVocabulary,
    /// A required configuration field (such as persona `prefix`) was absent.
    MissingRequiredField,
    /// Central system-prompt section order key could not be resolved.
    UnknownOrderKey,
    /// String input exceeded a Bar v2 byte cap.
    InputTooLarge,
    /// Recursion depth, node count, or collection count exceeded a Bar v2 cap.
    LimitExceeded,
}

impl PresetErrorCode {
    /// Stable uppercase wire string.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InvalidVocabulary => "INVALID_VOCABULARY",
            Self::MissingRequiredField => "MISSING_REQUIRED_FIELD",
            Self::UnknownOrderKey => "UNKNOWN_ORDER_KEY",
            Self::InputTooLarge => "INPUT_TOO_LARGE",
            Self::LimitExceeded => "LIMIT_EXCEEDED",
        }
    }

    const fn fix_hint(self) -> &'static str {
        match self {
            Self::InvalidVocabulary => "supply a documented upstream wire vocabulary string",
            Self::MissingRequiredField => "supply all required configuration fields",
            Self::UnknownOrderKey => "use a centrally allocated SECTION_ORDERS key",
            Self::InputTooLarge => "bound input byte length within the documented Bar v2 cap",
            Self::LimitExceeded => "reduce nesting depth or item count within the Bar v2 cap",
        }
    }
}

impl fmt::Display for PresetErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Structured five-field error (`AGENTS.md` §6) returned by `harness-preset`.
///
/// Never embeds raw persona prose, expression text, or unvalidated user strings.
#[derive(Clone, PartialEq, Eq)]
pub struct PresetError {
    /// Machine-routable failure class.
    pub code: PresetErrorCode,
    /// Expected precondition.
    pub expected: String,
    /// Observed redacted summary (lengths/counts only).
    pub found: String,
    /// Module/function and DSH source provenance location.
    pub location: &'static str,
    /// Actionable fix hint.
    pub fix_hint: &'static str,
}

impl PresetError {
    pub(crate) fn new(
        code: PresetErrorCode,
        expected: impl Into<String>,
        found: impl Into<String>,
        location: &'static str,
    ) -> Self {
        Self {
            code,
            expected: expected.into(),
            found: found.into(),
            location,
            fix_hint: code.fix_hint(),
        }
    }

    pub(crate) fn limit_exceeded(
        what: &str,
        found: usize,
        cap: usize,
        location: &'static str,
    ) -> Self {
        Self::new(
            PresetErrorCode::LimitExceeded,
            format!("{what} <= {cap}"),
            format!("{what}={found}"),
            location,
        )
    }

    /// Convert into a workspace-standard five-field [`HarnessError`].
    pub fn into_harness_error(self) -> HarnessError {
        HarnessError::new(
            ErrorCode::InvalidInput,
            self.expected,
            self.found,
            self.location,
            self.fix_hint,
        )
    }
}

impl fmt::Debug for PresetError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PresetError")
            .field("code", &self.code)
            .field("expected", &self.expected)
            .field("found", &self.found)
            .field("location", &self.location)
            .finish()
    }
}

impl fmt::Display for PresetError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "[{}] at {}: expected {}, found {} (hint: {})",
            self.code, self.location, self.expected, self.found, self.fix_hint
        )
    }
}

impl std::error::Error for PresetError {}

impl From<PresetError> for HarnessError {
    fn from(value: PresetError) -> Self {
        value.into_harness_error()
    }
}

pub(crate) fn check_bytes(
    field: &str,
    len: usize,
    cap: usize,
    location: &'static str,
) -> Result<(), PresetError> {
    if len > cap {
        return Err(PresetError::new(
            PresetErrorCode::InputTooLarge,
            format!("{field} byte length <= {cap}"),
            format!("{field}_bytes={len}"),
            location,
        ));
    }
    Ok(())
}

pub(crate) fn check_count(
    what: &str,
    count: usize,
    cap: usize,
    location: &'static str,
) -> Result<(), PresetError> {
    if count > cap {
        return Err(PresetError::limit_exceeded(what, count, cap, location));
    }
    Ok(())
}

pub(crate) fn checked_inc(
    current: usize,
    cap: usize,
    what: &str,
    location: &'static str,
) -> Result<usize, PresetError> {
    let next = current
        .checked_add(1)
        .ok_or_else(|| PresetError::limit_exceeded(what, usize::MAX, cap, location))?;
    if next > cap {
        return Err(PresetError::limit_exceeded(what, next, cap, location));
    }
    Ok(next)
}

#[cfg(test)]
mod tests {
    use std::str::FromStr;

    use super::*;

    #[test]
    fn declared_caps_is_empty_and_constants_match_upstream() {
        assert!(declared_caps().is_empty());
        assert_eq!(EVENT_AGENT_PRESET_SELECTED, "agent-preset/selected");
        assert_eq!(EVENT_TURN_START, "turn/start");
        assert_eq!(AGENT_PRESET_PROJECTION_KEY, "agentPreset");
        assert_eq!(AGENT_PRESET_STATE_VERSION, 1);
        assert_eq!(AGENT_PRESET_SELECTABLE_PROJECTION_KEY, "agentPresetSelectable");
        assert_eq!(AGENT_PRESET_SELECTABLE_STATE_VERSION, 1);
        assert_eq!(PERSONA_PLUGIN_NAME, "persona");
        assert_eq!(PERSONA_INJECT, ["systemPrompt"]);
        assert_eq!(PERSONA_PREFIX_SECTION, "deployment:persona-prefix");
        assert_eq!(PERSONA_SUFFIX_SECTION, "deployment:persona-suffix");
    }

    #[test]
    fn display_built_in_table_and_resolution_rules() {
        assert_eq!(BUILT_IN_PRESET_KEYS.len(), 5);
        for key in BuiltInPresetCopyKey::ALL {
            assert_eq!(BuiltInPresetCopyKey::parse(key.as_str()), Some(key));
            assert_eq!(BuiltInPresetCopyKey::from_str(key.as_str()).unwrap(), key);
            assert_eq!(key.to_string(), key.as_str());
        }
        assert!(BuiltInPresetCopyKey::from_str("unknownKey").is_err());

        for (id, expected_keys) in BUILT_IN_PRESET_KEYS {
            let src = PresetDisplaySource::new(id);
            assert!(is_built_in_preset(&src));
            let resolved = preset_display_text(&src, |k| format!("t:{}", k.as_str())).unwrap();
            assert_eq!(resolved.name, format!("t:{}", expected_keys.name.as_str()));
            assert_eq!(
                resolved.description.as_deref(),
                Some(format!("t:{}", expected_keys.description.as_str()).as_str())
            );
        }

        // Naming a shipped id disables built-in lookup (even with empty string name)
        let named_builtin = PresetDisplaySource::new("standard")
            .with_name("Custom Standard")
            .with_description("Owned copy");
        assert!(!is_built_in_preset(&named_builtin));
        let mut called = false;
        let out = preset_display_text(&named_builtin, |_| {
            called = true;
            "SHOULD_NOT_BE_CALLED".to_owned()
        })
        .unwrap();
        assert!(!called);
        assert_eq!(out.name, "Custom Standard");
        assert_eq!(out.description.as_deref(), Some("Owned copy"));

        let empty_named_builtin = PresetDisplaySource::new("chat").with_name("");
        assert!(!is_built_in_preset(&empty_named_builtin));
        let out = preset_display_text(&empty_named_builtin, |_| "X".to_owned()).unwrap();
        assert_eq!(out.name, "");
        assert_eq!(out.description, None);

        // User-authored preset without name falls back to id; missing description stays None
        let custom = PresetDisplaySource::new("我的-preset-🚀");
        assert!(!is_built_in_preset(&custom));
        let out = preset_display_text(&custom, |_| "X".to_owned()).unwrap();
        assert_eq!(out.name, "我的-preset-🚀");
        assert_eq!(out.description, None);

        // Empty id does not panic
        let empty = PresetDisplaySource::new("");
        assert!(!is_built_in_preset(&empty));
        assert_eq!(
            preset_display_text(&empty, |_| "X".to_owned()).unwrap().name,
            ""
        );

        // Byte caps and Debug redaction
        let secret_desc = "TOP_SECRET_USER_DESCRIPTION";
        let src = PresetDisplaySource::new("my-id")
            .with_name("SECRET_NAME")
            .with_description(secret_desc);
        let dbg = format!("{src:?}");
        assert!(!dbg.contains("SECRET_NAME"));
        assert!(!dbg.contains(secret_desc));
        let rendered = preset_display_text(&src, |_| "X".to_owned()).unwrap();
        assert!(!format!("{rendered:?}").contains(secret_desc));

        let too_long_id = PresetDisplaySource::new("a".repeat(MAX_PRESET_ID_BYTES + 1));
        assert_eq!(
            preset_display_text(&too_long_id, |_| "x".to_owned())
                .unwrap_err()
                .code,
            PresetErrorCode::InputTooLarge
        );
        let too_long_name =
            PresetDisplaySource::new("ok").with_name("b".repeat(MAX_PRESET_NAME_BYTES + 1));
        assert_eq!(
            preset_display_text(&too_long_name, |_| "x".to_owned())
                .unwrap_err()
                .code,
            PresetErrorCode::InputTooLarge
        );
        let too_long_desc = PresetDisplaySource::new("ok")
            .with_description("c".repeat(MAX_PRESET_DESCRIPTION_BYTES + 1));
        assert_eq!(
            preset_display_text(&too_long_desc, |_| "x".to_owned())
                .unwrap_err()
                .code,
            PresetErrorCode::InputTooLarge
        );
        let too_long_locale = PresetDisplaySource::new("standard");
        assert_eq!(
            preset_display_text(&too_long_locale, |_| "d".repeat(MAX_LOCALE_TEXT_BYTES + 1))
                .unwrap_err()
                .code,
            PresetErrorCode::InputTooLarge
        );
    }

    #[test]
    fn session_agent_preset_and_selectable_projections() {
        for state in AgentPresetCommitment::ALL {
            assert_eq!(AgentPresetCommitment::parse(state.as_str()), Some(state));
            assert_eq!(
                AgentPresetCommitment::from_str(state.as_str()).unwrap(),
                state
            );
            assert_eq!(state.to_string(), state.as_str());
        }
        assert!(AgentPresetCommitment::from_str("locked").is_err());

        // No header preset: turn/start while unrecorded does NOT lock selection
        let header_none = SessionHeaderPreset::none();
        let events = [
            SessionPresetEvent::other("message/append"),
            SessionPresetEvent::turn_start(),
        ];
        assert_eq!(fold_agent_preset(&header_none, &events).unwrap(), None);
        let commit = fold_agent_preset_selectable(&header_none, &events).unwrap();
        assert_eq!(commit, AgentPresetCommitment::Unrecorded);
        assert!(agent_preset_selectable_view(commit));

        // Selecting after an unrecorded turn transitions to recorded; next turn locks to started
        let events2 = [
            SessionPresetEvent::turn_start(),
            SessionPresetEvent::selected("chat"),
            SessionPresetEvent::selected("ptc"),
        ];
        let preset_state = fold_agent_preset(&header_none, &events2).unwrap();
        assert_eq!(agent_preset_view(&preset_state), Some("ptc"));
        let commit2 = fold_agent_preset_selectable(&header_none, &events2).unwrap();
        assert_eq!(commit2, AgentPresetCommitment::Recorded);
        assert!(agent_preset_selectable_view(commit2));

        // turn/start on recorded -> started (terminal); subsequent selected does NOT unlock
        let events3 = [
            SessionPresetEvent::selected("chat"),
            SessionPresetEvent::turn_start(),
            SessionPresetEvent::selected("minimal"),
        ];
        assert_eq!(
            fold_agent_preset(&header_none, &events3).unwrap().as_deref(),
            Some("minimal")
        );
        let commit3 = fold_agent_preset_selectable(&header_none, &events3).unwrap();
        assert_eq!(commit3, AgentPresetCommitment::Started);
        assert!(!agent_preset_selectable_view(commit3));

        // Header with preset starts as recorded and locks on first turn/start
        let header_std = SessionHeaderPreset::some("standard");
        assert_eq!(
            init_agent_preset(&header_std).unwrap().as_deref(),
            Some("standard")
        );
        assert_eq!(
            init_agent_preset_selectable(&header_std).unwrap(),
            AgentPresetCommitment::Recorded
        );
        let after_turn = apply_agent_preset_selectable(
            AgentPresetCommitment::Recorded,
            &SessionPresetEvent::turn_start(),
        )
        .unwrap();
        assert_eq!(after_turn, AgentPresetCommitment::Started);

        // Overlong id fails closed
        let huge = "p".repeat(MAX_PRESET_ID_BYTES + 1);
        assert_eq!(
            init_agent_preset(&SessionHeaderPreset::some(&huge))
                .unwrap_err()
                .code,
            PresetErrorCode::InputTooLarge
        );
        assert_eq!(
            apply_agent_preset(None, &SessionPresetEvent::selected(&huge))
                .unwrap_err()
                .code,
            PresetErrorCode::InputTooLarge
        );
    }

    #[test]
    fn composition_disabled_truthiness_and_combine() {
        assert!(!js_to_boolean(&RawDisabledValue::Undefined));
        assert!(!js_to_boolean(&RawDisabledValue::Null));
        assert!(!js_to_boolean(&RawDisabledValue::Bool(false)));
        assert!(js_to_boolean(&RawDisabledValue::Bool(true)));
        assert!(!js_to_boolean(&RawDisabledValue::Number(0.0)));
        assert!(!js_to_boolean(&RawDisabledValue::Number(-0.0)));
        assert!(!js_to_boolean(&RawDisabledValue::Number(f64::NAN)));
        assert!(js_to_boolean(&RawDisabledValue::Number(1.0)));
        assert!(js_to_boolean(&RawDisabledValue::Number(f64::INFINITY)));
        assert!(!js_to_boolean(&RawDisabledValue::String(String::new())));
        assert!(js_to_boolean(&RawDisabledValue::String("0".to_owned())));
        assert!(js_to_boolean(&RawDisabledValue::Object));
        assert!(js_to_boolean(&RawDisabledValue::Array));

        // !!js expression evaluation and refusal -> Conditional
        let expr = RawDisabledValue::JsExpr("env.DISABLE_TOOL".to_owned());
        assert_eq!(
            disabled_contribution(&expr, |_| Ok::<_, ()>(RawDisabledValue::Number(1.0))).unwrap(),
            DisabledState::True
        );
        assert_eq!(
            disabled_contribution(&expr, |_| Ok::<_, ()>(RawDisabledValue::String(String::new())))
                .unwrap(),
            DisabledState::False
        );
        assert_eq!(
            disabled_contribution(&expr, |_| Err::<RawDisabledValue, _>("refused")).unwrap(),
            DisabledState::Conditional
        );

        // combine_disabled truth table
        assert_eq!(
            combine_disabled(DisabledState::True, DisabledState::False),
            DisabledState::True
        );
        assert_eq!(
            combine_disabled(DisabledState::True, DisabledState::Conditional),
            DisabledState::True
        );
        assert_eq!(
            combine_disabled(DisabledState::Conditional, DisabledState::True),
            DisabledState::True
        );
        assert_eq!(
            combine_disabled(DisabledState::Conditional, DisabledState::False),
            DisabledState::Conditional
        );
        assert_eq!(
            combine_disabled(DisabledState::False, DisabledState::Conditional),
            DisabledState::Conditional
        );
        assert_eq!(
            combine_disabled(DisabledState::False, DisabledState::False),
            DisabledState::False
        );
    }

    #[test]
    fn composition_validation_flattening_and_depth_caps() {
        // Invalid top-level
        let broken_top = definition_composition(&RawCompositionNode::NonObject, |_| {
            Err::<RawDisabledValue, _>(())
        })
        .unwrap();
        assert_eq!(
            broken_top,
            DefinitionCompositionResult::Broken(
                "the composition must be a top-level list of plugin rows".to_owned()
            )
        );

        // Invalid nested group config
        let bad_group = RawCompositionNode::List(vec![RawCompositionNode::Row(RawEntryRow {
            id: None,
            name: Some("g".to_owned()),
            group: true,
            config: Some(Box::new(RawCompositionNode::NonObject)),
            disabled: RawDisabledValue::Undefined,
        })]);
        assert_eq!(
            definition_composition(&bad_group, |_| Err::<RawDisabledValue, _>(())).unwrap(),
            DefinitionCompositionResult::Broken(
                "group row 1 must hold a list of plugin rows".to_owned()
            )
        );

        // Nested groups flatten only leaf rows and inherit disabled state
        let tree = RawCompositionNode::List(vec![
            RawCompositionNode::Row(RawEntryRow::plugin("mod-a").with_id("")),
            RawCompositionNode::Row(
                RawEntryRow::group(
                    "outer",
                    vec![
                        RawCompositionNode::Row(RawEntryRow::plugin("mod-b").with_id("b1")),
                        RawCompositionNode::Row(
                            RawEntryRow::plugin("mod-c")
                                .with_id("c1")
                                .with_disabled(RawDisabledValue::Bool(true)),
                        ),
                    ],
                )
                .with_disabled(RawDisabledValue::JsExpr("ctx.flag".to_owned())),
            ),
            RawCompositionNode::Row(
                RawEntryRow::group(
                    "disabled-group",
                    vec![RawCompositionNode::Row(
                        RawEntryRow::plugin("mod-d")
                            .with_disabled(RawDisabledValue::JsExpr("ctx.other".to_owned())),
                    )],
                )
                .with_disabled(RawDisabledValue::Bool(true)),
            ),
        ]);

        let res = definition_composition(&tree, |expr| {
            if expr == "ctx.flag" {
                Err("needs runtime")
            } else {
                Ok(RawDisabledValue::Bool(false))
            }
        })
        .unwrap();

        let DefinitionCompositionResult::Rows(rows) = res else {
            panic!("expected flattened rows");
        };
        assert_eq!(rows.len(), 4);
        assert_eq!(rows[0].entry_id, None);
        assert_eq!(rows[0].module_name, "mod-a");
        assert_eq!(rows[0].enabled, CompositionRowEnablement::Enabled);
        assert_eq!(rows[0].condition, None);

        assert_eq!(rows[1].entry_id.as_deref(), Some("b1"));
        assert_eq!(rows[1].module_name, "mod-b");
        assert_eq!(rows[1].enabled, CompositionRowEnablement::Conditional);
        assert_eq!(rows[1].condition, None);

        assert_eq!(rows[2].entry_id.as_deref(), Some("c1"));
        assert_eq!(rows[2].enabled, CompositionRowEnablement::Disabled);

        assert_eq!(rows[3].entry_id, None);
        assert_eq!(rows[3].module_name, "mod-d");
        assert_eq!(rows[3].enabled, CompositionRowEnablement::Disabled);
        assert_eq!(rows[3].condition.as_deref(), Some("ctx.other"));

        // Depth DoS cap
        let mut child = RawCompositionNode::Row(RawEntryRow::plugin("leaf"));
        for _ in 0..=MAX_COMPOSITION_DEPTH {
            child = RawCompositionNode::Row(RawEntryRow::group("g", vec![child]));
        }
        let deep = RawCompositionNode::List(vec![child]);
        assert_eq!(
            entry_list_problem(&deep).unwrap_err().code,
            PresetErrorCode::LimitExceeded
        );
    }

    #[test]
    fn mounted_rows_and_active_modules_projection() {
        for state in CompositionFiberState::ALL {
            assert_eq!(CompositionFiberState::parse(state.as_str()), Some(state));
            assert_eq!(
                CompositionFiberState::from_str(state.as_str()).unwrap(),
                state
            );
            assert_eq!(state.to_string(), state.as_str());
        }

        let mut group_entry = MountedEntrySnapshot::active("owner:grp", "group-mod");
        group_entry.group = true;

        let mut active_entry = MountedEntrySnapshot::active("owner:tool-a", "@dsh/tool-a");
        active_entry.disabled_condition = Some("env.OFF".to_owned());
        active_entry.base_url = Some("file:///app/".to_owned());

        let mut disabled_entry = MountedEntrySnapshot::active("owner:tool-b", "@dsh/tool-b");
        disabled_entry.disabled = true;
        disabled_entry.fiber_state = None;

        // Non-ASCII entry without owner prefix never panics
        let unicode_entry = MountedEntrySnapshot::active("中文-id", "@dsh/unicode");

        let entries = [group_entry, active_entry, disabled_entry, unicode_entry];
        let rows = mounted_composition_rows(Some("owner"), &entries).unwrap();
        assert_eq!(rows.len(), 3);
        assert_eq!(rows[0].entry_id.as_deref(), Some("tool-a"));
        assert_eq!(rows[0].enabled, CompositionRowEnablement::Enabled);
        assert_eq!(rows[0].condition.as_deref(), Some("env.OFF"));
        assert_eq!(rows[0].fiber_state, Some(CompositionFiberState::Active));

        assert_eq!(rows[1].entry_id.as_deref(), Some("tool-b"));
        assert_eq!(rows[1].enabled, CompositionRowEnablement::Disabled);
        assert_eq!(rows[1].fiber_state, None);

        assert_eq!(rows[2].entry_id.as_deref(), Some("中文-id"));

        let active = active_composition_modules(&entries).unwrap();
        assert_eq!(active.len(), 2);
        assert_eq!(active[0].module_name, "@dsh/tool-a");
        assert_eq!(active[0].base_url.as_deref(), Some("file:///app/"));
        assert!(active[0].use_host_base);
        assert_eq!(active[1].module_name, "@dsh/unicode");
    }

    #[test]
    fn persona_config_defaults_plan_and_debug_redaction() {
        // Missing prefix fails closed
        let err = PersonaConfig::resolve(PersonaConfigInput::default()).unwrap_err();
        assert_eq!(err.code, PresetErrorCode::MissingRequiredField);

        // Empty prefix is allowed; defaults match persona/src/index.ts:41-46
        let default_plan =
            plan_persona_apply_from_input(PersonaConfigInput::with_prefix("")).unwrap();
        assert_eq!(default_plan.prefix_section.name, PERSONA_PREFIX_SECTION);
        assert_eq!(
            default_plan.prefix_section.order_key,
            PERSONA_PREFIX_ORDER_KEY
        );
        assert_eq!(default_plan.prefix_section.order, 0);
        assert_eq!(default_plan.prefix_section.complete, Some(false));
        assert_eq!(default_plan.suffix_section.name, PERSONA_SUFFIX_SECTION);
        assert_eq!(
            default_plan.suffix_section.order_key,
            PERSONA_SUFFIX_ORDER_KEY
        );
        assert_eq!(default_plan.suffix_section.order, 10200);
        assert_eq!(default_plan.suffix_section.text, "");
        assert_eq!(default_plan.suffix_section.complete, None);
        assert!(!default_plan.suppress_runtime_context);

        // Complete + suppressRuntimeContext + Debug redaction
        let secret_prefix = "PRIVATE_PERSONA_PREFIX_PROMPT";
        let secret_suffix = "PRIVATE_PERSONA_SUFFIX_PROMPT";
        let input = PersonaConfigInput::with_prefix(secret_prefix)
            .with_suffix(secret_suffix)
            .with_complete(true)
            .with_include_runtime_context(false);
        assert!(!format!("{input:?}").contains(secret_prefix));
        assert!(!format!("{input:?}").contains(secret_suffix));

        let cfg = PersonaConfig::resolve(input).unwrap();
        assert!(!format!("{cfg:?}").contains(secret_prefix));
        assert!(!format!("{cfg:?}").contains(secret_suffix));

        let plan = plan_persona_apply(&cfg).unwrap();
        assert_eq!(plan.prefix_section.complete, Some(true));
        assert!(plan.suppress_runtime_context);
        let plan_dbg = format!("{plan:?}");
        assert!(!plan_dbg.contains(secret_prefix));
        assert!(!plan_dbg.contains(secret_suffix));
        assert!(plan_dbg.contains(&format!("text_len: {}", secret_prefix.len())));

        // Oversize prefix rejected
        let huge = "x".repeat(MAX_PERSONA_TEXT_BYTES + 1);
        assert_eq!(
            PersonaConfig::resolve(PersonaConfigInput::with_prefix(huge))
                .unwrap_err()
                .code,
            PresetErrorCode::InputTooLarge
        );
    }

    #[test]
    fn boundary_empty_unicode_and_collection_caps_never_panic() {
        // entry_list_problem diagnostics for empty name, missing name, non-object row, nested missing config
        let cases = [
            (
                RawCompositionNode::List(vec![RawCompositionNode::NonObject]),
                "row 1 is not a plugin row (expected a map with a \"name\")",
            ),
            (
                RawCompositionNode::List(vec![RawCompositionNode::Row(RawEntryRow {
                    id: None,
                    name: None,
                    group: false,
                    config: None,
                    disabled: RawDisabledValue::Undefined,
                })]),
                "row 1 names no plugin (a \"name\" string is required)",
            ),
            (
                RawCompositionNode::List(vec![RawCompositionNode::Row(RawEntryRow::plugin(""))]),
                "row 1 names no plugin (a \"name\" string is required)",
            ),
            (
                RawCompositionNode::List(vec![RawCompositionNode::Row(RawEntryRow {
                    id: None,
                    name: Some("grp".to_owned()),
                    group: true,
                    config: None,
                    disabled: RawDisabledValue::Undefined,
                })]),
                "group row 1 must hold a list of plugin rows",
            ),
        ];
        for (node, expected_msg) in cases {
            assert_eq!(
                entry_list_problem(&node).unwrap().as_deref(),
                Some(expected_msg)
            );
        }

        // Empty list is valid and yields empty rows
        assert_eq!(
            definition_composition(&RawCompositionNode::List(vec![]), |_| {
                Ok::<_, ()>(RawDisabledValue::Undefined)
            })
            .unwrap(),
            DefinitionCompositionResult::Rows(vec![])
        );

        // Row count cap on flattened composition
        let too_many_rows = RawCompositionNode::List(
            (0..=MAX_COMPOSITION_ROWS)
                .map(|_| RawCompositionNode::Row(RawEntryRow::plugin("p")))
                .collect(),
        );
        assert_eq!(
            definition_composition(&too_many_rows, |_| Ok::<_, ()>(RawDisabledValue::Bool(false)))
                .unwrap_err()
                .code,
            PresetErrorCode::LimitExceeded
        );

        // Session event count cap
        let too_many_events = vec![SessionPresetEvent::turn_start(); MAX_SESSION_EVENTS + 1];
        assert_eq!(
            fold_agent_preset(&SessionHeaderPreset::none(), &too_many_events)
                .unwrap_err()
                .code,
            PresetErrorCode::LimitExceeded
        );
        assert_eq!(
            fold_agent_preset_selectable(&SessionHeaderPreset::none(), &too_many_events)
                .unwrap_err()
                .code,
            PresetErrorCode::LimitExceeded
        );

        // Mounted rows with owner_entry_id = None and Some("") never panic
        let entries = [
            MountedEntrySnapshot::active(":colon-prefixed", "mod-1"),
            MountedEntrySnapshot::active("plain-id", "mod-2"),
        ];
        let no_owner = mounted_composition_rows(None, &entries).unwrap();
        assert_eq!(no_owner[0].entry_id.as_deref(), Some(":colon-prefixed"));
        let empty_owner = mounted_composition_rows(Some(""), &entries).unwrap();
        assert_eq!(empty_owner[0].entry_id.as_deref(), Some("colon-prefixed"));
        assert_eq!(empty_owner[1].entry_id.as_deref(), Some("plain-id"));

        // Overlong !!js expression fails closed
        let huge_expr = RawDisabledValue::JsExpr("e".repeat(MAX_EXPRESSION_BYTES + 1));
        assert_eq!(
            disabled_contribution(&huge_expr, |_| Ok::<_, ()>(RawDisabledValue::Bool(true)))
                .unwrap_err()
                .code,
            PresetErrorCode::InputTooLarge
        );

        // Structured error converts to HarnessError cleanly
        let err = PersonaConfig::resolve(PersonaConfigInput::default()).unwrap_err();
        let herr: HarnessError = err.into();
        assert_eq!(herr.code, ErrorCode::InvalidInput);
    }
}
