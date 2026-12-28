//! Versioned durable child descriptor validation/folding and model selection resolution.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/subagent/subagent/src/descriptor.ts:1-176`
//!     (`SUBAGENT_DESCRIPTOR_VERSION`, `OneShotSubagentDescriptorData`,
//!     `ContinuableSubagentDescriptorData`, `parseSubagentDescriptor`,
//!     `snapshotSubagentDescriptor`, `foldSubagentDescriptor`)
//!   - `upstream/dsh/packages/subagent/subagent/src/model-selection.ts:1-52`
//!     (`requireInitialModel`, `restorationOptions`)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/style.txt:36-46` (discriminated [`SubagentDescriptorMode`] enum,
//!     strict fail-closed rejection of unknown keys and empty `toolFilter`)

use harness_settings::SettingValue;

use crate::error::{SubagentError, SubagentErrorCode};
use crate::types::{AgentModelSelection, SubagentAgentOptions};

/// Current durable descriptor format version (`descriptor.ts:36`).
pub const SUBAGENT_DESCRIPTOR_VERSION: u32 = 3;

/// Per-child tool restriction recorded in historical descriptors (`descriptor.ts:90-93`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolRestriction {
    pub allow: Option<Vec<String>>,
    pub deny: Option<Vec<String>>,
}

/// Discriminated lifecycle mode of a persisted child descriptor (`descriptor.ts:50-84`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SubagentDescriptorMode {
    OneShot {
        label: Option<String>,
    },
    Continuable {
        label: String,
        agent_provider: Option<String>,
        agent_model: Option<String>,
        agent_reasoning_effort: Option<String>,
        persona: Option<String>,
        tool_filter: Option<ToolRestriction>,
    },
}

/// Durable child descriptor payload (`descriptor.ts:81-84`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubagentDescriptorData {
    pub version: u32,
    pub provider: String,
    pub mode: SubagentDescriptorMode,
}

/// Build a v3 continuable child descriptor (`descriptor.ts:146-155`).
pub fn snapshot_subagent_descriptor(
    provider: impl Into<String>,
    label: impl Into<String>,
) -> SubagentDescriptorData {
    SubagentDescriptorData {
        version: SUBAGENT_DESCRIPTOR_VERSION,
        provider: provider.into(),
        mode: SubagentDescriptorMode::Continuable {
            label: label.into(),
            agent_provider: None,
            agent_model: None,
            agent_reasoning_effort: None,
            persona: None,
            tool_filter: None,
        },
    }
}

/// Lightweight session event slice consumed by [`fold_subagent_descriptor`].
#[derive(Debug, Clone, PartialEq)]
pub struct DescriptorSessionEvent {
    pub event_type: String,
    pub data: SettingValue,
}

/// Parse one persisted `subagent/descriptor` payload (`descriptor.ts:127-139`).
///
/// - Returns `Ok(None)` for unrecognized numeric versions (unclassified by this runtime).
/// - Returns `Err(NotResumable)` for non-objects, missing/non-numeric version, unknown fields,
///   or malformed v3 payloads.
pub fn parse_subagent_descriptor(
    value: &SettingValue,
) -> Result<Option<SubagentDescriptorData>, SubagentError> {
    let location =
        "harness-subagent::descriptor::parse_subagent_descriptor (upstream: packages/subagent/subagent/src/descriptor.ts:127-139)";
    let obj = value.as_object().ok_or_else(|| {
        SubagentError::new(
            SubagentErrorCode::NotResumable,
            "object payload for subagent/descriptor",
            format!("non-object payload (kind={})", value.kind_name()),
            location,
            "ensure persisted subagent/descriptor events contain a JSON object",
        )
    })?;

    let version_val = obj.get("version").and_then(SettingValue::as_i64).ok_or_else(|| {
        SubagentError::new(
            SubagentErrorCode::NotResumable,
            "numeric `version` field in subagent/descriptor",
            "missing or non-integer `version` field",
            location,
            "write numeric version field on subagent/descriptor",
        )
    })?;
    if version_val != i64::from(SUBAGENT_DESCRIPTOR_VERSION) {
        return Ok(None);
    }

    let mode_str = obj
        .get("mode")
        .and_then(SettingValue::as_str)
        .ok_or_else(|| {
            SubagentError::new(
                SubagentErrorCode::NotResumable,
                "mode \"one-shot\" or \"continuable\"",
                "missing or non-string `mode`",
                location,
                "set `mode` to \"one-shot\" or \"continuable\"",
            )
        })?;

    let allowed_keys: &[&str] = match mode_str {
        "one-shot" => &["version", "mode", "provider", "label"],
        "continuable" => &[
            "version",
            "mode",
            "provider",
            "label",
            "agentProvider",
            "agentModel",
            "agentReasoningEffort",
            "persona",
            "toolFilter",
        ],
        other => {
            return Err(SubagentError::new(
                SubagentErrorCode::NotResumable,
                "mode \"one-shot\" or \"continuable\"",
                format!("unsupported mode \"{other}\""),
                location,
                "use mode \"one-shot\" or \"continuable\"",
            ));
        }
    };

    for key in obj.keys() {
        if !allowed_keys.contains(&key.as_str()) {
            return Err(SubagentError::new(
                SubagentErrorCode::NotResumable,
                format!("strict v{SUBAGENT_DESCRIPTOR_VERSION} descriptor fields"),
                format!("payload has unknown field \"{key}\""),
                location,
                "remove unknown fields or bump SUBAGENT_DESCRIPTOR_VERSION",
            ));
        }
    }

    let provider = obj
        .get("provider")
        .and_then(SettingValue::as_str)
        .ok_or_else(|| {
            SubagentError::new(
                SubagentErrorCode::NotResumable,
                "string `provider`",
                "missing or non-string `provider`",
                location,
                "set `provider` to the establishing subagent provider name",
            )
        })?
        .to_owned();

    let mode = if mode_str == "one-shot" {
        let label = optional_string(obj, "label", location)?;
        SubagentDescriptorMode::OneShot { label }
    } else {
        let label = obj
            .get("label")
            .and_then(SettingValue::as_str)
            .ok_or_else(|| {
                SubagentError::new(
                    SubagentErrorCode::NotResumable,
                    "string `label` for continuable descriptor",
                    "missing or non-string `label`",
                    location,
                    "include a string `label` on continuable descriptors",
                )
            })?
            .to_owned();
        let agent_provider = optional_string(obj, "agentProvider", location)?;
        let agent_model = optional_string(obj, "agentModel", location)?;
        let agent_reasoning_effort = optional_string(obj, "agentReasoningEffort", location)?;
        let persona = optional_string(obj, "persona", location)?;
        let tool_filter = match obj.get("toolFilter") {
            None => None,
            Some(v) => Some(parse_tool_filter(v, location)?),
        };
        SubagentDescriptorMode::Continuable {
            label,
            agent_provider,
            agent_model,
            agent_reasoning_effort,
            persona,
            tool_filter,
        }
    };

    Ok(Some(SubagentDescriptorData {
        version: SUBAGENT_DESCRIPTOR_VERSION,
        provider,
        mode,
    }))
}

fn optional_string(
    obj: &std::collections::BTreeMap<String, SettingValue>,
    key: &str,
    location: &'static str,
) -> Result<Option<String>, SubagentError> {
    match obj.get(key) {
        None => Ok(None),
        Some(v) => v.as_str().map(|s| Some(s.to_owned())).ok_or_else(|| {
            SubagentError::new(
                SubagentErrorCode::NotResumable,
                format!("string `{key}`"),
                format!("non-string `{key}` (kind={})", v.kind_name()),
                location,
                format!("provide a string value for `{key}` or omit it"),
            )
        }),
    }
}

fn parse_tool_filter(
    value: &SettingValue,
    location: &'static str,
) -> Result<ToolRestriction, SubagentError> {
    let obj = value.as_object().ok_or_else(|| {
        SubagentError::new(
            SubagentErrorCode::NotResumable,
            "object for `toolFilter`",
            format!("non-object `toolFilter` (kind={})", value.kind_name()),
            location,
            "set `toolFilter` to an object with `allow` and/or `deny` string arrays",
        )
    })?;
    for key in obj.keys() {
        if key != "allow" && key != "deny" {
            return Err(SubagentError::new(
                SubagentErrorCode::NotResumable,
                "`toolFilter` containing only `allow` and/or `deny`",
                format!("toolFilter has unknown field \"{key}\""),
                location,
                "remove unknown keys from `toolFilter`",
            ));
        }
    }
    let allow = parse_optional_string_array(obj.get("allow"), "toolFilter.allow", location)?;
    let deny = parse_optional_string_array(obj.get("deny"), "toolFilter.deny", location)?;
    if allow.is_none() && deny.is_none() {
        return Err(SubagentError::new(
            SubagentErrorCode::NotResumable,
            "`toolFilter` declaring allow and/or deny",
            "empty `toolFilter` object",
            location,
            "declare `allow` and/or `deny` or omit `toolFilter`",
        ));
    }
    Ok(ToolRestriction { allow, deny })
}

fn parse_optional_string_array(
    value: Option<&SettingValue>,
    field: &str,
    location: &'static str,
) -> Result<Option<Vec<String>>, SubagentError> {
    let Some(val) = value else {
        return Ok(None);
    };
    let arr = val.as_array().ok_or_else(|| {
        SubagentError::new(
            SubagentErrorCode::NotResumable,
            format!("array of strings for `{field}`"),
            format!("non-array `{field}` (kind={})", val.kind_name()),
            location,
            format!("set `{field}` to an array of tool name strings"),
        )
    })?;
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let s = item.as_str().ok_or_else(|| {
            SubagentError::new(
                SubagentErrorCode::NotResumable,
                format!("string element in `{field}`"),
                format!("non-string element (kind={}) in `{field}`", item.kind_name()),
                location,
                format!("ensure every entry in `{field}` is a string"),
            )
        })?;
        out.push(s.to_owned());
    }
    Ok(Some(out))
}

/// Fold a persisted child log to its authoritative first `subagent/descriptor` event
/// (`descriptor.ts:169-176`).
pub fn fold_subagent_descriptor(
    events: &[DescriptorSessionEvent],
) -> Result<Option<SubagentDescriptorData>, SubagentError> {
    let Some(first) = events.iter().find(|e| e.event_type == "subagent/descriptor") else {
        return Ok(None);
    };
    parse_subagent_descriptor(&first.data)
}

/// Require a complete initial provider + model before publishing a local child
/// (`model-selection.ts:13-22`).
pub fn require_initial_model(
    options: &SubagentAgentOptions,
) -> Result<AgentModelSelection, SubagentError> {
    let location =
        "harness-subagent::descriptor::require_initial_model (upstream: packages/subagent/subagent/src/model-selection.ts:13-22)";
    let provider = options.provider.as_deref().filter(|s| !s.is_empty());
    let model = options.model.as_deref().filter(|s| !s.is_empty());
    match (provider, model) {
        (Some(p), Some(m)) => Ok(AgentModelSelection {
            provider: p.to_owned(),
            model: m.to_owned(),
            reasoning_effort: options.reasoning_effort.clone(),
        }),
        _ => Err(SubagentError::new(
            SubagentErrorCode::ModelUnavailable,
            "both non-empty `provider` and `model`",
            "missing provider or model on initial subagent startup",
            location,
            "select both provider and model before creating a child",
        )),
    }
}

/// Build restoration options for a cold-resumed continuable child (`model-selection.ts:34-52`).
pub fn restoration_options(
    descriptor: &SubagentDescriptorData,
    recorded: Option<&AgentModelSelection>,
    selecting: Option<&AgentModelSelection>,
) -> Result<SubagentAgentOptions, SubagentError> {
    let location =
        "harness-subagent::descriptor::restoration_options (upstream: packages/subagent/subagent/src/model-selection.ts:34-52)";
    let SubagentDescriptorMode::Continuable {
        agent_provider,
        agent_model,
        agent_reasoning_effort,
        ..
    } = &descriptor.mode
    else {
        return Err(SubagentError::new(
            SubagentErrorCode::NotResumable,
            "continuable subagent descriptor",
            "one-shot descriptor cannot be restored",
            location,
            "create a new continuable child instead",
        ));
    };

    let has_descriptor_route = agent_provider.as_deref().is_some_and(|s| !s.is_empty())
        && agent_model.as_deref().is_some_and(|s| !s.is_empty());
    if recorded.is_none() && !has_descriptor_route {
        if let Some(sel) = selecting {
            return Ok(SubagentAgentOptions {
                provider: Some(sel.provider.clone()),
                model: Some(sel.model.clone()),
                reasoning_effort: sel.reasoning_effort.clone(),
                max_tokens: None,
                subagent_depth: None,
            });
        }
        return Err(SubagentError::new(
            SubagentErrorCode::NotResumable,
            "recorded or descriptor model selection",
            "subagent has no complete saved model selection",
            location,
            "select a model for the child or create a new child",
        ));
    }

    Ok(SubagentAgentOptions {
        provider: agent_provider.clone(),
        model: agent_model.clone(),
        reasoning_effort: agent_reasoning_effort.clone(),
        max_tokens: None,
        subagent_depth: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fold_descriptor_first_event_wins_and_rejects_unknown_fields() {
        let first = DescriptorSessionEvent {
            event_type: "subagent/descriptor".to_owned(),
            data: SettingValue::object([
                ("version", SettingValue::Int(3)),
                ("mode", SettingValue::String("continuable".to_owned())),
                ("provider", SettingValue::String("spawn".to_owned())),
                ("label", SettingValue::String("audit".to_owned())),
            ]),
        };
        let second = DescriptorSessionEvent {
            event_type: "subagent/descriptor".to_owned(),
            data: SettingValue::object([
                ("version", SettingValue::Int(3)),
                ("mode", SettingValue::String("one-shot".to_owned())),
                ("provider", SettingValue::String("tampered".to_owned())),
            ]),
        };
        let folded = fold_subagent_descriptor(&[first, second]).unwrap().unwrap();
        assert_eq!(folded.provider, "spawn");
        assert!(matches!(folded.mode, SubagentDescriptorMode::Continuable { .. }));

        // Unsupported version returns Ok(None)
        let v99 = SettingValue::object([("version", SettingValue::Int(99))]);
        assert!(parse_subagent_descriptor(&v99).unwrap().is_none());

        // Unknown field fails closed with NOT_RESUMABLE
        let bad = SettingValue::object([
            ("version", SettingValue::Int(3)),
            ("mode", SettingValue::String("continuable".to_owned())),
            ("provider", SettingValue::String("spawn".to_owned())),
            ("label", SettingValue::String("audit".to_owned())),
            ("extra", SettingValue::Bool(true)),
        ]);
        assert_eq!(
            parse_subagent_descriptor(&bad).unwrap_err().code,
            SubagentErrorCode::NotResumable
        );

        // Empty toolFilter rejected
        let empty_filter = SettingValue::object([
            ("version", SettingValue::Int(3)),
            ("mode", SettingValue::String("continuable".to_owned())),
            ("provider", SettingValue::String("spawn".to_owned())),
            ("label", SettingValue::String("audit".to_owned())),
            ("toolFilter", SettingValue::Object(std::collections::BTreeMap::new())),
        ]);
        assert_eq!(
            parse_subagent_descriptor(&empty_filter).unwrap_err().code,
            SubagentErrorCode::NotResumable
        );
    }

    #[test]
    fn model_selection_and_restoration_options_follow_upstream_rules() {
        let missing = SubagentAgentOptions::default();
        assert_eq!(
            require_initial_model(&missing).unwrap_err().code,
            SubagentErrorCode::ModelUnavailable
        );
        let ok = SubagentAgentOptions {
            provider: Some("deepseek".to_owned()),
            model: Some("deepseek-chat".to_owned()),
            reasoning_effort: Some("high".to_owned()),
            ..Default::default()
        };
        let sel = require_initial_model(&ok).unwrap();
        assert_eq!(sel.provider, "deepseek");
        assert_eq!(sel.model, "deepseek-chat");

        let desc = snapshot_subagent_descriptor("spawn", "research");
        assert_eq!(
            restoration_options(&desc, None, None).unwrap_err().code,
            SubagentErrorCode::NotResumable
        );
        let with_selecting = restoration_options(&desc, None, Some(&sel)).unwrap();
        assert_eq!(with_selecting.provider.as_deref(), Some("deepseek"));
    }
}
