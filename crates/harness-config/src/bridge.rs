//! Conversion bridge from parsed `ConfigEntry` trees to `harness-cordis` `PresetDefinition`
//! and M1-001 `EntryGroup` (for `AgentPresetRegistry` and `Loader::plan`).
//!
//! Provenance:
//! - DSH: `upstream/dsh/packages/preset/agent-preset-registry/src/definition.ts:4-39`
//!   (`PresetDefinition`: `id`, `name`, `description`, `order`, `plugins`).
//! - DSH: `upstream/dsh/packages/bundle/sdk-preset/presets/standard.patch.yml`
//!   (`@deepseek-ai/dsh-agent-preset` row layout).
//! - Blood: `upstream/blood-guide/packages.txt:15-30` (all converted rows carry
//!   `declared_caps = []` and `grants = []`, Invariant #2).

use harness_cordis::{EntryGroup, PresetDefinition, PresetEntryRow, PresetValue};
use harness_types::{ErrorCode, HarnessError};

use crate::patch::{parse_entries_from_value, ConfigEntry};

/// Convert a slice of [`ConfigEntry`] rows into `harness-cordis` [`PresetEntryRow`] items.
///
/// Every row defaults to `declared_caps = []` and `grants = []` (Invariant #2: YAML config
/// cannot silently grant host capabilities).
pub fn entries_to_preset_rows(entries: &[ConfigEntry]) -> Vec<PresetEntryRow> {
    entries.iter().map(entry_to_preset_row).collect()
}

fn entry_to_preset_row(entry: &ConfigEntry) -> PresetEntryRow {
    let mut row = PresetEntryRow::new(entry.name.clone())
        .with_disabled(entry.disabled)
        .with_inject(entry.inject.clone())
        .with_provide(entry.provide.iter().cloned());
    if let Some(ref id) = entry.id {
        row = row.with_id(id.clone());
    }
    if entry.group {
        let children = entry
            .children
            .as_deref()
            .map(entries_to_preset_rows)
            .unwrap_or_default();
        row = row.with_group(true).with_config(PresetValue::rows(children));
    }
    row
}

/// Wrap a composed [`ConfigEntry`] list as a [`PresetDefinition`] with preset `id`.
pub fn to_preset_definition(id: impl Into<String>, entries: &[ConfigEntry]) -> PresetDefinition {
    PresetDefinition::new(id, entries_to_preset_rows(entries))
}

/// Convert a composed [`ConfigEntry`] list directly into an M1-001 [`EntryGroup`] ready for
/// `Loader::with_root(ctx, group).plan()`.
pub fn to_entry_group(entries: &[ConfigEntry]) -> Result<EntryGroup, HarnessError> {
    let def = to_preset_definition("config-root", entries);
    harness_cordis::to_entry_group(&def)
}

/// Extract all enabled `@deepseek-ai/dsh-agent-preset` definitions declared inside a composed
/// entry list (mirroring `packages/bundle/sdk-preset/presets/standard.patch.yml`).
pub fn extract_agent_presets(entries: &[ConfigEntry]) -> Result<Vec<PresetDefinition>, HarnessError> {
    let mut presets = Vec::new();
    for entry in entries {
        if entry.disabled || entry.name != "@deepseek-ai/dsh-agent-preset" {
            continue;
        }
        let Some(cfg) = entry.config.as_ref().and_then(|v| v.as_map()) else {
            return Err(HarnessError::new(
                ErrorCode::InvalidInput,
                "mapping `config` on @deepseek-ai/dsh-agent-preset row",
                format!("entry {:?} missing mapping `config`", entry.id),
                "harness-config::bridge::extract_agent_presets (upstream: packages/preset/agent-preset/src/index.ts:8)",
                "supply `config: { id: ..., plugins: [...] }` on each agent-preset entry",
            ));
        };
        let Some(id) = cfg.get("id").and_then(|v| v.as_str()) else {
            return Err(HarnessError::new(
                ErrorCode::InvalidInput,
                "string `config.id` on @deepseek-ai/dsh-agent-preset row",
                format!("entry {:?} missing `config.id`", entry.id),
                "harness-config::bridge::extract_agent_presets",
                "add `id: <preset-id>` under the agent-preset `config:` mapping",
            ));
        };
        let plugins_val = cfg.get("plugins").ok_or_else(|| {
            HarnessError::new(
                ErrorCode::InvalidInput,
                "sequence `config.plugins` on @deepseek-ai/dsh-agent-preset row",
                format!("preset `{id}` missing `config.plugins`"),
                "harness-config::bridge::extract_agent_presets",
                "add `plugins: [...]` under the agent-preset `config:` mapping",
            )
        })?;
        let plugin_entries = parse_entries_from_value(
            id,
            plugins_val,
            &format!("preset[{id}].config.plugins"),
        )?;
        let mut def = PresetDefinition::new(id, entries_to_preset_rows(&plugin_entries));
        if let Some(name) = cfg.get("name").and_then(|v| v.as_str()) {
            def = def.with_name(name);
        }
        if let Some(desc) = cfg.get("description").and_then(|v| v.as_str()) {
            def = def.with_description(desc);
        }
        if let Some(order) = cfg.get("order").and_then(|v| v.as_i64()) {
            def = def.with_order(order);
        }
        presets.push(def);
    }
    Ok(presets)
}
