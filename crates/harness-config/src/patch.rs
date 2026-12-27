//! `cordis.yml` entry list & `cordis.patch.yml` patch list parser and deterministic multi-layer
//! patch composer (`apply_entry_patches`).
//!
//! Provenance:
//! - DSH: `upstream/dsh/vendor/include/src/patch.ts:5-184` (`PatchOptions`, `applyPatches`).
//! - DSH: `upstream/dsh/packages/boot/app-boot/src/profile.ts:841-855` (`composeEntries`).
//! - DSH: `upstream/dsh/packages/bundle/base/cordis.patch.yml` & `headless/cordis.patch.yml`.

use std::collections::BTreeMap;

use harness_cordis::Inject;
use harness_types::{ErrorCode, HarnessError};

use crate::yaml_safe::{parse_yaml_bounded, ConfigValue, YamlLimits};

/// Parsed declarative Cordis entry row (`cordis.yml` or inside `cordis.patch.yml` `insert`).
///
/// Mirrors `EntryOptions` (`upstream/dsh/vendor/loader/src/config/entry.ts:10-20`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigEntry {
    pub id: Option<String>,
    pub name: String,
    pub disabled: bool,
    pub group: bool,
    pub config: Option<ConfigValue>,
    pub children: Option<Vec<ConfigEntry>>,
    pub inject: Inject,
    pub provide: Vec<String>,
}

impl ConfigEntry {
    /// Construct a minimal leaf entry with `name` and defaults (`disabled = false`, `group = false`).
    pub fn new(name: impl Into<String>) -> Self {
        Self {
            id: None,
            name: name.into(),
            disabled: false,
            group: false,
            config: None,
            children: None,
            inject: Inject::empty(),
            provide: Vec::new(),
        }
    }
}

/// One patch operation parsed from `cordis.patch.yml`
/// (`upstream/dsh/vendor/include/src/patch.ts:5-16`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PatchOp {
    /// Insert entries at the root (`target_group_id = None`) or into a targeted group's child list.
    Insert {
        target_group_id: Option<String>,
        entries: Vec<ConfigEntry>,
    },
    /// Override fields of an existing entry addressed by `id` (last write wins).
    Override {
        id: String,
        expected_name: Option<String>,
        disabled: Option<bool>,
        group: Option<bool>,
        config: Option<ConfigValue>,
        children: Option<Vec<ConfigEntry>>,
        inject: Option<Inject>,
        provide: Option<Vec<String>>,
    },
}

/// Non-fatal diagnostic emitted when a patch operation does not match a target entry
/// (mirrors `warn(...)` calls in `upstream/dsh/vendor/include/src/patch.ts:138-157`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PatchWarning {
    pub layer_index: usize,
    pub patch_index: usize,
    pub message: String,
}

/// Output of [`apply_entry_patches`]: composed deterministic entry list plus any patch warnings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PatchCompositionResult {
    pub entries: Vec<ConfigEntry>,
    pub warnings: Vec<PatchWarning>,
}

/// Parse a `cordis.yml` top-level entry list from YAML text under [`YamlLimits`].
pub fn parse_entries_yaml(
    source_name: &str,
    yaml_text: &str,
    limits: YamlLimits,
) -> Result<Vec<ConfigEntry>, HarnessError> {
    let root = parse_yaml_bounded(source_name, yaml_text, limits)?;
    parse_entries_from_value(source_name, &root, "$")
}

/// Parse a `cordis.patch.yml` top-level patch list from YAML text under [`YamlLimits`].
pub fn parse_patches_yaml(
    source_name: &str,
    yaml_text: &str,
    limits: YamlLimits,
) -> Result<Vec<PatchOp>, HarnessError> {
    let root = parse_yaml_bounded(source_name, yaml_text, limits)?;
    parse_patches_from_value(source_name, &root, "$")
}

pub(crate) fn parse_entries_from_value(
    source_name: &str,
    value: &ConfigValue,
    path: &str,
) -> Result<Vec<ConfigEntry>, HarnessError> {
    let Some(items) = value.as_seq() else {
        return Err(HarnessError::new(
            ErrorCode::InvalidInput,
            format!("top-level YAML sequence of entry rows at `{path}`"),
            format!("{} at `{path}`", value.kind_name()),
            format!(
                "harness-config::patch::parse_entries_yaml ({source_name}) (upstream: vendor/include/src/index.ts:365)"
            ),
            "format cordis.yml as a YAML sequence (`- id: ... / name: ...`)",
        ));
    };
    let mut entries = Vec::with_capacity(items.len());
    for (idx, item) in items.iter().enumerate() {
        entries.push(parse_entry_row(source_name, item, &format!("{path}[{idx}]"))?);
    }
    Ok(entries)
}

pub(crate) fn parse_patches_from_value(
    source_name: &str,
    value: &ConfigValue,
    path: &str,
) -> Result<Vec<PatchOp>, HarnessError> {
    let Some(items) = value.as_seq() else {
        return Err(HarnessError::new(
            ErrorCode::InvalidInput,
            format!("top-level YAML sequence of patch operations at `{path}`"),
            format!("{} at `{path}`", value.kind_name()),
            format!(
                "harness-config::patch::parse_patches_yaml ({source_name}) (upstream: packages/boot/app-boot/src/profile.ts:190)"
            ),
            "format cordis.patch.yml as a YAML sequence (`- insert: [...]` or `- id: ...`)",
        ));
    };
    let mut ops = Vec::with_capacity(items.len());
    for (idx, item) in items.iter().enumerate() {
        ops.push(parse_patch_op(source_name, item, &format!("{path}[{idx}]"))?);
    }
    Ok(ops)
}

fn parse_entry_row(
    source_name: &str,
    value: &ConfigValue,
    path: &str,
) -> Result<ConfigEntry, HarnessError> {
    let Some(map) = value.as_map() else {
        return Err(HarnessError::new(
            ErrorCode::InvalidInput,
            format!("YAML mapping for plugin entry row at `{path}`"),
            format!("{} at `{path}`", value.kind_name()),
            format!(
                "harness-config::patch::parse_entry_row ({source_name}) (upstream: vendor/include/src/index.ts:375)"
            ),
            "represent each entry row as a YAML mapping with a string `name` field",
        ));
    };

    let id = match map.get("id") {
        None | Some(ConfigValue::Null) => None,
        Some(ConfigValue::String(s)) if !s.trim().is_empty() => Some(s.clone()),
        Some(other) => {
            return Err(HarnessError::new(
                ErrorCode::InvalidInput,
                format!("non-empty string `id` at `{path}.id`"),
                format!("{} at `{path}.id`", other.kind_name()),
                format!("harness-config::patch::parse_entry_row ({source_name})"),
                "provide a non-empty string for entry `id`",
            ));
        }
    };

    let name = match map.get("name") {
        Some(ConfigValue::String(s)) if !s.trim().is_empty() => s.clone(),
        Some(other) => {
            return Err(HarnessError::new(
                ErrorCode::InvalidInput,
                format!("non-empty string `name` at `{path}.name`"),
                format!("{} at `{path}.name`", other.kind_name()),
                format!("harness-config::patch::parse_entry_row ({source_name})"),
                "specify a non-empty plugin `name` on every entry row",
            ));
        }
        None => {
            return Err(HarnessError::new(
                ErrorCode::InvalidInput,
                format!("required field `name` at `{path}`"),
                format!("missing `name` field at `{path}`"),
                format!("harness-config::patch::parse_entry_row ({source_name})"),
                "add `name: <plugin-name>` to the entry row",
            ));
        }
    };

    let disabled = parse_opt_bool(map, "disabled", source_name, path)?.unwrap_or(false);
    let explicit_group = parse_opt_bool(map, "group", source_name, path)?.unwrap_or(false);
    // DSH profile.ts:451: `cordis:group` / `@deepseek-ai/cordis-plugin-group` mounts config as rows.
    let group = explicit_group
        || name == "cordis:group"
        || name == "@deepseek-ai/cordis-plugin-group";

    let inject = match map.get("inject") {
        None | Some(ConfigValue::Null) => Inject::empty(),
        Some(val) => parse_inject_value(source_name, val, &format!("{path}.inject"))?,
    };
    let provide = match map.get("provide") {
        None | Some(ConfigValue::Null) => Vec::new(),
        Some(val) => parse_string_list(source_name, val, &format!("{path}.provide"))?,
    };

    let config = map.get("config").cloned();
    let children = if group {
        match config.as_ref() {
            Some(cfg @ ConfigValue::Seq(_)) => {
                Some(parse_entries_from_value(source_name, cfg, &format!("{path}.config"))?)
            }
            None | Some(ConfigValue::Null) => Some(Vec::new()),
            Some(other) => {
                return Err(HarnessError::new(
                    ErrorCode::InvalidInput,
                    format!("YAML sequence of child entries for group `{path}.config`"),
                    format!("{} at `{path}.config`", other.kind_name()),
                    format!("harness-config::patch::parse_entry_row ({source_name})"),
                    "provide a sequence of entry rows under `config:` for a group entry",
                ));
            }
        }
    } else {
        None
    };

    Ok(ConfigEntry {
        id,
        name,
        disabled,
        group,
        config,
        children,
        inject,
        provide,
    })
}

fn parse_patch_op(
    source_name: &str,
    value: &ConfigValue,
    path: &str,
) -> Result<PatchOp, HarnessError> {
    let Some(map) = value.as_map() else {
        return Err(HarnessError::new(
            ErrorCode::InvalidInput,
            format!("YAML mapping for patch operation at `{path}`"),
            format!("{} at `{path}`", value.kind_name()),
            format!("harness-config::patch::parse_patch_op ({source_name})"),
            "each patch entry must be a mapping with `insert:` or `id:`",
        ));
    };

    let id = match map.get("id") {
        None | Some(ConfigValue::Null) => None,
        Some(ConfigValue::String(s)) if !s.trim().is_empty() => Some(s.clone()),
        Some(other) => {
            return Err(HarnessError::new(
                ErrorCode::InvalidInput,
                format!("non-empty string `id` at `{path}.id`"),
                format!("{} at `{path}.id`", other.kind_name()),
                format!("harness-config::patch::parse_patch_op ({source_name})"),
                "specify a non-empty target entry `id`",
            ));
        }
    };

    if let Some(insert_val) = map.get("insert") {
        let entries = parse_entries_from_value(source_name, insert_val, &format!("{path}.insert"))?;
        return Ok(PatchOp::Insert {
            target_group_id: id,
            entries,
        });
    }

    let Some(target_id) = id else {
        return Err(HarnessError::new(
            ErrorCode::InvalidInput,
            format!("`id` or `insert` in patch operation at `{path}`"),
            format!("patch operation without `id` or `insert` at `{path}`"),
            format!(
                "harness-config::patch::parse_patch_op ({source_name}) (upstream: vendor/include/src/patch.ts:151)"
            ),
            "add `id: <target-id>` to override an entry or `insert: [...]` to append entries",
        ));
    };

    let expected_name = match map.get("name") {
        None | Some(ConfigValue::Null) => None,
        Some(ConfigValue::String(s)) if !s.trim().is_empty() => Some(s.clone()),
        Some(other) => {
            return Err(HarnessError::new(
                ErrorCode::InvalidInput,
                format!("non-empty string `name` at `{path}.name`"),
                format!("{} at `{path}.name`", other.kind_name()),
                format!("harness-config::patch::parse_patch_op ({source_name})"),
                "specify a valid plugin `name` string or omit `name`",
            ));
        }
    };

    let disabled = parse_opt_bool(map, "disabled", source_name, path)?;
    let group = parse_opt_bool(map, "group", source_name, path)?;
    let config = map.get("config").cloned();
    let children = if group == Some(true) {
        if let Some(cfg @ ConfigValue::Seq(_)) = config.as_ref() {
            Some(parse_entries_from_value(source_name, cfg, &format!("{path}.config"))?)
        } else {
            None
        }
    } else {
        None
    };

    let inject = match map.get("inject") {
        None => None,
        Some(ConfigValue::Null) => Some(Inject::empty()),
        Some(val) => Some(parse_inject_value(source_name, val, &format!("{path}.inject"))?),
    };

    let provide = match map.get("provide") {
        None => None,
        Some(ConfigValue::Null) => Some(Vec::new()),
        Some(val) => Some(parse_string_list(source_name, val, &format!("{path}.provide"))?),
    };

    Ok(PatchOp::Override {
        id: target_id,
        expected_name,
        disabled,
        group,
        config,
        children,
        inject,
        provide,
    })
}

fn parse_opt_bool(
    map: &BTreeMap<String, ConfigValue>,
    key: &str,
    source_name: &str,
    path: &str,
) -> Result<Option<bool>, HarnessError> {
    match map.get(key) {
        None | Some(ConfigValue::Null) => Ok(None),
        Some(ConfigValue::Bool(b)) => Ok(Some(*b)),
        Some(other) => Err(HarnessError::new(
            ErrorCode::InvalidInput,
            format!("boolean `{key}` at `{path}.{key}`"),
            format!("{} at `{path}.{key}`", other.kind_name()),
            format!("harness-config::patch::parse_opt_bool ({source_name})"),
            format!("set `{key}` to `true` or `false`"),
        )),
    }
}

fn parse_inject_value(
    source_name: &str,
    value: &ConfigValue,
    path: &str,
) -> Result<Inject, HarnessError> {
    match value {
        ConfigValue::Seq(items) => {
            let mut inject = Inject::empty();
            for (idx, item) in items.iter().enumerate() {
                let Some(dep) = item.as_str() else {
                    return Err(HarnessError::new(
                        ErrorCode::InvalidInput,
                        format!("string service name at `{path}[{idx}]`"),
                        format!("{} at `{path}[{idx}]`", item.kind_name()),
                        format!("harness-config::patch::parse_inject_value ({source_name})"),
                        "list injected service names as strings, e.g. `inject: [llm, tools]`",
                    ));
                };
                inject = inject.require(dep);
            }
            Ok(inject)
        }
        ConfigValue::Map(map) => {
            let mut inject = Inject::empty();
            for (dep, spec) in map {
                match spec {
                    ConfigValue::Bool(true) => {
                        inject = inject.require(dep.clone());
                    }
                    ConfigValue::Bool(false) | ConfigValue::Null => {}
                    ConfigValue::Map(inner) => {
                        let required = inner
                            .get("required")
                            .and_then(ConfigValue::as_bool)
                            .unwrap_or(true);
                        if required {
                            inject = inject.require(dep.clone());
                        }
                    }
                    other => {
                        return Err(HarnessError::new(
                            ErrorCode::InvalidInput,
                            format!("boolean or inject descriptor at `{path}.{dep}`"),
                            format!("{} at `{path}.{dep}`", other.kind_name()),
                            format!("harness-config::patch::parse_inject_value ({source_name})"),
                            "use `inject: [service]` or `inject: { service: true }`",
                        ));
                    }
                }
            }
            Ok(inject)
        }
        other => Err(HarnessError::new(
            ErrorCode::InvalidInput,
            format!("sequence or mapping for `inject` at `{path}`"),
            format!("{} at `{path}`", other.kind_name()),
            format!("harness-config::patch::parse_inject_value ({source_name})"),
            "provide `inject` as a list of service names or a mapping",
        )),
    }
}

fn parse_string_list(
    source_name: &str,
    value: &ConfigValue,
    path: &str,
) -> Result<Vec<String>, HarnessError> {
    let Some(items) = value.as_seq() else {
        return Err(HarnessError::new(
            ErrorCode::InvalidInput,
            format!("YAML sequence of strings at `{path}`"),
            format!("{} at `{path}`", value.kind_name()),
            format!("harness-config::patch::parse_string_list ({source_name})"),
            "specify a YAML sequence of string names",
        ));
    };
    let mut out = Vec::with_capacity(items.len());
    for (idx, item) in items.iter().enumerate() {
        let Some(s) = item.as_str() else {
            return Err(HarnessError::new(
                ErrorCode::InvalidInput,
                format!("string at `{path}[{idx}]`"),
                format!("{} at `{path}[{idx}]`", item.kind_name()),
                format!("harness-config::patch::parse_string_list ({source_name})"),
                "ensure every element is a string",
            ));
        };
        out.push(s.to_owned());
    }
    Ok(out)
}

/// Deterministically compose ordered patch layers over `base`, matching DSH `applyEntryPatches`
/// (`upstream/dsh/vendor/include/src/patch.ts:106-184`, `profile.ts:841-855`).
///
/// Semantics:
/// - Layers and patches inside each layer apply strictly in order (last write wins per entry/field).
/// - `PatchOp::Insert` appends entries to the root list (or into `target_group_id`'s children).
/// - `PatchOp::Override` targets an existing entry by `id` (searching nested groups too),
///   checks optional `expected_name`, and replaces `disabled`/`group`/`config`/`inject`/`provide`.
/// - Missing target ids, non-group insert targets, or name mismatches are skipped and recorded in
///   `warnings` (matching DSH `patch.ts:138-157`).
pub fn apply_entry_patches(
    base: &[ConfigEntry],
    layers: &[Vec<PatchOp>],
) -> PatchCompositionResult {
    let mut entries = base.to_vec();
    let mut warnings = Vec::new();

    for (layer_index, layer) in layers.iter().enumerate() {
        for (patch_index, op) in layer.iter().enumerate() {
            match op {
                PatchOp::Insert {
                    target_group_id: None,
                    entries: inserted,
                } => {
                    entries.extend(inserted.iter().cloned());
                }
                PatchOp::Insert {
                    target_group_id: Some(group_id),
                    entries: inserted,
                } => match find_entry_mut(&mut entries, group_id) {
                    None => warnings.push(PatchWarning {
                        layer_index,
                        patch_index,
                        message: format!("patch insert: entry \"{group_id}\" not found"),
                    }),
                    Some(target) if !target.group => warnings.push(PatchWarning {
                        layer_index,
                        patch_index,
                        message: format!("patch insert: entry \"{group_id}\" is not a group"),
                    }),
                    Some(target) => {
                        let list = target.children.get_or_insert_with(Vec::new);
                        list.extend(inserted.iter().cloned());
                    }
                },
                PatchOp::Override {
                    id,
                    expected_name,
                    disabled,
                    group,
                    config,
                    children,
                    inject,
                    provide,
                } => match find_entry_mut(&mut entries, id) {
                    None => warnings.push(PatchWarning {
                        layer_index,
                        patch_index,
                        message: format!("patch: entry \"{id}\" not found"),
                    }),
                    Some(target) => {
                        if let Some(exp) = expected_name {
                            if exp != &target.name {
                                warnings.push(PatchWarning {
                                    layer_index,
                                    patch_index,
                                    message: format!(
                                        "patch: name mismatch for \"{id}\" (expected \"{}\", got \"{exp}\"), skipping",
                                        target.name
                                    ),
                                });
                                continue;
                            }
                        }
                        if let Some(d) = disabled {
                            target.disabled = *d;
                        }
                        if let Some(g) = group {
                            target.group = *g;
                        }
                        if let Some(cfg) = config {
                            target.config = Some(cfg.clone());
                            if target.group {
                                if let Some(ch) = children {
                                    target.children = Some(ch.clone());
                                } else if let Ok(parsed) =
                                    parse_entries_from_value("<patch>", cfg, &format!("patch[{id}].config"))
                                {
                                    target.children = Some(parsed);
                                }
                            }
                        }
                        if let Some(inj) = inject {
                            target.inject = inj.clone();
                        }
                        if let Some(prov) = provide {
                            target.provide = prov.clone();
                        }
                    }
                },
            }
        }
    }

    PatchCompositionResult { entries, warnings }
}

fn contains_entry_id(entries: &[ConfigEntry], id: &str) -> bool {
    entries.iter().any(|entry| {
        entry.id.as_deref() == Some(id)
            || (entry.group
                && entry
                    .children
                    .as_deref()
                    .is_some_and(|ch| contains_entry_id(ch, id)))
    })
}

fn find_entry_mut<'a>(entries: &'a mut [ConfigEntry], id: &str) -> Option<&'a mut ConfigEntry> {
    // Search in reverse so if an entry id was later re-inserted, the last matching row wins
    // (matches `entries.set(options.id, options)` in `patch.ts:115`).
    for entry in entries.iter_mut().rev() {
        let in_children = entry.group
            && entry
                .children
                .as_deref()
                .is_some_and(|ch| contains_entry_id(ch, id));
        if in_children {
            return entry
                .children
                .as_mut()
                .and_then(|children| find_entry_mut(children, id));
        } else if entry.id.as_deref() == Some(id) {
            return Some(entry);
        }
    }
    None
}
