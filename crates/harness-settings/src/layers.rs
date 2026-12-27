//! Layered settings merging (`default < user < workspace`), path-addressed edits, optimistic
//! revision checks, and injected `FsCap` persistence.
//!
//! Provenance:
//! - DSH: `upstream/dsh/packages/settings/settings/src/index.ts:46-184` (`SettingsConflictError`,
//!   `SettingsPathOp`, `applyPathOp`, `mergeLayers`).
//! - Blood: `upstream/blood-guide/effects.txt:5-23` (all file I/O injected through `FsCap`, zero
//!   direct `std::fs`).

use std::collections::BTreeMap;

use harness_caps::FsCap;
use harness_types::{ErrorCode, HarnessError, SafePath};

use crate::redact::{redact_secrets, RedactedValue};
use crate::schema::{validate_setting, SettingSchema};
use crate::value::SettingValue;

/// Stable machine code mirroring DSH `SettingsConflictError.code`
/// (`upstream/dsh/packages/settings/settings/src/index.ts:48`).
pub const ERR_SETTINGS_CONFLICT: &str = "SETTINGS_CONFLICT";

/// Precedence layer for settings resolution: `Default < User < Workspace`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SettingsLayer {
    Default,
    User,
    Workspace,
}

impl SettingsLayer {
    /// Canonical lowercase layer name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Default => "default",
            Self::User => "user",
            Self::Workspace => "workspace",
        }
    }
}

/// Path-addressed edit mirroring DSH `SettingsPathOp`
/// (`upstream/dsh/packages/settings/settings/src/index.ts:81-83`).
#[derive(Debug, Clone, PartialEq)]
pub enum SettingsPathOp {
    Set {
        path: Vec<String>,
        value: SettingValue,
    },
    Unset {
        path: Vec<String>,
    },
}

/// Layer `over` onto `under`: plain objects merge recursively, while every other value (including
/// arrays) replaces the lower layer wholesale.
///
/// Direct port of `mergeLayers` (`upstream/dsh/packages/settings/settings/src/index.ts:173-183`).
pub fn merge_layers(under: &SettingValue, over: &SettingValue) -> SettingValue {
    match (under, over) {
        (SettingValue::Object(under_map), SettingValue::Object(over_map)) => {
            let mut merged = under_map.clone();
            for (key, over_val) in over_map {
                let next = match merged.get(key) {
                    Some(existing) => merge_layers(existing, over_val),
                    None => over_val.clone(),
                };
                merged.insert(key.clone(), next);
            }
            SettingValue::Object(merged)
        }
        (_, over_val) => over_val.clone(),
    }
}

/// Layered settings store holding `default < user < workspace` objects, schema validation,
/// redaction, and monotonic revision tracking.
#[derive(Debug, Clone)]
pub struct LayeredSettings {
    schema: SettingSchema,
    default_layer: SettingValue,
    user_layer: SettingValue,
    workspace_layer: SettingValue,
    revision: u64,
}

impl LayeredSettings {
    /// Create a layered settings store with a schema and default object; `user` and `workspace`
    /// start as empty objects.
    pub fn new(schema: SettingSchema, default_layer: SettingValue) -> Result<Self, HarnessError> {
        ensure_object(&default_layer, "default")?;
        validate_setting(&schema, &default_layer)?;
        Ok(Self {
            schema,
            default_layer,
            user_layer: SettingValue::empty_object(),
            workspace_layer: SettingValue::empty_object(),
            revision: 0,
        })
    }

    /// Load `user` and `workspace` layers from JSON files through an injected [`FsCap`]
    /// (missing files default to empty objects; zero direct `std::fs`).
    pub fn load_from_fs<F: FsCap>(
        fs: &F,
        schema: SettingSchema,
        default_layer: SettingValue,
        user_path: Option<&SafePath>,
        workspace_path: Option<&SafePath>,
    ) -> Result<Self, HarnessError> {
        let mut store = Self::new(schema, default_layer)?;
        if let Some(path) = user_path {
            if fs.exists(path)? {
                let raw = fs.read_to_string(path)?;
                let val = SettingValue::from_json_str(&raw)?;
                store.set_layer(SettingsLayer::User, val)?;
            }
        }
        if let Some(path) = workspace_path {
            if fs.exists(path)? {
                let raw = fs.read_to_string(path)?;
                let val = SettingValue::from_json_str(&raw)?;
                store.set_layer(SettingsLayer::Workspace, val)?;
            }
        }
        Ok(store)
    }

    /// Persist one layer as canonical JSON through an injected [`FsCap`].
    pub fn save_layer_to_fs<F: FsCap>(
        &self,
        fs: &F,
        layer: SettingsLayer,
        path: &SafePath,
    ) -> Result<(), HarnessError> {
        let encoded = self.layer(layer).to_json_string()?;
        fs.write_string(path, &encoded)
    }

    /// Current monotonic revision number (incremented on every committed write).
    pub const fn revision(&self) -> u64 {
        self.revision
    }

    /// Borrow the active [`SettingSchema`].
    pub fn schema(&self) -> &SettingSchema {
        &self.schema
    }

    /// Borrow one raw layer value.
    pub fn layer(&self, layer: SettingsLayer) -> &SettingValue {
        match layer {
            SettingsLayer::Default => &self.default_layer,
            SettingsLayer::User => &self.user_layer,
            SettingsLayer::Workspace => &self.workspace_layer,
        }
    }

    /// Replace one layer after validating it is a JSON object and that the resulting merged
    /// settings pass schema validation.
    pub fn set_layer(
        &mut self,
        layer: SettingsLayer,
        value: SettingValue,
    ) -> Result<u64, HarnessError> {
        ensure_object(&value, layer.as_str())?;
        value.validate_json_shaped()?;
        let candidate = self.merged_with_override(layer, &value);
        validate_setting(&self.schema, &candidate)?;
        *self.layer_mut(layer) = value;
        self.revision += 1;
        Ok(self.revision)
    }

    /// Apply one [`SettingsPathOp`] to `layer` with optional optimistic concurrency check
    /// (`expected_revision`). Rejects stale revisions with [`ERR_SETTINGS_CONFLICT`].
    pub fn apply_path_op(
        &mut self,
        layer: SettingsLayer,
        op: SettingsPathOp,
        expected_revision: Option<u64>,
    ) -> Result<u64, HarnessError> {
        if let Some(expected) = expected_revision {
            if expected != self.revision {
                return Err(HarnessError::new(
                    ErrorCode::InvalidState,
                    format!("settings revision {expected}"),
                    format!(
                        "{ERR_SETTINGS_CONFLICT}: expected revision {expected}, actual revision {}",
                        self.revision
                    ),
                    "harness-settings::layers::LayeredSettings::apply_path_op (upstream: packages/settings/settings/src/index.ts:46)",
                    "re-read the current settings view and retry the path edit against the latest revision",
                ));
            }
        }
        let updated = apply_op_to_object(self.layer(layer), &op)?;
        self.set_layer(layer, updated)
    }

    /// Resolve the effective settings (`default < user < workspace`) and validate against schema.
    pub fn resolve(&self) -> Result<SettingValue, HarnessError> {
        let base_plus_user = merge_layers(&self.default_layer, &self.user_layer);
        let merged = merge_layers(&base_plus_user, &self.workspace_layer);
        validate_setting(&self.schema, &merged)?;
        Ok(merged)
    }

    /// Resolve effective settings and strip all schema-declared [`SettingSchema::Secret`] fields
    /// (`redact_secrets`), safe for logging or wire transmission.
    pub fn resolve_redacted(&self) -> Result<RedactedValue, HarnessError> {
        let resolved = self.resolve()?;
        Ok(redact_secrets(&self.schema, Some(&resolved)))
    }

    fn layer_mut(&mut self, layer: SettingsLayer) -> &mut SettingValue {
        match layer {
            SettingsLayer::Default => &mut self.default_layer,
            SettingsLayer::User => &mut self.user_layer,
            SettingsLayer::Workspace => &mut self.workspace_layer,
        }
    }

    fn merged_with_override(&self, layer: SettingsLayer, candidate: &SettingValue) -> SettingValue {
        let def = if layer == SettingsLayer::Default {
            candidate
        } else {
            &self.default_layer
        };
        let usr = if layer == SettingsLayer::User {
            candidate
        } else {
            &self.user_layer
        };
        let ws = if layer == SettingsLayer::Workspace {
            candidate
        } else {
            &self.workspace_layer
        };
        let step1 = merge_layers(def, usr);
        merge_layers(&step1, ws)
    }
}

fn ensure_object(value: &SettingValue, label: &str) -> Result<(), HarnessError> {
    if value.as_object().is_some() {
        return Ok(());
    }
    Err(HarnessError::new(
        ErrorCode::InvalidInput,
        format!("JSON object for settings layer `{label}`"),
        format!("{} for settings layer `{label}`", value.kind_name()),
        "harness-settings::layers::ensure_object (upstream: packages/settings/settings/src/index.ts:107)",
        "ensure the settings root document is a plain JSON object",
    ))
}

fn apply_op_to_object(
    section: &SettingValue,
    op: &SettingsPathOp,
) -> Result<SettingValue, HarnessError> {
    let (path, replacement) = match op {
        SettingsPathOp::Set { path, value } => (path.as_slice(), Some(value.clone())),
        SettingsPathOp::Unset { path } => (path.as_slice(), None),
    };
    let next = edit_node(Some(section.clone()), path, replacement)?;
    match next {
        Some(obj @ SettingValue::Object(_)) => Ok(obj),
        _ => Err(HarnessError::new(
            ErrorCode::InvalidInput,
            "plain object at settings root after path op",
            "non-object settings root",
            "harness-settings::layers::apply_op_to_object (upstream: packages/settings/settings/src/index.ts:107)",
            "target a non-empty field path or replace the root with a JSON object",
        )),
    }
}

fn edit_node(
    input: Option<SettingValue>,
    path: &[String],
    replacement: Option<SettingValue>,
) -> Result<Option<SettingValue>, HarnessError> {
    let Some((head, rest)) = path.split_first() else {
        return Ok(replacement);
    };
    if replacement.is_none() {
        let Some(SettingValue::Object(mut map)) = input else {
            return Ok(input);
        };
        if !map.contains_key(head) {
            return Ok(Some(SettingValue::Object(map)));
        }
        if rest.is_empty() {
            map.remove(head);
        } else {
            let child_in = map.remove(head);
            if let Some(val) = edit_node(child_in, rest, None)? {
                map.insert(head.clone(), val);
            }
        }
        return Ok(Some(SettingValue::Object(map)));
    }
    let mut map = match input {
        Some(SettingValue::Object(m)) => m,
        _ => BTreeMap::new(),
    };
    let child_in = map.remove(head);
    let child_out = edit_node(child_in, rest, replacement)?;
    if let Some(val) = child_out {
        map.insert(head.clone(), val);
    }
    Ok(Some(SettingValue::Object(map)))
}
