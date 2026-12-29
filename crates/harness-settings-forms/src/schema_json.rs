//! Bounded JSON projection of [`FormSchemaNode`] and deterministic `raw`
//! fingerprint encoding for `SettingsForms::describe`.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/settings/settings/src/index.ts:313,328`
//!     (`raw = JSON.stringify([entry.fiber.uid, schema.toJSON(), entry.options.config ?? {}])`,
//!     `schema: form.toJSON()`)
//!   - `upstream/dsh/packages/settings/settings/src/schema.ts:18-30`
//!     (`plainSchema` strips `volatile`, removes secret `default`/`required`, and
//!     redacts secrets inside non-secret defaults)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/traps.txt:19-28` (Bar v2 depth/node/byte limits,
//!     checked arithmetic, zero panics, deterministic `BTreeMap` key ordering)
//! - **Known difference** (`docs/tasks/M2-batch40.yaml`):
//!   - `schema_to_json` projects [`FormSchemaNode`] into a bounded structured JSON
//!     object (`type`, `meta` (`volatile`/`role`/`default`/`required`), `dict`,
//!     `inner`, `list`) rather than the native `@deepseek-ai/schemastery` envelope.

use std::collections::BTreeMap;

use harness_settings_form::{
    clone_json_shaped, plain_config, FormSchemaNode, FormSchemaType, FormValue, MAX_KEY_BYTES,
    MAX_SCHEMA_DEPTH, MAX_SCHEMA_NODES, MAX_STRING_BYTES,
};
use harness_types::{
    encode_json_with_options, JsonEncodeOptions, JsonValue, DEFAULT_MAX_JSON_DEPTH,
};

use crate::error::{SettingsFormsError, SettingsFormsErrorCode};

/// Project a [`FormSchemaNode`] into a bounded, deterministically ordered
/// [`JsonValue`] object (`type`, `meta`, optional `dict`/`inner`/`list`).
///
/// Enforces [`MAX_SCHEMA_DEPTH`], [`MAX_SCHEMA_NODES`], [`MAX_KEY_BYTES`], and
/// finite JSON bounds on `meta.default`.
pub fn schema_to_json(node: &FormSchemaNode) -> Result<JsonValue, SettingsFormsError> {
    let mut nodes = 0usize;
    schema_to_json_inner(node, 0, &mut nodes)
}

fn schema_to_json_inner(
    node: &FormSchemaNode,
    depth: usize,
    nodes: &mut usize,
) -> Result<JsonValue, SettingsFormsError> {
    const LOC: &str =
        "harness-settings-forms::schema_json::schema_to_json (settings/src/index.ts:313,328)";
    if depth > MAX_SCHEMA_DEPTH {
        return Err(SettingsFormsError::limit_exceeded(
            "schema_depth",
            depth,
            MAX_SCHEMA_DEPTH,
            LOC,
        ));
    }
    *nodes = checked_inc(*nodes, MAX_SCHEMA_NODES, "schema_nodes", LOC)?;

    if let FormSchemaType::Other(name) = &node.schema_type {
        check_key_bytes("schema_type", name.len(), LOC)?;
    }

    let mut meta_map = BTreeMap::new();
    meta_map.insert("volatile".to_owned(), JsonValue::Bool(node.meta.volatile));
    if let Some(role) = &node.meta.role {
        check_key_bytes("schema_role", role.len(), LOC)?;
        meta_map.insert("role".to_owned(), JsonValue::String(role.clone()));
    }
    if let Some(default_val) = &node.meta.default {
        let plain =
            plain_config(default_val).map_err(|e| SettingsFormsError::from_form_err(e, LOC))?;
        let json_default = plain
            .to_json()
            .map_err(|e| SettingsFormsError::from_form_err(e, LOC))?;
        meta_map.insert("default".to_owned(), json_default);
    }
    if let Some(required) = node.meta.required {
        meta_map.insert("required".to_owned(), JsonValue::Bool(required));
    }

    let mut out = BTreeMap::new();
    out.insert(
        "type".to_owned(),
        JsonValue::String(node.schema_type.as_str().to_owned()),
    );
    out.insert("meta".to_owned(), JsonValue::Object(meta_map));

    if !node.dict.is_empty() {
        let next_depth = next_schema_depth(depth, LOC)?;
        let mut dict_map = BTreeMap::new();
        for (key, child) in &node.dict {
            check_key_bytes("schema_key", key.len(), LOC)?;
            dict_map.insert(key.clone(), schema_to_json_inner(child, next_depth, nodes)?);
        }
        out.insert("dict".to_owned(), JsonValue::Object(dict_map));
    }

    if let Some(inner) = node.inner.as_deref() {
        let next_depth = next_schema_depth(depth, LOC)?;
        out.insert(
            "inner".to_owned(),
            schema_to_json_inner(inner, next_depth, nodes)?,
        );
    }

    if !node.list.is_empty() {
        let next_depth = next_schema_depth(depth, LOC)?;
        let mut branches = Vec::with_capacity(node.list.len());
        for branch in &node.list {
            branches.push(schema_to_json_inner(branch, next_depth, nodes)?);
        }
        out.insert("list".to_owned(), JsonValue::Array(branches));
    }

    Ok(JsonValue::Object(out))
}

/// Encode the bounded canonical `raw` fingerprint
/// `[fiber_uid, schema_to_json(schema), config]` (`settings/src/index.ts:313`).
///
/// The returned string must never be printed into `Debug` or error diagnostics.
pub(crate) fn encode_raw_fingerprint(
    fiber_uid: &str,
    schema: &FormSchemaNode,
    config: &FormValue,
    location: &'static str,
) -> Result<String, SettingsFormsError> {
    check_key_bytes("fiber_uid", fiber_uid.len(), location)?;
    let schema_json = schema_to_json(schema)?;
    let detached_config = clone_json_shaped(config)
        .map_err(|e| SettingsFormsError::from_form_err(e, location))?;
    let config_json = detached_config
        .to_json()
        .map_err(|e| SettingsFormsError::from_form_err(e, location))?;

    let tuple = JsonValue::Array(vec![
        JsonValue::String(fiber_uid.to_owned()),
        schema_json,
        config_json,
    ]);
    // Ensure encoding depth accommodates the outer array + schema/config nesting.
    let encode_depth = DEFAULT_MAX_JSON_DEPTH
        .checked_add(4)
        .unwrap_or(DEFAULT_MAX_JSON_DEPTH);
    encode_json_with_options(&tuple, JsonEncodeOptions::new(encode_depth, MAX_STRING_BYTES))
        .map_err(|e| SettingsFormsError::from_json_err(e, location))
}

fn check_key_bytes(field: &str, len: usize, location: &'static str) -> Result<(), SettingsFormsError> {
    if len > MAX_KEY_BYTES {
        return Err(SettingsFormsError::new(
            SettingsFormsErrorCode::LimitExceeded,
            format!("{field} <= {MAX_KEY_BYTES} bytes"),
            format!("{field}_bytes={len}"),
            location,
        ));
    }
    Ok(())
}

fn next_schema_depth(depth: usize, location: &'static str) -> Result<usize, SettingsFormsError> {
    let next = depth.checked_add(1).ok_or_else(|| {
        SettingsFormsError::limit_exceeded("schema_depth", usize::MAX, MAX_SCHEMA_DEPTH, location)
    })?;
    if next > MAX_SCHEMA_DEPTH {
        return Err(SettingsFormsError::limit_exceeded(
            "schema_depth",
            next,
            MAX_SCHEMA_DEPTH,
            location,
        ));
    }
    Ok(next)
}

fn checked_inc(
    current: usize,
    cap: usize,
    what: &str,
    location: &'static str,
) -> Result<usize, SettingsFormsError> {
    let next = current
        .checked_add(1)
        .ok_or_else(|| SettingsFormsError::limit_exceeded(what, usize::MAX, cap, location))?;
    if next > cap {
        return Err(SettingsFormsError::limit_exceeded(what, next, cap, location));
    }
    Ok(next)
}
