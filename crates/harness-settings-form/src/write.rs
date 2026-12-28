//! Wire view types, path mutation decisions, volatile path validation/stripping,
//! and write precondition planning (`update` / `replace` / `mutate`).
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/settings/settings/src/types.ts:10-65`
//!     (`SettingsSecretView`, `SettingsNamespaceView`, `SettingsPathOpView`,
//!     `SettingsDescribeValue`, `applies: 'live'`)
//!   - `upstream/dsh/packages/settings/settings/src/index.ts:46-199,342-425`
//!     (`SettingsConflictError` / `SETTINGS_CONFLICT`, `applyPathOp`, `mergeLayers`,
//!     `member`, `update`, `replace`, `mutate`, `write`, `validatePaths`, `strip`)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/style.txt:36-46` (closed enums for path ops, unset
//!     decisions, and write operations)
//!   - `upstream/blood-guide/traps.txt:19-28` (Bar v2 caps on path depth, op count,
//!     value/schema depth and nodes, checked arithmetic, zero panics, redacted `Debug`)

use std::collections::BTreeMap;
use std::fmt;

use harness_settings::{RedactedSecret, ERR_SETTINGS_CONFLICT};
use harness_types::JsonValue;

use crate::schema::{
    clone_json_shaped, clone_json_shaped_root, is_volatile_path, next_schema_depth,
    next_value_depth, project_form, volatile_form, FormSchemaNode, FormValue, MAX_KEY_BYTES,
    MAX_PATH_DEPTH, MAX_SCHEMA_DEPTH, MAX_VALUE_DEPTH, MAX_VALUE_NODES,
};
use crate::{check_bytes, check_count, checked_inc, SettingsFormError, SettingsFormErrorCode};

/// Wire `applies` discriminator (`settings/src/types.ts:32`, `index.ts:31`).
pub const SETTINGS_APPLIES_LIVE: &str = "live";

/// Stable machine error code for stale-revision conflicts (`settings/src/index.ts:48`).
pub const SETTINGS_CONFLICT_CODE: &str = ERR_SETTINGS_CONFLICT;

/// Bar v2 cap on path operations in a single `mutate` call.
pub const MAX_OPS_PER_MUTATE: usize = 1_024;

/// One schema-declared secret slot inside a redacted namespace view
/// (`settings/src/types.ts:10-15`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SettingsSecretView {
    /// Path from the section root to the removed field.
    pub path: Vec<String>,
    /// Whether the slot currently holds a value; the value itself never rides.
    pub set: bool,
}

impl From<RedactedSecret> for SettingsSecretView {
    fn from(value: RedactedSecret) -> Self {
        Self {
            path: value.path,
            set: value.set,
        }
    }
}

impl From<SettingsSecretView> for RedactedSecret {
    fn from(value: SettingsSecretView) -> Self {
        Self {
            path: value.path,
            set: value.set,
        }
    }
}

/// Wire view of one profile plugin entry, always read under redaction
/// (`settings/src/types.ts:22-45`).
#[derive(Clone, PartialEq)]
pub struct SettingsNamespaceView {
    /// Generate a page if no custom page is registered for this instance.
    pub auto_generate: bool,
    /// Namespace key (`llm-deepseek`, `llm-pi-ai`, ...).
    pub ns: String,
    /// Serialized schemastery schema envelope.
    pub schema: JsonValue,
    /// Redacted resolved value.
    pub value: JsonValue,
    /// Redacted composition base layer, when present.
    pub base: Option<JsonValue>,
    /// Redacted raw user section, when one exists.
    pub user: Option<JsonValue>,
    /// When the owner applies changes (always `"live"`).
    pub applies: &'static str,
    /// Every schema-declared secret slot with its configured state.
    pub secrets: Vec<SettingsSecretView>,
    /// Monotonic revision of the raw entry configuration this view was read at.
    pub revision: u64,
}

impl fmt::Debug for SettingsNamespaceView {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SettingsNamespaceView")
            .field("auto_generate", &self.auto_generate)
            .field("ns_len", &self.ns.len())
            .field("applies", &self.applies)
            .field("secrets_len", &self.secrets.len())
            .field("has_base", &self.base.is_some())
            .field("has_user", &self.user.is_some())
            .field("revision", &self.revision)
            .finish()
    }
}

/// Deployment-level describe envelope (`settings/src/types.ts:57-65`).
#[derive(Debug, Clone, PartialEq)]
pub struct SettingsDescribeValue {
    /// Whether the profile accepts writes.
    pub writable: bool,
    /// Whether the configuration editor owns a local document.
    pub has_document: bool,
    /// One view per profile plugin entry.
    pub namespaces: Vec<SettingsNamespaceView>,
}

/// One path-addressed edit carried by a settings write
/// (`settings/src/types.ts:52-54`, `index.ts:81-83`).
#[derive(Clone, PartialEq)]
pub enum SettingsPathOpView {
    /// Write `value` at `path`, creating intermediate objects.
    Set {
        /// Path segments from the section root (empty addresses the root).
        path: Vec<String>,
        /// Replacement value.
        value: FormValue,
    },
    /// Remove the field or array element at `path`.
    Unset {
        /// Path segments from the section root.
        path: Vec<String>,
    },
}

impl SettingsPathOpView {
    /// Construct a `set` operation.
    pub fn set<I, S>(path: I, value: FormValue) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Self::Set {
            path: path.into_iter().map(Into::into).collect(),
            value,
        }
    }

    /// Construct an `unset` operation.
    pub fn unset<I, S>(path: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Self::Unset {
            path: path.into_iter().map(Into::into).collect(),
        }
    }

    /// Borrow the target path segments.
    pub fn path(&self) -> &[String] {
        match self {
            Self::Set { path, .. } | Self::Unset { path } => path.as_slice(),
        }
    }
}

impl fmt::Debug for SettingsPathOpView {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Set { path, value } => f
                .debug_struct("SettingsPathOpView::Set")
                .field("path_len", &path.len())
                .field("value", value)
                .finish(),
            Self::Unset { path } => f
                .debug_struct("SettingsPathOpView::Unset")
                .field("path_len", &path.len())
                .finish(),
        }
    }
}

/// Structured stale-revision conflict detail mirroring `SettingsConflictError`
/// (`settings/src/index.ts:46-63`).
#[derive(Clone, PartialEq, Eq)]
pub struct SettingsConflict {
    /// Always `"SETTINGS_CONFLICT"`.
    pub code: &'static str,
    /// Namespace whose write was refused.
    pub ns: String,
    /// Expected revision supplied by the caller.
    pub expected: u64,
    /// Actual revision currently stored.
    pub actual: u64,
}

impl fmt::Debug for SettingsConflict {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SettingsConflict")
            .field("code", &self.code)
            .field("ns_len", &self.ns.len())
            .field("expected", &self.expected)
            .field("actual", &self.actual)
            .finish()
    }
}

/// Layer `over` onto `under`: plain objects merge recursively; every other value
/// (arrays included) replaces the lower layer wholesale (`settings/src/index.ts:173-183`).
pub fn merge_form_layers(
    under: &FormValue,
    over: &FormValue,
) -> Result<FormValue, SettingsFormError> {
    let mut nodes = 0usize;
    merge_layers_inner(under, over, 0, &mut nodes)
}

fn merge_layers_inner(
    under: &FormValue,
    over: &FormValue,
    depth: usize,
    nodes: &mut usize,
) -> Result<FormValue, SettingsFormError> {
    const LOC: &str = "harness-settings-form::write::merge_form_layers (index.ts:173-183)";
    if depth > MAX_VALUE_DEPTH {
        return Err(SettingsFormError::limit_exceeded(
            "value_depth",
            depth,
            MAX_VALUE_DEPTH,
            LOC,
        ));
    }
    *nodes = checked_inc(*nodes, MAX_VALUE_NODES, "value_nodes", LOC)?;

    match (under, over) {
        (FormValue::Object(under_map), FormValue::Object(over_map)) => {
            let next_depth = next_value_depth(depth, LOC)?;
            let mut merged = under_map.clone();
            for (key, over_val) in over_map {
                check_bytes("object_key", key.len(), MAX_KEY_BYTES, LOC)?;
                let next_val = match merged.get(key) {
                    Some(existing) => merge_layers_inner(existing, over_val, next_depth, nodes)?,
                    None => over_val.clone(),
                };
                merged.insert(key.clone(), next_val);
            }
            Ok(FormValue::Object(merged))
        }
        (_, over_val) => Ok(over_val.clone()),
    }
}

/// Parse a canonical non-negative array index matching `/^(0|[1-9][0-9]*)$/`
/// (`settings/src/index.ts:92`).
fn parse_canonical_array_index(seg: &str) -> Option<usize> {
    if seg == "0" {
        return Some(0);
    }
    let bytes = seg.as_bytes();
    let first = *bytes.first()?;
    if !(b'1'..=b'9').contains(&first) {
        return None;
    }
    if !bytes.iter().all(|b| b.is_ascii_digit()) {
        return None;
    }
    seg.parse::<usize>().ok()
}

/// Read one member of a plain object or array (`settings/src/index.ts:192-196`).
pub fn member<'a>(node: Option<&'a FormValue>, key: &str) -> Option<&'a FormValue> {
    match node? {
        FormValue::Object(map) => map.get(key),
        FormValue::Array(items) => {
            let idx = parse_canonical_array_index(key)?;
            items.get(idx)
        }
        _ => None,
    }
}

/// Apply one path operation to a detached section object (`settings/src/index.ts:86-109`).
///
/// Mirrors upstream array index validation (`^(0|[1-9][0-9]*)$`), array element splice on
/// `unset`, default-value fallback on absent intermediate nodes, and plain-object root check.
pub fn apply_path_op(
    section: &FormValue,
    op: &SettingsPathOpView,
    schema: &FormSchemaNode,
) -> Result<FormValue, SettingsFormError> {
    const LOC: &str = "harness-settings-form::write::apply_path_op (index.ts:86-109)";
    check_count("path_depth", op.path().len(), MAX_PATH_DEPTH, LOC)?;
    for seg in op.path() {
        check_bytes("path_segment", seg.len(), MAX_KEY_BYTES, LOC)?;
    }
    let mut nodes = 0usize;
    let edited = edit_path(Some(section), op.path(), op, Some(schema), 0, &mut nodes)?;
    match edited {
        Some(obj @ FormValue::Object(_)) => Ok(obj),
        _ => Err(SettingsFormError::new(
            SettingsFormErrorCode::InvalidRoot,
            "plain object at settings root after apply_path_op",
            "non-object settings root",
            LOC,
        )),
    }
}

fn edit_path(
    input: Option<&FormValue>,
    path: &[String],
    op: &SettingsPathOpView,
    node: Option<&FormSchemaNode>,
    depth: usize,
    nodes: &mut usize,
) -> Result<Option<FormValue>, SettingsFormError> {
    const LOC: &str = "harness-settings-form::write::apply_path_op (index.ts:86-109)";
    if depth > MAX_VALUE_DEPTH {
        return Err(SettingsFormError::limit_exceeded(
            "value_depth",
            depth,
            MAX_VALUE_DEPTH,
            LOC,
        ));
    }
    *nodes = checked_inc(*nodes, MAX_VALUE_NODES, "value_nodes", LOC)?;

    let Some((head, rest)) = path.split_first() else {
        return Ok(match op {
            SettingsPathOpView::Set { value, .. } => Some(value.clone()),
            SettingsPathOpView::Unset { .. } => None,
        });
    };

    let value = input.or_else(|| node.and_then(|n| n.meta.default.as_ref()));

    if let Some(FormValue::Array(items)) = value {
        let Some(index) = parse_canonical_array_index(head) else {
            return Err(SettingsFormError::new(
                SettingsFormErrorCode::ArrayIndexOutOfRange,
                "canonical non-negative array index within bounds",
                format!("index_len={}", head.len()),
                LOC,
            ));
        };
        let is_unset = matches!(op, SettingsPathOpView::Unset { .. });
        if index > items.len() || (index == items.len() && (!rest.is_empty() || is_unset)) {
            return Err(SettingsFormError::new(
                SettingsFormErrorCode::ArrayIndexOutOfRange,
                format!("array index within 0..={}", items.len()),
                format!("index={index}"),
                LOC,
            ));
        }
        let mut result = items.clone();
        if rest.is_empty() && is_unset {
            result.remove(index);
        } else {
            let next_depth = next_value_depth(depth, LOC)?;
            let inner_schema = node.and_then(|n| n.inner.as_deref());
            let updated = edit_path(
                items.get(index),
                rest,
                op,
                inner_schema,
                next_depth,
                nodes,
            )?;
            let Some(next_elem) = updated else {
                // In JS `result[index] = undefined`, which `cloneJsonShaped` immediately rejects.
                return Err(SettingsFormError::new(
                    SettingsFormErrorCode::InvalidJsonShape,
                    "defined JSON array element",
                    "undefined array element",
                    LOC,
                ));
            };
            if index == result.len() {
                result.push(next_elem);
            } else {
                result[index] = next_elem;
            }
        }
        return Ok(Some(FormValue::Array(result)));
    }

    let mut result = match value {
        Some(FormValue::Object(map)) => map.clone(),
        _ => BTreeMap::new(),
    };
    let child_schema = node.and_then(|n| n.dict.get(head).or(n.inner.as_deref()));
    let next_depth = next_value_depth(depth, LOC)?;
    let existing = result.get(head).cloned();
    let child = edit_path(existing.as_ref(), rest, op, child_schema, next_depth, nodes)?;
    match child {
        None => {
            result.remove(head);
        }
        Some(v) => {
            result.insert(head.clone(), v);
        }
    }
    Ok(Some(FormValue::Object(result)))
}

/// Pure decision for a single `unset` operation inside `mutate`
/// (`settings/src/index.ts:366-371`).
#[derive(Clone, PartialEq)]
pub enum MutateUnsetDecision {
    /// Parent is an array: execute `unset` directly to splice out the element.
    RemoveArrayElement,
    /// Non-array parent and an inherited own value exists in `base`: rewrite `unset`
    /// to `set` with the inherited value so the override falls back to base.
    RestoreInherited(FormValue),
    /// Non-array parent and no inherited own value exists: execute `unset` to delete.
    DeleteField,
}

impl fmt::Debug for MutateUnsetDecision {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::RemoveArrayElement => f.write_str("MutateUnsetDecision::RemoveArrayElement"),
            Self::RestoreInherited(v) => write!(f, "MutateUnsetDecision::RestoreInherited({v:?})"),
            Self::DeleteField => f.write_str("MutateUnsetDecision::DeleteField"),
        }
    }
}

/// Decide how `mutate` handles an `unset` operation at `path`
/// (`settings/src/index.ts:366-371`).
pub fn resolve_mutate_unset_decision(
    current: &FormValue,
    base: &FormValue,
    path: &[String],
) -> Result<MutateUnsetDecision, SettingsFormError> {
    const LOC: &str =
        "harness-settings-form::write::resolve_mutate_unset_decision (index.ts:366-371)";
    check_count("path_depth", path.len(), MAX_PATH_DEPTH, LOC)?;
    let parent_path = &path[..path.len().saturating_sub(1)];
    let parent = parent_path
        .iter()
        .fold(Some(current), |node, key| member(node, key));
    if matches!(parent, Some(FormValue::Array(_))) {
        return Ok(MutateUnsetDecision::RemoveArrayElement);
    }
    let inherited = path
        .iter()
        .fold(Some(base), |node, key| member(node, key));
    Ok(match inherited {
        Some(val) => MutateUnsetDecision::RestoreInherited(val.clone()),
        None => MutateUnsetDecision::DeleteField,
    })
}

/// Verify that every leaf in `next` lies under a volatile path in `full_schema`
/// (`settings/src/index.ts:398-407`, `validatePaths`).
pub fn validate_volatile_paths(
    next: &FormValue,
    form: &FormSchemaNode,
    full_schema: &FormSchemaNode,
) -> Result<(), SettingsFormError> {
    let mut path = Vec::new();
    let mut nodes = 0usize;
    validate_volatile_paths_inner(next, form, full_schema, &mut path, 0, &mut nodes)
}

fn validate_volatile_paths_inner(
    value: &FormValue,
    node: &FormSchemaNode,
    full_schema: &FormSchemaNode,
    path: &mut Vec<String>,
    depth: usize,
    nodes: &mut usize,
) -> Result<(), SettingsFormError> {
    const LOC: &str = "harness-settings-form::write::validate_volatile_paths (index.ts:398-407)";
    if depth > MAX_SCHEMA_DEPTH {
        return Err(SettingsFormError::limit_exceeded(
            "schema_depth",
            depth,
            MAX_SCHEMA_DEPTH,
            LOC,
        ));
    }
    *nodes = checked_inc(*nodes, MAX_VALUE_NODES, "value_nodes", LOC)?;

    let FormValue::Object(map) = value else {
        return Err(SettingsFormError::new(
            SettingsFormErrorCode::NonVolatilePath,
            "plain object along non-volatile intermediate path",
            format!("kind={} depth={}", value.kind_name(), path.len()),
            LOC,
        ));
    };

    for (key, child) in map {
        check_bytes("object_key", key.len(), MAX_KEY_BYTES, LOC)?;
        path.push(key.clone());
        if is_volatile_path(full_schema, path)? {
            path.pop();
            continue;
        }
        let field = node.dict.get(key);
        if matches!(child, FormValue::Object(_)) {
            if let Some(child_schema) = field {
                let next_depth = next_schema_depth(depth, LOC)?;
                validate_volatile_paths_inner(
                    child,
                    child_schema,
                    full_schema,
                    path,
                    next_depth,
                    nodes,
                )?;
                path.pop();
                continue;
            }
        }
        let depth_at_fail = path.len();
        path.pop();
        return Err(SettingsFormError::new(
            SettingsFormErrorCode::NonVolatilePath,
            "field path beneath a declared meta.volatile node",
            format!("non-volatile path (depth={depth_at_fail})"),
            LOC,
        ));
    }
    Ok(())
}

/// Remove every volatile key from `raw` recursively while preserving ordinary
/// non-volatile configuration (`settings/src/index.ts:409-418`, `strip`).
pub fn strip_volatile(
    raw: &FormValue,
    form: &FormSchemaNode,
    full_schema: &FormSchemaNode,
) -> Result<FormValue, SettingsFormError> {
    let mut path = Vec::new();
    let mut nodes = 0usize;
    strip_volatile_inner(raw, form, full_schema, &mut path, 0, &mut nodes)
}

fn strip_volatile_inner(
    value: &FormValue,
    node: &FormSchemaNode,
    full_schema: &FormSchemaNode,
    path: &mut Vec<String>,
    depth: usize,
    nodes: &mut usize,
) -> Result<FormValue, SettingsFormError> {
    const LOC: &str = "harness-settings-form::write::strip_volatile (index.ts:409-418)";
    if depth > MAX_SCHEMA_DEPTH {
        return Err(SettingsFormError::limit_exceeded(
            "schema_depth",
            depth,
            MAX_SCHEMA_DEPTH,
            LOC,
        ));
    }
    *nodes = checked_inc(*nodes, MAX_VALUE_NODES, "value_nodes", LOC)?;

    if is_volatile_path(full_schema, path)? {
        return Ok(FormValue::empty_object());
    }

    let mut result = match value {
        FormValue::Object(map) => map.clone(),
        _ => BTreeMap::new(),
    };

    for (key, field) in &node.dict {
        check_bytes("object_key", key.len(), MAX_KEY_BYTES, LOC)?;
        path.push(key.clone());
        if is_volatile_path(full_schema, path)? {
            result.remove(key);
        } else if let Some(child_val) = result.get(key).cloned() {
            if matches!(child_val, FormValue::Object(_)) {
                let next_depth = next_schema_depth(depth, LOC)?;
                let stripped = strip_volatile_inner(
                    &child_val,
                    field,
                    full_schema,
                    path,
                    next_depth,
                    nodes,
                )?;
                result.insert(key.clone(), stripped);
            }
        }
        path.pop();
    }

    Ok(FormValue::Object(result))
}

/// Write operation vocabulary (`settings/src/index.ts:342-373`).
#[derive(Clone, PartialEq)]
pub enum WriteOperation {
    /// Merge editable fields into the current projected form: `mergeLayers(current, patch)`.
    Update {
        /// Partial patch object to merge.
        patch: FormValue,
    },
    /// Reset live fields to `base` and overlay `section`: `mergeLayers(base, section)`.
    Replace {
        /// Complete replacement section object.
        section: FormValue,
    },
    /// Ordered path edits against `current` with inherited-value fallback on `unset`.
    Mutate {
        /// Ordered path edits.
        ops: Vec<SettingsPathOpView>,
    },
}

impl fmt::Debug for WriteOperation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Update { patch } => f
                .debug_struct("WriteOperation::Update")
                .field("patch", patch)
                .finish(),
            Self::Replace { section } => f
                .debug_struct("WriteOperation::Replace")
                .field("section", section)
                .finish(),
            Self::Mutate { ops } => f
                .debug_struct("WriteOperation::Mutate")
                .field("ops_len", &ops.len())
                .finish(),
        }
    }
}

/// Injected entry context for [`plan_write`] (`settings/src/index.ts:375-425`).
#[derive(Clone, PartialEq)]
pub struct WriteEntryContext {
    /// Target profile namespace id.
    pub ns: String,
    /// Full plugin `Config` schema (`None` when entry is missing or has no Config schema).
    pub schema: Option<FormSchemaNode>,
    /// Current descriptor revision (`None` if entry is no longer configurable when edit runs).
    pub current_revision: Option<u64>,
    /// Raw entry config object before the edit.
    pub raw: FormValue,
    /// Inherited config object beneath the profile override.
    pub inherited: FormValue,
}

impl fmt::Debug for WriteEntryContext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WriteEntryContext")
            .field("ns_len", &self.ns.len())
            .field("has_schema", &self.schema.is_some())
            .field("current_revision", &self.current_revision)
            .field("raw", &self.raw)
            .field("inherited", &self.inherited)
            .finish()
    }
}

/// Evaluate all write preconditions, compute the next volatile layer, validate all written
/// paths are volatile, strip previous volatile keys from `raw`, and merge the result
/// (`settings/src/index.ts:342-425`).
pub fn plan_write(
    ctx: &WriteEntryContext,
    op: &WriteOperation,
    expected_revision: Option<u64>,
) -> Result<FormValue, SettingsFormError> {
    const LOC: &str = "harness-settings-form::write::plan_write (index.ts:375-425)";
    if ctx.ns.is_empty() {
        return Err(SettingsFormError::new(
            SettingsFormErrorCode::InvalidNamespace,
            "non-empty namespace id",
            "ns_len=0",
            LOC,
        ));
    }
    check_bytes("ns", ctx.ns.len(), MAX_KEY_BYTES, LOC)?;

    // Pre-validate input shapes just as `update`/`replace` call `cloneJsonShaped` before `write`.
    let prevalidated_input = match op {
        WriteOperation::Update { patch } => Some(clone_json_shaped_root(patch)?),
        WriteOperation::Replace { section } => Some(clone_json_shaped_root(section)?),
        WriteOperation::Mutate { ops } => {
            check_count("mutate_ops", ops.len(), MAX_OPS_PER_MUTATE, LOC)?;
            for item in ops {
                check_count("path_depth", item.path().len(), MAX_PATH_DEPTH, LOC)?;
                for seg in item.path() {
                    check_bytes("path_segment", seg.len(), MAX_KEY_BYTES, LOC)?;
                }
                if let SettingsPathOpView::Set { value, .. } = item {
                    let _ = clone_json_shaped(value)?;
                }
            }
            None
        }
    };

    // 1. Entry & schema check (`index.ts:382`)
    let Some(schema) = ctx.schema.as_ref() else {
        return Err(SettingsFormError::new(
            SettingsFormErrorCode::EntryNotConfigurable,
            "configurable plugin entry with Config schema",
            format!("ns_len={} schema=None", ctx.ns.len()),
            LOC,
        ));
    };

    // 2. Volatile form check (`index.ts:383-384`)
    let Some(form) = volatile_form(schema)? else {
        return Err(SettingsFormError::new(
            SettingsFormErrorCode::NoVolatileFields,
            "plugin entry with at least one meta.volatile field",
            format!("ns_len={} volatile_form=None", ctx.ns.len()),
            LOC,
        ));
    };

    // 3. Up-front non-empty op path volatility check (`index.ts:385-387`)
    if let WriteOperation::Mutate { ops } = op {
        for item in ops {
            if !item.path().is_empty() && !is_volatile_path(schema, item.path())? {
                return Err(SettingsFormError::new(
                    SettingsFormErrorCode::NonVolatilePath,
                    "volatile path for mutate op",
                    format!("path_len={}", item.path().len()),
                    LOC,
                ));
            }
        }
    }

    // 4. Live descriptor presence & optimistic revision check (`index.ts:389-393`)
    let Some(actual_revision) = ctx.current_revision else {
        return Err(SettingsFormError::new(
            SettingsFormErrorCode::EntryNoLongerConfigurable,
            "active configurable plugin entry descriptor",
            format!("ns_len={} descriptor=None", ctx.ns.len()),
            LOC,
        ));
    };
    if let Some(expected) = expected_revision {
        if actual_revision != expected {
            return Err(SettingsFormError::conflict(
                &ctx.ns,
                expected,
                actual_revision,
                LOC,
            ));
        }
    }

    // 5. Project current and base (`index.ts:394-395`)
    let current = project_form(&form, &ctx.raw)?;
    let base = project_form(&form, &ctx.inherited)?;

    // 6. Compute `next` per operation (`index.ts:342-373,396`)
    let raw_next = match op {
        WriteOperation::Update { .. } => {
            let input = prevalidated_input.as_ref().unwrap_or(&current);
            merge_form_layers(&current, input)?
        }
        WriteOperation::Replace { .. } => {
            let input = prevalidated_input.as_ref().unwrap_or(&base);
            merge_form_layers(&base, input)?
        }
        WriteOperation::Mutate { ops } => {
            let mut acc = current;
            for item in ops {
                match item {
                    SettingsPathOpView::Set { .. } => {
                        acc = apply_path_op(&acc, item, schema)?;
                    }
                    SettingsPathOpView::Unset { path } => {
                        match resolve_mutate_unset_decision(&acc, &base, path)? {
                            MutateUnsetDecision::RemoveArrayElement
                            | MutateUnsetDecision::DeleteField => {
                                acc = apply_path_op(&acc, item, schema)?;
                            }
                            MutateUnsetDecision::RestoreInherited(inherited_val) => {
                                let restore_op = SettingsPathOpView::Set {
                                    path: path.clone(),
                                    value: inherited_val,
                                };
                                acc = apply_path_op(&acc, &restore_op, schema)?;
                            }
                        }
                    }
                }
            }
            acc
        }
    };

    let next = clone_json_shaped_root(&raw_next)?;

    // 7. Validate all leaves in `next` are volatile (`index.ts:398-407`)
    validate_volatile_paths(&next, &form, schema)?;

    // 8. Strip old volatile keys from `raw` and merge `next` (`index.ts:409-419`)
    let stripped = strip_volatile(&ctx.raw, &form, schema)?;
    merge_form_layers(&stripped, &next)
}

/// Convenience wrapper for `WriteOperation::Update` (`settings/src/index.ts:342-345`).
pub fn plan_update(
    ctx: &WriteEntryContext,
    patch: FormValue,
    expected_revision: Option<u64>,
) -> Result<FormValue, SettingsFormError> {
    plan_write(ctx, &WriteOperation::Update { patch }, expected_revision)
}

/// Convenience wrapper for `WriteOperation::Replace` (`settings/src/index.ts:352-355`).
pub fn plan_replace(
    ctx: &WriteEntryContext,
    section: FormValue,
    expected_revision: Option<u64>,
) -> Result<FormValue, SettingsFormError> {
    plan_write(ctx, &WriteOperation::Replace { section }, expected_revision)
}

/// Convenience wrapper for `WriteOperation::Mutate` (`settings/src/index.ts:363-373`).
pub fn plan_mutate(
    ctx: &WriteEntryContext,
    ops: Vec<SettingsPathOpView>,
    expected_revision: Option<u64>,
) -> Result<FormValue, SettingsFormError> {
    plan_write(ctx, &WriteOperation::Mutate { ops }, expected_revision)
}
