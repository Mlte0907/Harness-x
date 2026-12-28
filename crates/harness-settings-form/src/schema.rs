//! Volatile form schema projection, `plainConfig` unwrapping, `projectForm`,
//! `isVolatilePath`, and bounded secret redaction.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/settings/settings/src/schema.ts:6-79`
//!     (`plainConfig`, `plainSchema`, `volatileForm`, `isExpression`,
//!     `projectForm`, `isVolatilePath`)
//!   - `upstream/dsh/packages/settings/settings/src/redact.ts:16-116`
//!     (`SchemaNode`, `RedactedSecret`, `RedactedValue`, `redactSecrets`)
//!   - `upstream/dsh/packages/settings/settings/src/index.ts:132-164`
//!     (`cloneJsonShaped` finite-number and plain-object validation)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/style.txt:36-46` (closed enums for schema node types)
//!   - `upstream/blood-guide/traps.txt:19-28` (Bar v2 depth/node/byte limits,
//!     checked arithmetic, zero panics; `Debug` redacts all setting/default values
//!     to structural lengths/counts only)

use std::collections::BTreeMap;
use std::fmt;

use harness_settings::{RedactedSecret, SettingValue};
use harness_types::JsonValue;

use crate::{check_bytes, checked_inc, SettingsFormError, SettingsFormErrorCode};

/// Bar v2 cap on schema tree recursion depth.
pub const MAX_SCHEMA_DEPTH: usize = 32;
/// Bar v2 cap on total visited schema nodes.
pub const MAX_SCHEMA_NODES: usize = 4_096;
/// Bar v2 cap on value tree recursion depth.
pub const MAX_VALUE_DEPTH: usize = 32;
/// Bar v2 cap on total visited value nodes.
pub const MAX_VALUE_NODES: usize = 16_384;
/// Bar v2 cap on one string value in bytes.
pub const MAX_STRING_BYTES: usize = 1_048_576;
/// Bar v2 cap on one key / namespace / type name in bytes.
pub const MAX_KEY_BYTES: usize = 256;
/// Bar v2 cap on one field path length.
pub const MAX_PATH_DEPTH: usize = 32;

/// Injected configuration value supporting runtime `Volatile` wrappers
/// (`settings/src/schema.ts:6-16`) alongside JSON-shaped data (`index.ts:132-164`).
///
/// `Debug` never prints string contents, object keys, or secret payloads.
#[derive(Clone, PartialEq)]
pub enum FormValue {
    /// JSON `null`.
    Null,
    /// JSON boolean.
    Bool(bool),
    /// Exact 64-bit signed integer.
    Int(i64),
    /// IEEE-754 floating-point number (validated finite before persistence).
    Float(f64),
    /// UTF-8 string (redacted in `Debug`).
    String(String),
    /// Ordered array.
    Array(Vec<FormValue>),
    /// Plain key-value object.
    Object(BTreeMap<String, FormValue>),
    /// Injected runtime `Volatile<T>` wrapper (`isVolatile(value)` -> `value.get()`).
    Volatile(Box<FormValue>),
}

impl FormValue {
    /// Construct an empty plain object.
    pub fn empty_object() -> Self {
        Self::Object(BTreeMap::new())
    }

    /// Construct a plain object from `(key, value)` pairs.
    pub fn object<I, K>(entries: I) -> Self
    where
        I: IntoIterator<Item = (K, FormValue)>,
        K: Into<String>,
    {
        Self::Object(entries.into_iter().map(|(k, v)| (k.into(), v)).collect())
    }

    /// Wrap a value in an injected volatile container (`schema.ts:10`).
    pub fn volatile(inner: FormValue) -> Self {
        Self::Volatile(Box::new(inner))
    }

    /// Construct an unevaluated `!!js` expression object `{ "__jsExpr": expr }`
    /// (`schema.ts:52-54`).
    pub fn js_expr(expr: impl Into<String>) -> Self {
        Self::object([("__jsExpr", Self::String(expr.into()))])
    }

    /// Structural kind label safe for diagnostics (never contains raw values).
    pub const fn kind_name(&self) -> &'static str {
        match self {
            Self::Null => "null",
            Self::Bool(_) => "boolean",
            Self::Int(_) => "integer",
            Self::Float(_) => "number",
            Self::String(_) => "string",
            Self::Array(_) => "array",
            Self::Object(_) => "object",
            Self::Volatile(_) => "volatile",
        }
    }

    /// Borrow as object map if this value is [`FormValue::Object`].
    pub fn as_object(&self) -> Option<&BTreeMap<String, FormValue>> {
        match self {
            Self::Object(map) => Some(map),
            _ => None,
        }
    }

    /// Borrow as array slice if this value is [`FormValue::Array`].
    pub fn as_array(&self) -> Option<&[FormValue]> {
        match self {
            Self::Array(items) => Some(items),
            _ => None,
        }
    }

    /// Convert a bounded [`JsonValue`] into [`FormValue`].
    pub fn from_json(value: &JsonValue) -> Result<Self, SettingsFormError> {
        let mut nodes = 0usize;
        from_json_inner(value, 0, &mut nodes)
    }

    /// Convert this value into a bounded [`JsonValue`], rejecting `Volatile` wrappers
    /// and non-finite floats.
    pub fn to_json(&self) -> Result<JsonValue, SettingsFormError> {
        let mut nodes = 0usize;
        to_json_inner(self, 0, &mut nodes)
    }

    /// Convert a bounded `harness_settings::SettingValue` into [`FormValue`].
    pub fn from_setting_value(value: &SettingValue) -> Result<Self, SettingsFormError> {
        let mut nodes = 0usize;
        from_setting_inner(value, 0, &mut nodes)
    }
}

impl fmt::Debug for FormValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Null => f.write_str("FormValue::Null"),
            Self::Bool(b) => write!(f, "FormValue::Bool({b})"),
            Self::Int(n) => write!(f, "FormValue::Int({n})"),
            Self::Float(v) => write!(f, "FormValue::Float({v})"),
            Self::String(s) => write!(f, "FormValue::String(<{} bytes>)", s.len()),
            Self::Array(items) => write!(f, "FormValue::Array(len={})", items.len()),
            Self::Object(map) => write!(f, "FormValue::Object(len={})", map.len()),
            Self::Volatile(inner) => write!(f, "FormValue::Volatile({inner:?})"),
        }
    }
}

fn from_json_inner(
    value: &JsonValue,
    depth: usize,
    nodes: &mut usize,
) -> Result<FormValue, SettingsFormError> {
    const LOC: &str = "harness-settings-form::schema::FormValue::from_json";
    if depth > MAX_VALUE_DEPTH {
        return Err(SettingsFormError::limit_exceeded(
            "value_depth",
            depth,
            MAX_VALUE_DEPTH,
            LOC,
        ));
    }
    *nodes = checked_inc(*nodes, MAX_VALUE_NODES, "value_nodes", LOC)?;
    match value {
        JsonValue::Null => Ok(FormValue::Null),
        JsonValue::Bool(b) => Ok(FormValue::Bool(*b)),
        JsonValue::Int(n) => Ok(FormValue::Int(*n)),
        JsonValue::Float(v) => {
            if !v.is_finite() {
                return Err(SettingsFormError::new(
                    SettingsFormErrorCode::InvalidJsonShape,
                    "finite JSON number",
                    "non-finite float",
                    LOC,
                ));
            }
            Ok(FormValue::Float(*v))
        }
        JsonValue::String(s) => {
            check_bytes("string_value", s.len(), MAX_STRING_BYTES, LOC)?;
            Ok(FormValue::String(s.clone()))
        }
        JsonValue::Array(items) => {
            let next_depth = next_value_depth(depth, LOC)?;
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                out.push(from_json_inner(item, next_depth, nodes)?);
            }
            Ok(FormValue::Array(out))
        }
        JsonValue::Object(map) => {
            let next_depth = next_value_depth(depth, LOC)?;
            let mut out = BTreeMap::new();
            for (k, v) in map {
                check_bytes("object_key", k.len(), MAX_KEY_BYTES, LOC)?;
                out.insert(k.clone(), from_json_inner(v, next_depth, nodes)?);
            }
            Ok(FormValue::Object(out))
        }
    }
}

fn to_json_inner(
    value: &FormValue,
    depth: usize,
    nodes: &mut usize,
) -> Result<JsonValue, SettingsFormError> {
    const LOC: &str = "harness-settings-form::schema::FormValue::to_json";
    if depth > MAX_VALUE_DEPTH {
        return Err(SettingsFormError::limit_exceeded(
            "value_depth",
            depth,
            MAX_VALUE_DEPTH,
            LOC,
        ));
    }
    *nodes = checked_inc(*nodes, MAX_VALUE_NODES, "value_nodes", LOC)?;
    match value {
        FormValue::Null => Ok(JsonValue::Null),
        FormValue::Bool(b) => Ok(JsonValue::Bool(*b)),
        FormValue::Int(n) => Ok(JsonValue::Int(*n)),
        FormValue::Float(v) => {
            if !v.is_finite() {
                return Err(SettingsFormError::new(
                    SettingsFormErrorCode::InvalidJsonShape,
                    "finite JSON number",
                    "non-finite float",
                    LOC,
                ));
            }
            Ok(JsonValue::Float(*v))
        }
        FormValue::String(s) => {
            check_bytes("string_value", s.len(), MAX_STRING_BYTES, LOC)?;
            Ok(JsonValue::String(s.clone()))
        }
        FormValue::Array(items) => {
            let next_depth = next_value_depth(depth, LOC)?;
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                out.push(to_json_inner(item, next_depth, nodes)?);
            }
            Ok(JsonValue::Array(out))
        }
        FormValue::Object(map) => {
            let next_depth = next_value_depth(depth, LOC)?;
            let mut out = BTreeMap::new();
            for (k, v) in map {
                check_bytes("object_key", k.len(), MAX_KEY_BYTES, LOC)?;
                out.insert(k.clone(), to_json_inner(v, next_depth, nodes)?);
            }
            Ok(JsonValue::Object(out))
        }
        FormValue::Volatile(_) => Err(SettingsFormError::new(
            SettingsFormErrorCode::InvalidJsonShape,
            "plain JSON value without Volatile wrapper",
            "volatile wrapper",
            LOC,
        )),
    }
}

fn from_setting_inner(
    value: &SettingValue,
    depth: usize,
    nodes: &mut usize,
) -> Result<FormValue, SettingsFormError> {
    const LOC: &str = "harness-settings-form::schema::FormValue::from_setting_value";
    if depth > MAX_VALUE_DEPTH {
        return Err(SettingsFormError::limit_exceeded(
            "value_depth",
            depth,
            MAX_VALUE_DEPTH,
            LOC,
        ));
    }
    *nodes = checked_inc(*nodes, MAX_VALUE_NODES, "value_nodes", LOC)?;
    match value {
        SettingValue::Null => Ok(FormValue::Null),
        SettingValue::Bool(b) => Ok(FormValue::Bool(*b)),
        SettingValue::Int(n) => Ok(FormValue::Int(*n)),
        SettingValue::Float(v) => {
            if !v.is_finite() {
                return Err(SettingsFormError::new(
                    SettingsFormErrorCode::InvalidJsonShape,
                    "finite JSON number",
                    "non-finite float",
                    LOC,
                ));
            }
            Ok(FormValue::Float(*v))
        }
        SettingValue::String(s) => {
            check_bytes("string_value", s.len(), MAX_STRING_BYTES, LOC)?;
            Ok(FormValue::String(s.clone()))
        }
        SettingValue::Array(items) => {
            let next_depth = next_value_depth(depth, LOC)?;
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                out.push(from_setting_inner(item, next_depth, nodes)?);
            }
            Ok(FormValue::Array(out))
        }
        SettingValue::Object(map) => {
            let next_depth = next_value_depth(depth, LOC)?;
            let mut out = BTreeMap::new();
            for (k, v) in map {
                check_bytes("object_key", k.len(), MAX_KEY_BYTES, LOC)?;
                out.insert(k.clone(), from_setting_inner(v, next_depth, nodes)?);
            }
            Ok(FormValue::Object(out))
        }
    }
}

pub(crate) fn next_value_depth(
    depth: usize,
    location: &'static str,
) -> Result<usize, SettingsFormError> {
    let next = depth.checked_add(1).ok_or_else(|| {
        SettingsFormError::limit_exceeded("value_depth", usize::MAX, MAX_VALUE_DEPTH, location)
    })?;
    if next > MAX_VALUE_DEPTH {
        return Err(SettingsFormError::limit_exceeded(
            "value_depth",
            next,
            MAX_VALUE_DEPTH,
            location,
        ));
    }
    Ok(next)
}

pub(crate) fn next_schema_depth(
    depth: usize,
    location: &'static str,
) -> Result<usize, SettingsFormError> {
    let next = depth.checked_add(1).ok_or_else(|| {
        SettingsFormError::limit_exceeded("schema_depth", usize::MAX, MAX_SCHEMA_DEPTH, location)
    })?;
    if next > MAX_SCHEMA_DEPTH {
        return Err(SettingsFormError::limit_exceeded(
            "schema_depth",
            next,
            MAX_SCHEMA_DEPTH,
            location,
        ));
    }
    Ok(next)
}

/// Whether a raw config node is an unevaluated `!!js` expression `{ __jsExpr: string }`
/// (`settings/src/schema.ts:52-54`).
pub fn is_js_expr(value: &FormValue) -> bool {
    match value {
        FormValue::Object(map) => {
            map.len() == 1 && matches!(map.get("__jsExpr"), Some(FormValue::String(_)))
        }
        _ => false,
    }
}

/// Remove runtime `Volatile` wrappers from a configuration snapshot recursively
/// (`settings/src/schema.ts:6-16`).
///
/// Enforces Bar v2 depth, node count, and key/string byte caps.
pub fn plain_config(value: &FormValue) -> Result<FormValue, SettingsFormError> {
    let mut nodes = 0usize;
    plain_config_inner(value, 0, &mut nodes)
}

fn plain_config_inner(
    value: &FormValue,
    depth: usize,
    nodes: &mut usize,
) -> Result<FormValue, SettingsFormError> {
    const LOC: &str = "harness-settings-form::schema::plain_config (schema.ts:6-16)";
    if depth > MAX_VALUE_DEPTH {
        return Err(SettingsFormError::limit_exceeded(
            "value_depth",
            depth,
            MAX_VALUE_DEPTH,
            LOC,
        ));
    }
    *nodes = checked_inc(*nodes, MAX_VALUE_NODES, "value_nodes", LOC)?;
    match value {
        FormValue::Volatile(inner) => {
            let next_depth = next_value_depth(depth, LOC)?;
            plain_config_inner(inner, next_depth, nodes)
        }
        FormValue::Array(items) => {
            let next_depth = next_value_depth(depth, LOC)?;
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                out.push(plain_config_inner(item, next_depth, nodes)?);
            }
            Ok(FormValue::Array(out))
        }
        FormValue::Object(map) => {
            let next_depth = next_value_depth(depth, LOC)?;
            let mut out = BTreeMap::new();
            for (k, v) in map {
                check_bytes("object_key", k.len(), MAX_KEY_BYTES, LOC)?;
                out.insert(k.clone(), plain_config_inner(v, next_depth, nodes)?);
            }
            Ok(FormValue::Object(out))
        }
        FormValue::String(s) => {
            check_bytes("string_value", s.len(), MAX_STRING_BYTES, LOC)?;
            Ok(FormValue::String(s.clone()))
        }
        FormValue::Null => Ok(FormValue::Null),
        FormValue::Bool(b) => Ok(FormValue::Bool(*b)),
        FormValue::Int(n) => Ok(FormValue::Int(*n)),
        FormValue::Float(v) => Ok(FormValue::Float(*v)),
    }
}

/// Validate and detach a JSON-shaped value (finite numbers, no `Volatile` wrappers,
/// bounded depth/nodes/bytes), mirroring `cloneJsonShaped` (`settings/src/index.ts:132-164`).
pub fn clone_json_shaped(value: &FormValue) -> Result<FormValue, SettingsFormError> {
    let mut nodes = 0usize;
    clone_json_shaped_inner(value, 0, &mut nodes)
}

/// Validate and detach a root write input, requiring a plain JSON object at the root
/// (`settings/src/index.ts:132-135`).
pub fn clone_json_shaped_root(value: &FormValue) -> Result<FormValue, SettingsFormError> {
    const LOC: &str = "harness-settings-form::schema::clone_json_shaped_root (index.ts:132-164)";
    if !matches!(value, FormValue::Object(_)) {
        return Err(SettingsFormError::new(
            SettingsFormErrorCode::InvalidRoot,
            "plain JSON object at settings root",
            format!("root_kind={}", value.kind_name()),
            LOC,
        ));
    }
    clone_json_shaped(value)
}

fn clone_json_shaped_inner(
    value: &FormValue,
    depth: usize,
    nodes: &mut usize,
) -> Result<FormValue, SettingsFormError> {
    const LOC: &str = "harness-settings-form::schema::clone_json_shaped (index.ts:132-164)";
    if depth > MAX_VALUE_DEPTH {
        return Err(SettingsFormError::limit_exceeded(
            "value_depth",
            depth,
            MAX_VALUE_DEPTH,
            LOC,
        ));
    }
    *nodes = checked_inc(*nodes, MAX_VALUE_NODES, "value_nodes", LOC)?;
    match value {
        FormValue::Null => Ok(FormValue::Null),
        FormValue::Bool(b) => Ok(FormValue::Bool(*b)),
        FormValue::Int(n) => Ok(FormValue::Int(*n)),
        FormValue::Float(v) => {
            if !v.is_finite() {
                return Err(SettingsFormError::new(
                    SettingsFormErrorCode::InvalidJsonShape,
                    "finite JSON number",
                    "non-finite float",
                    LOC,
                ));
            }
            Ok(FormValue::Float(*v))
        }
        FormValue::String(s) => {
            check_bytes("string_value", s.len(), MAX_STRING_BYTES, LOC)?;
            Ok(FormValue::String(s.clone()))
        }
        FormValue::Array(items) => {
            let next_depth = next_value_depth(depth, LOC)?;
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                out.push(clone_json_shaped_inner(item, next_depth, nodes)?);
            }
            Ok(FormValue::Array(out))
        }
        FormValue::Object(map) => {
            let next_depth = next_value_depth(depth, LOC)?;
            let mut out = BTreeMap::new();
            for (k, v) in map {
                check_bytes("object_key", k.len(), MAX_KEY_BYTES, LOC)?;
                out.insert(k.clone(), clone_json_shaped_inner(v, next_depth, nodes)?);
            }
            Ok(FormValue::Object(out))
        }
        FormValue::Volatile(_) => Err(SettingsFormError::new(
            SettingsFormErrorCode::InvalidJsonShape,
            "plain JSON value",
            "volatile wrapper",
            LOC,
        )),
    }
}

/// Schemastery node `type` discriminator inspected by `schema.ts` and `redact.ts`
/// (`schema.ts:38,62`, `redact.ts:17,58-95`).
#[derive(Clone, PartialEq, Eq, Hash)]
pub enum FormSchemaType {
    /// `type: 'object'` (named properties in `dict`).
    Object,
    /// `type: 'dict'` (arbitrary string-keyed map with `inner`).
    Dict,
    /// `type: 'array'` (homogeneous array with `inner`).
    Array,
    /// `type: 'union'` (branches in `list`).
    Union,
    /// `type: 'intersect'` (branches in `list`).
    Intersect,
    /// `type: 'transform'` (wraps `inner`).
    Transform,
    /// `type: 'string'`.
    String,
    /// `type: 'number'`.
    Number,
    /// `type: 'boolean'`.
    Boolean,
    /// `type: 'any'`.
    Any,
    /// Any other schemastery primitive/custom type name (e.g. `'const'`, `'natural'`).
    Other(String),
}

impl FormSchemaType {
    /// Upstream schemastery `type` string.
    pub fn as_str(&self) -> &str {
        match self {
            Self::Object => "object",
            Self::Dict => "dict",
            Self::Array => "array",
            Self::Union => "union",
            Self::Intersect => "intersect",
            Self::Transform => "transform",
            Self::String => "string",
            Self::Number => "number",
            Self::Boolean => "boolean",
            Self::Any => "any",
            Self::Other(s) => s.as_str(),
        }
    }

    /// Parse a schemastery `type` string into [`FormSchemaType`].
    pub fn from_type_name(raw: &str) -> Self {
        match raw {
            "object" => Self::Object,
            "dict" => Self::Dict,
            "array" => Self::Array,
            "union" => Self::Union,
            "intersect" => Self::Intersect,
            "transform" => Self::Transform,
            "string" => Self::String,
            "number" => Self::Number,
            "boolean" => Self::Boolean,
            "any" => Self::Any,
            other => Self::Other(other.to_owned()),
        }
    }
}

impl fmt::Debug for FormSchemaType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Other(s) => write!(f, "FormSchemaType::Other(<{} bytes>)", s.len()),
            other => write!(f, "FormSchemaType::{}", other.as_str()),
        }
    }
}

/// Schemastery node metadata inspected by `plainSchema`, `volatileForm`, `isVolatilePath`,
/// `redactSecrets`, and `applyPathOp` (`schema.ts:21-23,37,76`, `redact.ts:18,54`, `index.ts:90`).
#[derive(Clone, PartialEq, Default)]
pub struct FormSchemaMeta {
    /// Whether this node (and its descendants) can be edited live (`meta.volatile`).
    pub volatile: bool,
    /// Optional role tag (e.g. `Some("secret")` for `meta.role === 'secret'`).
    pub role: Option<String>,
    /// Optional schema default value (`meta.default`, redacted in `Debug`).
    pub default: Option<FormValue>,
    /// Optional required flag (`meta.required`).
    pub required: Option<bool>,
}

impl FormSchemaMeta {
    /// Whether this node declares `meta.role === 'secret'`.
    pub fn is_secret(&self) -> bool {
        self.role.as_deref() == Some("secret")
    }
}

impl fmt::Debug for FormSchemaMeta {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FormSchemaMeta")
            .field("volatile", &self.volatile)
            .field("is_secret", &self.is_secret())
            .field("role_len", &self.role.as_ref().map(String::len))
            .field("has_default", &self.default.is_some())
            .field("required", &self.required)
            .finish()
    }
}

/// Injected schemastery-shaped schema tree (`type`, `dict`, `inner`, `list`, `meta`)
/// (`settings/src/schema.ts:18-79`, `redact.ts:16-23`).
#[derive(Clone, PartialEq)]
pub struct FormSchemaNode {
    /// Node schema type.
    pub schema_type: FormSchemaType,
    /// Node metadata (`volatile`, `role`, `default`, `required`).
    pub meta: FormSchemaMeta,
    /// Object properties (`schema.dict`).
    pub dict: BTreeMap<String, FormSchemaNode>,
    /// Inner element schema for `dict` / `array` / `transform` (`schema.inner`).
    pub inner: Option<Box<FormSchemaNode>>,
    /// Branch schemas for `union` / `intersect` (`schema.list`).
    pub list: Vec<FormSchemaNode>,
}

impl FormSchemaNode {
    /// Construct a leaf schema node of `schema_type`.
    pub fn leaf(schema_type: FormSchemaType) -> Self {
        Self {
            schema_type,
            meta: FormSchemaMeta::default(),
            dict: BTreeMap::new(),
            inner: None,
            list: Vec::new(),
        }
    }

    /// Construct a `string` schema node.
    pub fn string() -> Self {
        Self::leaf(FormSchemaType::String)
    }

    /// Construct a `number` schema node.
    pub fn number() -> Self {
        Self::leaf(FormSchemaType::Number)
    }

    /// Construct a `boolean` schema node.
    pub fn boolean() -> Self {
        Self::leaf(FormSchemaType::Boolean)
    }

    /// Construct an `any` schema node.
    pub fn any() -> Self {
        Self::leaf(FormSchemaType::Any)
    }

    /// Construct an `object` schema node with named `dict` properties.
    pub fn object<I, K>(fields: I) -> Self
    where
        I: IntoIterator<Item = (K, FormSchemaNode)>,
        K: Into<String>,
    {
        Self {
            schema_type: FormSchemaType::Object,
            meta: FormSchemaMeta::default(),
            dict: fields.into_iter().map(|(k, v)| (k.into(), v)).collect(),
            inner: None,
            list: Vec::new(),
        }
    }

    /// Construct a `dict` schema node with uniform `inner` value schema.
    pub fn dict(inner: FormSchemaNode) -> Self {
        Self {
            schema_type: FormSchemaType::Dict,
            meta: FormSchemaMeta::default(),
            dict: BTreeMap::new(),
            inner: Some(Box::new(inner)),
            list: Vec::new(),
        }
    }

    /// Construct an `array` schema node with element schema `inner`.
    pub fn array(inner: FormSchemaNode) -> Self {
        Self {
            schema_type: FormSchemaType::Array,
            meta: FormSchemaMeta::default(),
            dict: BTreeMap::new(),
            inner: Some(Box::new(inner)),
            list: Vec::new(),
        }
    }

    /// Construct a `union` schema node.
    pub fn union(branches: impl IntoIterator<Item = FormSchemaNode>) -> Self {
        Self {
            schema_type: FormSchemaType::Union,
            meta: FormSchemaMeta::default(),
            dict: BTreeMap::new(),
            inner: None,
            list: branches.into_iter().collect(),
        }
    }

    /// Construct an `intersect` schema node.
    pub fn intersect(branches: impl IntoIterator<Item = FormSchemaNode>) -> Self {
        Self {
            schema_type: FormSchemaType::Intersect,
            meta: FormSchemaMeta::default(),
            dict: BTreeMap::new(),
            inner: None,
            list: branches.into_iter().collect(),
        }
    }

    /// Construct a `transform` schema node.
    pub fn transform(inner: FormSchemaNode) -> Self {
        Self {
            schema_type: FormSchemaType::Transform,
            meta: FormSchemaMeta::default(),
            dict: BTreeMap::new(),
            inner: Some(Box::new(inner)),
            list: Vec::new(),
        }
    }

    /// Mark this schema node as `meta.volatile = true`.
    pub fn volatile(mut self) -> Self {
        self.meta.volatile = true;
        self
    }

    /// Mark this schema node as `meta.role = "secret"`.
    pub fn secret(mut self) -> Self {
        self.meta.role = Some("secret".to_owned());
        self
    }

    /// Set a custom `meta.role`.
    pub fn with_role(mut self, role: impl Into<String>) -> Self {
        self.meta.role = Some(role.into());
        self
    }

    /// Set `meta.default`.
    pub fn with_default(mut self, default: FormValue) -> Self {
        self.meta.default = Some(default);
        self
    }

    /// Set `meta.required`.
    pub fn with_required(mut self, required: bool) -> Self {
        self.meta.required = Some(required);
        self
    }
}

impl fmt::Debug for FormSchemaNode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FormSchemaNode")
            .field("type", &self.schema_type)
            .field("meta", &self.meta)
            .field("dict_len", &self.dict.len())
            .field("has_inner", &self.inner.is_some())
            .field("list_len", &self.list.len())
            .finish()
    }
}

/// Redacted [`FormValue`] plus ordered deduplicated secret positions
/// (`settings/src/redact.ts:34-43`).
#[derive(Debug, Clone, PartialEq)]
pub struct RedactedFormValue {
    /// Detached copy of the input with every `role('secret')` field removed.
    pub value: Option<FormValue>,
    /// Ordered deduplicated secret positions (reusing `harness_settings::RedactedSecret`).
    pub secrets: Vec<RedactedSecret>,
}

/// Remove every `meta.role === 'secret'` field declared by `schema` from `value`
/// (`settings/src/redact.ts:52-116`) with Bar v2 depth and node bounds.
pub fn redact_form_secrets(
    schema: &FormSchemaNode,
    value: Option<&FormValue>,
) -> Result<RedactedFormValue, SettingsFormError> {
    let mut raw_secrets: Vec<RedactedSecret> = Vec::new();
    let mut path: Vec<String> = Vec::new();
    let mut nodes = 0usize;
    let stripped = redact_walk(
        schema,
        value.cloned(),
        &mut path,
        &mut raw_secrets,
        0,
        &mut nodes,
    )?;

    let mut order: Vec<Vec<String>> = Vec::new();
    let mut seen: BTreeMap<Vec<String>, bool> = BTreeMap::new();
    for secret in raw_secrets {
        match seen.get_mut(&secret.path) {
            Some(existing_set) => {
                *existing_set = *existing_set || secret.set;
            }
            None => {
                order.push(secret.path.clone());
                seen.insert(secret.path, secret.set);
            }
        }
    }

    let secrets = order
        .into_iter()
        .map(|p| {
            let set = seen.get(&p).copied().unwrap_or(false);
            RedactedSecret { path: p, set }
        })
        .collect();

    Ok(RedactedFormValue {
        value: stripped,
        secrets,
    })
}

fn redact_walk(
    node: &FormSchemaNode,
    value: Option<FormValue>,
    path: &mut Vec<String>,
    secrets: &mut Vec<RedactedSecret>,
    depth: usize,
    nodes: &mut usize,
) -> Result<Option<FormValue>, SettingsFormError> {
    const LOC: &str = "harness-settings-form::schema::redact_form_secrets (redact.ts:52-97)";
    if depth > MAX_SCHEMA_DEPTH {
        return Err(SettingsFormError::limit_exceeded(
            "schema_depth",
            depth,
            MAX_SCHEMA_DEPTH,
            LOC,
        ));
    }
    *nodes = checked_inc(*nodes, MAX_VALUE_NODES, "redact_nodes", LOC)?;

    if node.meta.is_secret() {
        secrets.push(RedactedSecret {
            path: path.clone(),
            set: value.is_some(),
        });
        return Ok(None);
    }

    match node.schema_type {
        FormSchemaType::Object => {
            let next_depth = next_schema_depth(depth, LOC)?;
            let mut source = match value {
                Some(FormValue::Object(map)) => Some(map),
                other => {
                    let mut rebuilt = BTreeMap::new();
                    for (key, child) in &node.dict {
                        check_bytes("object_key", key.len(), MAX_KEY_BYTES, LOC)?;
                        path.push(key.clone());
                        let stripped = redact_walk(child, None, path, secrets, next_depth, nodes)?;
                        path.pop();
                        if let Some(v) = stripped {
                            rebuilt.insert(key.clone(), v);
                        }
                    }
                    return Ok(if rebuilt.is_empty() {
                        other
                    } else {
                        Some(FormValue::Object(rebuilt))
                    });
                }
            };
            let source_map = source.as_mut();
            let mut rebuilt = BTreeMap::new();
            if let Some(map) = source_map {
                let unknown_keys: Vec<String> = map
                    .keys()
                    .filter(|k| !node.dict.contains_key(*k))
                    .cloned()
                    .collect();
                for key in unknown_keys {
                    if let Some(entry) = map.remove(&key) {
                        rebuilt.insert(key, entry);
                    }
                }
                for (key, child) in &node.dict {
                    check_bytes("object_key", key.len(), MAX_KEY_BYTES, LOC)?;
                    let entry = map.remove(key);
                    path.push(key.clone());
                    let stripped = redact_walk(child, entry, path, secrets, next_depth, nodes)?;
                    path.pop();
                    if let Some(v) = stripped {
                        rebuilt.insert(key.clone(), v);
                    }
                }
            }
            Ok(Some(FormValue::Object(rebuilt)))
        }
        FormSchemaType::Dict => {
            let Some(FormValue::Object(map)) = value else {
                return Ok(value);
            };
            let Some(inner) = node.inner.as_deref() else {
                return Ok(Some(FormValue::Object(map)));
            };
            let next_depth = next_schema_depth(depth, LOC)?;
            let mut rebuilt = BTreeMap::new();
            for (key, entry) in map {
                check_bytes("object_key", key.len(), MAX_KEY_BYTES, LOC)?;
                path.push(key.clone());
                let stripped = redact_walk(inner, Some(entry), path, secrets, next_depth, nodes)?;
                path.pop();
                if let Some(v) = stripped {
                    rebuilt.insert(key, v);
                }
            }
            Ok(Some(FormValue::Object(rebuilt)))
        }
        FormSchemaType::Array => {
            let Some(FormValue::Array(items)) = value else {
                return Ok(value);
            };
            let Some(inner) = node.inner.as_deref() else {
                return Ok(Some(FormValue::Array(items)));
            };
            let next_depth = next_schema_depth(depth, LOC)?;
            let mut out = Vec::with_capacity(items.len());
            for (index, entry) in items.into_iter().enumerate() {
                path.push(index.to_string());
                let stripped = redact_walk(inner, Some(entry), path, secrets, next_depth, nodes)?;
                path.pop();
                out.push(stripped.unwrap_or(FormValue::Null));
            }
            Ok(Some(FormValue::Array(out)))
        }
        FormSchemaType::Union | FormSchemaType::Intersect => {
            let next_depth = next_schema_depth(depth, LOC)?;
            let mut current = value;
            for branch in &node.list {
                current = redact_walk(branch, current, path, secrets, next_depth, nodes)?;
            }
            Ok(current)
        }
        FormSchemaType::Transform => match node.inner.as_deref() {
            Some(inner) => {
                let next_depth = next_schema_depth(depth, LOC)?;
                redact_walk(inner, value, path, secrets, next_depth, nodes)
            }
            None => Ok(value),
        },
        FormSchemaType::String
        | FormSchemaType::Number
        | FormSchemaType::Boolean
        | FormSchemaType::Any
        | FormSchemaType::Other(_) => Ok(value),
    }
}

/// Produce a form-safe copy of `schema` (`settings/src/schema.ts:18-30`):
/// - Clears `meta.volatile` on every node.
/// - On `meta.role === 'secret'` nodes, removes `meta.default` and `meta.required`.
/// - On non-secret nodes with `meta.default`, redacts nested secret fields out of `meta.default`.
/// - Walks `dict`, `inner`, and `list` recursively within Bar v2 depth/node limits.
pub fn plain_schema(schema: &FormSchemaNode) -> Result<FormSchemaNode, SettingsFormError> {
    let mut nodes = 0usize;
    plain_schema_inner(schema, 0, &mut nodes)
}

fn plain_schema_inner(
    node: &FormSchemaNode,
    depth: usize,
    nodes: &mut usize,
) -> Result<FormSchemaNode, SettingsFormError> {
    const LOC: &str = "harness-settings-form::schema::plain_schema (schema.ts:18-30)";
    if depth > MAX_SCHEMA_DEPTH {
        return Err(SettingsFormError::limit_exceeded(
            "schema_depth",
            depth,
            MAX_SCHEMA_DEPTH,
            LOC,
        ));
    }
    *nodes = checked_inc(*nodes, MAX_SCHEMA_NODES, "schema_nodes", LOC)?;

    if let FormSchemaType::Other(name) = &node.schema_type {
        check_bytes("schema_type", name.len(), MAX_KEY_BYTES, LOC)?;
    }
    if let Some(role) = &node.meta.role {
        check_bytes("schema_role", role.len(), MAX_KEY_BYTES, LOC)?;
    }

    let mut meta = node.meta.clone();
    meta.volatile = false;
    if meta.is_secret() {
        meta.default = None;
        meta.required = None;
    } else if let Some(default_val) = &meta.default {
        meta.default = redact_form_secrets(node, Some(default_val))?.value;
    }

    let mut dict = BTreeMap::new();
    if !node.dict.is_empty() {
        let next_depth = next_schema_depth(depth, LOC)?;
        for (key, child) in &node.dict {
            check_bytes("schema_key", key.len(), MAX_KEY_BYTES, LOC)?;
            dict.insert(key.clone(), plain_schema_inner(child, next_depth, nodes)?);
        }
    }

    let inner = match node.inner.as_deref() {
        Some(child) => {
            let next_depth = next_schema_depth(depth, LOC)?;
            Some(Box::new(plain_schema_inner(child, next_depth, nodes)?))
        }
        None => None,
    };

    let mut list = Vec::with_capacity(node.list.len());
    if !node.list.is_empty() {
        let next_depth = next_schema_depth(depth, LOC)?;
        for branch in &node.list {
            list.push(plain_schema_inner(branch, next_depth, nodes)?);
        }
    }

    Ok(FormSchemaNode {
        schema_type: node.schema_type.clone(),
        meta,
        dict,
        inner,
        list,
    })
}

/// Select fields whose nearest `meta.volatile` ancestor makes them editable live
/// (`settings/src/schema.ts:36-49`).
///
/// - If `schema.meta.volatile` is true, returns `Some(plain_schema(schema)?)`.
/// - If `schema.schema_type == Object`, recursively retains fields with live descendants;
///   returns `None` when no field is live.
/// - Non-object non-volatile nodes return `None`.
pub fn volatile_form(schema: &FormSchemaNode) -> Result<Option<FormSchemaNode>, SettingsFormError> {
    let mut nodes = 0usize;
    volatile_form_inner(schema, 0, &mut nodes)
}

fn volatile_form_inner(
    schema: &FormSchemaNode,
    depth: usize,
    nodes: &mut usize,
) -> Result<Option<FormSchemaNode>, SettingsFormError> {
    const LOC: &str = "harness-settings-form::schema::volatile_form (schema.ts:36-49)";
    if depth > MAX_SCHEMA_DEPTH {
        return Err(SettingsFormError::limit_exceeded(
            "schema_depth",
            depth,
            MAX_SCHEMA_DEPTH,
            LOC,
        ));
    }
    *nodes = checked_inc(*nodes, MAX_SCHEMA_NODES, "schema_nodes", LOC)?;

    if schema.meta.volatile {
        return plain_schema_inner(schema, depth, nodes).map(Some);
    }

    if schema.schema_type == FormSchemaType::Object {
        let mut dict = BTreeMap::new();
        if !schema.dict.is_empty() {
            let next_depth = next_schema_depth(depth, LOC)?;
            for (key, child) in &schema.dict {
                check_bytes("schema_key", key.len(), MAX_KEY_BYTES, LOC)?;
                if let Some(field) = volatile_form_inner(child, next_depth, nodes)? {
                    dict.insert(key.clone(), field);
                }
            }
        }
        return Ok(if dict.is_empty() {
            None
        } else {
            Some(FormSchemaNode::object(dict))
        });
    }

    Ok(None)
}

/// Project only schema-declared object fields, excluding ordinary configuration
/// (`settings/src/schema.ts:51-68`).
///
/// Only when `schema.schema_type == Object`, `value` is a plain object, and
/// `!is_js_expr(value)` are fields projected through `schema.dict` (absent fields are
/// omitted). Expressions (`{ __jsExpr: string }`) and non-object values pass through as-is.
pub fn project_form(
    schema: &FormSchemaNode,
    value: &FormValue,
) -> Result<FormValue, SettingsFormError> {
    let mut nodes = 0usize;
    project_form_inner(schema, value, 0, &mut nodes)
}

fn project_form_inner(
    schema: &FormSchemaNode,
    value: &FormValue,
    depth: usize,
    nodes: &mut usize,
) -> Result<FormValue, SettingsFormError> {
    const LOC: &str = "harness-settings-form::schema::project_form (schema.ts:51-68)";
    if depth > MAX_VALUE_DEPTH {
        return Err(SettingsFormError::limit_exceeded(
            "value_depth",
            depth,
            MAX_VALUE_DEPTH,
            LOC,
        ));
    }
    *nodes = checked_inc(*nodes, MAX_VALUE_NODES, "value_nodes", LOC)?;

    if schema.schema_type == FormSchemaType::Object {
        if let FormValue::Object(map) = value {
            if !is_js_expr(value) {
                let mut out = BTreeMap::new();
                if !schema.dict.is_empty() {
                    let next_depth = next_value_depth(depth, LOC)?;
                    for (key, child_schema) in &schema.dict {
                        check_bytes("schema_key", key.len(), MAX_KEY_BYTES, LOC)?;
                        if let Some(field_val) = map.get(key) {
                            let projected =
                                project_form_inner(child_schema, field_val, next_depth, nodes)?;
                            out.insert(key.clone(), projected);
                        }
                    }
                }
                return Ok(FormValue::Object(out));
            }
        }
    }

    // Validate bounds on pass-through values too (Bar v2).
    validate_value_bounds(value, depth, nodes, LOC)?;
    Ok(value.clone())
}

fn validate_value_bounds(
    value: &FormValue,
    depth: usize,
    nodes: &mut usize,
    location: &'static str,
) -> Result<(), SettingsFormError> {
    if depth > MAX_VALUE_DEPTH {
        return Err(SettingsFormError::limit_exceeded(
            "value_depth",
            depth,
            MAX_VALUE_DEPTH,
            location,
        ));
    }
    match value {
        FormValue::String(s) => check_bytes("string_value", s.len(), MAX_STRING_BYTES, location),
        FormValue::Array(items) => {
            let next_depth = next_value_depth(depth, location)?;
            for item in items {
                *nodes = checked_inc(*nodes, MAX_VALUE_NODES, "value_nodes", location)?;
                validate_value_bounds(item, next_depth, nodes, location)?;
            }
            Ok(())
        }
        FormValue::Object(map) => {
            let next_depth = next_value_depth(depth, location)?;
            for (k, v) in map {
                check_bytes("object_key", k.len(), MAX_KEY_BYTES, location)?;
                *nodes = checked_inc(*nodes, MAX_VALUE_NODES, "value_nodes", location)?;
                validate_value_bounds(v, next_depth, nodes, location)?;
            }
            Ok(())
        }
        FormValue::Volatile(inner) => {
            let next_depth = next_value_depth(depth, location)?;
            *nodes = checked_inc(*nodes, MAX_VALUE_NODES, "value_nodes", location)?;
            validate_value_bounds(inner, next_depth, nodes, location)
        }
        FormValue::Null | FormValue::Bool(_) | FormValue::Int(_) | FormValue::Float(_) => Ok(()),
    }
}

/// Check whether `path` lies beneath a declared `meta.volatile` node
/// (`settings/src/schema.ts:70-79`).
///
/// - Any `meta.volatile` ancestor immediately returns `true` (including empty path on a
///   volatile root).
/// - Drills down `schema.dict` one segment at a time; a missing property returns `false`.
/// - Empty path on a non-volatile root returns `false`.
pub fn is_volatile_path<S: AsRef<str>>(
    schema: &FormSchemaNode,
    path: &[S],
) -> Result<bool, SettingsFormError> {
    const LOC: &str = "harness-settings-form::schema::is_volatile_path (schema.ts:70-79)";
    if path.len() > MAX_PATH_DEPTH {
        return Err(SettingsFormError::limit_exceeded(
            "path_depth",
            path.len(),
            MAX_PATH_DEPTH,
            LOC,
        ));
    }
    let mut current = schema;
    for (depth, seg) in path.iter().enumerate() {
        if depth > MAX_SCHEMA_DEPTH {
            return Err(SettingsFormError::limit_exceeded(
                "schema_depth",
                depth,
                MAX_SCHEMA_DEPTH,
                LOC,
            ));
        }
        if current.meta.volatile {
            return Ok(true);
        }
        let key = seg.as_ref();
        check_bytes("path_segment", key.len(), MAX_KEY_BYTES, LOC)?;
        match current.dict.get(key) {
            Some(child) => current = child,
            None => return Ok(false),
        }
    }
    Ok(current.meta.volatile)
}
