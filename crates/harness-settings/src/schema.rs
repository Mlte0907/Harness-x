//! Structural schema representation and validation for layered settings.
//!
//! Provenance:
//! - DSH: `upstream/dsh/packages/settings/settings/src/redact.ts:16-23` (`SchemaNode`:
//!   `object`/`dict`/`array`/`union`/`intersect` + `meta.role === 'secret'`).
//! - DSH: `upstream/dsh/packages/settings/settings/src/index.ts:132-164` (`cloneJsonShaped`
//!   finite-number validation).
//! - Own design (`own-design`): Closed `SettingSchema` tree validating setting types without
//!   embedding raw secret values in any error field.

use std::collections::BTreeMap;

use harness_types::{ErrorCode, HarnessError};

use crate::value::SettingValue;

/// Declarative schema node describing setting shapes and secret slots.
///
/// Mirrors `SchemaNode` in `upstream/dsh/packages/settings/settings/src/redact.ts:16-23`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SettingSchema {
    /// Any JSON-shaped value.
    Any,
    /// String value.
    String,
    /// Boolean value.
    Bool,
    /// Finite integer or float value.
    Number,
    /// Write-only secret value (`meta.role === 'secret'` in `redact.ts:54`); stripped by
    /// [`crate::redact_secrets`] and never echoed in diagnostics.
    Secret,
    /// Named object properties (`type: 'object'`, `dict` in `redact.ts:59`).
    Object(BTreeMap<String, SettingSchema>),
    /// Arbitrary string-keyed map with uniform value schema (`type: 'dict'`, `inner` in `redact.ts:75`).
    Dict(Box<SettingSchema>),
    /// Homogeneous array (`type: 'array'`, `inner` in `redact.ts:84`).
    Array(Box<SettingSchema>),
    /// Union of candidate schemas (`type: 'union'`, `list` in `redact.ts:88`).
    Union(Vec<SettingSchema>),
    /// Intersection of schemas (`type: 'intersect'`, `list` in `redact.ts:89`).
    Intersect(Vec<SettingSchema>),
}

impl SettingSchema {
    /// Build a [`SettingSchema::Object`] from `(field_name, child_schema)` pairs.
    pub fn object<I, K>(fields: I) -> Self
    where
        I: IntoIterator<Item = (K, SettingSchema)>,
        K: Into<String>,
    {
        Self::Object(fields.into_iter().map(|(k, v)| (k.into(), v)).collect())
    }

    /// Build a [`SettingSchema::Dict`] with element schema `inner`.
    pub fn dict(inner: SettingSchema) -> Self {
        Self::Dict(Box::new(inner))
    }

    /// Build a [`SettingSchema::Array`] with element schema `inner`.
    pub fn array(inner: SettingSchema) -> Self {
        Self::Array(Box::new(inner))
    }

    /// Build a [`SettingSchema::Union`].
    pub fn union(branches: impl IntoIterator<Item = SettingSchema>) -> Self {
        Self::Union(branches.into_iter().collect())
    }

    /// Build a [`SettingSchema::Intersect`].
    pub fn intersect(branches: impl IntoIterator<Item = SettingSchema>) -> Self {
        Self::Intersect(branches.into_iter().collect())
    }
}

/// Validate `value` against `schema` (plus JSON-shaped finiteness checks).
///
/// Guarantees: raw secret values are NEVER included in the returned [`HarnessError`].
pub fn validate_setting(schema: &SettingSchema, value: &SettingValue) -> Result<(), HarnessError> {
    value.validate_json_shaped()?;
    validate_at(schema, value, "$")
}

fn validate_at(
    schema: &SettingSchema,
    value: &SettingValue,
    path: &str,
) -> Result<(), HarnessError> {
    match schema {
        SettingSchema::Any => Ok(()),
        SettingSchema::String => match value {
            SettingValue::String(_) => Ok(()),
            other => Err(type_mismatch(path, "string", other.kind_name())),
        },
        SettingSchema::Secret => match value {
            SettingValue::String(_) => Ok(()),
            other => Err(type_mismatch(
                path,
                "secret string (redacted)",
                other.kind_name(),
            )),
        },
        SettingSchema::Bool => match value {
            SettingValue::Bool(_) => Ok(()),
            other => Err(type_mismatch(path, "boolean", other.kind_name())),
        },
        SettingSchema::Number => match value {
            SettingValue::Int(_) => Ok(()),
            SettingValue::Float(f) if f.is_finite() => Ok(()),
            SettingValue::Float(_) => Err(HarnessError::new(
                ErrorCode::InvalidInput,
                format!("finite number at `{path}`"),
                format!("non-finite number at `{path}`"),
                "harness-settings::schema::validate_setting",
                "supply a finite numeric setting value",
            )),
            other => Err(type_mismatch(path, "number", other.kind_name())),
        },
        SettingSchema::Object(props) => match value {
            SettingValue::Object(map) => {
                for (key, child_schema) in props {
                    if let Some(child_val) = map.get(key) {
                        validate_at(child_schema, child_val, &format!("{path}.{key}"))?;
                    }
                }
                Ok(())
            }
            other => Err(type_mismatch(path, "object", other.kind_name())),
        },
        SettingSchema::Dict(inner) => match value {
            SettingValue::Object(map) => {
                for (key, child_val) in map {
                    validate_at(inner, child_val, &format!("{path}.{key}"))?;
                }
                Ok(())
            }
            other => Err(type_mismatch(path, "object (dict)", other.kind_name())),
        },
        SettingSchema::Array(inner) => match value {
            SettingValue::Array(items) => {
                for (i, item) in items.iter().enumerate() {
                    validate_at(inner, item, &format!("{path}[{i}]"))?;
                }
                Ok(())
            }
            other => Err(type_mismatch(path, "array", other.kind_name())),
        },
        SettingSchema::Union(branches) => {
            if branches.is_empty() {
                return Err(HarnessError::new(
                    ErrorCode::InvalidInput,
                    format!("non-empty union schema at `{path}`"),
                    "empty union schema",
                    "harness-settings::schema::validate_setting",
                    "declare at least one branch in SettingSchema::Union",
                ));
            }
            for branch in branches {
                if validate_at(branch, value, path).is_ok() {
                    return Ok(());
                }
            }
            Err(type_mismatch(path, "matching union branch", value.kind_name()))
        }
        SettingSchema::Intersect(branches) => {
            for branch in branches {
                validate_at(branch, value, path)?;
            }
            Ok(())
        }
    }
}

fn type_mismatch(path: &str, expected: &str, found_kind: &str) -> HarnessError {
    HarnessError::new(
        ErrorCode::InvalidInput,
        format!("{expected} at `{path}`"),
        format!("{found_kind} at `{path}`"),
        "harness-settings::schema::validate_setting",
        format!("update setting `{path}` to a valid {expected}"),
    )
}
