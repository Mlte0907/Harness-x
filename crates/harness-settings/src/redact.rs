//! Structural secret redaction for settings values.
//!
//! Provenance:
//! - DSH: `upstream/dsh/packages/settings/settings/src/redact.ts:26-116` (`RedactedSecret`,
//!   `RedactedValue`, `walk`, `redactSecrets`).
//! - Blood: `upstream/blood-guide/packages.txt:103` & `AGENTS.md` §5 (secrets kept out of wire
//!   views, logs, and errors).

use std::collections::BTreeMap;

use crate::schema::SettingSchema;
use crate::value::SettingValue;

/// One schema-declared secret position inside a redacted value
/// (`upstream/dsh/packages/settings/settings/src/redact.ts:26-31`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RedactedSecret {
    /// Path from the section root to the removed field (concrete dict keys and array indexes included).
    pub path: Vec<String>,
    /// Whether the field held a value before redaction.
    pub set: bool,
}

/// A detached value with every [`SettingSchema::Secret`] field removed, plus the removal sidecar
/// (`upstream/dsh/packages/settings/settings/src/redact.ts:34-43`).
#[derive(Debug, Clone, PartialEq)]
pub struct RedactedValue {
    /// Detached copy of the input with secret fields removed (`None` when the root itself is secret
    /// or the input was absent and no object properties existed).
    pub value: Option<SettingValue>,
    /// Every reachable secret position: object properties always (even unset), dict entries and
    /// array items only where the value contains them; deduplicated in first-seen order.
    pub secrets: Vec<RedactedSecret>,
}

/// Remove every [`SettingSchema::Secret`] field declared by `schema` from `value` without mutating
/// the input (`upstream/dsh/packages/settings/settings/src/redact.ts:106-116`).
///
/// Visits every union/intersect branch conservatively so any field declared secret by any branch
/// is stripped.
pub fn redact_secrets(schema: &SettingSchema, value: Option<&SettingValue>) -> RedactedValue {
    let mut raw_secrets: Vec<RedactedSecret> = Vec::new();
    let mut path: Vec<String> = Vec::new();
    let stripped = walk(schema, value.cloned(), &mut path, &mut raw_secrets);

    // Deduplicate positions preserving first-seen order, OR-ing `set` flags (redact.ts:109-115).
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

    RedactedValue {
        value: stripped,
        secrets,
    }
}

fn walk(
    schema: &SettingSchema,
    value: Option<SettingValue>,
    path: &mut Vec<String>,
    secrets: &mut Vec<RedactedSecret>,
) -> Option<SettingValue> {
    match schema {
        SettingSchema::Secret => {
            secrets.push(RedactedSecret {
                path: path.clone(),
                set: value.is_some(),
            });
            None
        }
        SettingSchema::Object(properties) => {
            let source_obj = match value {
                Some(SettingValue::Object(map)) => Some(map),
                other => {
                    // Non-object values still enumerate declared object secret slots (`redact.ts:61-73`).
                    let mut rebuilt = BTreeMap::new();
                    for (key, child_schema) in properties {
                        path.push(key.clone());
                        let stripped = walk(child_schema, None, path, secrets);
                        path.pop();
                        if let Some(v) = stripped {
                            rebuilt.insert(key.clone(), v);
                        }
                    }
                    return if rebuilt.is_empty() {
                        other
                    } else {
                        Some(SettingValue::Object(rebuilt))
                    };
                }
            };
            let mut source = source_obj.unwrap();
            let mut rebuilt = BTreeMap::new();
            // Preserve unknown keys not declared in `properties` (redact.ts:63-67).
            let unknown_keys: Vec<String> = source
                .keys()
                .filter(|k| !properties.contains_key(*k))
                .cloned()
                .collect();
            for key in unknown_keys {
                if let Some(entry) = source.remove(&key) {
                    rebuilt.insert(key, entry);
                }
            }
            for (key, child_schema) in properties {
                let entry = source.remove(key);
                path.push(key.clone());
                let stripped = walk(child_schema, entry, path, secrets);
                path.pop();
                if let Some(v) = stripped {
                    rebuilt.insert(key.clone(), v);
                }
            }
            Some(SettingValue::Object(rebuilt))
        }
        SettingSchema::Dict(inner) => {
            let Some(SettingValue::Object(map)) = value else {
                return value;
            };
            let mut rebuilt = BTreeMap::new();
            for (key, entry) in map {
                path.push(key.clone());
                let stripped = walk(inner, Some(entry), path, secrets);
                path.pop();
                if let Some(v) = stripped {
                    rebuilt.insert(key, v);
                }
            }
            Some(SettingValue::Object(rebuilt))
        }
        SettingSchema::Array(inner) => {
            let Some(SettingValue::Array(items)) = value else {
                return value;
            };
            let mut out = Vec::with_capacity(items.len());
            for (index, entry) in items.into_iter().enumerate() {
                path.push(index.to_string());
                let stripped = walk(inner, Some(entry), path, secrets);
                path.pop();
                if let Some(v) = stripped {
                    out.push(v);
                } else {
                    out.push(SettingValue::Null);
                }
            }
            Some(SettingValue::Array(out))
        }
        SettingSchema::Union(branches) | SettingSchema::Intersect(branches) => {
            branches.iter().fold(value, |current, child| {
                walk(child, current, path, secrets)
            })
        }
        SettingSchema::Any | SettingSchema::String | SettingSchema::Bool | SettingSchema::Number => {
            value
        }
    }
}
