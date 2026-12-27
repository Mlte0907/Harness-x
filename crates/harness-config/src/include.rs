//! Injected `cordis:include` expansion with `SafePath` confinement and cycle detection.
//!
//! Provenance:
//! - DSH: `upstream/dsh/vendor/include/src/index.ts:264-370` (`Include` plugin reading included
//!   YAML entry files and applying `config.patches`).
//! - Blood: `upstream/blood-guide/effects.txt:5-23` (zero direct `std::fs`; reads exclusively
//!   through injected `ConfigReader` / `FsCap`, Invariant #3).

use std::collections::BTreeMap;

use harness_caps::FsCap;
use harness_types::{ErrorCode, HarnessError, SafePath};

use crate::patch::{
    apply_entry_patches, parse_entries_yaml, parse_patches_from_value, ConfigEntry,
};
use crate::yaml_safe::YamlLimits;

/// Maximum nested `cordis:include` recursion depth.
pub const MAX_INCLUDE_DEPTH: usize = 16;

/// Injected configuration file reader trait (Invariant #3: zero direct `std::fs`).
pub trait ConfigReader: Send + Sync {
    /// Read UTF-8 YAML content at workspace-relative `path`.
    fn read_config(&self, path: &SafePath) -> Result<String, HarnessError>;
}

/// [`ConfigReader`] adapter backed by any [`FsCap`] (`SimHost` or `LiveHost`).
pub struct FsCapConfigReader<F: FsCap> {
    fs: F,
}

impl<F: FsCap> FsCapConfigReader<F> {
    /// Wrap an [`FsCap`] handle as a [`ConfigReader`].
    pub fn new(fs: F) -> Self {
        Self { fs }
    }
}

impl<F: FsCap> ConfigReader for FsCapConfigReader<F> {
    fn read_config(&self, path: &SafePath) -> Result<String, HarnessError> {
        self.fs.read_to_string(path)
    }
}

/// Deterministic in-memory [`ConfigReader`] for unit and integration tests.
#[derive(Debug, Clone, Default)]
pub struct MemoryConfigReader {
    files: BTreeMap<SafePath, String>,
}

impl MemoryConfigReader {
    /// Construct an empty in-memory config reader.
    pub fn new() -> Self {
        Self::default()
    }

    /// Insert a YAML file at a validated relative path.
    pub fn with_file(
        mut self,
        path: impl AsRef<str>,
        content: impl Into<String>,
    ) -> Result<Self, HarnessError> {
        let safe = SafePath::new(path)?;
        self.files.insert(safe, content.into());
        Ok(self)
    }
}

impl ConfigReader for MemoryConfigReader {
    fn read_config(&self, path: &SafePath) -> Result<String, HarnessError> {
        self.files.get(path).cloned().ok_or_else(|| {
            HarnessError::new(
                ErrorCode::NotFound,
                format!("existing config file `{path}`"),
                format!("config file `{path}` not found"),
                "harness-config::include::MemoryConfigReader::read_config",
                "add the included config file to the reader or fix `config.path`",
            )
        })
    }
}

/// Load a root `cordis.yml` file via `reader` and recursively expand all active `cordis:include`
/// entries, rejecting circular includes with a structured five-field [`HarnessError`].
pub fn load_and_expand(
    root_path: &SafePath,
    reader: &dyn ConfigReader,
    limits: YamlLimits,
) -> Result<Vec<ConfigEntry>, HarnessError> {
    let content = reader.read_config(root_path)?;
    let entries = parse_entries_yaml(root_path.as_str(), &content, limits)?;
    let mut stack = vec![root_path.clone()];
    expand_entries_recursive(entries, root_path, reader, limits, &mut stack)
}

/// Recursively expand `cordis:include` entries in an already-parsed entry list relative to
/// `current_path`.
pub fn expand_includes(
    entries: Vec<ConfigEntry>,
    current_path: &SafePath,
    reader: &dyn ConfigReader,
    limits: YamlLimits,
) -> Result<Vec<ConfigEntry>, HarnessError> {
    let mut stack = vec![current_path.clone()];
    expand_entries_recursive(entries, current_path, reader, limits, &mut stack)
}

fn is_include_entry(entry: &ConfigEntry) -> bool {
    entry.name == "cordis:include" || entry.name == "@deepseek-ai/cordis-plugin-include"
}

fn resolve_include_path(current_path: &SafePath, raw_rel: &str) -> Result<SafePath, HarnessError> {
    let child_safe = SafePath::new(raw_rel).map_err(|err| {
        HarnessError::new(
            ErrorCode::InvalidPath,
            "workspace-relative SafePath in cordis:include `config.path`",
            format!("invalid include path `{raw_rel}` ({})", err.found),
            format!(
                "harness-config::include::resolve_include_path ({current_path}) (upstream: packages/boot/app-boot/src/include-filename.ts)"
            ),
            "use a relative path without `..` traversal or absolute roots in `cordis:include`",
        )
    })?;
    match current_path.parent() {
        Some(dir) => dir.join(child_safe.as_str()),
        None => Ok(child_safe),
    }
}

fn expand_entries_recursive(
    entries: Vec<ConfigEntry>,
    current_path: &SafePath,
    reader: &dyn ConfigReader,
    limits: YamlLimits,
    stack: &mut Vec<SafePath>,
) -> Result<Vec<ConfigEntry>, HarnessError> {
    let mut out = Vec::with_capacity(entries.len());

    for mut entry in entries {
        if is_include_entry(&entry) {
            if entry.disabled {
                continue;
            }
            let Some(cfg_map) = entry.config.as_ref().and_then(|v| v.as_map()) else {
                return Err(HarnessError::new(
                    ErrorCode::InvalidInput,
                    "mapping `config` with `path` on cordis:include entry",
                    format!("missing or non-mapping `config` in `{current_path}`"),
                    format!("harness-config::include::expand ({current_path})"),
                    "provide `config: { path: \"relative.cordis.yml\" }` on cordis:include",
                ));
            };
            let Some(raw_path) = cfg_map.get("path").and_then(|v| v.as_str()) else {
                return Err(HarnessError::new(
                    ErrorCode::InvalidInput,
                    "string `config.path` on cordis:include entry",
                    format!("missing or non-string `config.path` in `{current_path}`"),
                    format!("harness-config::include::expand ({current_path})"),
                    "set `config.path` to a workspace-relative YAML file path",
                ));
            };

            let target = resolve_include_path(current_path, raw_path)?;

            if stack.contains(&target) {
                let mut chain: Vec<&str> = stack.iter().map(SafePath::as_str).collect();
                chain.push(target.as_str());
                return Err(HarnessError::new(
                    ErrorCode::InvalidInput,
                    "acyclic cordis:include graph",
                    format!("circular cordis:include detected: {}", chain.join(" -> ")),
                    format!(
                        "harness-config::include::expand ({current_path}) (upstream: vendor/include/src/index.ts)"
                    ),
                    "remove the cyclic `cordis:include` reference so includes form a DAG",
                ));
            }
            if stack.len() >= MAX_INCLUDE_DEPTH {
                return Err(HarnessError::new(
                    ErrorCode::InvalidInput,
                    format!("cordis:include depth <= {MAX_INCLUDE_DEPTH}"),
                    format!("include depth exceeded {MAX_INCLUDE_DEPTH} at `{target}`"),
                    format!("harness-config::include::expand ({current_path})"),
                    "flatten nested `cordis:include` chains",
                ));
            }

            let included_text = reader.read_config(&target)?;
            let mut included_entries =
                parse_entries_yaml(target.as_str(), &included_text, limits)?;

            if let Some(patches_val) = cfg_map.get("patches") {
                let patches = parse_patches_from_value(
                    current_path.as_str(),
                    patches_val,
                    "cordis:include.config.patches",
                )?;
                included_entries = apply_entry_patches(&included_entries, &[patches]).entries;
            }

            stack.push(target.clone());
            let expanded_children =
                expand_entries_recursive(included_entries, &target, reader, limits, stack)?;
            stack.pop();

            out.extend(expanded_children);
            continue;
        }

        if entry.group {
            if let Some(children) = entry.children.take() {
                let expanded_children =
                    expand_entries_recursive(children, current_path, reader, limits, stack)?;
                entry.children = Some(expanded_children);
            }
        }

        out.push(entry);
    }

    Ok(out)
}
