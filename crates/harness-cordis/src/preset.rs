//! Declarative `PresetDefinition`, `entry_list_problem` validation, `AgentPresetRegistry`
//! subset, and M1-001 `Loader::plan` composition bridge.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/preset/agent-preset/src/index.ts:8-22` (`Config = PresetDefinition`:
//!     `id`, `name`, `description`, `order`, `plugins`)
//!   - `upstream/dsh/packages/preset/agent-preset-registry/src/definition.ts:4-39`
//!     (`PresetDefinition`, `entryListProblem` recursive list/row/name/group-config validation)
//!   - `upstream/dsh/packages/preset/agent-preset-registry/src/types.ts:32-49,64-73`
//!     (`AgentPresetRow`, `AgentPresetRoster`, `RemoteErrorDetailsMap` for
//!     `agent-preset/no-default`, `agent-preset/not-found`, `agent-preset/invalid`)
//!   - `upstream/dsh/packages/preset/agent-preset-registry/src/preset.ts:4-18` (`AgentPreset`,
//!     `Config` with `default` and `selectedDefault`)
//!   - `upstream/dsh/packages/preset/agent-preset-registry/src/index.ts:61,87-247`
//!     (`AgentPresetRegistry`: `defaultId`, `register`, duplicate/empty id rejection, broken
//!     presets retained in roster, `list` ordering, `remoteExportList` roster, `resolve`,
//!     `retain` invalid/not-found/no-default errors)
//!   - `upstream/dsh/packages/bundle/base/src/index.ts:1-9` (bundle carries no runtime API;
//!     `cordis.patch.yml` profile patch composition deferred — see `known_differences`)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/packages.txt:15-30` (preset rows default to `declared_caps = []` and
//!     `grants = []`, deny-by-default per Invariant #2)
//!   - `upstream/blood-guide/effects.txt:5-23` (pure validation and planning with zero direct I/O)
//!   - `upstream/blood-guide/ownership.txt:42-48` (`Disposable` returned by `register`, Invariant #4)
//!   - `AGENTS.md` §6 (structured `HarnessError` with `code`/`expected`/`found`/`location`/`fix_hint`)
//! - **Own design (`own-design`)**:
//!   - `PresetValue` (`List` / `Row(PresetEntryRow)` / `Invalid`) models raw composition trees in
//!     pure `std` without external YAML parsers, reusing M1-001 `loader.rs` `EntryOptions` fields
//!     (`id`, `name`, `disabled`, `inject`, `provide`, `declared_caps`, `grants`) plus DSH's
//!     `group`/`config` nesting so every branch of `entryListProblem` is faithfully validated.
//!   - `order` uses `Option<i64>` instead of JS `number` for deterministic total ordering without
//!     `NaN` ambiguity.
//!   - `to_entry_group()` / `build_loader()` / `plan()` convert a selected preset's validated rows
//!     into M1-001 `EntryGroup` / `Loader` using a no-op `PlanStubPlugin` for topological planning
//!     without introducing dynamic JS `import()` or mounting new runtime plugin types.
//!   - Broken presets stay visible in `list()` / `roster()` with their `broken` reason and are
//!     explicitly excluded from `default_id()` selection.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use harness_caps::{Cap, Grant};
use harness_types::{ErrorCode, HarnessError};

use crate::context::Context;
use crate::fiber::Disposable;
use crate::loader::{Entry, EntryGroup, Loader};
use crate::registry::{Inject, Plugin};
use crate::service::Service;

/// DSH remote error identifier when caller omits a preset and no default is configured
/// (`upstream/dsh/packages/preset/agent-preset-registry/src/types.ts:65`).
pub const ERR_PRESET_NO_DEFAULT: &str = "agent-preset/no-default";

/// DSH remote error identifier when a requested preset id is not registered
/// (`upstream/dsh/packages/preset/agent-preset-registry/src/types.ts:67`).
pub const ERR_PRESET_NOT_FOUND: &str = "agent-preset/not-found";

/// DSH remote error identifier when a preset id is unusable, duplicate, or broken
/// (`upstream/dsh/packages/preset/agent-preset-registry/src/types.ts:69`).
pub const ERR_PRESET_INVALID: &str = "agent-preset/invalid";

/// Declarative plugin row aligned with M1-001 `loader.rs` `EntryOptions` subset and DSH
/// `PresetDefinition['plugins'][number]`
/// (`upstream/dsh/packages/preset/agent-preset-registry/src/definition.ts:9`,
/// `upstream/dsh/vendor/loader/src/config/entry.ts:10-20`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PresetEntryRow {
    /// Optional local entry id (defaults deterministically to `row-{1-based-index}` when feeding
    /// M1-001 `Loader`, mirroring optional `id?: string` in `definition.ts:9`).
    pub id: Option<String>,
    /// Plugin name (must be a non-empty string; validated by [`entry_list_problem`]).
    pub name: String,
    /// Whether this row or subgroup is disabled (`EntryOptions.disabled`).
    pub disabled: bool,
    /// Whether this row is a nested group (`group: true` in `definition.ts:28,32`).
    pub group: bool,
    /// Nested composition value when `group == true` (validated recursively by
    /// [`entry_list_problem`]).
    pub config: Option<Box<PresetValue>>,
    /// Entry-level Cordis `Inject` dependencies fed to M1-001 `Loader::plan`.
    pub inject: Inject,
    /// Declared provided service names fed to M1-001 `Loader::plan`.
    pub provide: Vec<String>,
    /// Declared Blood host capabilities (`[]` by default, Invariant #2).
    pub declared_caps: Vec<Cap>,
    /// Explicit approved grants (`[]` by default, Invariant #2).
    pub grants: Vec<Grant>,
}

impl PresetEntryRow {
    /// Construct a leaf plugin row with `name`, `disabled = false`, `group = false`, and `caps = []`.
    pub fn new(name: impl Into<String>) -> Self {
        Self {
            id: None,
            name: name.into(),
            disabled: false,
            group: false,
            config: None,
            inject: Inject::empty(),
            provide: Vec::new(),
            declared_caps: Vec::new(),
            grants: Vec::new(),
        }
    }

    /// Construct a nested group row (`group = true`) holding `children`.
    pub fn group(name: impl Into<String>, children: impl IntoIterator<Item = PresetEntryRow>) -> Self {
        Self::new(name)
            .with_group(true)
            .with_config(PresetValue::rows(children))
    }

    /// Set the optional local entry id.
    pub fn with_id(mut self, id: impl Into<String>) -> Self {
        self.id = Some(id.into());
        self
    }

    /// Mark this row or group as disabled.
    pub fn with_disabled(mut self, disabled: bool) -> Self {
        self.disabled = disabled;
        self
    }

    /// Mark whether this row is a nested group (`group: true`).
    pub fn with_group(mut self, group: bool) -> Self {
        self.group = group;
        self
    }

    /// Attach nested group `config` (may be a valid list or an invalid node to test validation).
    pub fn with_config(mut self, config: PresetValue) -> Self {
        self.config = Some(Box::new(config));
        self
    }

    /// Attach entry-level [`Inject`] dependencies.
    pub fn with_inject(mut self, inject: Inject) -> Self {
        self.inject = inject;
        self
    }

    /// Declare provided service names.
    pub fn with_provide<I, S>(mut self, names: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.provide.extend(names.into_iter().map(Into::into));
        self
    }

    /// Declare required Blood host capabilities (Invariant #2).
    pub fn with_declared_caps(mut self, caps: impl IntoIterator<Item = Cap>) -> Self {
        self.declared_caps.extend(caps);
        self
    }

    /// Attach explicit [`Grant`] records (Invariant #2).
    pub fn with_grants(mut self, grants: impl IntoIterator<Item = Grant>) -> Self {
        self.grants.extend(grants);
        self
    }
}

/// Composition node validated by [`entry_list_problem`] (`own-design` pure-std tree supporting
/// every malformed-shape diagnostic in `definition.ts:17-39` without external YAML dependencies).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PresetValue {
    /// Sequence of child entries (required at top level and inside `group: true` `config`).
    List(Vec<PresetValue>),
    /// Structured plugin row.
    Row(PresetEntryRow),
    /// Non-list / non-row value (e.g. scalar, null, or malformed map) retained so
    /// [`entry_list_problem`] produces the exact DSH diagnostic.
    Invalid(String),
}

impl PresetValue {
    /// Construct a valid plugin row list from typed [`PresetEntryRow`] items.
    pub fn rows(rows: impl IntoIterator<Item = PresetEntryRow>) -> Self {
        Self::List(rows.into_iter().map(Self::Row).collect())
    }
}

/// Structured diagnostic returned by [`entry_list_problem`]
/// (`upstream/dsh/packages/preset/agent-preset-registry/src/definition.ts:17-39`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntryListProblem {
    /// 1-based row/group path prefix (`""` at top level, `"row 2"`, `"row 2 row 1"`, ...).
    pub path: String,
    /// Diagnostic message matching DSH `entryListProblem`.
    pub message: String,
}

impl EntryListProblem {
    /// Convert this diagnostic into a structured [`HarnessError`] (`ErrorCode::InvalidInput`).
    pub fn to_harness_error(&self, preset_id: &str) -> HarnessError {
        let loc = if self.path.is_empty() {
            "harness-cordis::preset::entry_list_problem (upstream: packages/preset/agent-preset-registry/src/definition.ts:17) [top-level]".to_owned()
        } else {
            format!(
                "harness-cordis::preset::entry_list_problem (upstream: packages/preset/agent-preset-registry/src/definition.ts:17) [{}]",
                self.path
            )
        };
        HarnessError::new(
            ErrorCode::InvalidInput,
            "valid Cordis plugin row list (non-empty `name`, list `config` for `group: true`)",
            format!("{ERR_PRESET_INVALID} (`{preset_id}`): {}", self.message),
            loc,
            "fix the malformed plugin row or nested group config in PresetDefinition.plugins",
        )
    }
}

/// Validate a parsed Cordis entry list, including nested `group: true` configs, returning the
/// first invalid row/group diagnostic or `None` when valid.
///
/// Direct port of `entryListProblem(rows, at = '')`
/// (`upstream/dsh/packages/preset/agent-preset-registry/src/definition.ts:17-39`).
pub fn entry_list_problem(rows: &PresetValue) -> Option<EntryListProblem> {
    entry_list_problem_at(rows, "")
}

fn entry_list_problem_at(rows: &PresetValue, at: &str) -> Option<EntryListProblem> {
    let PresetValue::List(items) = rows else {
        let message = if at.is_empty() {
            "the composition must be a top-level list of plugin rows".to_owned()
        } else {
            format!("group {at} must hold a list of plugin rows")
        };
        return Some(EntryListProblem {
            path: at.to_owned(),
            message,
        });
    };

    for (index, item) in items.iter().enumerate() {
        let label = if at.is_empty() {
            format!("row {}", index + 1)
        } else {
            format!("{at} row {}", index + 1)
        };
        let PresetValue::Row(row) = item else {
            return Some(EntryListProblem {
                path: label.clone(),
                message: format!("{label} is not a plugin row (expected a map with a \"name\")"),
            });
        };
        if row.name.trim().is_empty() {
            return Some(EntryListProblem {
                path: label.clone(),
                message: format!("{label} names no plugin (a \"name\" string is required)"),
            });
        }
        if row.group {
            match row.config.as_deref() {
                Some(nested) => {
                    if let Some(problem) = entry_list_problem_at(nested, &label) {
                        return Some(problem);
                    }
                }
                None => {
                    return Some(EntryListProblem {
                        path: label.clone(),
                        message: format!("group {label} must hold a list of plugin rows"),
                    });
                }
            }
        }
    }

    None
}

/// Identity, display fields, ordering, and child Cordis plugins of one preset.
///
/// Mirrors `interface PresetDefinition`
/// (`upstream/dsh/packages/preset/agent-preset-registry/src/definition.ts:4-10`) and
/// `AgentPreset.Config` (`upstream/dsh/packages/preset/agent-preset/src/index.ts:9`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PresetDefinition {
    pub id: String,
    pub name: Option<String>,
    pub description: Option<String>,
    pub order: Option<i64>,
    pub plugins: PresetValue,
}

/// Alias matching `export type Config = PresetDefinition`
/// (`upstream/dsh/packages/preset/agent-preset/src/index.ts:9`).
pub type AgentPresetConfig = PresetDefinition;

impl PresetDefinition {
    /// Construct a [`PresetDefinition`] from `id` and a valid list of [`PresetEntryRow`] items.
    pub fn new(
        id: impl Into<String>,
        plugins: impl IntoIterator<Item = PresetEntryRow>,
    ) -> Self {
        Self {
            id: id.into(),
            name: None,
            description: None,
            order: None,
            plugins: PresetValue::rows(plugins),
        }
    }

    /// Construct a [`PresetDefinition`] with an arbitrary [`PresetValue`] (including invalid shapes
    /// for testing broken-preset registration and diagnostics).
    pub fn with_raw_plugins(id: impl Into<String>, plugins: PresetValue) -> Self {
        Self {
            id: id.into(),
            name: None,
            description: None,
            order: None,
            plugins,
        }
    }

    /// Set the unlocalized display name.
    pub fn with_name(mut self, name: impl Into<String>) -> Self {
        self.name = Some(name.into());
        self
    }

    /// Set the one-sentence description.
    pub fn with_description(mut self, description: impl Into<String>) -> Self {
        self.description = Some(description.into());
        self
    }

    /// Set the roster sort order (lower numbers sort earlier; `None` sorts after `Some(_)`).
    pub fn with_order(mut self, order: i64) -> Self {
        self.order = Some(order);
        self
    }
}

/// One declared preset and its current validation/activation diagnostic, if any.
///
/// Mirrors `interface AgentPreset`
/// (`upstream/dsh/packages/preset/agent-preset-registry/src/preset.ts:4-10`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentPreset {
    pub id: String,
    pub name: Option<String>,
    pub description: Option<String>,
    pub order: Option<i64>,
    pub broken: Option<String>,
}

/// One declared preset as read in a selection roster.
///
/// Mirrors `interface AgentPresetRow`
/// (`upstream/dsh/packages/preset/agent-preset-registry/src/types.ts:32-43`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentPresetRow {
    pub id: String,
    pub is_default: bool,
    pub name: Option<String>,
    pub description: Option<String>,
    pub broken: Option<String>,
}

/// Selection roster currently supplied by an [`AgentPresetRegistry`].
///
/// Mirrors `interface AgentPresetRoster`
/// (`upstream/dsh/packages/preset/agent-preset-registry/src/types.ts:46-49`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentPresetRoster {
    pub presets: Vec<AgentPresetRow>,
}

/// Selection policy configuration for [`AgentPresetRegistry`].
///
/// Mirrors `interface Config`
/// (`upstream/dsh/packages/preset/agent-preset-registry/src/preset.ts:13-18`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AgentPresetRegistryConfig {
    /// Deployment default when the caller omits a preset.
    pub default: Option<String>,
    /// User-selected default override (takes precedence over `default` when usable).
    pub selected_default: Option<String>,
}

impl AgentPresetRegistryConfig {
    /// Create a config with no default configured.
    pub fn new() -> Self {
        Self::default()
    }

    /// Set the deployment default preset id.
    pub fn with_default(mut self, id: impl Into<String>) -> Self {
        self.default = Some(id.into());
        self
    }

    /// Set the user-selected default override preset id.
    pub fn with_selected_default(mut self, id: impl Into<String>) -> Self {
        self.selected_default = Some(id.into());
        self
    }
}

/// Zero-side-effect stub plugin used to feed a preset's validated rows into M1-001 `Loader::plan`
/// without mounting new runtime plugin implementations (`own-design`).
struct PlanStubPlugin {
    name: String,
    inject: Inject,
    provide: Vec<String>,
    declared_caps: Vec<Cap>,
}

impl Plugin for PlanStubPlugin {
    fn name(&self) -> &str {
        &self.name
    }

    fn inject(&self) -> Inject {
        self.inject.clone()
    }

    fn provide(&self) -> Vec<String> {
        self.provide.clone()
    }

    fn declared_caps(&self) -> Vec<Cap> {
        self.declared_caps.clone()
    }

    fn apply(&self, _ctx: &Context) -> Result<(), HarnessError> {
        Ok(())
    }
}

/// Convert a validated [`PresetDefinition`] into an M1-001 [`EntryGroup`] ready for [`Loader::with_root`]
/// and [`Loader::plan`] (`own-design`).
pub fn to_entry_group(definition: &PresetDefinition) -> Result<EntryGroup, HarnessError> {
    if let Some(problem) = entry_list_problem(&definition.plugins) {
        return Err(problem.to_harness_error(&definition.id));
    }
    let mut root = EntryGroup::root();
    populate_entry_group(&definition.plugins, &mut root)?;
    Ok(root)
}

fn populate_entry_group(value: &PresetValue, target: &mut EntryGroup) -> Result<(), HarnessError> {
    let PresetValue::List(items) = value else {
        return Err(HarnessError::new(
            ErrorCode::InvalidInput,
            "validated PresetValue::List",
            format!("{value:?}"),
            "harness-cordis::preset::to_entry_group",
            "validate PresetDefinition with entry_list_problem before converting to EntryGroup",
        ));
    };

    for (index, item) in items.iter().enumerate() {
        let PresetValue::Row(row) = item else {
            return Err(HarnessError::new(
                ErrorCode::InvalidInput,
                "validated PresetValue::Row",
                format!("{item:?}"),
                "harness-cordis::preset::to_entry_group",
                "validate PresetDefinition with entry_list_problem before converting to EntryGroup",
            ));
        };
        let local_id = row
            .id
            .clone()
            .unwrap_or_else(|| format!("row-{}", index + 1));
        if row.group {
            let mut subgroup = EntryGroup::new(local_id).with_disabled(row.disabled);
            if let Some(nested) = row.config.as_deref() {
                populate_entry_group(nested, &mut subgroup)?;
            }
            target.add_group(subgroup);
        } else {
            let stub = PlanStubPlugin {
                name: row.name.clone(),
                inject: row.inject.clone(),
                provide: row.provide.clone(),
                declared_caps: row.declared_caps.clone(),
            };
            let entry = Entry::new(local_id, stub)
                .with_name(row.name.clone())
                .with_disabled(row.disabled)
                .with_grants(row.grants.iter().cloned());
            target.add_entry(entry);
        }
    }

    Ok(())
}

struct RegisteredPreset {
    reg_id: u64,
    definition: PresetDefinition,
    broken: Option<String>,
}

struct RegistryState {
    config: AgentPresetRegistryConfig,
    definitions: BTreeMap<String, RegisteredPreset>,
}

/// Registry of declarative agent presets supporting registration, validation diagnostics,
/// roster/default resolution, and M1-001 `Loader::plan` composition.
///
/// Mirrors `class AgentPresetRegistry`
/// (`upstream/dsh/packages/preset/agent-preset-registry/src/index.ts:53-247`) in the M1 pure-std
/// subset.
#[derive(Clone)]
pub struct AgentPresetRegistry {
    state: Arc<Mutex<RegistryState>>,
    next_reg_id: Arc<AtomicU64>,
}

impl Default for AgentPresetRegistry {
    fn default() -> Self {
        Self::new(AgentPresetRegistryConfig::default())
    }
}

impl AgentPresetRegistry {
    /// Construct an [`AgentPresetRegistry`] with the given selection `config`.
    pub fn new(config: AgentPresetRegistryConfig) -> Self {
        Self {
            state: Arc::new(Mutex::new(RegistryState {
                config,
                definitions: BTreeMap::new(),
            })),
            next_reg_id: Arc::new(AtomicU64::new(1)),
        }
    }

    /// Update the deployment `default` preset id.
    pub fn set_default(&self, id: Option<String>) {
        self.state
            .lock()
            .expect("AgentPresetRegistry mutex poisoned")
            .config
            .default = id;
    }

    /// Update the user-selected default override (`selectedDefault`).
    pub fn set_selected_default(&self, id: Option<String>) {
        self.state
            .lock()
            .expect("AgentPresetRegistry mutex poisoned")
            .config
            .selected_default = id;
    }

    /// Register a [`PresetDefinition`]; rejects empty/whitespace or duplicate ids without
    /// silently overwriting (`index.ts:112-113`).
    ///
    /// A definition failing [`entry_list_problem`] is still retained in the registry with
    /// `broken: Some(reason)` so it remains visible in [`Self::list`] and [`Self::roster`], while
    /// being excluded from default selection and rejected if explicitly selected.
    pub fn register(&self, definition: PresetDefinition) -> Result<Disposable, HarnessError> {
        let trimmed_id = definition.id.trim();
        if trimmed_id.is_empty() {
            return Err(HarnessError::new(
                ErrorCode::InvalidInput,
                "non-empty preset id",
                format!("{ERR_PRESET_INVALID}: Preset id must not be empty ({:?})", definition.id),
                "harness-cordis::preset::AgentPresetRegistry::register (upstream: packages/preset/agent-preset-registry/src/index.ts:112)",
                "supply a non-empty PresetDefinition.id",
            ));
        }
        if trimmed_id != definition.id {
            return Err(HarnessError::new(
                ErrorCode::InvalidInput,
                format!("trimmed preset id `{trimmed_id}` without surrounding whitespace"),
                format!("{ERR_PRESET_INVALID}: untrimmed preset id {:?}", definition.id),
                "harness-cordis::preset::AgentPresetRegistry::register (upstream: packages/preset/agent-preset-registry/src/index.ts:112)",
                format!("trim PresetDefinition.id to `{trimmed_id}`"),
            ));
        }

        let broken = entry_list_problem(&definition.plugins).map(|p| p.message);
        let id_owned = definition.id.clone();
        let reg_id = self.next_reg_id.fetch_add(1, Ordering::SeqCst);

        {
            let mut guard = self
                .state
                .lock()
                .expect("AgentPresetRegistry mutex poisoned");
            if guard.definitions.contains_key(&id_owned) {
                return Err(HarnessError::new(
                    ErrorCode::InvalidInput,
                    format!("unique agent preset id `{id_owned}`"),
                    format!("{ERR_PRESET_INVALID}: Duplicate agent preset: {id_owned}"),
                    "harness-cordis::preset::AgentPresetRegistry::register (upstream: packages/preset/agent-preset-registry/src/index.ts:113)",
                    format!("dispose the existing `{id_owned}` preset registration or use a distinct id"),
                ));
            }
            guard.definitions.insert(
                id_owned.clone(),
                RegisteredPreset {
                    reg_id,
                    definition,
                    broken,
                },
            );
        }

        let state = Arc::clone(&self.state);
        let remove_id = id_owned.clone();
        Ok(Disposable::new(
            format!("agent-preset.register(\"{id_owned}\")"),
            move || {
                let mut guard = state.lock().expect("AgentPresetRegistry mutex poisoned");
                let should_remove = guard
                    .definitions
                    .get(&remove_id)
                    .is_some_and(|rec| rec.reg_id == reg_id);
                if should_remove {
                    guard.definitions.remove(&remove_id);
                }
                Ok(())
            },
        ))
    }

    /// Effective default preset id: `selected_default` falling back to `default`, skipping any
    /// candidate that is currently broken (`broken.is_some()`).
    pub fn default_id(&self) -> Option<String> {
        let guard = self
            .state
            .lock()
            .expect("AgentPresetRegistry mutex poisoned");
        Self::effective_default_locked(&guard).map(str::to_owned)
    }

    /// List every declared preset (including broken presets) sorted by `(order ?? Infinity, id)`
    /// (`upstream/dsh/packages/preset/agent-preset-registry/src/index.ts:185-196`).
    pub fn list(&self) -> Vec<AgentPreset> {
        let guard = self
            .state
            .lock()
            .expect("AgentPresetRegistry mutex poisoned");
        Self::sorted_presets_locked(&guard)
    }

    /// Build the structured selection roster marking `is_default` (broken presets always have
    /// `is_default == false` and carry their `broken` reason)
    /// (`upstream/dsh/packages/preset/agent-preset-registry/src/index.ts:201-205`).
    pub fn roster(&self) -> AgentPresetRoster {
        let guard = self
            .state
            .lock()
            .expect("AgentPresetRegistry mutex poisoned");
        let effective_default = Self::effective_default_locked(&guard);
        let presets = Self::sorted_presets_locked(&guard)
            .into_iter()
            .map(|p| {
                let is_default = p.broken.is_none() && effective_default == Some(p.id.as_str());
                AgentPresetRow {
                    id: p.id,
                    is_default,
                    name: p.name,
                    description: p.description,
                    broken: p.broken,
                }
            })
            .collect();
        AgentPresetRoster { presets }
    }

    /// Resolve a preset identity (or the effective default when `id` is `None`) to its metadata,
    /// including `broken` when explicitly named (`index.ts:207-215`).
    ///
    /// - Omitted `id` with no usable default -> `ErrorCode::InvalidState` (`agent-preset/no-default`)
    ///   listing `available`.
    /// - Unknown `id` -> `ErrorCode::NotFound` (`agent-preset/not-found`) listing `available`.
    pub fn resolve(&self, id: Option<&str>) -> Result<AgentPreset, HarnessError> {
        let guard = self
            .state
            .lock()
            .expect("AgentPresetRegistry mutex poisoned");
        let wanted = Self::requested_locked(&guard, id)?;
        let Some(rec) = guard.definitions.get(&wanted) else {
            return Err(Self::not_found_error(&guard, &wanted));
        };
        Ok(AgentPreset {
            id: rec.definition.id.clone(),
            name: rec.definition.name.clone(),
            description: rec.definition.description.clone(),
            order: rec.definition.order,
            broken: rec.broken.clone(),
        })
    }

    /// Select a usable (non-broken) [`PresetDefinition`] by explicit id or effective default
    /// (`index.ts:234-247`).
    ///
    /// - Omitted `id` with no usable default -> `ErrorCode::InvalidState` (`agent-preset/no-default`).
    /// - Unknown `id` -> `ErrorCode::NotFound` (`agent-preset/not-found`) listing `available`.
    /// - Broken preset -> `ErrorCode::InvalidInput` (`agent-preset/invalid`) carrying its `broken`
    ///   diagnostic.
    pub fn select_definition(&self, id: Option<&str>) -> Result<PresetDefinition, HarnessError> {
        let guard = self
            .state
            .lock()
            .expect("AgentPresetRegistry mutex poisoned");
        let wanted = Self::requested_locked(&guard, id)?;
        let Some(rec) = guard.definitions.get(&wanted) else {
            return Err(Self::not_found_error(&guard, &wanted));
        };
        if let Some(ref reason) = rec.broken {
            return Err(HarnessError::new(
                ErrorCode::InvalidInput,
                format!("usable (non-broken) agent preset `{wanted}`"),
                format!("{ERR_PRESET_INVALID} (`{wanted}`): {reason}"),
                "harness-cordis::preset::AgentPresetRegistry::select_definition (upstream: packages/preset/agent-preset-registry/src/index.ts:242-245)",
                format!("fix the invalid plugin composition in preset `{wanted}` or select one of {:?}", Self::available_usable_ids(&guard)),
            ));
        }
        Ok(rec.definition.clone())
    }

    /// Build an M1-001 [`Loader`] populated with the selected preset's validated plugin rows
    /// (`own-design` composition bridge).
    pub fn build_loader(&self, id: Option<&str>, ctx: Context) -> Result<Loader, HarnessError> {
        let def = self.select_definition(id)?;
        let root = to_entry_group(&def)?;
        Ok(Loader::with_root(ctx, root))
    }

    /// Select the preset (or effective default) and compute its deterministic M1-001 [`Loader::plan`]
    /// topological mount order against `ctx` without mutating `ctx`.
    pub fn plan(&self, id: Option<&str>, ctx: Context) -> Result<Vec<String>, HarnessError> {
        let loader = self.build_loader(id, ctx)?;
        loader.plan()
    }

    fn effective_default_locked(guard: &RegistryState) -> Option<&str> {
        let candidates = [
            guard.config.selected_default.as_deref(),
            guard.config.default.as_deref(),
        ];
        for candidate in candidates.into_iter().flatten() {
            // M1-011 A1: candidate MUST be registered AND healthy (`broken.is_none()`);
            // unregistered or disposed `selected_default` falls back to healthy `default`.
            if let Some(rec) = guard.definitions.get(candidate) {
                if rec.broken.is_none() {
                    return Some(candidate);
                }
            }
        }
        None
    }

    fn requested_locked(guard: &RegistryState, id: Option<&str>) -> Result<String, HarnessError> {
        if let Some(explicit) = id {
            return Ok(explicit.to_owned());
        }
        if let Some(def) = Self::effective_default_locked(guard) {
            return Ok(def.to_owned());
        }
        let available = Self::available_usable_ids(guard);
        Err(HarnessError::new(
            ErrorCode::InvalidState,
            "configured usable default agent preset or explicit preset id",
            format!(
                "{ERR_PRESET_NO_DEFAULT}: No default agent preset is configured (available: {available:?})"
            ),
            "harness-cordis::preset::AgentPresetRegistry::requested (upstream: packages/preset/agent-preset-registry/src/index.ts:90-96)",
            format!("specify an explicit preset id from {available:?} or configure a usable `default` preset"),
        ))
    }

    fn not_found_error(guard: &RegistryState, wanted: &str) -> HarnessError {
        let available = Self::available_usable_ids(guard);
        HarnessError::new(
            ErrorCode::NotFound,
            format!("registered agent preset `{wanted}`"),
            format!(
                "{ERR_PRESET_NOT_FOUND}: Unknown agent preset: `{wanted}` (available: {available:?})"
            ),
            "harness-cordis::preset::AgentPresetRegistry::resolve (upstream: packages/preset/agent-preset-registry/src/index.ts:209-211)",
            format!("choose one of the available presets {available:?} or register `{wanted}` first"),
        )
    }

    fn available_usable_ids(guard: &RegistryState) -> Vec<String> {
        Self::sorted_presets_locked(guard)
            .into_iter()
            .filter(|p| p.broken.is_none())
            .map(|p| p.id)
            .collect()
    }

    fn sorted_presets_locked(guard: &RegistryState) -> Vec<AgentPreset> {
        let mut rows: Vec<AgentPreset> = guard
            .definitions
            .values()
            .map(|rec| AgentPreset {
                id: rec.definition.id.clone(),
                name: rec.definition.name.clone(),
                description: rec.definition.description.clone(),
                order: rec.definition.order,
                broken: rec.broken.clone(),
            })
            .collect();
        rows.sort_by(|a, b| {
            (a.order.is_none(), a.order.unwrap_or(i64::MAX), a.id.as_str()).cmp(&(
                b.order.is_none(),
                b.order.unwrap_or(i64::MAX),
                b.id.as_str(),
            ))
        });
        rows
    }
}

impl Service for AgentPresetRegistry {
    fn name(&self) -> &str {
        "agentPresets"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entry_list_problem_covers_top_level_row_name_and_nested_group_branches() {
        // 1. Top-level not a list.
        let p_top = entry_list_problem(&PresetValue::Invalid("not-a-list".into())).unwrap();
        assert_eq!(p_top.path, "");
        assert_eq!(
            p_top.message,
            "the composition must be a top-level list of plugin rows"
        );

        // 2. Non-row element at index 1 (row 2).
        let p_non_row = entry_list_problem(&PresetValue::List(vec![
            PresetValue::Row(PresetEntryRow::new("ok-plugin")),
            PresetValue::Invalid("scalar".into()),
        ]))
        .unwrap();
        assert_eq!(p_non_row.path, "row 2");
        assert!(p_non_row.message.contains("row 2 is not a plugin row"));

        // 3. Row with empty/blank name.
        let p_empty_name = entry_list_problem(&PresetValue::rows([
            PresetEntryRow::new("first"),
            PresetEntryRow::new("   "),
        ]))
        .unwrap();
        assert_eq!(p_empty_name.path, "row 2");
        assert!(p_empty_name.message.contains("row 2 names no plugin"));

        // 4. Nested group=true with missing config.
        let p_no_cfg = entry_list_problem(&PresetValue::rows([
            PresetEntryRow::new("grp").with_group(true),
        ]))
        .unwrap();
        assert_eq!(p_no_cfg.path, "row 1");
        assert_eq!(
            p_no_cfg.message,
            "group row 1 must hold a list of plugin rows"
        );

        // 5. Nested group=true with non-list config.
        let p_bad_cfg = entry_list_problem(&PresetValue::rows([PresetEntryRow::new("grp")
            .with_group(true)
            .with_config(PresetValue::Invalid("map-not-list".into()))]))
        .unwrap();
        assert_eq!(p_bad_cfg.path, "row 1");
        assert_eq!(
            p_bad_cfg.message,
            "group row 1 must hold a list of plugin rows"
        );

        // 6. Deeply nested invalid row carries full group path ("row 2 row 1 row 2").
        let inner = PresetEntryRow::group(
            "inner-group",
            [PresetEntryRow::new("valid-leaf"), PresetEntryRow::new("")],
        );
        let outer = PresetEntryRow::group("outer-group", [inner]);
        let p_deep = entry_list_problem(&PresetValue::rows([
            PresetEntryRow::new("top-leaf"),
            outer,
        ]))
        .unwrap();
        assert_eq!(p_deep.path, "row 2 row 1 row 2");
        assert!(p_deep
            .message
            .contains("row 2 row 1 row 2 names no plugin"));

        // 7. Valid nested composition passes.
        let valid = PresetValue::rows([
            PresetEntryRow::new("dsh-llm").with_id("llm"),
            PresetEntryRow::group("tools", [PresetEntryRow::new("dsh-tools").with_id("t1")]),
        ]);
        assert!(entry_list_problem(&valid).is_none());
    }

    #[test]
    fn registry_rejects_empty_and_duplicate_ids_and_orders_roster() {
        let reg = AgentPresetRegistry::new(AgentPresetRegistryConfig::new().with_default("standard"));

        // Empty and whitespace-only ids rejected cleanly.
        assert_eq!(
            reg.register(PresetDefinition::new("", []))
                .unwrap_err()
                .code,
            ErrorCode::InvalidInput
        );
        assert_eq!(
            reg.register(PresetDefinition::new("   ", []))
                .unwrap_err()
                .code,
            ErrorCode::InvalidInput
        );

        let d_std = reg
            .register(
                PresetDefinition::new("standard", [PresetEntryRow::new("dsh-agent")])
                    .with_name("Standard")
                    .with_description("Default coding preset")
                    .with_order(20),
            )
            .unwrap();
        let _d_min = reg
            .register(
                PresetDefinition::new("minimal", [PresetEntryRow::new("dsh-agent")])
                    .with_name("Minimal")
                    .with_order(10),
            )
            .unwrap();
        let _d_unord = reg
            .register(PresetDefinition::new("zzz-unordered", [PresetEntryRow::new("x")]))
            .unwrap();

        // Duplicate id rejected without silently overwriting.
        let dup_err = reg
            .register(PresetDefinition::new("standard", []).with_name("Overwrite"))
            .unwrap_err();
        assert_eq!(dup_err.code, ErrorCode::InvalidInput);
        assert!(dup_err.found.contains(ERR_PRESET_INVALID));
        assert!(dup_err.found.contains("Duplicate agent preset"));

        let roster = reg.roster();
        let ids: Vec<&str> = roster.presets.iter().map(|r| r.id.as_str()).collect();
        assert_eq!(ids, vec!["minimal", "standard", "zzz-unordered"]);
        assert!(!roster.presets[0].is_default);
        assert!(roster.presets[1].is_default);
        assert_eq!(roster.presets[1].name.as_deref(), Some("Standard"));

        // Dispose `standard` and re-register; old disposer must be idempotent/no-op.
        d_std.dispose().unwrap();
        let _d_std2 = reg
            .register(PresetDefinition::new("standard", [PresetEntryRow::new("v2")]))
            .unwrap();
        d_std.dispose().unwrap();
        assert!(reg.resolve(Some("standard")).is_ok());
    }

    #[test]
    fn selection_semantics_cover_default_no_default_not_found_and_broken_exclusion() {
        // 1. No default configured -> no-default error listing available.
        let reg = AgentPresetRegistry::new(AgentPresetRegistryConfig::new());
        let _ = reg
            .register(PresetDefinition::new("chat", [PresetEntryRow::new("dsh-chat")]).with_order(1))
            .unwrap();
        let _ = reg
            .register(PresetDefinition::new("code", [PresetEntryRow::new("dsh-code")]).with_order(2))
            .unwrap();

        let no_def = reg.select_definition(None).unwrap_err();
        assert_eq!(no_def.code, ErrorCode::InvalidState);
        assert!(no_def.found.contains(ERR_PRESET_NO_DEFAULT));
        assert!(no_def.found.contains("chat") && no_def.found.contains("code"));

        // 2. Explicit unknown id -> not-found listing available.
        let not_found = reg.select_definition(Some("nonexistent")).unwrap_err();
        assert_eq!(not_found.code, ErrorCode::NotFound);
        assert!(not_found.found.contains(ERR_PRESET_NOT_FOUND));
        assert!(not_found.found.contains("chat") && not_found.found.contains("code"));

        // 3. Broken preset enters roster with broken reason, does NOT participate in default
        // selection, and cannot be selected explicitly.
        let _ = reg
            .register(PresetDefinition::with_raw_plugins(
                "broken-preset",
                PresetValue::rows([PresetEntryRow::new("")]),
            ))
            .unwrap();

        // Point default at broken preset -> excluded from default selection -> no-default!
        reg.set_default(Some("broken-preset".to_owned()));
        assert_eq!(reg.default_id(), None);
        let broken_def_err = reg.select_definition(None).unwrap_err();
        assert_eq!(broken_def_err.code, ErrorCode::InvalidState);
        assert!(broken_def_err.found.contains(ERR_PRESET_NO_DEFAULT));

        // Roster shows broken preset with broken reason and is_default == false.
        let roster = reg.roster();
        let broken_row = roster
            .presets
            .iter()
            .find(|r| r.id == "broken-preset")
            .unwrap();
        assert!(!broken_row.is_default);
        assert!(broken_row
            .broken
            .as_deref()
            .unwrap()
            .contains("row 1 names no plugin"));

        // Explicit select of broken preset returns InvalidInput (agent-preset/invalid).
        let sel_broken = reg.select_definition(Some("broken-preset")).unwrap_err();
        assert_eq!(sel_broken.code, ErrorCode::InvalidInput);
        assert!(sel_broken.found.contains(ERR_PRESET_INVALID));
        assert!(sel_broken.found.contains("row 1 names no plugin"));

        // If `selected_default` is broken while `default` is healthy, fallback picks healthy `default`.
        reg.set_default(Some("code".to_owned()));
        reg.set_selected_default(Some("broken-preset".to_owned()));
        assert_eq!(reg.default_id().as_deref(), Some("code"));
        assert_eq!(reg.select_definition(None).unwrap().id, "code");
    }

    #[test]
    fn preset_plugins_feed_into_m1_001_loader_for_topological_plan_and_cycle_detection() {
        let reg = AgentPresetRegistry::new(AgentPresetRegistryConfig::new().with_default("standard"));

        // Declare consumer BEFORE provider + a nested group depending on provider + a disabled group.
        let _ = reg
            .register(PresetDefinition::new(
                "standard",
                [
                    PresetEntryRow::new("dsh-agent")
                        .with_id("agent")
                        .with_inject(Inject::empty().require("llm")),
                    PresetEntryRow::new("dsh-llm")
                        .with_id("llm")
                        .with_provide(["llm"]),
                    PresetEntryRow::group(
                        "tools-group",
                        [PresetEntryRow::new("dsh-tool-echo")
                            .with_id("echo")
                            .with_inject(Inject::empty().require("llm"))],
                    )
                    .with_id("tools"),
                    PresetEntryRow::group(
                        "disabled-group",
                        [PresetEntryRow::new("dsh-missing")
                            .with_id("ghost")
                            .with_inject(Inject::empty().require("nonexistent-svc"))],
                    )
                    .with_id("disabled")
                    .with_disabled(true),
                ],
            ))
            .unwrap();

        // Topological plan puts provider `llm` strictly before dependents `agent` and `tools:echo`,
        // while skipping the disabled subgroup.
        let order = reg.plan(None, Context::root()).unwrap();
        assert_eq!(order, vec!["llm", "agent", "tools:echo"]);

        // Cyclic preset composition is caught by M1-001 Loader::plan().
        let _ = reg
            .register(PresetDefinition::new(
                "cyclic",
                [
                    PresetEntryRow::new("svc-a")
                        .with_id("a")
                        .with_provide(["a"])
                        .with_inject(Inject::empty().require("b")),
                    PresetEntryRow::new("svc-b")
                        .with_id("b")
                        .with_provide(["b"])
                        .with_inject(Inject::empty().require("a")),
                ],
            ))
            .unwrap();
        let cycle_err = reg.plan(Some("cyclic"), Context::root()).unwrap_err();
        assert_eq!(cycle_err.code, ErrorCode::InvalidInput);
        assert!(cycle_err.found.contains("cyclic Inject dependency"));

        // Registry also mounts as a Cordis `Service` named `"agentPresets"`.
        let root = Context::root();
        let _disp = root.provide_service(reg).unwrap();
        let located = root.locate::<AgentPresetRegistry>("agentPresets").unwrap();
        assert_eq!(located.default_id().as_deref(), Some("standard"));
    }

    #[test]
    fn m1_011_a1_unregistered_or_disposed_selected_default_falls_back_to_healthy_default() {
        let reg = AgentPresetRegistry::new(
            AgentPresetRegistryConfig::new()
                .with_default("standard")
                .with_selected_default("missing-preset"),
        );
        let d_std = reg
            .register(PresetDefinition::new("standard", [PresetEntryRow::new("dsh-agent")]))
            .unwrap();

        // 1. `selected_default` points to an unregistered id -> falls back to healthy `default`.
        assert_eq!(reg.default_id().as_deref(), Some("standard"));
        assert_eq!(reg.select_definition(None).unwrap().id, "standard");
        let roster = reg.roster();
        assert_eq!(roster.presets.len(), 1);
        assert!(roster.presets[0].is_default);

        // 2. Registering `custom` and pointing `selected_default` at it makes `custom` effective.
        let d_custom = reg
            .register(PresetDefinition::new("custom", [PresetEntryRow::new("dsh-custom")]))
            .unwrap();
        reg.set_selected_default(Some("custom".to_owned()));
        assert_eq!(reg.default_id().as_deref(), Some("custom"));
        assert_eq!(reg.select_definition(None).unwrap().id, "custom");

        // 3. Disposing `custom` removes it from the registry -> immediately falls back to `standard`.
        d_custom.dispose().unwrap();
        assert_eq!(reg.default_id().as_deref(), Some("standard"));
        assert_eq!(reg.select_definition(None).unwrap().id, "standard");
        let roster_after = reg.roster();
        assert_eq!(roster_after.presets.len(), 1);
        assert_eq!(roster_after.presets[0].id, "standard");
        assert!(roster_after.presets[0].is_default);

        // 4. Disposing `standard` too leaves no registered healthy candidate -> `None` / `no-default`.
        d_std.dispose().unwrap();
        assert_eq!(reg.default_id(), None);
        let err = reg.select_definition(None).unwrap_err();
        assert_eq!(err.code, ErrorCode::InvalidState);
        assert!(err.found.contains(ERR_PRESET_NO_DEFAULT));
    }
}
