//! Pure `configEditor` decision & configuration projection logic.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/boot/config-editor/src/index.ts:23-25` (`flatten`)
//!   - `upstream/dsh/packages/boot/config-editor/src/index.ts:66-71` (`entries`)
//!   - `upstream/dsh/packages/boot/config-editor/src/index.ts:80-103` (`configuration`, `inserted`)
//!   - `upstream/dsh/packages/boot/config-editor/src/index.ts:116-127` (`target`)
//!   - `upstream/dsh/packages/boot/config-editor/src/index.ts:364-371` (`matchesOverride`, `overridesConfig`)
//!   - `upstream/dsh/packages/boot/config-editor/src/index.ts:374-382` (`inherited`)
//!   - `upstream/dsh/vendor/include/src/patch.ts:44-184` (`EntryOwner`, `PatchIndex`)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - Iterative bounded `flatten_entries` prevents stack overflow on deeply nested group trees.
//!   - Reuses `harness_config::apply_entry_patches` for all configuration composition.
//!   - Closed enums (`EntryOwner`, `EmbeddedOwnerKey`, `TargetLayer`) make invalid states
//!     unrepresentable (`upstream/blood-guide/style.txt:36-46`).

use std::collections::{BTreeMap, BTreeSet};

use harness_config::{apply_entry_patches, ConfigEntry, ConfigValue, PatchOp};

use crate::error::ConfigEditorError;

/// Default Bar v2 cap on group nesting depth in [`flatten_entries`].
pub const DEFAULT_MAX_FLATTEN_DEPTH: usize = 64;
/// Default Bar v2 cap on total entries flattened or projected.
pub const DEFAULT_MAX_ENTRIES: usize = 16_384;
/// Default Bar v2 cap on total patch operations processed by ownership/projection helpers.
pub const DEFAULT_MAX_PATCHES: usize = 16_384;

/// Bar v2 bounds for `configEditor` pure decision functions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EditorLimits {
    pub max_depth: usize,
    pub max_entries: usize,
    pub max_patches: usize,
}

impl Default for EditorLimits {
    fn default() -> Self {
        Self {
            max_depth: DEFAULT_MAX_FLATTEN_DEPTH,
            max_entries: DEFAULT_MAX_ENTRIES,
            max_patches: DEFAULT_MAX_PATCHES,
        }
    }
}

/// Minimal identity of a Loader entry used by override matching and projection
/// (`upstream/dsh/packages/boot/config-editor/src/index.ts:66-71,364-371`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntryIdentity {
    pub id: String,
    pub name: String,
}

impl EntryIdentity {
    /// Construct an [`EntryIdentity`] from `id` and `name`.
    pub fn new(id: impl Into<String>, name: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            name: name.into(),
        }
    }
}

/// Candidate Loader entry passed to [`addressable_entries`]
/// (`upstream/dsh/packages/boot/config-editor/src/index.ts:66-71`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntryCandidate {
    pub id: Option<String>,
    pub name: String,
    pub parent_is_include: bool,
}

impl EntryCandidate {
    /// Construct an [`EntryCandidate`].
    pub fn new(
        id: Option<impl Into<String>>,
        name: impl Into<String>,
        parent_is_include: bool,
    ) -> Self {
        Self {
            id: id.map(Into::into),
            name: name.into(),
            parent_is_include,
        }
    }
}

/// Key within a patch that embeds an entry (`upstream/dsh/vendor/include/src/patch.ts:61-66`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EmbeddedOwnerKey {
    Insert,
    Config,
}

/// Who supplies an entry or one of its keys in a patched tree
/// (`upstream/dsh/vendor/include/src/patch.ts:44-67`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EntryOwner {
    /// Supplied by the base file (or absent from patch ownership records).
    File,
    /// Supplied by a patch overriding a key at `index` in the flattened patch list.
    Patch { index: usize },
    /// Entry declared inside `patches[index][key]`.
    Embedded {
        index: usize,
        key: EmbeddedOwnerKey,
    },
}

/// Patch layer chosen as the write target for an entry
/// (`upstream/dsh/packages/boot/config-editor/src/index.ts:116-127`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TargetLayer {
    Profile,
    Home,
}

/// Result of [`select_target`] carrying the chosen layer, below-layer count, and decision flags.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct TargetSelection {
    pub layer: TargetLayer,
    /// Number of layers applied below `layer`:
    /// `bundle_layer_count` for [`TargetLayer::Profile`],
    /// `bundle_layer_count + 1` (bundles + profile) for [`TargetLayer::Home`].
    pub below_layer_count: usize,
    pub declared_below_home: bool,
    pub overridden_by_home: bool,
}

/// Detached configuration projection for one addressable entry
/// (`upstream/dsh/packages/boot/config-editor/src/index.ts:80-103`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntryConfiguration {
    pub entry: EntryIdentity,
    pub target: TargetLayer,
    pub inherited: BTreeMap<String, ConfigValue>,
    pub override_config: BTreeMap<String, ConfigValue>,
    pub inserted: bool,
}

/// Ownership index tracking where each entry and its `config` key came from across a flat patch
/// list (`upstream/dsh/vendor/include/src/patch.ts:72-91,106-184`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PatchOwnershipIndex {
    owners: BTreeMap<String, EntryOwner>,
    config_keys: BTreeMap<String, usize>,
}

impl PatchOwnershipIndex {
    /// Trace entry declaration and `config` override ownership across a flat patch sequence
    /// applied over an empty root (matching `applyEntryPatches([], [...prefix, ...home])` in
    /// `upstream/dsh/packages/boot/config-editor/src/index.ts:112`).
    pub fn from_patches(patches: &[PatchOp]) -> Result<Self, ConfigEditorError> {
        Self::from_patches_with_limits(patches, EditorLimits::default())
    }

    /// Bounded variant of [`PatchOwnershipIndex::from_patches`].
    pub fn from_patches_with_limits(
        patches: &[PatchOp],
        limits: EditorLimits,
    ) -> Result<Self, ConfigEditorError> {
        const LOC: &str = "harness-config-editor::editor::PatchOwnershipIndex::from_patches_with_limits (upstream: vendor/include/src/patch.ts:106-184)";

        if patches.len() > limits.max_patches {
            return Err(ConfigEditorError::limit_exceeded(
                "patches",
                patches.len(),
                limits.max_patches,
                LOC,
            ));
        }

        let mut meta: BTreeMap<String, TrackedEntryMeta> = BTreeMap::new();
        let mut owners: BTreeMap<String, EntryOwner> = BTreeMap::new();
        let mut config_keys: BTreeMap<String, usize> = BTreeMap::new();

        for (index, patch) in patches.iter().enumerate() {
            match patch {
                PatchOp::Insert {
                    target_group_id,
                    entries,
                } => {
                    if let Some(group_id) = target_group_id.as_deref() {
                        match meta.get(group_id) {
                            Some(target) if target.group => {}
                            _ => continue,
                        }
                    }
                    let owner = EntryOwner::Embedded {
                        index,
                        key: EmbeddedOwnerKey::Insert,
                    };
                    let mounted_ids = mount_entries(
                        entries,
                        owner,
                        &mut meta,
                        &mut owners,
                        &mut config_keys,
                        limits,
                        LOC,
                    )?;
                    if let Some(group_id) = target_group_id.as_deref() {
                        if let Some(target) = meta.get_mut(group_id) {
                            target.child_ids.extend(mounted_ids);
                        }
                    }
                }
                PatchOp::Override {
                    id,
                    expected_name,
                    group,
                    config,
                    children,
                    ..
                } => {
                    let Some(existing) = meta.get(id) else {
                        continue;
                    };
                    if let Some(exp) = expected_name.as_deref() {
                        if !exp.is_empty() && exp != existing.name {
                            continue;
                        }
                    }

                    let prev_group = existing.group;
                    let next_group = group.unwrap_or(prev_group);

                    // Replacing a group's config unmounts its previous children first
                    // (upstream: vendor/include/src/patch.ts:159-161).
                    if config.is_some() && prev_group {
                        let old_children = meta
                            .get_mut(id)
                            .map(|entry| std::mem::take(&mut entry.child_ids))
                            .unwrap_or_default();
                        unmount_ids(old_children, &mut meta, &mut owners, &mut config_keys, limits, LOC)?;
                    }

                    if let Some(entry) = meta.get_mut(id) {
                        entry.group = next_group;
                    }

                    if config.is_some() {
                        config_keys.insert(id.clone(), index);
                        if next_group {
                            if let Some(new_children) = children.as_deref() {
                                let owner = EntryOwner::Embedded {
                                    index,
                                    key: EmbeddedOwnerKey::Config,
                                };
                                let mounted = mount_entries(
                                    new_children,
                                    owner,
                                    &mut meta,
                                    &mut owners,
                                    &mut config_keys,
                                    limits,
                                    LOC,
                                )?;
                                if let Some(entry) = meta.get_mut(id) {
                                    entry.child_ids = mounted;
                                }
                            }
                        }
                    }
                }
            }
        }

        Ok(Self {
            owners,
            config_keys,
        })
    }

    /// Owner of an entry as a whole (`upstream/dsh/vendor/include/src/patch.ts:79-82`).
    pub fn entry(&self, id: &str) -> EntryOwner {
        self.owners.get(id).copied().unwrap_or(EntryOwner::File)
    }

    /// Owner of the `config` key of `id` (`upstream/dsh/vendor/include/src/patch.ts:85-88`).
    pub fn config_owner(&self, id: &str) -> EntryOwner {
        match self.config_keys.get(id).copied() {
            Some(index) => EntryOwner::Patch { index },
            None => self.entry(id),
        }
    }
}

#[derive(Debug, Clone)]
struct TrackedEntryMeta {
    name: String,
    group: bool,
    child_ids: Vec<String>,
}

fn mount_entries(
    entries: &[ConfigEntry],
    owner: EntryOwner,
    meta: &mut BTreeMap<String, TrackedEntryMeta>,
    owners: &mut BTreeMap<String, EntryOwner>,
    config_keys: &mut BTreeMap<String, usize>,
    limits: EditorLimits,
    location: &'static str,
) -> Result<Vec<String>, ConfigEditorError> {
    let mut top_ids = Vec::new();
    let mut stack: Vec<(&ConfigEntry, Option<String>, usize)> = Vec::new();
    for entry in entries.iter().rev() {
        stack.push((entry, None, 0));
    }

    let mut visited: usize = 0;
    while let Some((entry, parent_id, depth)) = stack.pop() {
        visited = visited
            .checked_add(1)
            .ok_or_else(|| ConfigEditorError::arithmetic_overflow("mounted entries", location))?;
        if visited > limits.max_entries || meta.len() > limits.max_entries {
            return Err(ConfigEditorError::limit_exceeded(
                "mounted entries",
                visited.max(meta.len()),
                limits.max_entries,
                location,
            ));
        }

        let current_id = entry
            .id
            .as_deref()
            .filter(|id| !id.is_empty())
            .map(str::to_owned);

        if let Some(id) = current_id.as_ref() {
            meta.insert(
                id.clone(),
                TrackedEntryMeta {
                    name: entry.name.clone(),
                    group: entry.group,
                    child_ids: Vec::new(),
                },
            );
            owners.insert(id.clone(), owner);
            config_keys.remove(id);
            if let Some(parent) = parent_id.as_deref() {
                if let Some(parent_meta) = meta.get_mut(parent) {
                    parent_meta.child_ids.push(id.clone());
                }
            } else {
                top_ids.push(id.clone());
            }
        }

        if entry.group {
            if let Some(children) = entry.children.as_deref() {
                if !children.is_empty() {
                    let next_depth = depth.checked_add(1).ok_or_else(|| {
                        ConfigEditorError::arithmetic_overflow("group nesting depth", location)
                    })?;
                    if next_depth > limits.max_depth {
                        return Err(ConfigEditorError::limit_exceeded(
                            "group nesting depth",
                            next_depth,
                            limits.max_depth,
                            location,
                        ));
                    }
                    let next_parent = current_id.or(parent_id);
                    for child in children.iter().rev() {
                        stack.push((child, next_parent.clone(), next_depth));
                    }
                }
            }
        }
    }

    Ok(top_ids)
}

fn unmount_ids(
    initial: Vec<String>,
    meta: &mut BTreeMap<String, TrackedEntryMeta>,
    owners: &mut BTreeMap<String, EntryOwner>,
    config_keys: &mut BTreeMap<String, usize>,
    limits: EditorLimits,
    location: &'static str,
) -> Result<(), ConfigEditorError> {
    let mut stack = initial;
    let mut steps: usize = 0;
    while let Some(id) = stack.pop() {
        steps = steps
            .checked_add(1)
            .ok_or_else(|| ConfigEditorError::arithmetic_overflow("unmounted entries", location))?;
        if steps > limits.max_entries {
            return Err(ConfigEditorError::limit_exceeded(
                "unmounted entries",
                steps,
                limits.max_entries,
                location,
            ));
        }
        owners.remove(&id);
        config_keys.remove(&id);
        if let Some(removed) = meta.remove(&id) {
            stack.extend(removed.child_ids);
        }
    }
    Ok(())
}

/// Flatten entry rows in pre-order: each row precedes its expanded children when `row.group` is
/// `true`; non-group rows are never expanded
/// (`upstream/dsh/packages/boot/config-editor/src/index.ts:23-25`).
///
/// Implemented iteratively with [`EditorLimits::default`] depth and total-entry bounds to prevent
/// stack overflow on deeply nested group trees.
pub fn flatten_entries(rows: &[ConfigEntry]) -> Result<Vec<&ConfigEntry>, ConfigEditorError> {
    flatten_entries_with_limits(rows, EditorLimits::default())
}

/// Bounded variant of [`flatten_entries`] with explicit `limits`.
pub fn flatten_entries_with_limits(
    rows: &[ConfigEntry],
    limits: EditorLimits,
) -> Result<Vec<&ConfigEntry>, ConfigEditorError> {
    const LOC: &str = "harness-config-editor::editor::flatten_entries_with_limits (upstream: packages/boot/config-editor/src/index.ts:23-25)";

    let mut out: Vec<&ConfigEntry> = Vec::new();
    let mut stack: Vec<(&ConfigEntry, usize)> = Vec::with_capacity(rows.len().min(64));
    for row in rows.iter().rev() {
        stack.push((row, 0));
    }

    while let Some((row, depth)) = stack.pop() {
        let next_count = out
            .len()
            .checked_add(1)
            .ok_or_else(|| ConfigEditorError::arithmetic_overflow("flattened entries", LOC))?;
        if next_count > limits.max_entries {
            return Err(ConfigEditorError::limit_exceeded(
                "flattened entries",
                next_count,
                limits.max_entries,
                LOC,
            ));
        }
        out.push(row);

        if row.group {
            if let Some(children) = row.children.as_deref() {
                if !children.is_empty() {
                    let next_depth = depth.checked_add(1).ok_or_else(|| {
                        ConfigEditorError::arithmetic_overflow("flatten depth", LOC)
                    })?;
                    if next_depth > limits.max_depth {
                        return Err(ConfigEditorError::limit_exceeded(
                            "flatten depth",
                            next_depth,
                            limits.max_depth,
                            LOC,
                        ));
                    }
                    for child in children.iter().rev() {
                        stack.push((child, next_depth));
                    }
                }
            }
        }
    }

    Ok(out)
}

/// Select addressable profile rows: keep only rows with `parent_is_include == true` whose non-empty
/// `id` is unique among those include candidates, preserving input order
/// (`upstream/dsh/packages/boot/config-editor/src/index.ts:66-71`).
pub fn addressable_entries(
    candidates: &[EntryCandidate],
) -> Result<Vec<EntryIdentity>, ConfigEditorError> {
    addressable_entries_with_limits(candidates, EditorLimits::default())
}

/// Bounded variant of [`addressable_entries`] with explicit `limits`.
pub fn addressable_entries_with_limits(
    candidates: &[EntryCandidate],
    limits: EditorLimits,
) -> Result<Vec<EntryIdentity>, ConfigEditorError> {
    const LOC: &str = "harness-config-editor::editor::addressable_entries_with_limits (upstream: packages/boot/config-editor/src/index.ts:66-71)";

    if candidates.len() > limits.max_entries {
        return Err(ConfigEditorError::limit_exceeded(
            "entry candidates",
            candidates.len(),
            limits.max_entries,
            LOC,
        ));
    }

    let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
    for candidate in candidates {
        if !candidate.parent_is_include {
            continue;
        }
        let Some(id) = candidate.id.as_deref().filter(|id| !id.is_empty()) else {
            continue;
        };
        let entry = counts.entry(id).or_insert(0);
        *entry = entry
            .checked_add(1)
            .ok_or_else(|| ConfigEditorError::arithmetic_overflow("entry id count", LOC))?;
    }

    let mut out = Vec::new();
    for candidate in candidates {
        if !candidate.parent_is_include {
            continue;
        }
        let Some(id) = candidate.id.as_deref().filter(|id| !id.is_empty()) else {
            continue;
        };
        if counts.get(id).copied() == Some(1) {
            out.push(EntryIdentity::new(id, candidate.name.clone()));
        }
    }

    Ok(out)
}

/// Collect the set of entry `id`s directly listed inside `insert` items of the profile patch
/// (`upstream/dsh/packages/boot/config-editor/src/index.ts:83`).
pub fn inserted_ids(profile_patches: &[PatchOp]) -> Result<BTreeSet<String>, ConfigEditorError> {
    inserted_ids_with_limits(profile_patches, EditorLimits::default())
}

/// Bounded variant of [`inserted_ids`] with explicit `limits`.
pub fn inserted_ids_with_limits(
    profile_patches: &[PatchOp],
    limits: EditorLimits,
) -> Result<BTreeSet<String>, ConfigEditorError> {
    const LOC: &str = "harness-config-editor::editor::inserted_ids_with_limits (upstream: packages/boot/config-editor/src/index.ts:83)";

    if profile_patches.len() > limits.max_patches {
        return Err(ConfigEditorError::limit_exceeded(
            "profile patches",
            profile_patches.len(),
            limits.max_patches,
            LOC,
        ));
    }

    let mut ids = BTreeSet::new();
    let mut scanned: usize = 0;
    for patch in profile_patches {
        if let PatchOp::Insert { entries, .. } = patch {
            for row in entries {
                scanned = scanned.checked_add(1).ok_or_else(|| {
                    ConfigEditorError::arithmetic_overflow("inserted entries", LOC)
                })?;
                if scanned > limits.max_entries {
                    return Err(ConfigEditorError::limit_exceeded(
                        "inserted entries",
                        scanned,
                        limits.max_entries,
                        LOC,
                    ));
                }
                if let Some(id) = row.id.as_deref().filter(|id| !id.is_empty()) {
                    ids.insert(id.to_owned());
                }
            }
        }
    }

    Ok(ids)
}

/// Match overrides the Loader applies to `entry`, excluding `insert` items and rows targeting
/// another plugin name (`upstream/dsh/packages/boot/config-editor/src/index.ts:364-366`).
pub fn matches_override(patch: &PatchOp, entry: &EntryIdentity) -> bool {
    match patch {
        PatchOp::Insert { .. } => false,
        PatchOp::Override {
            id, expected_name, ..
        } => {
            id == &entry.id
                && match expected_name.as_deref() {
                    None | Some("") => true,
                    Some(name) => name == entry.name,
                }
        }
    }
}

/// Return whether `patch` overrides `entry`'s `config` key; an explicit `config: null` counts as
/// an own config key (`upstream/dsh/packages/boot/config-editor/src/index.ts:369-371`).
pub fn overrides_config(patch: &PatchOp, entry: &EntryIdentity) -> bool {
    match patch {
        PatchOp::Override { config: Some(_), .. } => matches_override(patch, entry),
        _ => false,
    }
}

/// Select the write target layer (`Home` vs `Profile`) from Loader's `declaration` and `config`
/// ownership records (`upstream/dsh/packages/boot/config-editor/src/index.ts:116-127`).
///
/// Chooses [`TargetLayer::Home`] **only** when `declared_below_home && overridden_by_home`:
/// - `declared_below_home`: `declaration` is `EntryOwner::Embedded { index, .. }` with `index < prefix_len`.
/// - `overridden_by_home`: `config` is `EntryOwner::Patch { index }` with `prefix_len <= index < prefix_len + home_len`.
pub fn select_target(
    declaration: EntryOwner,
    config: EntryOwner,
    prefix_len: usize,
    home_len: usize,
    bundle_layer_count: usize,
) -> Result<TargetSelection, ConfigEditorError> {
    const LOC: &str = "harness-config-editor::editor::select_target (upstream: packages/boot/config-editor/src/index.ts:116-127)";

    let home_end = prefix_len
        .checked_add(home_len)
        .ok_or_else(|| ConfigEditorError::arithmetic_overflow("prefix_len + home_len", LOC))?;

    let declared_below_home =
        matches!(declaration, EntryOwner::Embedded { index, .. } if index < prefix_len);
    let overridden_by_home =
        matches!(config, EntryOwner::Patch { index } if index >= prefix_len && index < home_end);

    if declared_below_home && overridden_by_home {
        let below_layer_count = bundle_layer_count.checked_add(1).ok_or_else(|| {
            ConfigEditorError::arithmetic_overflow("bundle_layer_count + 1", LOC)
        })?;
        Ok(TargetSelection {
            layer: TargetLayer::Home,
            below_layer_count,
            declared_below_home,
            overridden_by_home,
        })
    } else {
        Ok(TargetSelection {
            layer: TargetLayer::Profile,
            below_layer_count: bundle_layer_count,
            declared_below_home,
            overridden_by_home,
        })
    }
}

/// Compose the target layer with `entry`'s own `config` overrides stripped out on top of
/// `below_layers`, returning a detached mapping clone of `entry`'s inherited config (empty mapping
/// when absent or non-mapping)
/// (`upstream/dsh/packages/boot/config-editor/src/index.ts:374-382`).
///
/// Reuses [`harness_config::apply_entry_patches`] without duplicating patch composition logic.
pub fn inherited_config(
    entry: &EntryIdentity,
    below_layers: &[Vec<PatchOp>],
    target_layer: &[PatchOp],
) -> Result<BTreeMap<String, ConfigValue>, ConfigEditorError> {
    inherited_config_with_limits(entry, below_layers, target_layer, EditorLimits::default())
}

/// Bounded variant of [`inherited_config`] with explicit `limits`.
pub fn inherited_config_with_limits(
    entry: &EntryIdentity,
    below_layers: &[Vec<PatchOp>],
    target_layer: &[PatchOp],
    limits: EditorLimits,
) -> Result<BTreeMap<String, ConfigValue>, ConfigEditorError> {
    const LOC: &str = "harness-config-editor::editor::inherited_config_with_limits (upstream: packages/boot/config-editor/src/index.ts:374-382)";

    let mut total_patches: usize = 0;
    for layer in below_layers {
        total_patches = total_patches
            .checked_add(layer.len())
            .ok_or_else(|| ConfigEditorError::arithmetic_overflow("below patches", LOC))?;
        if total_patches > limits.max_patches {
            return Err(ConfigEditorError::limit_exceeded(
                "patches",
                total_patches,
                limits.max_patches,
                LOC,
            ));
        }
    }
    total_patches = total_patches
        .checked_add(target_layer.len())
        .ok_or_else(|| ConfigEditorError::arithmetic_overflow("target patches", LOC))?;
    if total_patches > limits.max_patches {
        return Err(ConfigEditorError::limit_exceeded(
            "patches",
            total_patches,
            limits.max_patches,
            LOC,
        ));
    }

    let stripped_layer: Vec<PatchOp> = target_layer
        .iter()
        .map(|patch| {
            if !overrides_config(patch, entry) {
                return patch.clone();
            }
            match patch {
                PatchOp::Override {
                    id,
                    expected_name,
                    disabled,
                    group,
                    config: _,
                    children: _,
                    inject,
                    provide,
                } => PatchOp::Override {
                    id: id.clone(),
                    expected_name: expected_name.clone(),
                    disabled: *disabled,
                    group: *group,
                    config: None,
                    children: None,
                    inject: inject.clone(),
                    provide: provide.clone(),
                },
                PatchOp::Insert { .. } => patch.clone(),
            }
        })
        .collect();

    let mut all_layers = Vec::with_capacity(below_layers.len().saturating_add(1));
    all_layers.extend(below_layers.iter().cloned());
    all_layers.push(stripped_layer);

    let composed = apply_entry_patches(&[], &all_layers);
    let flat = flatten_entries_with_limits(&composed.entries, limits)?;
    let found = flat
        .into_iter()
        .find(|row| row.id.as_deref() == Some(entry.id.as_str()));
    Ok(extract_mapping_cloned(found.and_then(|row| row.config.as_ref())))
}

/// Project `{ entry, target, inherited, override_config, inserted }` for every addressable entry
/// (`upstream/dsh/packages/boot/config-editor/src/index.ts:80-103`).
///
/// - `target` selects [`TargetLayer::Home`] only when declared below home and overridden by home,
///   otherwise [`TargetLayer::Profile`].
/// - `override_config` is the `findLast` matching config override in `target`'s layer (or empty
///   mapping when absent or non-mapping).
/// - `inherited` uses [`inherited_config`] when an override exists in `target`'s layer; otherwise
///   uses the first matching row's config from composing `[...bundle_layers, profile_patches]`.
/// - `inserted` is `true` iff `entry.id` is directly listed in a profile patch `insert` item.
pub fn project_configuration(
    entries: &[EntryIdentity],
    bundle_layers: &[Vec<PatchOp>],
    profile_patches: &[PatchOp],
    home_patches: &[PatchOp],
) -> Result<Vec<EntryConfiguration>, ConfigEditorError> {
    project_configuration_with_limits(
        entries,
        bundle_layers,
        profile_patches,
        home_patches,
        EditorLimits::default(),
    )
}

/// Bounded variant of [`project_configuration`] with explicit `limits`.
pub fn project_configuration_with_limits(
    entries: &[EntryIdentity],
    bundle_layers: &[Vec<PatchOp>],
    profile_patches: &[PatchOp],
    home_patches: &[PatchOp],
    limits: EditorLimits,
) -> Result<Vec<EntryConfiguration>, ConfigEditorError> {
    const LOC: &str = "harness-config-editor::editor::project_configuration_with_limits (upstream: packages/boot/config-editor/src/index.ts:80-103)";

    if entries.len() > limits.max_entries {
        return Err(ConfigEditorError::limit_exceeded(
            "entries",
            entries.len(),
            limits.max_entries,
            LOC,
        ));
    }

    let mut prefix_len: usize = 0;
    for layer in bundle_layers {
        prefix_len = prefix_len
            .checked_add(layer.len())
            .ok_or_else(|| ConfigEditorError::arithmetic_overflow("prefix patches", LOC))?;
        if prefix_len > limits.max_patches {
            return Err(ConfigEditorError::limit_exceeded(
                "patches",
                prefix_len,
                limits.max_patches,
                LOC,
            ));
        }
    }
    prefix_len = prefix_len
        .checked_add(profile_patches.len())
        .ok_or_else(|| ConfigEditorError::arithmetic_overflow("prefix patches", LOC))?;
    let total_len = prefix_len
        .checked_add(home_patches.len())
        .ok_or_else(|| ConfigEditorError::arithmetic_overflow("total patches", LOC))?;
    if total_len > limits.max_patches {
        return Err(ConfigEditorError::limit_exceeded(
            "patches",
            total_len,
            limits.max_patches,
            LOC,
        ));
    }

    let mut prefix_and_home = Vec::with_capacity(total_len);
    for layer in bundle_layers {
        prefix_and_home.extend(layer.iter().cloned());
    }
    prefix_and_home.extend(profile_patches.iter().cloned());
    prefix_and_home.extend(home_patches.iter().cloned());

    let index = PatchOwnershipIndex::from_patches_with_limits(&prefix_and_home, limits)?;
    let inserted = inserted_ids_with_limits(profile_patches, limits)?;

    let mut planned: Vec<(&EntryIdentity, TargetSelection, Option<&PatchOp>)> =
        Vec::with_capacity(entries.len());
    let mut needs_composed = false;

    for entry in entries {
        let declaration = index.entry(&entry.id);
        let config_owner = index.config_owner(&entry.id);
        let selection = select_target(
            declaration,
            config_owner,
            prefix_len,
            home_patches.len(),
            bundle_layers.len(),
        )?;
        let target_layer = match selection.layer {
            TargetLayer::Home => home_patches,
            TargetLayer::Profile => profile_patches,
        };
        let override_patch = target_layer
            .iter()
            .rev()
            .find(|row| overrides_config(row, entry));
        if override_patch.is_none() {
            needs_composed = true;
        }
        planned.push((entry, selection, override_patch));
    }

    // DSH config-editor/index.ts:89-93: compose [...bundles, profile] only when at least one
    // entry has no config override in its target layer; keep the first row per id.
    let composed_result = if needs_composed {
        let mut layers = Vec::with_capacity(bundle_layers.len().saturating_add(1));
        layers.extend(bundle_layers.iter().cloned());
        layers.push(profile_patches.to_vec());
        Some(apply_entry_patches(&[], &layers))
    } else {
        None
    };

    let mut composed_first: BTreeMap<&str, &ConfigEntry> = BTreeMap::new();
    if let Some(composed) = composed_result.as_ref() {
        for row in flatten_entries_with_limits(&composed.entries, limits)? {
            if let Some(id) = row.id.as_deref() {
                composed_first.entry(id).or_insert(row);
            }
        }
    }

    let mut out = Vec::with_capacity(planned.len());
    for (entry, selection, override_patch) in planned {
        let inherited = if override_patch.is_some() {
            match selection.layer {
                TargetLayer::Profile => {
                    inherited_config_with_limits(entry, bundle_layers, profile_patches, limits)?
                }
                TargetLayer::Home => {
                    let mut below = Vec::with_capacity(bundle_layers.len().saturating_add(1));
                    below.extend(bundle_layers.iter().cloned());
                    below.push(profile_patches.to_vec());
                    inherited_config_with_limits(entry, &below, home_patches, limits)?
                }
            }
        } else {
            let row = composed_first.get(entry.id.as_str()).copied();
            extract_mapping_cloned(row.and_then(|r| r.config.as_ref()))
        };

        let override_config = match override_patch {
            Some(PatchOp::Override { config, .. }) => extract_mapping_cloned(config.as_ref()),
            _ => BTreeMap::new(),
        };

        out.push(EntryConfiguration {
            entry: entry.clone(),
            target: selection.layer,
            inherited,
            override_config,
            inserted: inserted.contains(&entry.id),
        });
    }

    Ok(out)
}

fn extract_mapping_cloned(config: Option<&ConfigValue>) -> BTreeMap<String, ConfigValue> {
    match config {
        Some(ConfigValue::Map(map)) => map.clone(),
        _ => BTreeMap::new(),
    }
}
