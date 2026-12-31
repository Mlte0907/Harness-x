//! `ConfigEditorService` — persistent profile and home patch configuration edits with injected
//! Loader snapshots and reconciliation, cross-process double file locking, atomic `0o600` writes,
//! rollback on rejected reconciliation, and Cordis `Service` / `FnPlugin` wiring.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/boot/config-editor/src/index.ts:53-362`
//!     (`ConfigEditor`, `static inject = ['loader', 'profileContext']`, `super(..., 'configEditor')`,
//!     `documentPath`, `entries`, `homePatchPath`, `configuration`, `load`, `target`, `edit`,
//!     `editRow`, `insert`, `remove`, `replaceConfig`, `exclusive`, `synchronize`, `reconcile`,
//!     `commit`)
//!   - `upstream/dsh/packages/boot/app-boot/src/profile-context.ts:95-120`
//!     (`readProfilePatches` four-layer + telemetry composition)
//!   - `upstream/dsh/packages/boot/app-boot/src/index.ts:535-563`
//!     (`loadOptionalPatches`, `loadOverlayPatches`)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/packages.txt:27-30` & `AGENTS.md` §4 Invariant #2
//!     (`CONFIG_EDITOR_SERVICE_DECLARED_CAPS = [Cap::Fs]`; Cordis `FnPlugin` requires `Cap::Fs`
//!     grant and `inject = ["loader", "profileContext"]`)
//!   - `upstream/blood-guide/effects.txt:5-23` & Invariant #3
//!     (zero ambient env/cwd/home reads; `ProfileContext`, `LoaderSnapshotProvider`, and
//!     `ProfileReconciler` are all explicitly injected)
//!   - `upstream/blood-guide/ownership.txt:39-48` & Invariant #4
//!     (explicit consuming `close(self)` + idempotent `shutdown(&self)` wired to Cordis fiber
//!     disposal; `harness-host-fs` `with_file_lock` releases `FileLockGuard` explicitly)
//!   - `upstream/blood-guide/traps.txt:19-28`
//!     (Bar v2 bounds, checked arithmetic, zero production `unwrap`/`expect`/`panic`,
//!     `catch_unwind` isolation around all injected callbacks/closures so locks never poison,
//!     redacted `Debug` and errors with zero config value echo)

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use harness_caps::Cap;
use harness_config::{
    apply_entry_patches, parse_patches_yaml, parse_yaml_bounded, ConfigValue, PatchOp, YamlLimits,
};
use harness_cordis::{FiberState, FnPlugin, Inject, Service};
use harness_host_fs::{
    read_bounded_file, reject_symlink_file, with_file_lock, write_owner_only_atomic,
    FileLockOptions, MAX_LOCK_WAIT_MS,
};
use harness_types::HarnessError;

use crate::editor::{
    addressable_entries_with_limits, flatten_entries_with_limits, inherited_config_with_limits,
    matches_override, project_configuration_with_limits, select_target, EditorLimits,
    EntryCandidate, EntryConfiguration, EntryIdentity, EntryOwner, PatchOwnershipIndex,
    TargetLayer,
};
use crate::error::{ConfigEditorError, ConfigEditorErrorCode};
use crate::profile_context::{ProfileContext, DEFAULT_MAX_STRING_BYTES};
use crate::telemetry::{compose_profile_patches_with_limit, ProfilePatchLayers};
use crate::yaml_render::render_patch_sequence_yaml;
use crate::{CONFIG_EDITOR_INJECT, CONFIG_EDITOR_SERVICE_NAME};

/// Default diagnostic binary prefix matching DSH `'dsh'`
/// (`upstream/dsh/packages/boot/config-editor/src/index.ts:107,171,273,281,334`).
pub const DEFAULT_BIN_NAME: &str = "dsh";

/// Static host capability declaration for the live [`ConfigEditorService`] Cordis plugin
/// (Invariant #2).
pub const CONFIG_EDITOR_SERVICE_DECLARED_CAPS: [Cap; 1] = [Cap::Fs];

/// Host capabilities declared by [`ConfigEditorService::plugin`] (Invariant #2).
pub fn service_declared_caps() -> Vec<Cap> {
    CONFIG_EDITOR_SERVICE_DECLARED_CAPS.to_vec()
}

/// Snapshot of one Loader entry observed by [`ConfigEditorService`]
/// (`upstream/dsh/packages/boot/config-editor/src/index.ts:66-71,136-255`).
///
/// `Debug` redacts `config` values and reports only `config_keys`.
#[derive(Clone, PartialEq, Eq)]
pub struct LoaderEntrySnapshot {
    /// Opaque entry instance identity (analogous to JS object reference identity on `Entry`,
    /// used in `synchronize` to detect entry replacement across reload).
    pub instance_id: u64,
    /// Optional profile patch `id` (`entry.options.id`).
    pub id: Option<String>,
    /// Plugin module name (`entry.options.name`).
    pub name: String,
    /// Whether `entry.parent.tree.ctx.fiber.entry?.id === 'include'`.
    pub parent_is_include: bool,
    /// Detached current raw configuration mapping (`entry.options.config`).
    pub config: BTreeMap<String, ConfigValue>,
    /// Current fiber lifecycle state (`None` when disabled / no fiber attached).
    pub fiber_state: Option<FiberState>,
}

impl LoaderEntrySnapshot {
    /// Construct a [`LoaderEntrySnapshot`].
    pub fn new(
        instance_id: u64,
        id: Option<impl Into<String>>,
        name: impl Into<String>,
        parent_is_include: bool,
        config: BTreeMap<String, ConfigValue>,
        fiber_state: Option<FiberState>,
    ) -> Self {
        Self {
            instance_id,
            id: id.map(Into::into),
            name: name.into(),
            parent_is_include,
            config,
            fiber_state,
        }
    }
}

impl fmt::Debug for LoaderEntrySnapshot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LoaderEntrySnapshot")
            .field("instance_id", &self.instance_id)
            .field("id", &self.id)
            .field("name", &self.name)
            .field("parent_is_include", &self.parent_is_include)
            .field("config_keys", &self.config.len())
            .field("fiber_state", &self.fiber_state)
            .finish()
    }
}

/// Row payload inserted into the profile patch by [`ConfigEditorService::insert`]
/// (`upstream/dsh/packages/boot/config-editor/src/index.ts:169`).
///
/// `Debug` redacts `config` values and reports only `config_keys`.
#[derive(Clone, PartialEq, Eq)]
pub struct InsertRow {
    pub id: String,
    pub name: String,
    pub config: BTreeMap<String, ConfigValue>,
}

impl InsertRow {
    /// Construct an [`InsertRow`].
    pub fn new(
        id: impl Into<String>,
        name: impl Into<String>,
        config: BTreeMap<String, ConfigValue>,
    ) -> Self {
        Self {
            id: id.into(),
            name: name.into(),
            config,
        }
    }
}

impl fmt::Debug for InsertRow {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InsertRow")
            .field("id", &self.id)
            .field("name", &self.name)
            .field("config_keys", &self.config.len())
            .finish()
    }
}

/// Bounded runtime options for [`ConfigEditorService`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigEditorOptions {
    /// Binary prefix used in telemetry selection warnings (`'dsh'` upstream).
    pub bin_name: String,
    /// Bar v2 bounds for flattening, ownership indexing, and patch counts.
    pub editor_limits: EditorLimits,
    /// Bar v2 bounds for YAML parsing, file reads, and YAML serialization.
    pub yaml_limits: YamlLimits,
    /// Cross-process lock wait options passed to `harness_host_fs::with_file_lock`.
    pub lock_options: FileLockOptions,
}

impl Default for ConfigEditorOptions {
    fn default() -> Self {
        Self {
            bin_name: DEFAULT_BIN_NAME.to_owned(),
            editor_limits: EditorLimits::default(),
            yaml_limits: YamlLimits::default(),
            lock_options: FileLockOptions::default(),
        }
    }
}

/// Explicitly injected Loader and bundle-layer snapshot source
/// (`upstream/dsh/packages/boot/config-editor/src/index.ts:66-113,234`).
///
/// Decoupled from live `Loader` / `app-boot` assembly so `ConfigEditorService` can run and be
/// tested deterministically without mounting live hot-reload or bundle resolution.
pub trait LoaderSnapshotProvider: Send + Sync + 'static {
    /// Current Loader entries (matching `loader.entries()`).
    fn entries(&self) -> Result<Vec<LoaderEntrySnapshot>, ConfigEditorError>;

    /// Bundle patch layers applied below the profile patch
    /// (matching `loadProfileDirectory(...).layers.map(layer => layer.patches)`).
    fn bundle_layers(&self) -> Result<Vec<Vec<PatchOp>>, ConfigEditorError>;

    /// Optional extra overlay patch layers applied after `ProfileContext::overlay_paths` files.
    fn overlay_layers(&self) -> Result<Vec<Vec<PatchOp>>, ConfigEditorError> {
        Ok(Vec::new())
    }

    /// Optional active-plugin config validation hook mirroring `entry.fiber.resolveConfig(next)`
    /// (`upstream/dsh/packages/boot/config-editor/src/index.ts:234`).
    ///
    /// Invoked only when the post-synchronize entry has `fiber_state == Some(FiberState::Active)`.
    fn validate_active_config(
        &self,
        _entry: &LoaderEntrySnapshot,
        _next_config: &BTreeMap<String, ConfigValue>,
    ) -> Result<(), ConfigEditorError> {
        Ok(())
    }
}

/// Explicitly injected reconciliation callback mirroring `reconcileProfilePatches`
/// (`upstream/dsh/packages/boot/config-editor/src/index.ts:279-282,355-358`).
pub trait ProfileReconciler: Send + Sync + 'static {
    /// Apply the complete composed patch list to the running Loader; any enabled row in
    /// `required_ids` must become active or return `Err`.
    fn reconcile(
        &self,
        patches: &[PatchOp],
        required_ids: &[String],
    ) -> Result<(), ConfigEditorError>;

    /// Optional warning sink called when restoring prior patches after a rejected write also
    /// fails to reconcile (`index.ts:356-358`). Never receives raw config values.
    fn warn_restore_reconcile_failed(&self, _message: &str, _err: &ConfigEditorError) {}
}

struct LoadedLayers {
    bundle_layers: Vec<Vec<PatchOp>>,
    profile_patches: Vec<PatchOp>,
    home_patches: Vec<PatchOp>,
    prefix: Vec<PatchOp>,
    index: PatchOwnershipIndex,
}

struct HomeLayer {
    prefix: Vec<PatchOp>,
    patches: Vec<PatchOp>,
}

/// Persistent profile and home patch configuration editor service
/// (`upstream/dsh/packages/boot/config-editor/src/index.ts:53-362`).
///
/// Serializes all writes under an in-process mutex plus fixed-order cross-process file locks
/// (`<profile.dir>/package.json.lock`, then `<profile.home>/cordis.patch.yml.lock`), writes
/// atomically with `0o600` permissions, and rolls back + re-reconciles when reconciliation fails.
/// Writes canonical block YAML without preserving hand-written YAML comments or formatting;
/// manually commented patch YAML files are not recommended for editing via `ConfigEditorService`.
pub struct ConfigEditorService {
    profile_context: ProfileContext,
    snapshot_provider: Arc<dyn LoaderSnapshotProvider>,
    reconciler: Arc<dyn ProfileReconciler>,
    options: ConfigEditorOptions,
    op_lock: Mutex<()>,
    closed: AtomicBool,
}

impl fmt::Debug for ConfigEditorService {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConfigEditorService")
            .field("profile_name", &self.profile_context.name())
            .field("bin_name", &self.options.bin_name)
            .field("closed", &self.is_closed())
            .field("lock_wait_ms", &self.options.lock_options.wait_ms)
            .finish()
    }
}

impl Service for ConfigEditorService {
    fn name(&self) -> &str {
        CONFIG_EDITOR_SERVICE_NAME
    }

    fn check(&self) -> bool {
        !self.is_closed()
    }
}

impl ConfigEditorService {
    /// Construct a [`ConfigEditorService`] with [`ConfigEditorOptions::default`].
    pub fn new(
        profile_context: ProfileContext,
        snapshot_provider: Arc<dyn LoaderSnapshotProvider>,
        reconciler: Arc<dyn ProfileReconciler>,
    ) -> Result<Self, ConfigEditorError> {
        Self::new_with_options(
            profile_context,
            snapshot_provider,
            reconciler,
            ConfigEditorOptions::default(),
        )
    }

    /// Construct a [`ConfigEditorService`] with explicit bounded [`ConfigEditorOptions`].
    pub fn new_with_options(
        profile_context: ProfileContext,
        snapshot_provider: Arc<dyn LoaderSnapshotProvider>,
        reconciler: Arc<dyn ProfileReconciler>,
        options: ConfigEditorOptions,
    ) -> Result<Self, ConfigEditorError> {
        const LOC: &str = "harness-config-editor::service::ConfigEditorService::new_with_options (upstream: packages/boot/config-editor/src/index.ts:53-58)";

        validate_required_string("bin_name", &options.bin_name, DEFAULT_MAX_STRING_BYTES, LOC)?;
        if options.lock_options.wait_ms > MAX_LOCK_WAIT_MS {
            let found = usize::try_from(options.lock_options.wait_ms).unwrap_or(usize::MAX);
            let cap = usize::try_from(MAX_LOCK_WAIT_MS).unwrap_or(usize::MAX);
            return Err(ConfigEditorError::limit_exceeded(
                "lock_options.wait_ms",
                found,
                cap,
                LOC,
            ));
        }

        Ok(Self {
            profile_context,
            snapshot_provider,
            reconciler,
            options,
            op_lock: Mutex::new(()),
            closed: AtomicBool::new(false),
        })
    }

    /// Build a Cordis [`FnPlugin`] providing `"configEditor"` (`Arc<ConfigEditorService>`),
    /// injecting `["loader", "profileContext"]`, declaring `[Cap::Fs]`, and wiring fiber
    /// disposal to [`Self::shutdown`] (`upstream/dsh/packages/boot/config-editor/src/index.ts:54-58`).
    ///
    /// Rejects mounting if `service` is already closed, and registers `provide_checked` before
    /// the disposal effect so a duplicate mount failure does not shut down the service.
    pub fn plugin(service: Arc<Self>) -> FnPlugin {
        let provide_svc = Arc::clone(&service);
        FnPlugin::new(CONFIG_EDITOR_SERVICE_NAME, move |ctx| {
            const LOC: &str = "harness-config-editor::service::ConfigEditorService::plugin (upstream: packages/boot/config-editor/src/index.ts:54-58)";
            if provide_svc.is_closed() {
                return Err(ConfigEditorError::closed(LOC).into_harness_error());
            }
            let check_svc = Arc::clone(&provide_svc);
            let _ = ctx.reflect().provide_checked(
                CONFIG_EDITOR_SERVICE_NAME,
                Arc::clone(&provide_svc),
                move || check_svc.check(),
            )?;
            let dispose_svc = Arc::clone(&provide_svc);
            let _ = ctx.effect_fn("config-editor:dispose", move || {
                dispose_svc.shutdown();
                Ok(())
            })?;
            Ok(())
        })
        .with_inject(Inject::required(CONFIG_EDITOR_INJECT))
        .with_provide([CONFIG_EDITOR_SERVICE_NAME])
        .with_declared_caps(service_declared_caps())
    }

    /// The active profile's patch file (`upstream/dsh/packages/boot/config-editor/src/index.ts:61`).
    pub fn document_path(&self) -> &Path {
        self.profile_context.patch_path()
    }

    /// The home patch shared by all profiles (`index.ts:74`).
    pub fn home_patch_path(&self) -> PathBuf {
        self.profile_context.home_patch_path()
    }

    /// Borrow the injected [`ProfileContext`].
    pub fn profile_context(&self) -> &ProfileContext {
        &self.profile_context
    }

    /// Whether [`Self::shutdown`] / [`Self::close`] or Cordis fiber disposal has closed this service.
    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    /// Idempotently shut down this service so all subsequent operations fail with
    /// [`ConfigEditorErrorCode::Closed`].
    pub fn shutdown(&self) {
        self.closed.store(true, Ordering::Release);
    }

    /// Explicitly consume and close this service (Blood Invariant #4).
    pub fn close(self) {
        self.shutdown();
    }

    /// Addressable profile rows: entries with `parent_is_include == true` and a unique non-empty
    /// `id`, preserving snapshot order (`index.ts:66-71`).
    pub fn entries(&self) -> Result<Vec<LoaderEntrySnapshot>, ConfigEditorError> {
        const LOC: &str = "harness-config-editor::service::ConfigEditorService::entries (upstream: packages/boot/config-editor/src/index.ts:66-71)";
        self.ensure_open(LOC)?;
        self.addressable_snapshots(LOC)
    }

    /// Project inherited and explicit values of each addressable entry's target layer, reusing
    /// batch 52's [`project_configuration_with_limits`] (`index.ts:80-103`).
    pub fn configuration(&self) -> Result<Vec<EntryConfiguration>, ConfigEditorError> {
        const LOC: &str = "harness-config-editor::service::ConfigEditorService::configuration (upstream: packages/boot/config-editor/src/index.ts:80-103)";
        self.ensure_open(LOC)?;

        let loaded = self.load_layers(LOC)?;
        let entries = self.addressable_snapshots(LOC)?;
        let mut identities = Vec::with_capacity(entries.len());
        for entry in entries {
            let Some(id) = entry.id.filter(|id| !id.is_empty()) else {
                continue;
            };
            identities.push(EntryIdentity::new(id, entry.name));
        }

        project_configuration_with_limits(
            &identities,
            &loaded.bundle_layers,
            &loaded.profile_patches,
            &loaded.home_patches,
            self.options.editor_limits,
        )
    }

    /// Validate, persist, and reconcile an active plugin's next config (`index.ts:136-141`).
    pub fn edit<F>(
        &self,
        entry: &LoaderEntrySnapshot,
        change: F,
    ) -> Result<(), ConfigEditorError>
    where
        F: FnOnce(
            &BTreeMap<String, ConfigValue>,
            &BTreeMap<String, ConfigValue>,
        ) -> BTreeMap<String, ConfigValue>,
    {
        self.replace_config(entry, change, true)
    }

    /// Persist and reconcile a row's next config whether or not its plugin currently runs
    /// (`index.ts:155-160`).
    pub fn edit_row<F>(
        &self,
        entry: &LoaderEntrySnapshot,
        change: F,
    ) -> Result<(), ConfigEditorError>
    where
        F: FnOnce(
            &BTreeMap<String, ConfigValue>,
            &BTreeMap<String, ConfigValue>,
        ) -> BTreeMap<String, ConfigValue>,
    {
        self.replace_config(entry, change, false)
    }

    /// Add a row at the end of the profile patch and reconcile it (`index.ts:169-184`).
    pub fn insert(&self, row: InsertRow) -> Result<(), ConfigEditorError> {
        const LOC: &str = "harness-config-editor::service::ConfigEditorService::insert (upstream: packages/boot/config-editor/src/index.ts:169-184)";
        self.ensure_open(LOC)?;
        validate_required_string("row.id", &row.id, DEFAULT_MAX_STRING_BYTES, LOC)?;
        validate_required_string("row.name", &row.name, DEFAULT_MAX_STRING_BYTES, LOC)?;

        self.exclusive(LOC, || {
            let before_patches = self.read_profile_patches(None, LOC)?;
            self.call_reconcile(&before_patches, &[], LOC)?;

            let composed = apply_entry_patches(&[], std::slice::from_ref(&before_patches));
            let flat = flatten_entries_with_limits(&composed.entries, self.options.editor_limits)?;
            if flat
                .iter()
                .any(|existing| existing.id.as_deref() == Some(row.id.as_str()))
            {
                return Err(ConfigEditorError::entry_already_exists(&row.id, LOC));
            }

            let mut expected = BTreeMap::new();
            expected.insert(row.id.clone(), row.config.clone());

            self.commit(&before_patches, &expected, None, LOC, |items, _rows| {
                let mut node = BTreeMap::new();
                node.insert("id".to_owned(), ConfigValue::String(row.id.clone()));
                node.insert("name".to_owned(), ConfigValue::String(row.name.clone()));
                node.insert("config".to_owned(), ConfigValue::Map(row.config.clone()));
                let node_val = ConfigValue::Map(node);

                let appended = match items.last_mut() {
                    Some(ConfigValue::Map(last_map)) if !last_map.contains_key("id") => {
                        if let Some(ConfigValue::Seq(list)) = last_map.get_mut("insert") {
                            list.push(node_val.clone());
                            true
                        } else {
                            false
                        }
                    }
                    _ => false,
                };
                if !appended {
                    let mut insert_item = BTreeMap::new();
                    insert_item.insert("insert".to_owned(), ConfigValue::Seq(vec![node_val]));
                    items.push(ConfigValue::Map(insert_item));
                }
                Ok(())
            })
        })
    }

    /// Remove a row directly listed in an `insert` item of the profile patch, together with the
    /// profile patch's override items for that row (`index.ts:194-214`).
    pub fn remove(&self, entry: &LoaderEntrySnapshot) -> Result<(), ConfigEditorError> {
        const LOC: &str = "harness-config-editor::service::ConfigEditorService::remove (upstream: packages/boot/config-editor/src/index.ts:194-214)";
        self.ensure_open(LOC)?;

        self.exclusive(LOC, || {
            let (before_patches, live_entry) = self.synchronize(entry, LOC)?;
            let Some(id) = live_entry.id.as_deref().filter(|id| !id.is_empty()) else {
                return Err(ConfigEditorError::entry_unavailable(LOC));
            };
            let id_owned = id.to_owned();
            let empty_expected = BTreeMap::new();

            self.commit(&before_patches, &empty_expected, None, LOC, |items, _rows| {
                let mut inserted = false;
                for idx in (0..items.len()).rev() {
                    let mut remove_top_item = false;
                    if let Some(ConfigValue::Map(map)) = items.get_mut(idx) {
                        if let Some(ConfigValue::Seq(list)) = map.get_mut("insert") {
                            if let Some(pos) = list.iter().position(|row| {
                                matches!(row, ConfigValue::Map(m) if m.get("id") == Some(&ConfigValue::String(id_owned.clone())))
                            }) {
                                inserted = true;
                                list.remove(pos);
                                if list.is_empty() {
                                    remove_top_item = true;
                                }
                            }
                        } else if map.get("id") == Some(&ConfigValue::String(id_owned.clone())) {
                            remove_top_item = true;
                        }
                    }
                    if remove_top_item {
                        items.remove(idx);
                    }
                }
                if !inserted {
                    return Err(ConfigEditorError::not_inserted_by_profile(&id_owned, LOC));
                }
                Ok(())
            })
        })
    }

    fn replace_config<F>(
        &self,
        entry: &LoaderEntrySnapshot,
        change: F,
        require_active: bool,
    ) -> Result<(), ConfigEditorError>
    where
        F: FnOnce(
            &BTreeMap<String, ConfigValue>,
            &BTreeMap<String, ConfigValue>,
        ) -> BTreeMap<String, ConfigValue>,
    {
        const LOC: &str = "harness-config-editor::service::ConfigEditorService::replace_config (upstream: packages/boot/config-editor/src/index.ts:216-256)";
        self.ensure_open(LOC)?;

        self.exclusive(LOC, || {
            if require_active && entry.fiber_state.is_none() {
                return Err(ConfigEditorError::entry_unavailable(LOC));
            }
            let (before_patches, live_entry) = self.synchronize(entry, LOC)?;
            let Some(id) = live_entry.id.as_deref().filter(|id| !id.is_empty()) else {
                return Err(ConfigEditorError::entry_unavailable(LOC));
            };
            let entry_identity = EntryIdentity::new(id, live_entry.name.clone());
            let current = live_entry.config.clone();

            let loaded = self.load_layers(LOC)?;
            let full_index = PatchOwnershipIndex::from_patches_with_limits(
                &before_patches,
                self.options.editor_limits,
            )?;
            let declaration = full_index.entry(id);
            let config_owner = full_index.config_owner(id);
            if !matches!(declaration, EntryOwner::Embedded { index, .. } if index < loaded.prefix.len())
            {
                return Err(ConfigEditorError::overridden(id));
            }

            let selection = select_target(
                loaded.index.entry(id),
                loaded.index.config_owner(id),
                loaded.prefix.len(),
                loaded.home_patches.len(),
                loaded.bundle_layers.len(),
            )?;

            let home_end = loaded
                .prefix
                .len()
                .checked_add(loaded.home_patches.len())
                .ok_or_else(|| {
                    ConfigEditorError::arithmetic_overflow("prefix + home patch count", LOC)
                })?;
            if selection.layer == TargetLayer::Home
                && matches!(config_owner, EntryOwner::Patch { index } if index >= home_end)
            {
                return Err(ConfigEditorError::overridden(id));
            }

            let base = match selection.layer {
                TargetLayer::Profile => inherited_config_with_limits(
                    &entry_identity,
                    &loaded.bundle_layers,
                    &loaded.profile_patches,
                    self.options.editor_limits,
                )?,
                TargetLayer::Home => {
                    let below_cap = loaded.bundle_layers.len().checked_add(1).ok_or_else(|| {
                        ConfigEditorError::arithmetic_overflow("below layer count", LOC)
                    })?;
                    let mut below = Vec::with_capacity(below_cap);
                    below.extend(loaded.bundle_layers.iter().cloned());
                    below.push(loaded.profile_patches.clone());
                    inherited_config_with_limits(
                        &entry_identity,
                        &below,
                        &loaded.home_patches,
                        self.options.editor_limits,
                    )?
                }
            };

            let next = catch_unwind(AssertUnwindSafe(|| change(&current, &base))).map_err(|_| {
                ConfigEditorError::callback_panicked(
                    ConfigEditorErrorCode::ValidationFailed,
                    "change callback",
                    LOC,
                )
            })?;

            if live_entry.fiber_state == Some(FiberState::Active) {
                self.call_validate_active_config(&live_entry, &next, LOC)?;
            } else if require_active {
                return Err(ConfigEditorError::plugin_not_active(LOC));
            }

            let home_layer = if selection.layer == TargetLayer::Home {
                Some(HomeLayer {
                    prefix: loaded.prefix,
                    patches: loaded.home_patches,
                })
            } else {
                None
            };

            let mut expected = BTreeMap::new();
            expected.insert(id.to_owned(), next.clone());

            self.commit(
                &before_patches,
                &expected,
                home_layer.as_ref(),
                LOC,
                |items, rows| {
                    let matches_at = |item: &ConfigValue, idx: usize| -> bool {
                        matches!(item, ConfigValue::Map(_))
                            && rows
                                .get(idx)
                                .is_some_and(|patch| matches_override(patch, &entry_identity))
                    };
                    let last_match_idx = items
                        .iter()
                        .enumerate()
                        .rev()
                        .find_map(|(idx, item)| matches_at(item, idx).then_some(idx));

                    if next == base {
                        for idx in (0..items.len()).rev() {
                            let is_match = items
                                .get(idx)
                                .is_some_and(|item| matches_at(item, idx));
                            if !is_match {
                                continue;
                            }
                            let mut delete_item = false;
                            if let Some(ConfigValue::Map(map)) = items.get_mut(idx) {
                                if map.contains_key("config") {
                                    map.remove("config");
                                    let identity_keys = usize::from(map.contains_key("id"))
                                        + usize::from(map.contains_key("name"));
                                    if map.len() == identity_keys {
                                        delete_item = true;
                                    }
                                }
                            }
                            if delete_item {
                                items.remove(idx);
                            }
                        }
                    } else if let Some(idx) = last_match_idx {
                        if let Some(ConfigValue::Map(map)) = items.get_mut(idx) {
                            map.insert("config".to_owned(), ConfigValue::Map(next.clone()));
                        }
                    } else {
                        let mut override_item = BTreeMap::new();
                        override_item.insert("id".to_owned(), ConfigValue::String(id.to_owned()));
                        override_item.insert(
                            "name".to_owned(),
                            ConfigValue::String(live_entry.name.clone()),
                        );
                        override_item.insert("config".to_owned(), ConfigValue::Map(next.clone()));
                        items.push(ConfigValue::Map(override_item));
                    }
                    Ok(())
                },
            )
        })
    }

    /// Serialize one write under the in-process mutex and both cross-process locks in fixed
    /// order: `<profile.dir>/package.json.lock` then `<profile.home>/cordis.patch.yml.lock`
    /// (`upstream/dsh/packages/boot/config-editor/src/index.ts:258-267`).
    fn exclusive<T, F>(&self, location: &'static str, op: F) -> Result<T, ConfigEditorError>
    where
        F: FnOnce() -> Result<T, ConfigEditorError>,
    {
        let _in_proc_guard = self.op_lock.lock().map_err(|_| {
            ConfigEditorError::new(
                ConfigEditorErrorCode::IoError,
                "unpoisoned ConfigEditorService operation mutex",
                "operation mutex was poisoned",
                location,
            )
        })?;
        self.ensure_open(location)?;

        let profile_lock_target = self.profile_context.dir().join("package.json");
        let home_lock_target = self.home_patch_path();
        let lock_opts = self.options.lock_options;

        with_file_lock(
            &profile_lock_target,
            lock_opts,
            location,
            |err| ConfigEditorError::from_host_fs(err, location),
            || {
                with_file_lock(
                    &home_lock_target,
                    lock_opts,
                    location,
                    |err| ConfigEditorError::from_host_fs(err, location),
                    op,
                )
            },
        )
    }

    /// Reconcile the Loader with current patch files and confirm `entry` keeps its identity
    /// (`upstream/dsh/packages/boot/config-editor/src/index.ts:270-276`).
    fn synchronize(
        &self,
        entry: &LoaderEntrySnapshot,
        location: &'static str,
    ) -> Result<(Vec<PatchOp>, LoaderEntrySnapshot), ConfigEditorError> {
        let before_entries = self.addressable_snapshots(location)?;
        if !contains_entry_instance(&before_entries, entry) {
            return Err(ConfigEditorError::entry_unavailable(location));
        }
        let patches = self.read_profile_patches(None, location)?;
        self.call_reconcile(&patches, &[], location)?;
        let after_entries = self.addressable_snapshots(location)?;
        let Some(fresh) = find_entry_instance(after_entries, entry) else {
            return Err(ConfigEditorError::entry_changed_during_reload(location));
        };
        Ok((patches, fresh))
    }

    /// Validate, round-trip, check overrides, atomically write (`0o600`), reconcile, and roll
    /// back on rejection (`upstream/dsh/packages/boot/config-editor/src/index.ts:290-361`).
    fn commit<F>(
        &self,
        before_patches: &[PatchOp],
        expected: &BTreeMap<String, BTreeMap<String, ConfigValue>>,
        home: Option<&HomeLayer>,
        location: &'static str,
        rewrite: F,
    ) -> Result<(), ConfigEditorError>
    where
        F: FnOnce(&mut Vec<ConfigValue>, &[PatchOp]) -> Result<(), ConfigEditorError>,
    {
        let (target, layer_label) = if home.is_some() {
            (self.home_patch_path(), "home")
        } else {
            (self.document_path().to_path_buf(), "profile")
        };

        let existing = self.read_optional_text(&target, location)?;
        let before = existing.unwrap_or_else(|| "[]\n".to_owned());

        let root_val = parse_yaml_bounded(layer_label, &before, self.options.yaml_limits)
            .map_err(|err| redact_patch_parse_error(layer_label, &err, location))?;
        let mut items = match root_val {
            ConfigValue::Seq(seq) => seq,
            other => {
                return Err(ConfigEditorError::invalid_patch(
                    format!("{layer_label} patch must be a YAML sequence"),
                    format!("root YAML kind={}", other.kind_name()),
                    location,
                ));
            }
        };
        let existing_rows = parse_patches_yaml(layer_label, &before, self.options.yaml_limits)
            .map_err(|err| redact_patch_parse_error(layer_label, &err, location))?;
        if items.len() > self.options.editor_limits.max_patches {
            return Err(ConfigEditorError::limit_exceeded(
                "patch items",
                items.len(),
                self.options.editor_limits.max_patches,
                location,
            ));
        }

        rewrite(&mut items, &existing_rows)?;

        if items.len() > self.options.editor_limits.max_patches {
            return Err(ConfigEditorError::limit_exceeded(
                "patch items",
                items.len(),
                self.options.editor_limits.max_patches,
                location,
            ));
        }

        let text = render_patch_sequence_yaml(&items, self.options.yaml_limits)?;

        // Mandatory round-trip verification via harness-config before touching disk.
        let reparsed_val = parse_yaml_bounded(layer_label, &text, self.options.yaml_limits)
            .map_err(|err| redact_patch_parse_error(layer_label, &err, location))?;
        if reparsed_val != ConfigValue::Seq(items) {
            return Err(ConfigEditorError::invalid_patch(
                "exact YAML round-trip equality for rendered patch sequence",
                "rendered YAML did not round-trip identically",
                location,
            ));
        }
        let edited = parse_patches_yaml(layer_label, &text, self.options.yaml_limits)
            .map_err(|err| redact_patch_parse_error(layer_label, &err, location))?;

        let patches = if let Some(home_layer) = home {
            let prefix_len = home_layer
                .prefix
                .len()
                .checked_add(home_layer.patches.len())
                .ok_or_else(|| {
                    ConfigEditorError::arithmetic_overflow("home prefix length", location)
                })?;
            let mut prefix = Vec::with_capacity(prefix_len);
            prefix.extend(home_layer.prefix.iter().cloned());
            prefix.extend(home_layer.patches.iter().cloned());

            let current_composed = self.read_profile_patches(None, location)?;
            let current_file = self.read_optional_text(&target, location)?;
            if current_composed != before_patches
                || current_file.as_deref() != Some(before.as_str())
                || before_patches.get(..prefix.len()) != Some(prefix.as_slice())
            {
                return Err(ConfigEditorError::config_changed_during_edit(location));
            }

            let suffix = before_patches.get(prefix.len()..).unwrap_or(&[]);
            let next_len = home_layer
                .prefix
                .len()
                .checked_add(edited.len())
                .and_then(|n| n.checked_add(suffix.len()))
                .ok_or_else(|| {
                    ConfigEditorError::arithmetic_overflow("composed patch count", location)
                })?;
            if next_len > self.options.editor_limits.max_patches {
                return Err(ConfigEditorError::limit_exceeded(
                    "patches",
                    next_len,
                    self.options.editor_limits.max_patches,
                    location,
                ));
            }
            let mut next_patches = Vec::with_capacity(next_len);
            next_patches.extend(home_layer.prefix.iter().cloned());
            next_patches.extend(edited);
            next_patches.extend(suffix.iter().cloned());
            next_patches
        } else {
            self.read_profile_patches(Some(&edited), location)?
        };

        let composed = apply_entry_patches(&[], std::slice::from_ref(&patches));
        let effective = flatten_entries_with_limits(&composed.entries, self.options.editor_limits)?;
        for (id, expected_cfg) in expected {
            let actual_cfg = effective
                .iter()
                .find(|row| row.id.as_deref() == Some(id.as_str()))
                .and_then(|row| row.config.as_ref())
                .and_then(|val| match val {
                    ConfigValue::Map(map) => Some(map),
                    _ => None,
                });
            let matches_expected = match actual_cfg {
                Some(actual) => actual == expected_cfg,
                None => expected_cfg.is_empty(),
            };
            if !matches_expected {
                return Err(ConfigEditorError::overridden(id));
            }
        }

        let _ = reject_symlink_file(&target, location)
            .map_err(|err| ConfigEditorError::from_host_fs(err, location))?;
        let Some(parent) = target.parent().filter(|p| !p.as_os_str().is_empty()) else {
            return Err(ConfigEditorError::new(
                ConfigEditorErrorCode::IoError,
                "patch path with non-empty parent directory",
                "parent=none",
                location,
            ));
        };

        write_owner_only_atomic(&target, parent, text.as_bytes(), location)
            .map_err(|err| ConfigEditorError::from_host_fs(err, location))?;

        let required_ids: Vec<String> = expected.keys().cloned().collect();
        if let Err(reconcile_err) = self.call_reconcile(&patches, &required_ids, location) {
            let current_on_disk = self.read_optional_text(&target, location);
            let unchanged = matches!(current_on_disk, Ok(Some(ref disk)) if disk == &text);
            if !unchanged {
                return Err(ConfigEditorError::external_modification(
                    layer_label,
                    location,
                ));
            }

            let _ = reject_symlink_file(&target, location)
                .map_err(|err| ConfigEditorError::from_host_fs(err, location))?;
            write_owner_only_atomic(&target, parent, before.as_bytes(), location)
                .map_err(|err| ConfigEditorError::from_host_fs(err, location))?;

            if let Err(restore_err) = self.call_reconcile(before_patches, &[], location) {
                self.call_warn_restore_failed(
                    "Prior profile patches did not reconcile after a rejected write",
                    &restore_err,
                );
            }
            return Err(reconcile_err);
        }

        Ok(())
    }

    fn load_layers(&self, location: &'static str) -> Result<LoadedLayers, ConfigEditorError> {
        let bundle_layers = self.call_bundle_layers(location)?;
        let profile_patches =
            self.read_optional_patches(self.document_path(), "profile", location)?;
        let home_patches =
            self.read_optional_patches(&self.home_patch_path(), "home", location)?;

        let mut prefix_len: usize = 0;
        for layer in &bundle_layers {
            prefix_len = prefix_len.checked_add(layer.len()).ok_or_else(|| {
                ConfigEditorError::arithmetic_overflow("bundle patch count", location)
            })?;
            if prefix_len > self.options.editor_limits.max_patches {
                return Err(ConfigEditorError::limit_exceeded(
                    "patches",
                    prefix_len,
                    self.options.editor_limits.max_patches,
                    location,
                ));
            }
        }
        prefix_len = prefix_len
            .checked_add(profile_patches.len())
            .ok_or_else(|| {
                ConfigEditorError::arithmetic_overflow("prefix patch count", location)
            })?;
        let total_len = prefix_len
            .checked_add(home_patches.len())
            .ok_or_else(|| ConfigEditorError::arithmetic_overflow("total patch count", location))?;
        if total_len > self.options.editor_limits.max_patches {
            return Err(ConfigEditorError::limit_exceeded(
                "patches",
                total_len,
                self.options.editor_limits.max_patches,
                location,
            ));
        }

        let mut prefix = Vec::with_capacity(prefix_len);
        for layer in &bundle_layers {
            prefix.extend(layer.iter().cloned());
        }
        prefix.extend(profile_patches.iter().cloned());

        let mut prefix_and_home = Vec::with_capacity(total_len);
        prefix_and_home.extend(prefix.iter().cloned());
        prefix_and_home.extend(home_patches.iter().cloned());

        let index = PatchOwnershipIndex::from_patches_with_limits(
            &prefix_and_home,
            self.options.editor_limits,
        )?;

        Ok(LoadedLayers {
            bundle_layers,
            profile_patches,
            home_patches,
            prefix,
            index,
        })
    }

    fn read_profile_patches(
        &self,
        profile_override: Option<&[PatchOp]>,
        location: &'static str,
    ) -> Result<Vec<PatchOp>, ConfigEditorError> {
        let bundle_layers = self.call_bundle_layers(location)?;
        let profile_patches = match profile_override {
            Some(patches) => patches.to_vec(),
            None => self.read_optional_patches(self.document_path(), "profile", location)?,
        };
        let home_patches =
            self.read_optional_patches(&self.home_patch_path(), "home", location)?;

        let mut overlay_layers = Vec::new();
        for overlay_path in self.profile_context.overlay_paths() {
            let patches = self.read_required_overlay_patches(overlay_path, location)?;
            overlay_layers.push(patches);
        }
        overlay_layers.extend(self.call_overlay_layers(location)?);

        let composed = compose_profile_patches_with_limit(
            &self.options.bin_name,
            &self.profile_context,
            ProfilePatchLayers {
                bundle_layers: &bundle_layers,
                profile: &profile_patches,
                home: &home_patches,
                overlay_layers: &overlay_layers,
            },
            self.options.editor_limits.max_patches,
        )?;
        Ok(composed.patches)
    }

    fn read_optional_text(
        &self,
        path: &Path,
        location: &'static str,
    ) -> Result<Option<String>, ConfigEditorError> {
        let Some(bytes) = read_bounded_file(path, self.options.yaml_limits.max_bytes, location)
            .map_err(|err| ConfigEditorError::from_host_fs(err, location))?
        else {
            return Ok(None);
        };
        let text = String::from_utf8(bytes).map_err(|err| {
            ConfigEditorError::new(
                ConfigEditorErrorCode::IoError,
                "valid UTF-8 patch file",
                format!("invalid UTF-8 at byte {}", err.utf8_error().valid_up_to()),
                location,
            )
        })?;
        Ok(Some(text))
    }

    fn read_optional_patches(
        &self,
        path: &Path,
        label: &'static str,
        location: &'static str,
    ) -> Result<Vec<PatchOp>, ConfigEditorError> {
        let Some(text) = self.read_optional_text(path, location)? else {
            return Ok(Vec::new());
        };
        parse_patches_yaml(label, &text, self.options.yaml_limits)
            .map_err(|err| redact_patch_parse_error(label, &err, location))
    }

    fn read_required_overlay_patches(
        &self,
        path: &Path,
        location: &'static str,
    ) -> Result<Vec<PatchOp>, ConfigEditorError> {
        let Some(text) = self.read_optional_text(path, location)? else {
            return Err(ConfigEditorError::new(
                ConfigEditorErrorCode::IoError,
                "existing command-line overlay patch file",
                "overlay_file=missing",
                location,
            ));
        };
        parse_patches_yaml("overlay", &text, self.options.yaml_limits)
            .map_err(|err| redact_patch_parse_error("overlay", &err, location))
    }

    fn addressable_snapshots(
        &self,
        location: &'static str,
    ) -> Result<Vec<LoaderEntrySnapshot>, ConfigEditorError> {
        let raw = self.call_entries(location)?;
        let candidates: Vec<EntryCandidate> = raw
            .iter()
            .map(|snap| {
                EntryCandidate::new(
                    snap.id.clone(),
                    snap.name.clone(),
                    snap.parent_is_include,
                )
            })
            .collect();
        let addressable =
            addressable_entries_with_limits(&candidates, self.options.editor_limits)?;
        let allowed_ids: BTreeSet<String> = addressable.into_iter().map(|e| e.id).collect();
        Ok(raw
            .into_iter()
            .filter(|snap| {
                snap.parent_is_include
                    && snap
                        .id
                        .as_deref()
                        .is_some_and(|id| allowed_ids.contains(id))
            })
            .collect())
    }

    fn ensure_open(&self, location: &'static str) -> Result<(), ConfigEditorError> {
        if self.is_closed() {
            return Err(ConfigEditorError::closed(location));
        }
        Ok(())
    }

    fn call_entries(
        &self,
        location: &'static str,
    ) -> Result<Vec<LoaderEntrySnapshot>, ConfigEditorError> {
        catch_unwind(AssertUnwindSafe(|| self.snapshot_provider.entries())).map_err(|_| {
            ConfigEditorError::callback_panicked(
                ConfigEditorErrorCode::ValidationFailed,
                "LoaderSnapshotProvider::entries",
                location,
            )
        })?
    }

    fn call_bundle_layers(
        &self,
        location: &'static str,
    ) -> Result<Vec<Vec<PatchOp>>, ConfigEditorError> {
        catch_unwind(AssertUnwindSafe(|| self.snapshot_provider.bundle_layers())).map_err(|_| {
            ConfigEditorError::callback_panicked(
                ConfigEditorErrorCode::ValidationFailed,
                "LoaderSnapshotProvider::bundle_layers",
                location,
            )
        })?
    }

    fn call_overlay_layers(
        &self,
        location: &'static str,
    ) -> Result<Vec<Vec<PatchOp>>, ConfigEditorError> {
        catch_unwind(AssertUnwindSafe(|| self.snapshot_provider.overlay_layers())).map_err(|_| {
            ConfigEditorError::callback_panicked(
                ConfigEditorErrorCode::ValidationFailed,
                "LoaderSnapshotProvider::overlay_layers",
                location,
            )
        })?
    }

    fn call_validate_active_config(
        &self,
        entry: &LoaderEntrySnapshot,
        next_config: &BTreeMap<String, ConfigValue>,
        location: &'static str,
    ) -> Result<(), ConfigEditorError> {
        catch_unwind(AssertUnwindSafe(|| {
            self.snapshot_provider
                .validate_active_config(entry, next_config)
        }))
        .map_err(|_| {
            ConfigEditorError::callback_panicked(
                ConfigEditorErrorCode::ValidationFailed,
                "LoaderSnapshotProvider::validate_active_config",
                location,
            )
        })?
    }

    fn call_reconcile(
        &self,
        patches: &[PatchOp],
        required_ids: &[String],
        location: &'static str,
    ) -> Result<(), ConfigEditorError> {
        catch_unwind(AssertUnwindSafe(|| {
            self.reconciler.reconcile(patches, required_ids)
        }))
        .map_err(|_| {
            ConfigEditorError::callback_panicked(
                ConfigEditorErrorCode::ReconcileFailed,
                "ProfileReconciler::reconcile",
                location,
            )
        })?
    }

    fn call_warn_restore_failed(&self, message: &str, err: &ConfigEditorError) {
        let _ = catch_unwind(AssertUnwindSafe(|| {
            self.reconciler.warn_restore_reconcile_failed(message, err);
        }));
    }
}

fn contains_entry_instance(
    entries: &[LoaderEntrySnapshot],
    target: &LoaderEntrySnapshot,
) -> bool {
    entries.iter().any(|candidate| {
        candidate.instance_id == target.instance_id
            && candidate.id == target.id
            && candidate.name == target.name
    })
}

fn find_entry_instance(
    entries: Vec<LoaderEntrySnapshot>,
    target: &LoaderEntrySnapshot,
) -> Option<LoaderEntrySnapshot> {
    entries.into_iter().find(|candidate| {
        candidate.instance_id == target.instance_id
            && candidate.id == target.id
            && candidate.name == target.name
    })
}

fn validate_required_string(
    field: &str,
    value: &str,
    max_bytes: usize,
    location: &'static str,
) -> Result<(), ConfigEditorError> {
    if value.trim().is_empty() {
        return Err(ConfigEditorError::empty_field(field, location));
    }
    if value.len() > max_bytes {
        return Err(ConfigEditorError::input_too_large(
            field,
            value.len(),
            max_bytes,
            location,
        ));
    }
    if value.as_bytes().contains(&0) {
        return Err(ConfigEditorError::contains_nul(field, location));
    }
    Ok(())
}

/// Redact `harness-config` YAML parse errors so malformed patch contents (which may include
/// secret config values) are never echoed into `ConfigEditorError`.
fn redact_patch_parse_error(
    label: &'static str,
    err: &HarnessError,
    location: &'static str,
) -> ConfigEditorError {
    ConfigEditorError::invalid_patch(
        format!("valid YAML 1.2 patch sequence in {label} patch"),
        format!("parse_error_code={:?} (content redacted)", err.code),
        location,
    )
}
