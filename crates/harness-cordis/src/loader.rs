//! Static entry-tree `Loader` with topological `Inject` DAG loading, cycle detection,
//! atomic failure rollback, monotonic capability attenuation, and idempotent reverse unload.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/vendor/loader/src/config/entry.ts` (`EntryOptions`, `Entry`: `id`, `name`,
//!     `disabled`, `inject`, nested group disabled propagation)
//!   - `upstream/dsh/vendor/loader/src/config/group.ts` (`EntryGroup`: owned child entries & nested
//!     subgroups)
//!   - `upstream/dsh/vendor/loader/src/config/tree.ts` (`EntryTree.sep = ':'`, `root`, `resolve()`)
//!   - `upstream/dsh/vendor/loader/src/config/utils.ts` (`validateOptions` required/type checks)
//!   - `upstream/dsh/vendor/loader/src/index.ts` (`Loader` class, merging entry `inject` into fiber)
//!   - `upstream/dsh/vendor/cordis/src/registry.ts` (`Inject`, `Plugin`, `RegistryService`)
//!   - `upstream/dsh/vendor/cordis/src/fiber.ts` (`FiberHandle`, LIFO disposal)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/packages.txt:15-30` (`caps = []` deny-by-default, explicit `Grant`,
//!     monotonic capability bounds)
//!   - `upstream/blood-guide/effects.txt:16,52-63` (`provide` dependency sorting & LIFO unwinding /
//!     `errdefer` rollback on failure)
//!   - `upstream/blood-guide/ownership.txt:42-48` (explicit resource consumption, Invariant #4)
//!   - `docs/blood-design.md` §1, §2, §4 & `docs/cordis-subset.md` §9 (M1 topological load strategy)
//! - **Own design (`own-design`)**:
//!   - Static Rust `Entry` carrying `Arc<dyn Plugin>` replaces JS dynamic `import()` / `ModuleLoader`
//!     (`vendor/loader/src/internal.ts`, `resolve.ts` deferred — recorded in `known_differences`).
//!   - Compile-time / pre-mount topological sort (Kahn's DAG algorithm + DFS cycle extraction) per
//!     `docs/cordis-subset.md` §9, rejecting cycles and missing dependencies before any plugin
//!     mounts (no runtime `PENDING` waiting).
//!   - Atomic batch load with reverse-order rollback on any mount error, plus monotonic capability
//!     attenuation ensuring granted caps never exceed the parent `Context::gate()` (Invariant #2).
//!   - Idempotent `Loader::unload()` disposing all mounted fibers in reverse mount order (Invariant #4).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::Arc;

use harness_caps::{Cap, Grant};
use harness_types::{ErrorCode, HarnessError};

use crate::context::Context;
use crate::fiber::{aggregate_disposal_errors, FiberHandle};
use crate::registry::{Inject, Plugin};
use crate::utils::normalize_service_name;

/// Nested entry id path separator mirroring `EntryTree.sep = ':'`
/// (`upstream/dsh/vendor/loader/src/config/tree.ts:81`).
pub const ENTRY_ID_SEP: &str = ":";

/// Static plugin entry node inside an [`EntryGroup`].
///
/// Mirrors `EntryOptions` & `Entry` (`upstream/dsh/vendor/loader/src/config/entry.ts:10-46`),
/// extended with Blood `declared_caps` / `grants` and a static Rust `Arc<dyn Plugin>` (`own-design`).
#[derive(Clone)]
pub struct Entry {
    id: String,
    name: String,
    disabled: bool,
    inject: Inject,
    provide: Vec<String>,
    declared_caps: Vec<Cap>,
    grants: Vec<Grant>,
    plugin: Arc<dyn Plugin>,
}

impl fmt::Debug for Entry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Entry")
            .field("id", &self.id)
            .field("name", &self.name)
            .field("disabled", &self.disabled)
            .field("inject", &self.inject)
            .field("provide", &self.provide)
            .field("declared_caps", &self.declared_caps)
            .field("grants", &self.grants)
            .finish()
    }
}

impl Entry {
    /// Create a static loader entry backed by `plugin`.
    ///
    /// Inherits `name` from `plugin.name()` and starts with `disabled = false`, empty entry-level
    /// `inject`/`provide`/`declared_caps` (merged with the plugin's own metadata at load time), and
    /// empty `grants` (`caps = []`, deny-by-default per Invariant #2).
    pub fn new<P: Plugin>(id: impl Into<String>, plugin: P) -> Self {
        Self::from_arc(id, Arc::new(plugin))
    }

    /// Create a static loader entry from a pre-boxed `Arc<dyn Plugin>`.
    pub fn from_arc(id: impl Into<String>, plugin: Arc<dyn Plugin>) -> Self {
        let name = plugin.name().to_owned();
        Self {
            id: id.into(),
            name,
            disabled: false,
            inject: Inject::empty(),
            provide: Vec::new(),
            declared_caps: Vec::new(),
            grants: Vec::new(),
            plugin,
        }
    }

    /// Override the display/plugin name of this entry (mirrors `EntryOptions.name`).
    pub fn with_name(mut self, name: impl Into<String>) -> Self {
        self.name = name.into();
        self
    }

    /// Mark this entry as disabled so [`Loader::load`] skips it (mirrors `EntryOptions.disabled`).
    pub fn with_disabled(mut self, disabled: bool) -> Self {
        self.disabled = disabled;
        self
    }

    /// Attach entry-level [`Inject`] service dependencies (merged with `plugin.inject()` at load
    /// time, matching `upstream/dsh/vendor/loader/src/index.ts:146`).
    pub fn with_inject(mut self, inject: Inject) -> Self {
        self.inject = inject;
        self
    }

    /// Declare additional service names provided by this entry (merged with `plugin.provide()`).
    pub fn with_provide<I, S>(mut self, names: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.provide.extend(names.into_iter().map(Into::into));
        self
    }

    /// Declare additional host capabilities required by this entry (`own-design`, Invariant #2).
    pub fn with_declared_caps(mut self, caps: impl IntoIterator<Item = Cap>) -> Self {
        self.declared_caps.extend(caps);
        self
    }

    /// Attach explicitly approved [`Grant`] entries for mounting this entry (`own-design`,
    /// Invariant #2). Subject to monotonic attenuation against the loader's parent `Context::gate()`.
    pub fn with_grants(mut self, grants: impl IntoIterator<Item = Grant>) -> Self {
        self.grants.extend(grants);
        self
    }

    /// Local entry id within its containing [`EntryGroup`].
    pub fn id(&self) -> &str {
        &self.id
    }

    /// Entry display/plugin name.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Whether this entry is directly disabled.
    pub const fn is_disabled(&self) -> bool {
        self.disabled
    }

    /// Entry-level [`Inject`] declaration (prior to merging with `plugin.inject()`).
    pub fn inject(&self) -> &Inject {
        &self.inject
    }

    /// Entry-level declared `provide` list (prior to merging with `plugin.provide()`).
    pub fn provide(&self) -> &[String] {
        &self.provide
    }

    /// Entry-level declared capabilities (prior to merging with `plugin.declared_caps()`).
    pub fn declared_caps(&self) -> &[Cap] {
        &self.declared_caps
    }

    /// Explicit grants configured for this entry.
    pub fn grants(&self) -> &[Grant] {
        &self.grants
    }

    fn effective_inject(&self) -> Result<BTreeMap<String, Option<String>>, HarnessError> {
        let mut merged = self.plugin.inject().resolve()?;
        let entry_inject = self.inject.resolve()?;
        for (name, intercept) in entry_inject {
            merged.insert(name, intercept);
        }
        Ok(merged)
    }

    fn effective_provide(&self) -> Result<Vec<String>, HarnessError> {
        let mut set = BTreeSet::new();
        for raw in self.plugin.provide().iter().chain(self.provide.iter()) {
            set.insert(normalize_service_name(raw)?);
        }
        Ok(set.into_iter().collect())
    }

    fn effective_declared_caps(&self) -> Vec<Cap> {
        let mut set = BTreeSet::new();
        for cap in self
            .plugin
            .declared_caps()
            .into_iter()
            .chain(self.declared_caps.iter().copied())
        {
            set.insert(cap);
        }
        set.into_iter().collect()
    }
}

/// Child node inside an [`EntryGroup`]: either a leaf plugin [`Entry`] or a nested [`EntryGroup`].
#[derive(Debug, Clone)]
pub enum EntryNode {
    /// Leaf static plugin entry.
    Entry(Entry),
    /// Nested subgroup whose children inherit its id prefix (`group:child`) and disabled state.
    Group(EntryGroup),
}

/// Ordered group of loader entries and nested subgroups.
///
/// Mirrors `class EntryGroup` & `class Group` (`upstream/dsh/vendor/loader/src/config/group.ts`).
#[derive(Debug, Clone, Default)]
pub struct EntryGroup {
    id: String,
    disabled: bool,
    nodes: Vec<EntryNode>,
}

impl EntryGroup {
    /// Create the root entry group (empty id prefix).
    pub fn root() -> Self {
        Self::default()
    }

    /// Create a named nested entry group.
    pub fn new(id: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            disabled: false,
            nodes: Vec::new(),
        }
    }

    /// Mark this group as disabled; all descendant entries are skipped during load
    /// (matching ancestor disabled propagation in `upstream/dsh/vendor/loader/src/config/entry.ts:89-99`).
    pub fn with_disabled(mut self, disabled: bool) -> Self {
        self.disabled = disabled;
        self
    }

    /// Append a leaf [`Entry`] (builder style).
    pub fn with_entry(mut self, entry: Entry) -> Self {
        self.nodes.push(EntryNode::Entry(entry));
        self
    }

    /// Append a nested [`EntryGroup`] (builder style).
    pub fn with_group(mut self, group: EntryGroup) -> Self {
        self.nodes.push(EntryNode::Group(group));
        self
    }

    /// Append a leaf [`Entry`] in place.
    pub fn add_entry(&mut self, entry: Entry) -> &mut Self {
        self.nodes.push(EntryNode::Entry(entry));
        self
    }

    /// Append a nested [`EntryGroup`] in place.
    pub fn add_group(&mut self, group: EntryGroup) -> &mut Self {
        self.nodes.push(EntryNode::Group(group));
        self
    }

    /// Local group identifier (`""` for root group).
    pub fn id(&self) -> &str {
        &self.id
    }

    /// Whether this group is directly disabled.
    pub const fn is_disabled(&self) -> bool {
        self.disabled
    }

    /// Direct child nodes in declaration order.
    pub fn nodes(&self) -> &[EntryNode] {
        &self.nodes
    }

    fn resolve_path<'a>(&'a self, segments: &[&str]) -> Option<&'a Entry> {
        let (head, tail) = segments.split_first()?;
        for node in &self.nodes {
            match node {
                EntryNode::Entry(entry) if tail.is_empty() && entry.id == *head => {
                    return Some(entry);
                }
                EntryNode::Group(group) if !tail.is_empty() && group.id == *head => {
                    if let Some(found) = group.resolve_path(tail) {
                        return Some(found);
                    }
                }
                _ => {}
            }
        }
        None
    }
}

/// Internal adapter forwarding `Plugin::apply` while exposing entry-merged `name`, `inject`,
/// `provide`, and `declared_caps` (`own-design`, matching `index.ts:146` inject merge).
struct EntryPluginAdapter {
    name: String,
    inject: Inject,
    provide: Vec<String>,
    declared_caps: Vec<Cap>,
    inner: Arc<dyn Plugin>,
}

impl Plugin for EntryPluginAdapter {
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

    fn apply(&self, ctx: &Context) -> Result<(), HarnessError> {
        self.inner.apply(ctx)
    }
}

struct FlattenedEntry<'a> {
    full_id: String,
    entry: &'a Entry,
    inject: BTreeMap<String, Option<String>>,
    provide: Vec<String>,
    declared_caps: Vec<Cap>,
}

struct LoadedEntry {
    full_id: String,
    fiber: FiberHandle,
}

/// Static Cordis entry-tree loader with topological DAG mounting, atomic rollback, monotonic
/// capability attenuation, and idempotent reverse unloading.
///
/// Mirrors `EntryTree` & `Loader` (`upstream/dsh/vendor/loader/src/config/tree.ts`,
/// `upstream/dsh/vendor/loader/src/index.ts`) combined with the M1 topological loading policy
/// (`docs/cordis-subset.md` §9).
#[must_use = "Loader owns mounted plugin fibers; call unload() explicitly before dropping"]
pub struct Loader {
    ctx: Context,
    root: EntryGroup,
    loaded: Vec<LoadedEntry>,
}

impl fmt::Debug for Loader {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Loader")
            .field("root", &self.root)
            .field("loaded_ids", &self.loaded_ids())
            .finish()
    }
}

impl Loader {
    /// Create an empty [`Loader`] targeting `ctx`.
    pub fn new(ctx: Context) -> Self {
        Self::with_root(ctx, EntryGroup::root())
    }

    /// Create a [`Loader`] initialized with a pre-constructed root [`EntryGroup`].
    pub fn with_root(ctx: Context, root: EntryGroup) -> Self {
        Self {
            ctx,
            root,
            loaded: Vec::new(),
        }
    }

    /// Target parent [`Context`] under which entries are mounted.
    pub fn ctx(&self) -> &Context {
        &self.ctx
    }

    /// Inspect the root [`EntryGroup`].
    pub fn root(&self) -> &EntryGroup {
        &self.root
    }

    /// Mutably borrow the root [`EntryGroup`] to add entries or subgroups before [`Loader::load`].
    pub fn root_mut(&mut self) -> &mut EntryGroup {
        &mut self.root
    }

    /// Add a leaf [`Entry`] directly to the root group.
    pub fn add_entry(&mut self, entry: Entry) -> &mut Self {
        self.root.add_entry(entry);
        self
    }

    /// Add a nested [`EntryGroup`] directly to the root group.
    pub fn add_group(&mut self, group: EntryGroup) -> &mut Self {
        self.root.add_group(group);
        self
    }

    /// Resolve a configured entry by full `:`-separated id (mirrors `EntryTree.resolve` in
    /// `upstream/dsh/vendor/loader/src/config/tree.ts:138`).
    ///
    /// When the root [`EntryGroup`] carries a non-empty id (constructed via `EntryGroup::new(...)`
    /// and passed to [`Loader::with_root`]), `full_id` must begin with that root id prefix
    /// (`"<root_id>:<child_id>"`).
    pub fn resolve(&self, full_id: &str) -> Option<&Entry> {
        if full_id.is_empty() {
            return None;
        }
        let segments: Vec<&str> = full_id.split(ENTRY_ID_SEP).collect();
        if self.root.id.is_empty() {
            self.root.resolve_path(&segments)
        } else {
            let (first, rest) = segments.split_first()?;
            if *first != self.root.id || rest.is_empty() {
                return None;
            }
            self.root.resolve_path(rest)
        }
    }

    /// Returns `true` if this loader currently holds mounted plugin fibers.
    pub fn is_loaded(&self) -> bool {
        !self.loaded.is_empty()
    }

    /// Mounted entry full IDs in topological mount order.
    pub fn loaded_ids(&self) -> Vec<&str> {
        self.loaded.iter().map(|e| e.full_id.as_str()).collect()
    }

    /// Look up the live [`FiberHandle`] for a mounted entry by full id.
    pub fn fiber_of(&self, full_id: &str) -> Option<&FiberHandle> {
        self.loaded
            .iter()
            .find(|e| e.full_id == full_id)
            .map(|e| &e.fiber)
    }

    /// Validate the entry tree, verify every `Inject` dependency is satisfied (either by another
    /// active entry or already present in `self.ctx`), detect cycles, and return the deterministic
    /// topological mount order of active entry full IDs without mutating the runtime.
    pub fn plan(&self) -> Result<Vec<String>, HarnessError> {
        let (flattened, order) = self.build_plan()?;
        Ok(order
            .into_iter()
            .map(|idx| flattened[idx].full_id.clone())
            .collect())
    }

    /// Topologically sort and mount all active entries into `self.ctx`.
    ///
    /// Guarantees:
    /// - Providers mount strictly before any entry that injects their services (`cordis-subset.md` §9).
    /// - Missing dependencies reject with `HarnessError(NotFound)` naming missing service(s) and requester(s).
    /// - Cyclic dependencies reject with `HarnessError(InvalidInput)` naming the cycle members.
    /// - Capability grants exceeding `self.ctx.gate()` or missing `declared_caps` reject with
    ///   `HarnessError(CapabilityDenied)` without running `apply()` (Invariant #2).
    /// - If any entry fails to mount, all previously mounted entries are disposed in reverse order
    ///   (LIFO), restoring the service registry to its pre-load state (Invariant #4).
    pub fn load(&mut self) -> Result<Vec<String>, HarnessError> {
        if !self.loaded.is_empty() {
            return Err(HarnessError::new(
                ErrorCode::InvalidState,
                "unloaded Loader (no active mounted entries)",
                format!("Loader already has {} mounted entries: {:?}", self.loaded.len(), self.loaded_ids()),
                "harness-cordis::loader::Loader::load",
                "call `loader.unload()` before calling `loader.load()` again",
            ));
        }

        let (flattened, order) = self.build_plan()?;

        // Pre-flight monotonic capability attenuation & declared_caps verification (Invariant #2):
        // reject any over-privileged or ungranted entry before mounting ANY entry so an invalid
        // manifest produces zero side effects. `ctx.plugin_with_grants` also enforces this as
        // defense-in-depth at mount time.
        for &idx in &order {
            let item = &flattened[idx];
            let entry_gate =
                harness_caps::CapabilityGate::from_grants(item.full_id.clone(), item.entry.grants.iter().cloned());
            for cap in entry_gate.granted_caps() {
                self.ctx.gate().check(cap).map_err(|_| {
                    HarnessError::new(
                        ErrorCode::CapabilityDenied,
                        format!(
                            "parent context `{}` to hold Cap::{cap} before delegating it to entry `{}`",
                            self.ctx.gate().subject(),
                            item.full_id
                        ),
                        format!(
                            "Loader attempted to grant Cap::{cap} to entry `{}` exceeding parent `{}` caps {:?}",
                            item.full_id,
                            self.ctx.gate().subject(),
                            self.ctx.gate().granted_caps()
                        ),
                        "harness-cordis::loader::Loader::load (Invariant #2 / monotonic capability attenuation)",
                        format!(
                            "only grant capabilities authorized on parent context `{}`",
                            self.ctx.gate().subject()
                        ),
                    )
                })?;
            }
            for &cap in &item.declared_caps {
                entry_gate.check(cap).map_err(|_| {
                    HarnessError::new(
                        ErrorCode::CapabilityDenied,
                        format!(
                            "approved Grant covering declared Cap::{cap} for entry `{}`",
                            item.full_id
                        ),
                        format!(
                            "entry `{}` declares Cap::{cap} without an approved Grant (granted caps: {:?})",
                            item.full_id,
                            entry_gate.granted_caps()
                        ),
                        "harness-cordis::loader::Loader::load (Invariant #2 / deny-by-default)",
                        format!(
                            "attach an approved Grant covering Cap::{cap} to entry `{}` via `Entry::with_grants`",
                            item.full_id
                        ),
                    )
                })?;
            }
        }

        let mut mounted: Vec<LoadedEntry> = Vec::with_capacity(order.len());

        for idx in order {
            let item = &flattened[idx];
            let mut merged_inject = Inject::empty();
            for (dep_name, intercept) in &item.inject {
                merged_inject = match intercept {
                    Some(cfg) => merged_inject.with_intercept(dep_name.clone(), cfg.clone()),
                    None => merged_inject.require(dep_name.clone()),
                };
            }

            let adapter = EntryPluginAdapter {
                name: item.entry.name.clone(),
                inject: merged_inject,
                provide: item.provide.clone(),
                declared_caps: item.declared_caps.clone(),
                inner: Arc::clone(&item.entry.plugin),
            };

            match self
                .ctx
                .plugin_with_grants(adapter, item.entry.grants.iter().cloned())
            {
                Ok(fiber) => {
                    mounted.push(LoadedEntry {
                        full_id: item.full_id.clone(),
                        fiber,
                    });
                }
                Err(mut mount_err) => {
                    // Roll back every already-mounted entry in reverse order (LIFO) so the
                    // service registry and context return cleanly to their pre-load state.
                    // Never silently discard rollback disposal errors: attach them to `mount_err`.
                    let mut rollback_errors: Vec<String> = Vec::new();
                    for prev in mounted.into_iter().rev() {
                        if let Err(dispose_err) = prev.fiber.dispose() {
                            rollback_errors.push(format!("{}: {dispose_err}", prev.full_id));
                        }
                    }
                    if !rollback_errors.is_empty() {
                        mount_err.found = format!(
                            "{} [rollback disposal errors ({}): {}]",
                            mount_err.found,
                            rollback_errors.len(),
                            rollback_errors.join("; ")
                        );
                        mount_err.fix_hint = format!(
                            "{} (also fix failing rollback disposables: {})",
                            mount_err.fix_hint,
                            rollback_errors.join("; ")
                        );
                    }
                    return Err(mount_err);
                }
            }
        }

        let mounted_ids: Vec<String> = mounted.iter().map(|e| e.full_id.clone()).collect();
        self.loaded = mounted;
        Ok(mounted_ids)
    }

    /// Dispose all mounted entries in reverse mount order (LIFO).
    ///
    /// Idempotent: calling `unload()` when nothing is loaded is a no-op returning `Ok(())`.
    /// A failing disposable on one entry never blocks unloading of earlier entries; all disposal
    /// errors are aggregated into one `HarnessError { code: ErrorCode::EffectFailed, .. }`.
    pub fn unload(&mut self) -> Result<(), HarnessError> {
        if self.loaded.is_empty() {
            return Ok(());
        }
        let mut errors: Vec<(String, HarnessError)> = Vec::new();
        while let Some(entry) = self.loaded.pop() {
            if let Err(err) = entry.fiber.dispose() {
                errors.push((entry.full_id, err));
            }
        }
        aggregate_disposal_errors(
            errors,
            "harness-cordis::loader::Loader::unload (upstream: vendor/loader/src/config/group.ts:104)",
        )
    }

    fn build_plan(&self) -> Result<(Vec<FlattenedEntry<'_>>, Vec<usize>), HarnessError> {
        let mut flattened: Vec<FlattenedEntry<'_>> = Vec::new();
        let mut seen_ids: BTreeSet<String> = BTreeSet::new();

        let root_prefix = if self.root.id.is_empty() {
            None
        } else {
            validate_local_id(&self.root.id, "root group")?;
            seen_ids.insert(self.root.id.clone());
            Some(self.root.id.as_str())
        };

        self.collect_group(
            &self.root,
            root_prefix,
            self.root.disabled,
            &mut seen_ids,
            &mut flattened,
        )?;

        // Map each normalized service name provided by an active entry -> entry index.
        let mut provider_of: BTreeMap<String, usize> = BTreeMap::new();
        for (idx, item) in flattened.iter().enumerate() {
            for svc in &item.provide {
                if let Some(&existing_idx) = provider_of.get(svc) {
                    return Err(HarnessError::new(
                        ErrorCode::InvalidInput,
                        format!("unique provider for service `{svc}` inside Loader"),
                        format!(
                            "duplicate providers for service `{svc}`: `{}` and `{}`",
                            flattened[existing_idx].full_id, item.full_id
                        ),
                        "harness-cordis::loader::Loader::plan (cordis-subset.md §9)",
                        format!("remove duplicate provide declaration for `{svc}` or disable one of the conflicting entries"),
                    ));
                }
                provider_of.insert(svc.clone(), idx);
            }
        }

        // Build DAG edges (provider -> dependent) and detect missing dependencies & self-cycles.
        let n = flattened.len();
        let mut adj: Vec<BTreeSet<usize>> = vec![BTreeSet::new(); n];
        let mut in_degree: Vec<usize> = vec![0; n];
        let mut missing: Vec<String> = Vec::new();
        let mut self_cycles: Vec<(String, String)> = Vec::new();

        for (dep_idx, item) in flattened.iter().enumerate() {
            for dep_svc in item.inject.keys() {
                if let Some(&prov_idx) = provider_of.get(dep_svc) {
                    if prov_idx == dep_idx {
                        if !self.ctx.has(dep_svc)? {
                            self_cycles.push((item.full_id.clone(), dep_svc.clone()));
                        }
                    } else if adj[prov_idx].insert(dep_idx) {
                        in_degree[dep_idx] += 1;
                    }
                } else if !self.ctx.has(dep_svc)? {
                    missing.push(format!(
                        "entry `{}` (name `{}`) requires missing service `{dep_svc}`",
                        item.full_id, item.entry.name
                    ));
                }
            }
        }

        if !missing.is_empty() {
            return Err(HarnessError::new(
                ErrorCode::NotFound,
                "every entry Inject dependency provided by an active Loader entry or ancestor Context",
                missing.join("; "),
                "harness-cordis::loader::Loader::plan (cordis-subset.md §9 / vendor/loader/src/index.ts:146)",
                "add an enabled provider entry for the missing service(s) or call `ctx.provide(...)` before loading",
            ));
        }

        if let Some((entry_id, svc)) = self_cycles.into_iter().next() {
            return Err(HarnessError::new(
                ErrorCode::InvalidInput,
                "acyclic Inject dependency DAG",
                format!(
                    "cyclic Inject dependency detected: {entry_id} -> {entry_id} via service `{svc}` (cycle members: [\"{entry_id}\"])"
                ),
                "harness-cordis::loader::Loader::plan (cordis-subset.md §9)",
                format!("remove self-dependency on `{svc}` from entry `{entry_id}` or provide `{svc}` in the parent Context"),
            ));
        }

        // Deterministic Kahn's topological sort using BTreeSet (preserves declaration order on ties).
        let mut ready: BTreeSet<usize> = BTreeSet::new();
        for (idx, &deg) in in_degree.iter().enumerate() {
            if deg == 0 {
                ready.insert(idx);
            }
        }

        let mut order: Vec<usize> = Vec::with_capacity(n);
        while let Some(u) = ready.pop_first() {
            order.push(u);
            for &v in &adj[u] {
                in_degree[v] -= 1;
                if in_degree[v] == 0 {
                    ready.insert(v);
                }
            }
        }

        if order.len() < n {
            let remaining: BTreeSet<usize> = (0..n).filter(|&i| in_degree[i] > 0).collect();
            let cycle_indices = find_cycle(&remaining, &adj);
            let cycle_members: Vec<&str> = cycle_indices
                .iter()
                .map(|&i| flattened[i].full_id.as_str())
                .collect();
            let mut chain_parts: Vec<&str> = cycle_members.clone();
            if let Some(&first) = cycle_members.first() {
                chain_parts.push(first);
            }
            let chain = chain_parts.join(" -> ");
            return Err(HarnessError::new(
                ErrorCode::InvalidInput,
                "acyclic Inject dependency DAG",
                format!(
                    "cyclic Inject dependency detected: {chain} (cycle members: {cycle_members:?})"
                ),
                "harness-cordis::loader::Loader::plan (cordis-subset.md §9)",
                format!("break the Inject dependency cycle among {cycle_members:?}"),
            ));
        }

        Ok((flattened, order))
    }

    fn collect_group<'a>(
        &self,
        group: &'a EntryGroup,
        prefix: Option<&str>,
        parent_disabled: bool,
        seen_ids: &mut BTreeSet<String>,
        out: &mut Vec<FlattenedEntry<'a>>,
    ) -> Result<(), HarnessError> {
        let group_disabled = parent_disabled || group.disabled;
        for node in &group.nodes {
            match node {
                EntryNode::Entry(entry) => {
                    validate_local_id(&entry.id, "entry")?;
                    if entry.name.trim().is_empty() {
                        return Err(HarnessError::new(
                            ErrorCode::InvalidInput,
                            "non-empty entry name",
                            format!("empty name on entry `{}`", entry.id),
                            "harness-cordis::loader::validate_entry (upstream: vendor/loader/src/config/utils.ts:129)",
                            "provide a non-empty plugin/entry name",
                        ));
                    }
                    let full_id = match prefix {
                        Some(p) => format!("{p}{ENTRY_ID_SEP}{}", entry.id),
                        None => entry.id.clone(),
                    };
                    if !seen_ids.insert(full_id.clone()) {
                        return Err(HarnessError::new(
                            ErrorCode::InvalidInput,
                            format!("unique entry id `{full_id}` in Loader tree"),
                            format!("duplicate entry id `{full_id}`"),
                            "harness-cordis::loader::Loader::plan (upstream: vendor/loader/src/config/tree.ts:127)",
                            format!("assign distinct ids to entries in the same group (duplicate: `{full_id}`)"),
                        ));
                    }
                    if group_disabled || entry.disabled {
                        continue;
                    }
                    let inject = entry.effective_inject()?;
                    let provide = entry.effective_provide()?;
                    let declared_caps = entry.effective_declared_caps();
                    out.push(FlattenedEntry {
                        full_id,
                        entry,
                        inject,
                        provide,
                        declared_caps,
                    });
                }
                EntryNode::Group(subgroup) => {
                    validate_local_id(&subgroup.id, "group")?;
                    let next_prefix = match prefix {
                        Some(p) => format!("{p}{ENTRY_ID_SEP}{}", subgroup.id),
                        None => subgroup.id.clone(),
                    };
                    if !seen_ids.insert(next_prefix.clone()) {
                        return Err(HarnessError::new(
                            ErrorCode::InvalidInput,
                            format!("unique group/entry id `{next_prefix}` in Loader tree"),
                            format!("duplicate id `{next_prefix}`"),
                            "harness-cordis::loader::Loader::plan (upstream: vendor/loader/src/config/tree.ts:127)",
                            format!("assign a unique id for subgroup `{next_prefix}`"),
                        ));
                    }
                    self.collect_group(
                        subgroup,
                        Some(&next_prefix),
                        group_disabled || subgroup.disabled,
                        seen_ids,
                        out,
                    )?;
                }
            }
        }
        Ok(())
    }
}

fn validate_local_id(id: &str, kind: &str) -> Result<(), HarnessError> {
    if id.trim().is_empty() || id.contains(ENTRY_ID_SEP) {
        return Err(HarnessError::new(
            ErrorCode::InvalidInput,
            format!("non-empty {kind} id without separator '{ENTRY_ID_SEP}'"),
            format!("{id:?}"),
            "harness-cordis::loader::validate_local_id (upstream: vendor/loader/src/config/tree.ts:81)",
            format!("provide a non-empty local {kind} id that does not contain '{ENTRY_ID_SEP}'"),
        ));
    }
    Ok(())
}

/// Extract one deterministic elementary cycle from the remaining blocked nodes after Kahn's sort.
fn find_cycle(remaining: &BTreeSet<usize>, adj: &[BTreeSet<usize>]) -> Vec<usize> {
    // 0 = unvisited, 1 = visiting (on current stack), 2 = done
    let mut color: BTreeMap<usize, u8> = remaining.iter().map(|&i| (i, 0u8)).collect();
    let mut stack: Vec<usize> = Vec::new();

    fn dfs(
        u: usize,
        remaining: &BTreeSet<usize>,
        adj: &[BTreeSet<usize>],
        color: &mut BTreeMap<usize, u8>,
        stack: &mut Vec<usize>,
    ) -> Option<Vec<usize>> {
        color.insert(u, 1);
        stack.push(u);
        for &v in &adj[u] {
            if !remaining.contains(&v) {
                continue;
            }
            match color.get(&v).copied().unwrap_or(2) {
                1 => {
                    if let Some(pos) = stack.iter().position(|&x| x == v) {
                        return Some(stack[pos..].to_vec());
                    }
                }
                0 => {
                    if let Some(cycle) = dfs(v, remaining, adj, color, stack) {
                        return Some(cycle);
                    }
                }
                _ => {}
            }
        }
        stack.pop();
        color.insert(u, 2);
        None
    }

    for &start in remaining {
        if color.get(&start).copied().unwrap_or(2) == 0 {
            if let Some(cycle) = dfs(start, remaining, adj, &mut color, &mut stack) {
                return cycle;
            }
        }
    }

    remaining.iter().copied().collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fiber::FiberState;
    use crate::registry::FnPlugin;
    use harness_caps::{CapabilityGate, FsCap, HostCaps, SimHost};
    use harness_types::SafePath;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Mutex;

    #[test]
    fn topological_sort_mounts_providers_before_dependents_and_unloads_in_reverse() {
        let root = Context::root();
        let events = Arc::new(Mutex::new(Vec::<String>::new()));

        let ev_c = Arc::clone(&events);
        let plugin_c = FnPlugin::new("app", move |ctx| {
            let cache = ctx.locate::<String>("std:cache")?;
            assert_eq!(&*cache, "cache-ready");
            ev_c.lock().unwrap().push("mount:app".into());
            let ev_d = Arc::clone(&ev_c);
            ctx.effect_fn("app-dispose", move || {
                ev_d.lock().unwrap().push("dispose:app".into());
                Ok(())
            })?;
            Ok(())
        })
        .with_inject(Inject::required(["std.cache"]));

        let ev_b = Arc::clone(&events);
        let plugin_b = FnPlugin::new("cache", move |ctx| {
            let db = ctx.locate::<String>("db")?;
            assert_eq!(&*db, "db-ready");
            ctx.provide("std:cache", "cache-ready".to_owned())?;
            ev_b.lock().unwrap().push("mount:cache".into());
            let ev_d = Arc::clone(&ev_b);
            ctx.effect_fn("cache-dispose", move || {
                ev_d.lock().unwrap().push("dispose:cache".into());
                Ok(())
            })?;
            Ok(())
        })
        .with_inject(Inject::required(["db"]))
        .with_provide(["std.cache"]);

        let ev_a = Arc::clone(&events);
        let plugin_a = FnPlugin::new("db", move |ctx| {
            ctx.provide("db", "db-ready".to_owned())?;
            ev_a.lock().unwrap().push("mount:db".into());
            let ev_d = Arc::clone(&ev_a);
            ctx.effect_fn("db-dispose", move || {
                ev_d.lock().unwrap().push("dispose:db".into());
                Ok(())
            })?;
            Ok(())
        })
        .with_provide(["db"]);

        // Deliberately register in reverse order (C, nested B, A) to verify DAG sorting & EntryGroup nesting.
        let mut loader = Loader::new(root.clone());
        loader.add_entry(Entry::new("app", plugin_c));
        loader.add_group(EntryGroup::new("infra").with_entry(Entry::new("cache", plugin_b)));
        loader.add_entry(Entry::new("db", plugin_a));

        // Resolve nested entry by `:`-separated path.
        assert_eq!(loader.resolve("infra:cache").unwrap().name(), "cache");
        assert!(loader.resolve("infra:missing").is_none());

        let planned = loader.plan().unwrap();
        assert_eq!(planned, vec!["db", "infra:cache", "app"]);

        let mounted = loader.load().unwrap();
        assert_eq!(mounted, vec!["db", "infra:cache", "app"]);
        assert!(loader.is_loaded());
        assert_eq!(loader.fiber_of("app").unwrap().state(), FiberState::Active);
        assert!(root.has("db").unwrap());
        assert!(root.has("std:cache").unwrap());
        assert_eq!(
            *events.lock().unwrap(),
            vec!["mount:db", "mount:cache", "mount:app"]
        );

        // Unload disposes in reverse order (app -> cache -> db).
        loader.unload().unwrap();
        assert!(!loader.is_loaded());
        assert!(!root.has("db").unwrap());
        assert!(!root.has("std:cache").unwrap());
        assert_eq!(root.registry().size(), 0);
        assert_eq!(
            *events.lock().unwrap(),
            vec![
                "mount:db",
                "mount:cache",
                "mount:app",
                "dispose:app",
                "dispose:cache",
                "dispose:db",
            ]
        );

        // Idempotent second unload has zero side effects.
        loader.unload().unwrap();
        assert_eq!(events.lock().unwrap().len(), 6);
    }

    #[test]
    fn cyclic_dependency_fails_at_plan_and_load_pointing_out_cycle_members() {
        let root = Context::root();
        let ran = Arc::new(AtomicBool::new(false));

        let r1 = Arc::clone(&ran);
        let a = Entry::new(
            "svc-a",
            FnPlugin::new("a", move |_| {
                r1.store(true, Ordering::SeqCst);
                Ok(())
            }),
        )
        .with_provide(["a"])
        .with_inject(Inject::required(["b"]));

        let r2 = Arc::clone(&ran);
        let b = Entry::new(
            "svc-b",
            FnPlugin::new("b", move |_| {
                r2.store(true, Ordering::SeqCst);
                Ok(())
            }),
        )
        .with_provide(["b"])
        .with_inject(Inject::required(["a"]));

        // Unrelated node D and downstream node C depending on B should NOT be blamed as cycle members.
        let d = Entry::new("independent", FnPlugin::new("d", |_| Ok(())));
        let c = Entry::new("downstream", FnPlugin::new("c", |_| Ok(())))
            .with_inject(Inject::required(["b"]));

        let mut loader = Loader::new(root.clone());
        loader
            .add_entry(d)
            .add_entry(c)
            .add_entry(a)
            .add_entry(b);

        let err = loader.load().unwrap_err();
        assert_eq!(err.code, ErrorCode::InvalidInput);
        assert!(err.found.contains("svc-a"), "found={}", err.found);
        assert!(err.found.contains("svc-b"), "found={}", err.found);
        assert!(
            !err.found.contains("independent"),
            "unrelated node should not be listed in cycle: {}",
            err.found
        );
        assert!(
            !err.found.contains("downstream"),
            "non-cycle downstream node should not be listed in cycle: {}",
            err.found
        );
        assert!(!ran.load(Ordering::SeqCst));
        assert!(!loader.is_loaded());
        assert_eq!(root.registry().size(), 0);
    }

    #[test]
    fn missing_dependency_returns_structured_not_found_naming_service_and_requester() {
        let root = Context::root();
        let ran = Arc::new(AtomicBool::new(false));
        let r1 = Arc::clone(&ran);

        let ok_entry = Entry::new(
            "healthy",
            FnPlugin::new("healthy", move |ctx| {
                r1.store(true, Ordering::SeqCst);
                ctx.provide("healthy_svc", 1u32)?;
                Ok(())
            }),
        )
        .with_provide(["healthy_svc"]);

        let needy = Entry::new("worker", FnPlugin::new("worker-plugin", |_| Ok(())))
            .with_inject(Inject::required(["healthy_svc", "ghost_db"]));

        let mut loader = Loader::new(root.clone());
        loader.add_entry(ok_entry).add_entry(needy);

        let err = loader.load().unwrap_err();
        assert_eq!(err.code, ErrorCode::NotFound);
        assert!(err.found.contains("ghost_db"), "found={}", err.found);
        assert!(err.found.contains("worker"), "found={}", err.found);
        // Zero partial startup: healthy_entry must not have mounted!
        assert!(!ran.load(Ordering::SeqCst));
        assert!(!root.has("healthy_svc").unwrap());
        assert_eq!(root.registry().size(), 0);
    }

    #[test]
    fn mid_load_failure_rolls_back_mounted_entries_in_reverse_order() {
        let root = Context::root();
        let trace = Arc::new(Mutex::new(Vec::<&'static str>::new()));

        let t1 = Arc::clone(&trace);
        let e1 = Entry::new(
            "first",
            FnPlugin::new("first", move |ctx| {
                ctx.provide("svc1", "v1".to_owned())?;
                t1.lock().unwrap().push("mount:1");
                let td = Arc::clone(&t1);
                ctx.effect_fn("e1", move || {
                    td.lock().unwrap().push("dispose:1");
                    Ok(())
                })?;
                Ok(())
            }),
        )
        .with_provide(["svc1"]);

        let t2 = Arc::clone(&trace);
        let e2 = Entry::new(
            "second",
            FnPlugin::new("second", move |ctx| {
                let _ = ctx.locate::<String>("svc1")?;
                ctx.provide("svc2", "v2".to_owned())?;
                t2.lock().unwrap().push("mount:2");
                let td = Arc::clone(&t2);
                ctx.effect_fn("e2", move || {
                    td.lock().unwrap().push("dispose:2");
                    Ok(())
                })?;
                Ok(())
            }),
        )
        .with_inject(Inject::required(["svc1"]))
        .with_provide(["svc2"]);

        let t3 = Arc::clone(&trace);
        let e3 = Entry::new(
            "third-boom",
            FnPlugin::new("third-boom", move |ctx| {
                let _ = ctx.locate::<String>("svc2")?;
                ctx.provide("svc3-partial", "v3".to_owned())?;
                t3.lock().unwrap().push("mount:3-fail");
                Err(HarnessError::new(
                    ErrorCode::EffectFailed,
                    "entry 3 initializes cleanly",
                    "simulated startup failure in entry 3",
                    "test::mid_load_failure",
                    "fix entry 3",
                ))
            }),
        )
        .with_inject(Inject::required(["svc2"]));

        let mut loader = Loader::new(root.clone());
        loader.add_entry(e3).add_entry(e2).add_entry(e1);

        let err = loader.load().unwrap_err();
        assert_eq!(err.code, ErrorCode::EffectFailed);
        assert!(!loader.is_loaded());
        // Service registry completely restored to pre-load state.
        assert!(!root.has("svc1").unwrap());
        assert!(!root.has("svc2").unwrap());
        assert!(!root.has("svc3-partial").unwrap());
        assert_eq!(root.registry().size(), 0);
        // Rollback occurred in strict reverse mount order (2 before 1).
        assert_eq!(
            *trace.lock().unwrap(),
            vec!["mount:1", "mount:2", "mount:3-fail", "dispose:2", "dispose:1"]
        );
    }

    #[test]
    fn capability_attenuation_rejects_overprivileged_entry_without_applying() {
        let sim = Arc::new(SimHost::new(1_000));
        // Parent gate ONLY holds Cap::Fs (NOT Cap::Process).
        let parent_gate = CapabilityGate::from_grants("root", [Grant::direct([Cap::Fs])]);
        let root = Context::root_with_host(Arc::clone(&sim) as Arc<dyn HostCaps>, parent_gate);

        let over_ran = Arc::new(AtomicBool::new(false));
        let over_flag = Arc::clone(&over_ran);

        let ok_fs = Entry::new(
            "fs-entry",
            FnPlugin::new("fs-entry", |ctx| {
                let fs = ctx.fs_cap()?;
                fs.write_string(&SafePath::new("loader/ok.txt")?, "ok")?;
                ctx.provide("fs_svc", true)?;
                Ok(())
            }),
        )
        .with_provide(["fs_svc"])
        .with_declared_caps([Cap::Fs])
        .with_grants([Grant::direct([Cap::Fs])]);

        // Requests Cap::Process which parent gate does NOT hold -> must fail with CapabilityDenied
        // without calling apply(), and roll back `fs-entry`.
        let escalated = Entry::new(
            "proc-entry",
            FnPlugin::new("proc-entry", move |_| {
                over_flag.store(true, Ordering::SeqCst);
                Ok(())
            }),
        )
        .with_inject(Inject::required(["fs_svc"]))
        .with_declared_caps([Cap::Process])
        .with_grants([Grant::direct([Cap::Process])]);

        let mut loader = Loader::new(root.clone());
        loader.add_entry(ok_fs).add_entry(escalated);

        let err = loader.load().unwrap_err();
        assert_eq!(err.code, ErrorCode::CapabilityDenied);
        assert!(err.found.contains("Process"), "found={}", err.found);
        assert!(
            !over_ran.load(Ordering::SeqCst),
            "over-privileged entry must not execute apply()"
        );
        assert!(!loader.is_loaded());
        assert!(!root.has("fs_svc").unwrap());
        assert_eq!(root.registry().size(), 0);

        // Also verify entry with declared Cap::Fs but NO grant fails with CapabilityDenied without apply.
        let ungranted_ran = Arc::new(AtomicBool::new(false));
        let uf = Arc::clone(&ungranted_ran);
        let mut loader2 = Loader::new(root.clone());
        loader2.add_entry(
            Entry::new(
                "ungranted",
                FnPlugin::new("ungranted", move |_| {
                    uf.store(true, Ordering::SeqCst);
                    Ok(())
                }),
            )
            .with_declared_caps([Cap::Fs]),
        );
        let err2 = loader2.load().unwrap_err();
        assert_eq!(err2.code, ErrorCode::CapabilityDenied);
        assert!(!ungranted_ran.load(Ordering::SeqCst));

        // Valid attenuated subset (Cap::Fs <= parent Cap::Fs) succeeds cleanly.
        let mut loader3 = Loader::new(root.clone());
        loader3.add_entry(
            Entry::new(
                "valid-fs",
                FnPlugin::new("valid-fs", |ctx| {
                    let fs = ctx.fs_cap()?;
                    let path = SafePath::new("loader/valid.txt")?;
                    fs.write_string(&path, "ok")?;
                    assert_eq!(fs.read_to_string(&path)?, "ok");
                    Ok(())
                }),
            )
            .with_declared_caps([Cap::Fs])
            .with_grants([Grant::direct([Cap::Fs])]),
        );
        assert_eq!(loader3.load().unwrap(), vec!["valid-fs"]);
        // Also verify pre-flight check prevented `ok_fs` from writing when `proc-entry` was over-privileged.
        assert!(!sim.exists(&SafePath::new("loader/ok.txt").unwrap()).unwrap());
        loader3.unload().unwrap();
    }

    #[test]
    fn self_cycle_and_double_load_and_missing_runtime_provide_are_rejected_cleanly() {
        let root = Context::root();

        // 1. Self-cycle (`self-dep` injects & provides `loop_svc`) rejected at plan/load.
        let mut self_cycle_loader = Loader::new(root.clone());
        self_cycle_loader.add_entry(
            Entry::new("self-dep", FnPlugin::new("self-dep", |_| Ok(())))
                .with_provide(["loop_svc"])
                .with_inject(Inject::required(["loop_svc"])),
        );
        let err = self_cycle_loader.load().unwrap_err();
        assert_eq!(err.code, ErrorCode::InvalidInput);
        assert!(err.found.contains("self-dep"), "found={}", err.found);

        // 2. Provider declares `provide: ["ghost"]` but forgets to `ctx.provide("ghost", ...)`
        //    -> dependent fails with NotFound and rolls back provider cleanly.
        let mut runtime_miss = Loader::new(root.clone());
        runtime_miss
            .add_entry(
                Entry::new(
                    "lying-provider",
                    FnPlugin::new("lying-provider", |ctx| {
                        ctx.provide("other", 1u32)?;
                        Ok(())
                    }),
                )
                .with_provide(["ghost"]),
            )
            .add_entry(
                Entry::new("consumer", FnPlugin::new("consumer", |_| Ok(())))
                    .with_inject(Inject::required(["ghost"])),
            );
        let err2 = runtime_miss.load().unwrap_err();
        assert_eq!(err2.code, ErrorCode::NotFound);
        assert!(!root.has("other").unwrap());
        assert_eq!(root.registry().size(), 0);

        // 3. Double load without unload returns InvalidState.
        let mut once_loader = Loader::new(root.clone());
        once_loader.add_entry(Entry::new("one", FnPlugin::new("one", |_| Ok(()))));
        once_loader.load().unwrap();
        let err3 = once_loader.load().unwrap_err();
        assert_eq!(err3.code, ErrorCode::InvalidState);
        once_loader.unload().unwrap();
    }

    #[test]
    fn disabled_group_skips_descendants_and_preexisting_context_service_satisfies_inject() {
        let root = Context::root();
        let _host_svc = root.provide("host:cfg", "prod".to_owned()).unwrap();

        let skipped_ran = Arc::new(AtomicBool::new(false));
        let sf = Arc::clone(&skipped_ran);

        let mut loader = Loader::new(root.clone());
        loader.add_group(
            EntryGroup::new("disabled-grp")
                .with_disabled(true)
                .with_entry(Entry::new(
                    "child",
                    FnPlugin::new("child", move |_| {
                        sf.store(true, Ordering::SeqCst);
                        Ok(())
                    }),
                )),
        );
        loader.add_entry(
            Entry::new(
                "consumer",
                FnPlugin::new("consumer", |ctx| {
                    let cfg = ctx.locate::<String>("host:cfg")?;
                    assert_eq!(&*cfg, "prod");
                    Ok(())
                }),
            )
            .with_inject(Inject::required(["host.cfg"])),
        );

        let mounted = loader.load().unwrap();
        assert_eq!(mounted, vec!["consumer"]);
        assert!(!skipped_ran.load(Ordering::SeqCst));
        loader.unload().unwrap();
    }

    #[test]
    fn a1_rollback_dispose_errors_are_attached_to_primary_mount_error() {
        let root = Context::root();
        let disposed = Arc::new(Mutex::new(Vec::<&'static str>::new()));

        let d1 = Arc::clone(&disposed);
        let e1 = Entry::new(
            "first",
            FnPlugin::new("first", move |ctx| {
                ctx.provide("svc1", 1u32)?;
                let dd = Arc::clone(&d1);
                ctx.effect_fn("first-dispose-fails", move || {
                    dd.lock().unwrap().push("dispose:first");
                    Err(HarnessError::new(
                        ErrorCode::EffectFailed,
                        "clean dispose of first",
                        "rollback-boom-first",
                        "test::a1",
                        "fix first cleanup",
                    ))
                })?;
                Ok(())
            }),
        )
        .with_provide(["svc1"]);

        let d2 = Arc::clone(&disposed);
        let e2 = Entry::new(
            "second",
            FnPlugin::new("second", move |ctx| {
                let _ = ctx.locate::<u32>("svc1")?;
                ctx.provide("svc2", 2u32)?;
                let dd = Arc::clone(&d2);
                ctx.effect_fn("second-dispose-fails", move || {
                    dd.lock().unwrap().push("dispose:second");
                    Err(HarnessError::new(
                        ErrorCode::EffectFailed,
                        "clean dispose of second",
                        "rollback-boom-second",
                        "test::a1",
                        "fix second cleanup",
                    ))
                })?;
                Ok(())
            }),
        )
        .with_inject(Inject::required(["svc1"]))
        .with_provide(["svc2"]);

        let e3 = Entry::new(
            "third-fails",
            FnPlugin::new("third-fails", |_ctx| {
                Err(HarnessError::new(
                    ErrorCode::InvalidState,
                    "third mounts cleanly",
                    "primary-mount-failure-in-third",
                    "test::a1::third",
                    "fix third mount",
                ))
            }),
        )
        .with_inject(Inject::required(["svc2"]));

        let mut loader = Loader::new(root.clone());
        loader.add_entry(e1).add_entry(e2).add_entry(e3);

        let err = loader.load().unwrap_err();
        // Primary mount error code and message preserved.
        assert_eq!(err.code, ErrorCode::InvalidState);
        assert!(
            err.found.contains("primary-mount-failure-in-third"),
            "primary error missing: {}",
            err.found
        );
        // Rollback disposal failures from BOTH earlier entries attached, not silently dropped.
        assert!(
            err.found.contains("rollback disposal errors (2)"),
            "rollback errors missing: {}",
            err.found
        );
        assert!(err.found.contains("second") && err.found.contains("rollback-boom-second"));
        assert!(err.found.contains("first") && err.found.contains("rollback-boom-first"));
        // Rollback still ran in LIFO order despite disposal failures.
        assert_eq!(*disposed.lock().unwrap(), vec!["dispose:second", "dispose:first"]);
        assert!(!loader.is_loaded());
    }

    #[test]
    fn a3_with_root_non_empty_id_prefixes_entries_and_rejects_invalid_root_id() {
        let root_ctx = Context::root();

        // 1. Valid non-empty root id takes effect in plan(), load(), resolve(), and fiber_of().
        let named_root = EntryGroup::new("app")
            .with_entry(
                Entry::new(
                    "db",
                    FnPlugin::new("db", |ctx| {
                        ctx.provide("db", "ok".to_owned())?;
                        Ok(())
                    }),
                )
                .with_provide(["db"]),
            )
            .with_group(EntryGroup::new("infra").with_entry(
                Entry::new(
                    "cache",
                    FnPlugin::new("cache", |ctx| {
                        let _ = ctx.locate::<String>("db")?;
                        Ok(())
                    }),
                )
                .with_inject(Inject::required(["db"])),
            ));

        let mut loader = Loader::with_root(root_ctx.clone(), named_root);
        assert_eq!(loader.resolve("app:db").unwrap().name(), "db");
        assert_eq!(loader.resolve("app:infra:cache").unwrap().name(), "cache");
        // Unprefixed path must NOT match when root has a non-empty id.
        assert!(loader.resolve("db").is_none());
        assert!(loader.resolve("infra:cache").is_none());

        let planned = loader.plan().unwrap();
        assert_eq!(planned, vec!["app:db", "app:infra:cache"]);
        let mounted = loader.load().unwrap();
        assert_eq!(mounted, vec!["app:db", "app:infra:cache"]);
        assert!(loader.fiber_of("app:db").is_some());
        assert!(loader.fiber_of("app:infra:cache").is_some());
        loader.unload().unwrap();

        // 2. Invalid non-empty root ids (containing separator ':' or whitespace-only) fail structurally.
        let mut bad_sep_loader = Loader::with_root(
            root_ctx.clone(),
            EntryGroup::new("bad:root").with_entry(Entry::new("x", FnPlugin::new("x", |_| Ok(())))),
        );
        let sep_err = bad_sep_loader.plan().unwrap_err();
        assert_eq!(sep_err.code, ErrorCode::InvalidInput);
        assert!(sep_err.expected.contains("root group"));
        assert!(bad_sep_loader.load().is_err());

        let bad_ws_loader = Loader::with_root(
            root_ctx,
            EntryGroup::new("   ").with_entry(Entry::new("x", FnPlugin::new("x", |_| Ok(())))),
        );
        let ws_err = bad_ws_loader.plan().unwrap_err();
        assert_eq!(ws_err.code, ErrorCode::InvalidInput);
    }
}
