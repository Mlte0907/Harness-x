//! Cordis skill assembly: [`SkillsService`] (`skills` plugin), typed
//! [`FsObservedEvent`] (`fs/observed` event + [`mutation_tool_name`]), and
//! [`SkillFilesystemAssembly`] (`skill-filesystem` plugin bridging
//! [`FileSystemSkillProvider`], [`SkillWatchManager`], and `fs/observed`).
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/skill/skill/src/index.ts:265-290,384-470`
//!     (`SkillProvider`, `SkillRegistry extends Service`, `super(ctx, 'skills')`
//!     `:402`, `registerProvider` `:409-448` duplicate/reserved-name rejection
//!     and invalidation callback)
//!   - `upstream/dsh/packages/skill/skill-filesystem/src/index.ts:66-67,148-165`
//!     (`name = 'skill-filesystem'`, `inject = ['skills']`, `apply`:
//!     `ctx.skills.registerProvider`, watcher disposal `ctx.effect`,
//!     `ctx.on('fs/observed', ...)` gating on `mutationToolName(actor)`)
//!   - `upstream/dsh/packages/skill/skill-filesystem/src/index.ts:225-292`
//!     (`FileSystemSkillProvider`: `list` observing roots with watcher errors
//!     marking observation incomplete unless disposing `:240-246`, `get`
//!     `:256-273`, `observeHostMutation` `:280-283`, `dispose` `:289-292`)
//!   - `upstream/dsh/packages/skill/skill-filesystem/src/index.ts:821-826`
//!     (`mutationToolName`: returns `'edit' | 'write'` iff actor has `name`
//!     and no `host`)
//!   - `upstream/dsh/packages/fs/fs/src/index.ts:96-105` &
//!     `upstream/dsh/packages/fs/fs/src/types.ts:53-55`
//!     (`fs/observed` event channel and `FsObservation` present/absent union)
//!   - `upstream/dsh/packages/fs/fs-observation-policy/src/index.ts:135-138`
//!     (`fs/observed` synchronous non-throwing listener contract)
//! - **Precedent**:
//!   - `crates/harness-storage-json/src/service.rs` (Cordis `FnPlugin`,
//!     `Inject::required`, `ctx.effect` defer ordering, duplicate mount safety)
//!   - `crates/harness-credentials-local-host/src/service.rs` (`Event` impl,
//!     `catch_unwind` isolation, redacted `Debug`, poison recovery)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/packages.txt:27-30` & `AGENTS.md` §4 Invariant #2
//!     (`SkillsService::plugin` declares `caps = []`;
//!     `SkillFilesystemAssembly::plugin` declares `[Cap::Fs]` and refuses mount
//!     without an approved `Cap::Fs` Grant)
//!   - `upstream/blood-guide/effects.txt:5-23` & Invariant #3 (explicit
//!     injection of `Arc<dyn FileSystem>`, `FileSystemSkillConfig`,
//!     `SkillWatchConfig`, and `Vec<SkillWatchRoot>`; zero `env`/`cwd`/`home`
//!     defaults)
//!   - `upstream/blood-guide/ownership.txt:39-48` & Invariant #4 (`#[must_use]`
//!     consuming [`SkillFilesystemAssembly::close`] /
//!     [`SkillFilesystemAssembly::dispose`] plus idempotent
//!     [`SkillFilesystemAssembly::shutdown`] closing the inner
//!     [`SkillWatchManager`] via `Mutex<Option<SkillWatchManager>>` with zero
//!     late `invalidate` callbacks)
//!   - `upstream/blood-guide/style.txt:36-46` & `traps.txt:19-28` (closed
//!     `FsObservationKind`, Bar v2 name/path/root bounds, checked arithmetic,
//!     mutex poison recovery, zero `unwrap`/`expect`/`panic`, redacted `Debug`
//!     and errors never leaking full paths or skill bodies)
//! - **Known differences** (`docs/tasks/M2-batch46.yaml` M2-097):
//!   - Synchronous API replaces async `list`/`get`/`dispose` Promises
//!     (`skill-filesystem/src/index.ts:225,256,289`); watcher polling continues
//!     from batch39 [`SkillWatchManager`].
//!   - Explicit injection of `fs`, `FileSystemSkillConfig`, `SkillWatchConfig`,
//!     and `watch_roots` replaces `resolveDshHome`/`resolveAgentsHome`/
//!     `DSH_BUNDLED_SKILL_DIR`/`process.cwd` defaults (`index.ts:188-200`).
//!     `watch_roots` are explicitly injected and do not dynamically add/remove
//!     cwd-discovered project roots during `list`.
//!   - Watcher invalidation binds a `Weak<SkillRegistry>` via
//!     [`SkillFilesystemAssembly::bind_registry`] (invoked automatically by
//!     [`SkillFilesystemAssembly::plugin`] after `register_provider` succeeds),
//!     avoiding strong reference cycles between `SkillRegistry` and the
//!     registered provider.
//!   - `FsObservedPayload` projects TS `(FsTarget, FsObservation, actor)` into
//!     one typed struct; `FsObservationKind` records presence/absence only
//!     without retaining the opaque `FsVersion` value, and `FsObservedActor`
//!     projects only `name` and `host`.
//!   - Duplicate `SkillsService::plugin` mount in the same Cordis scope fails
//!     at `ctx.provide_arc("skills", ...)` (`ErrorCode::InvalidInput`), leaving
//!     the first mounted `SkillsService` intact.
//!   - Duplicate `provider_name` mount in `SkillFilesystemAssembly::plugin`
//!     fails at `SkillRegistry::register_provider` before `bind_registry` and
//!     before registering the effect disposer, leaving the first provider intact
//!     and **not** closing the failing assembly.
//!   - Disposal order in Cordis fiber teardown: `fs/observed` listener is
//!     removed (LIFO), then `unregister_provider` runs before
//!     `assembly.shutdown()` (which unbinds the registry and closes/joins the
//!     watcher). After shutdown, `list`, `get`, `observe_host_mutation`, and
//!     `bind_registry` fail closed with structured `Closed` errors; the
//!     `fs/observed` listener isolates any error or panic so `ctx.emit` stays
//!     non-throwing.
//!   - When `watcher.observe_roots(&self.watch_roots)` fails during an open
//!     `list`, the failure is recorded as a redacted warning (inspectable via
//!     [`SkillFilesystemAssembly::drain_warnings`]) and marks the returned
//!     [`SkillProviderObservation`] `complete = false` (`index.ts:240-246`).
//!   - `execHosts` remote discovery (`index.ts:201-210`) and `agent/pre-step`
//!     hook remain deferred; `fs/observed` actors with `host: Some(_)` are
//!     ignored per upstream `mutationToolName`.
//!   - Name/path/root ceilings (`MAX_PROVIDER_NAME_BYTES`,
//!     `MAX_ACTOR_NAME_BYTES`, `MAX_ACTOR_HOST_BYTES`,
//!     `MAX_ASSEMBLY_WATCH_ROOTS`) are local Bar v2 hardening.

use std::fmt;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, Weak};

use harness_cordis::{Event, FnPlugin, Inject, Service};
use harness_fs::FileSystem;
use harness_skill::{
    FileSystemSkillConfig, FileSystemSkillProvider, SkillCandidate, SkillDefinition, SkillError,
    SkillLookupOptions, SkillProvider, SkillProviderObservation, SkillRegistry,
};

use crate::error::{SkillHostError, SkillHostErrorCode};
use crate::manager::SkillWatchManager;
use crate::{
    declared_caps, validate_raw_path, validate_watch_config, SkillWatchConfig, SkillWatchRoot,
};

/// Cordis service registration name for [`SkillsService`]
/// (`upstream/dsh/packages/skill/skill/src/index.ts:402`: `super(ctx, 'skills')`).
pub const SKILLS_SERVICE_NAME: &str = "skills";

/// Cordis plugin name for the local filesystem skill provider
/// (`upstream/dsh/packages/skill/skill-filesystem/src/index.ts:66`).
pub const SKILL_FILESYSTEM_PLUGIN_NAME: &str = "skill-filesystem";

/// Required Cordis service dependencies declared by `skill-filesystem`
/// (`upstream/dsh/packages/skill/skill-filesystem/src/index.ts:67`).
pub const SKILL_FILESYSTEM_INJECT: [&str; 1] = [SKILLS_SERVICE_NAME];

/// Cordis event channel name for authoritative filesystem observations
/// (`upstream/dsh/packages/fs/fs/src/index.ts:104`).
pub const FS_OBSERVED_EVENT_NAME: &str = "fs/observed";

/// Bar v2 cap on UTF-8 bytes accepted for a provider name in [`SkillFilesystemAssembly`].
pub const MAX_PROVIDER_NAME_BYTES: usize = 128;

/// Bar v2 cap on UTF-8 bytes accepted for [`FsObservedActor::name`].
pub const MAX_ACTOR_NAME_BYTES: usize = 128;

/// Bar v2 cap on UTF-8 bytes accepted for [`FsObservedActor::host`].
pub const MAX_ACTOR_HOST_BYTES: usize = 256;

/// Bar v2 cap on the number of explicitly injected watch roots accepted by
/// [`SkillFilesystemAssembly::new`].
pub const MAX_ASSEMBLY_WATCH_ROOTS: usize = 4_096;

/// Bar v2 cap on retained assembly warnings before dropping oldest.
const MAX_ASSEMBLY_WARNINGS: usize = 256;

/// Cordis `"skills"` service wrapping an `Arc<SkillRegistry>`
/// (`upstream/dsh/packages/skill/skill/src/index.ts:384-407`).
///
/// Performs zero I/O (`declared_caps = []`, no `inject` dependencies).
/// `Debug` prints only the service name and current registry revision (never
/// skill bodies or filesystem paths).
pub struct SkillsService {
    registry: Arc<SkillRegistry>,
}

impl Default for SkillsService {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for SkillsService {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SkillsService")
            .field("name", &SKILLS_SERVICE_NAME)
            .field("revision", &self.registry.revision())
            .finish()
    }
}

impl Service for SkillsService {
    fn name(&self) -> &str {
        SKILLS_SERVICE_NAME
    }

    fn check(&self) -> bool {
        true
    }
}

impl SkillsService {
    /// Construct a [`SkillsService`] owning a fresh default [`SkillRegistry`].
    pub fn new() -> Self {
        Self::from_registry(Arc::new(SkillRegistry::new()))
    }

    /// Construct a [`SkillsService`] wrapping an explicitly injected
    /// `Arc<SkillRegistry>`.
    pub fn from_registry(registry: Arc<SkillRegistry>) -> Self {
        Self { registry }
    }

    /// Borrow the underlying [`SkillRegistry`].
    pub fn registry(&self) -> &Arc<SkillRegistry> {
        &self.registry
    }

    /// Build a Cordis [`FnPlugin`] providing `"skills"` (`Arc<SkillsService>`).
    ///
    /// - `name`: [`SKILLS_SERVICE_NAME`] (`"skills"`)
    /// - `inject`: empty (no upstream dependencies)
    /// - `provide`: `[SKILLS_SERVICE_NAME]` (`["skills"]`)
    /// - `declared_caps`: `[]` (zero I/O, Invariant #2)
    /// - `apply`: calls `ctx.provide_arc("skills", service)`. Mounting a second
    ///   `skills` plugin in the same scope fails with `ErrorCode::InvalidInput`
    ///   and leaves the first mounted service untouched.
    pub fn plugin(service: Arc<Self>) -> FnPlugin {
        let provide_svc = Arc::clone(&service);
        FnPlugin::new(SKILLS_SERVICE_NAME, move |ctx| {
            let _ = ctx.provide_arc(SKILLS_SERVICE_NAME, Arc::clone(&provide_svc))?;
            Ok(())
        })
        .with_provide([SKILLS_SERVICE_NAME])
        .with_declared_caps(Vec::new())
    }
}

/// Presence/absence projection of upstream `FsObservation`
/// (`upstream/dsh/packages/fs/fs/src/types.ts:53-55`, `fs/src/index.ts:104`).
///
/// Known difference: records only presence (`Present`) vs absence (`Absent`),
/// without retaining the opaque `FsVersion` value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FsObservationKind {
    /// Target was observed present (projected from `{ kind: 'present', version }`).
    Present,
    /// Target was observed absent (projected from `{ kind: 'absent' }`).
    Absent,
}

/// Projected tool-execution actor carried on [`FsObservedPayload`]
/// (`upstream/dsh/packages/skill/skill-filesystem/src/index.ts:821-826`,
/// `upstream/dsh/packages/fs/fs/src/index.ts:101-104`).
///
/// `Debug` prints `name` and `has_host` only.
#[derive(Clone, PartialEq, Eq)]
pub struct FsObservedActor {
    /// Observing tool name (e.g. `"edit"`, `"write"`, `"read"`).
    pub name: String,
    /// Non-local execution host handle when the observation targeted a remote
    /// host; `None` for the local host.
    pub host: Option<String>,
}

impl FsObservedActor {
    /// Construct a validated [`FsObservedActor`] within Bar v2 bounds.
    pub fn new(
        name: impl Into<String>,
        host: Option<String>,
    ) -> Result<Self, SkillHostError> {
        const LOC: &str =
            "harness-skill-host::assembly::FsObservedActor::new (skill-filesystem/src/index.ts:821-826)";
        let actor = Self {
            name: name.into(),
            host,
        };
        validate_actor(&actor, LOC)?;
        Ok(actor)
    }
}

impl fmt::Debug for FsObservedActor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FsObservedActor")
            .field("name", &self.name)
            .field("has_host", &self.host.is_some())
            .finish()
    }
}

/// Pure predicate mirroring `mutationToolName`
/// (`upstream/dsh/packages/skill/skill-filesystem/src/index.ts:821-826`).
///
/// Returns `Some("edit")` or `Some("write")` iff `actor` is `Some`,
/// `actor.host` is `None`, and `actor.name` is `"edit"` or `"write"`.
/// Missing actor, non-mutation tool name, empty name, or any `host: Some(_)`
/// returns `None`. Never panics on any input.
pub fn mutation_tool_name(actor: Option<&FsObservedActor>) -> Option<&'static str> {
    let actor = actor?;
    if actor.host.is_some() {
        return None;
    }
    match actor.name.as_str() {
        "edit" => Some("edit"),
        "write" => Some("write"),
        _ => None,
    }
}

/// Structured payload for [`FsObservedEvent`] (`fs/observed`,
/// `upstream/dsh/packages/fs/fs/src/index.ts:104`).
///
/// Constructed through bounded validation ([`Self::new`]). `Debug` prints only
/// the final filename segment (never the full directory path), path byte
/// length, observation kind, and actor name/host presence.
#[derive(Clone, PartialEq, Eq)]
pub struct FsObservedPayload {
    display_path: PathBuf,
    observation: FsObservationKind,
    actor: Option<FsObservedActor>,
}

impl FsObservedPayload {
    /// Validate and construct an [`FsObservedPayload`].
    ///
    /// Rejects empty, NUL-containing, or oversized (`> MAX_PATH_BYTES`) paths
    /// and oversized/NUL-containing actor fields fail-closed.
    pub fn new(
        display_path: impl Into<PathBuf>,
        observation: FsObservationKind,
        actor: Option<FsObservedActor>,
    ) -> Result<Self, SkillHostError> {
        const LOC: &str =
            "harness-skill-host::assembly::FsObservedPayload::new (fs/src/index.ts:104)";
        let display_path = display_path.into();
        validate_raw_path(&display_path, LOC)?;
        if let Some(ref actor) = actor {
            validate_actor(actor, LOC)?;
        }
        Ok(Self {
            display_path,
            observation,
            actor,
        })
    }

    /// Borrow the observed target display path.
    pub fn display_path(&self) -> &Path {
        &self.display_path
    }

    /// Presence/absence observation kind.
    pub fn observation(&self) -> FsObservationKind {
        self.observation
    }

    /// Optional observing tool-execution actor.
    pub fn actor(&self) -> Option<&FsObservedActor> {
        self.actor.as_ref()
    }
}

impl fmt::Debug for FsObservedPayload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let file_name = self
            .display_path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned());
        f.debug_struct("FsObservedPayload")
            .field("file_name", &file_name)
            .field(
                "path_bytes",
                &self.display_path.as_os_str().as_encoded_bytes().len(),
            )
            .field("observation", &self.observation)
            .field("actor_name", &self.actor.as_ref().map(|a| a.name.as_str()))
            .field(
                "actor_has_host",
                &self.actor.as_ref().is_some_and(|a| a.host.is_some()),
            )
            .finish()
    }
}

/// Cordis `"fs/observed"` event descriptor
/// (`upstream/dsh/packages/fs/fs/src/index.ts:104`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FsObservedEvent;

impl Event for FsObservedEvent {
    const NAME: &'static str = FS_OBSERVED_EVENT_NAME;
    type Payload = FsObservedPayload;
    type Output = ();
}

/// Cordis-mountable assembly combining [`FileSystemSkillProvider`] and
/// [`SkillWatchManager`] (`skill-filesystem/src/index.ts:148-292`).
///
/// - Explicitly injected `Arc<dyn FileSystem>`, `FileSystemSkillConfig`,
///   `SkillWatchConfig`, and bounded `Vec<SkillWatchRoot>` (no `env`/`cwd`/
///   `home` defaults).
/// - Watcher invalidations forward to a bound `Weak<SkillRegistry>` (avoiding
///   strong reference cycles) with batch39 debounce coalescing.
/// - Implements [`SkillProvider`]: `list` observes `watch_roots` first (marking
///   the returned observation `complete = false` and recording a redacted
///   warning on watcher failure, mirroring `index.ts:240-246`) and delegates
///   discovery/loading to [`FileSystemSkillProvider`].
/// - Idempotent [`Self::shutdown`] and consuming `#[must_use]`
///   [`Self::close`] / [`Self::dispose`] unbind the registry and close/join
///   the inner [`SkillWatchManager`], guaranteeing zero late `invalidate`
///   callbacks and structured closed rejections on subsequent operations.
/// - `Debug` prints counts, provider name, and lifecycle flags only (never
///   full paths or skill bodies).
#[must_use = "SkillFilesystemAssembly must be explicitly closed via close(self), dispose(self), or Cordis fiber disposal"]
pub struct SkillFilesystemAssembly {
    provider: FileSystemSkillProvider,
    watch_roots: Vec<SkillWatchRoot>,
    watcher: Mutex<Option<SkillWatchManager>>,
    registry: Arc<Mutex<Weak<SkillRegistry>>>,
    closed: Arc<AtomicBool>,
    warnings: Mutex<Vec<String>>,
}

impl fmt::Debug for SkillFilesystemAssembly {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let closed = self.closed.load(Ordering::Acquire);
        let (watched_roots_count, watched_projects_count, polling_thread_running) = {
            let guard = self
                .watcher
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            match guard.as_ref() {
                Some(mgr) => (
                    mgr.watched_root_count(),
                    mgr.watched_project_count(),
                    mgr.is_polling_thread_running(),
                ),
                None => (0, 0, false),
            }
        };
        let registry_bound = {
            let guard = self
                .registry
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            guard.strong_count() > 0
        };
        f.debug_struct("SkillFilesystemAssembly")
            .field("provider_name", &self.provider.name())
            .field("watch_roots_count", &self.watch_roots.len())
            .field("watched_roots_count", &watched_roots_count)
            .field("watched_projects_count", &watched_projects_count)
            .field("polling_thread_running", &polling_thread_running)
            .field("registry_bound", &registry_bound)
            .field("closed", &closed)
            .finish()
    }
}

impl SkillFilesystemAssembly {
    /// Validate all injected configs/paths/roots and construct a
    /// [`SkillFilesystemAssembly`] (`skill-filesystem/src/index.ts:179-215`).
    pub fn new(
        fs: Arc<dyn FileSystem>,
        skill_config: FileSystemSkillConfig,
        watch_config: SkillWatchConfig,
        watch_roots: Vec<SkillWatchRoot>,
    ) -> Result<Self, SkillHostError> {
        const LOC: &str =
            "harness-skill-host::assembly::SkillFilesystemAssembly::new (skill-filesystem/src/index.ts:179-215)";

        validate_provider_name(&skill_config.provider_name, LOC)?;
        validate_watch_config(watch_config, LOC)?;
        validate_skill_config(&skill_config, LOC)?;
        validate_watch_roots(&watch_roots, LOC)?;

        let provider = FileSystemSkillProvider::new(fs, skill_config).map_err(|err| {
            SkillHostError::new(
                SkillHostErrorCode::InvalidConfig,
                err.expected,
                "invalid FileSystemSkillConfig",
                LOC,
                "supply a valid FileSystemSkillConfig with a non-empty provider_name",
            )
        })?;

        let registry: Arc<Mutex<Weak<SkillRegistry>>> = Arc::new(Mutex::new(Weak::new()));
        let closed = Arc::new(AtomicBool::new(false));

        let cb_registry = Arc::clone(&registry);
        let cb_closed = Arc::clone(&closed);
        let watcher = SkillWatchManager::new(watch_config, move || {
            if cb_closed.load(Ordering::Acquire) {
                return;
            }
            let maybe_reg = {
                let guard = cb_registry
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                guard.upgrade()
            };
            if cb_closed.load(Ordering::Acquire) {
                return;
            }
            if let Some(reg) = maybe_reg {
                reg.invalidate();
            }
        })?;

        Ok(Self {
            provider,
            watch_roots,
            watcher: Mutex::new(Some(watcher)),
            registry,
            closed,
            warnings: Mutex::new(Vec::new()),
        })
    }

    /// Build a Cordis [`FnPlugin`] for `skill-filesystem`
    /// (`skill-filesystem/src/index.ts:66-67,148-165`).
    ///
    /// - `name`: [`SKILL_FILESYSTEM_PLUGIN_NAME`] (`"skill-filesystem"`)
    /// - `inject`: required [`SKILL_FILESYSTEM_INJECT`] (`["skills"]`)
    /// - `declared_caps`: `[Cap::Fs]` (Invariant #2: mount rejected without Grant)
    /// - `apply`:
    ///   1. Rejects mounting an already-closed assembly.
    ///   2. Locates [`SkillsService`] under `"skills"` (fails without half-registering).
    ///   3. Inside `ctx.effect`, registers `assembly` as a [`SkillProvider`] on
    ///      `skills.registry()`, binds `Weak<SkillRegistry>` for watcher invalidation,
    ///      and defers disposal (unregisters provider first, then shuts down assembly).
    ///      Duplicate provider names fail before binding or registering the disposer,
    ///      leaving the first provider intact and **not** closing the failing assembly.
    ///   4. Subscribes `ctx.on_emit::<FsObservedEvent>`: forwards `display_path` to
    ///      [`Self::observe_host_mutation`] iff [`mutation_tool_name`] matches
    ///      (`"edit"` / `"write"` with `host == None`); isolates any error or panic
    ///      so `fs/observed` stays synchronous and non-throwing.
    pub fn plugin(assembly: Arc<Self>) -> FnPlugin {
        let apply_assembly = Arc::clone(&assembly);
        FnPlugin::new(SKILL_FILESYSTEM_PLUGIN_NAME, move |ctx| {
            const LOC: &str =
                "harness-skill-host::assembly::SkillFilesystemAssembly::plugin (skill-filesystem/src/index.ts:148-165)";
            if apply_assembly.is_closed() {
                return Err(SkillHostError::new(
                    SkillHostErrorCode::Closed,
                    "open SkillFilesystemAssembly when mounting skill-filesystem plugin",
                    "closed=true",
                    LOC,
                    "construct a fresh SkillFilesystemAssembly before mounting the skill-filesystem plugin",
                )
                .into_harness_error());
            }

            let skills = ctx.locate::<SkillsService>(SKILLS_SERVICE_NAME)?;

            let effect_assembly = Arc::clone(&apply_assembly);
            let effect_skills = Arc::clone(&skills);
            let _ = ctx.effect("skill-filesystem:provider", move |scope| {
                effect_skills
                    .registry()
                    .register_provider(
                        Arc::clone(&effect_assembly) as Arc<dyn SkillProvider>,
                        None,
                    )
                    .map_err(|err| err.to_harness_error())?;

                if let Err(err) = effect_assembly.bind_registry(effect_skills.registry()) {
                    effect_skills
                        .registry()
                        .unregister_provider(effect_assembly.provider_name(), None);
                    return Err(err.into_harness_error());
                }

                let dispose_skills = Arc::clone(&effect_skills);
                let dispose_assembly = Arc::clone(&effect_assembly);
                scope.defer("skill-filesystem:unregister-and-dispose", move || {
                    dispose_skills
                        .registry()
                        .unregister_provider(dispose_assembly.provider_name(), None);
                    dispose_assembly.shutdown();
                    Ok(())
                });
                Ok(())
            })?;

            let listener_assembly = Arc::clone(&apply_assembly);
            let _ = ctx.on_emit::<FsObservedEvent>(move |payload| {
                if mutation_tool_name(payload.actor()).is_none() {
                    return Ok(());
                }
                // `fs/observed` must remain synchronous and non-throwing
                // (`fs-observation-policy/src/index.ts:135-138`): isolate any
                // closed/runtime error or panic so `ctx.emit` never fails.
                let _ = catch_unwind(AssertUnwindSafe(|| {
                    let _ = listener_assembly.observe_host_mutation(payload.display_path());
                }));
                Ok(())
            })?;

            Ok(())
        })
        .with_inject(Inject::required(SKILL_FILESYSTEM_INJECT))
        .with_declared_caps(declared_caps())
    }

    /// Unique provider name configured on the underlying [`FileSystemSkillProvider`]
    /// (`skill-filesystem/src/index.ts:171`).
    pub fn provider_name(&self) -> &str {
        self.provider.name()
    }

    /// Borrow the explicitly injected watch roots.
    pub fn watch_roots(&self) -> &[SkillWatchRoot] {
        &self.watch_roots
    }

    /// Whether [`Self::shutdown`] (or Cordis fiber disposal) has closed this assembly.
    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    /// Number of deduplicated roots currently retained by the watcher (`0` after shutdown).
    pub fn watched_root_count(&self) -> usize {
        let guard = self
            .watcher
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard
            .as_ref()
            .map_or(0, SkillWatchManager::watched_root_count)
    }

    /// Number of distinct projects currently tracked by the watcher (`0` after shutdown).
    pub fn watched_project_count(&self) -> usize {
        let guard = self
            .watcher
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard
            .as_ref()
            .map_or(0, SkillWatchManager::watched_project_count)
    }

    /// Whether the underlying watcher polling thread is currently spawned (`false` after shutdown).
    pub fn is_polling_thread_running(&self) -> bool {
        let guard = self
            .watcher
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard
            .as_ref()
            .is_some_and(SkillWatchManager::is_polling_thread_running)
    }

    /// Bind a weak reference to `registry` so watcher invalidations invoke
    /// `registry.invalidate()`.
    ///
    /// Called automatically by [`Self::plugin`] after `register_provider` succeeds;
    /// also available for direct non-Cordis tests. Fails closed if already closed.
    pub fn bind_registry(&self, registry: &Arc<SkillRegistry>) -> Result<(), SkillHostError> {
        const LOC: &str = "harness-skill-host::assembly::SkillFilesystemAssembly::bind_registry";
        let mut reg_guard = self
            .registry
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if self.is_closed() {
            return Err(SkillHostError::new(
                SkillHostErrorCode::Closed,
                "open SkillFilesystemAssembly",
                "closed=true",
                LOC,
                "bind registry only on an open SkillFilesystemAssembly before shutdown",
            ));
        }
        *reg_guard = Arc::downgrade(registry);
        Ok(())
    }

    /// Clear any bound registry weak reference.
    pub fn unbind_registry(&self) {
        let mut reg_guard = self
            .registry
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *reg_guard = Weak::new();
    }

    /// Synchronously invalidate the bound registry when `path` matches any
    /// retained watched root (`skill-filesystem/src/index.ts:280-283`).
    ///
    /// Fails closed with [`SkillHostErrorCode::Closed`] after shutdown.
    pub fn observe_host_mutation(&self, path: impl AsRef<Path>) -> Result<(), SkillHostError> {
        const LOC: &str =
            "harness-skill-host::assembly::SkillFilesystemAssembly::observe_host_mutation (skill-filesystem/src/index.ts:280-283)";
        if self.is_closed() {
            return Err(SkillHostError::new(
                SkillHostErrorCode::Closed,
                "open SkillFilesystemAssembly",
                "closed=true",
                LOC,
                "observe host mutations only while SkillFilesystemAssembly is open",
            ));
        }
        let guard = self
            .watcher
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let Some(mgr) = guard.as_ref() else {
            return Err(SkillHostError::new(
                SkillHostErrorCode::Closed,
                "open SkillFilesystemAssembly",
                "closed=true",
                LOC,
                "observe host mutations only while SkillFilesystemAssembly is open",
            ));
        };
        mgr.observe_host_mutation(path);
        Ok(())
    }

    /// Drain non-fatal warnings collected by the assembly (e.g. watcher
    /// `observe_roots` failures) and the underlying [`FileSystemSkillProvider`].
    pub fn drain_warnings(&self) -> Vec<String> {
        let mut out = {
            let mut guard = self
                .warnings
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            std::mem::take(&mut *guard)
        };
        out.extend(self.provider.drain_warnings());
        out
    }

    /// Idempotently shut down this assembly (`skill-filesystem/src/index.ts:289-292`):
    /// marks terminal closed state, unbinds the registry weak reference, and
    /// consumes + closes the inner [`SkillWatchManager`] (joining its polling
    /// thread so strictly zero late invalidation callbacks can fire).
    pub fn shutdown(&self) {
        self.closed.store(true, Ordering::Release);
        {
            let mut reg_guard = self
                .registry
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            *reg_guard = Weak::new();
        }
        let taken = {
            let mut guard = self
                .watcher
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            guard.take()
        };
        if let Some(mgr) = taken {
            mgr.close();
        }
    }

    /// Explicitly close this assembly, consuming `self` (Blood Invariant #4).
    pub fn close(self) {
        self.shutdown();
    }

    /// Alias of [`Self::close`] matching upstream
    /// `FileSystemSkillProvider.dispose()` (`skill-filesystem/src/index.ts:289-292`).
    pub fn dispose(self) {
        self.close();
    }

    fn record_warning(&self, msg: String) {
        let mut guard = self
            .warnings
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if guard.len() >= MAX_ASSEMBLY_WARNINGS {
            guard.remove(0);
        }
        guard.push(msg);
    }
}

impl Drop for SkillFilesystemAssembly {
    fn drop(&mut self) {
        self.shutdown();
    }
}

impl SkillProvider for SkillFilesystemAssembly {
    fn name(&self) -> &str {
        self.provider.name()
    }

    fn list(&self, options: &SkillLookupOptions) -> Result<SkillProviderObservation, SkillError> {
        const LOC: &str =
            "harness-skill-host::assembly::SkillFilesystemAssembly::list (skill-filesystem/src/index.ts:225-253)";
        if self.is_closed() {
            return Err(closed_skill_error(LOC));
        }

        // Observe injected watch roots before scanning (`index.ts:240-246`):
        // - If closed/disposing: fail closed.
        // - If observe_roots fails while open: record redacted warning and
        //   mark the observation incomplete without swallowing the failure.
        let watch_complete = {
            let guard = self
                .watcher
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let Some(mgr) = guard.as_ref() else {
                return Err(closed_skill_error(LOC));
            };
            match mgr.observe_roots(&self.watch_roots) {
                Ok(()) => true,
                Err(err) => {
                    if self.is_closed() {
                        return Err(closed_skill_error(LOC));
                    }
                    self.record_warning(format!(
                        "skill watcher observe_roots failed: {} ({})",
                        err.code, err.found
                    ));
                    false
                }
            }
        };

        let mut observation = self.provider.list(options)?;
        if self.is_closed() {
            return Err(closed_skill_error(LOC));
        }
        if !watch_complete {
            observation.complete = false;
        }
        Ok(observation)
    }

    fn get(
        &self,
        candidate: &SkillCandidate,
        options: &SkillLookupOptions,
    ) -> Result<Option<SkillDefinition>, SkillError> {
        const LOC: &str =
            "harness-skill-host::assembly::SkillFilesystemAssembly::get (skill-filesystem/src/index.ts:256-273)";
        if self.is_closed() {
            return Err(closed_skill_error(LOC));
        }
        let loaded = self.provider.get(candidate, options)?;
        if self.is_closed() {
            return Err(closed_skill_error(LOC));
        }
        Ok(loaded)
    }
}

fn closed_skill_error(location: &'static str) -> SkillError {
    SkillError::read_failed(
        "open SkillFilesystemAssembly",
        "skill-filesystem assembly is closed",
        location,
        "use an active SkillFilesystemAssembly before disposal",
    )
}

fn validate_provider_name(name: &str, location: &'static str) -> Result<(), SkillHostError> {
    if name.is_empty() {
        return Err(SkillHostError::new(
            SkillHostErrorCode::InvalidConfig,
            "non-empty provider_name",
            "provider_name_len=0",
            location,
            "set provider_name to a non-empty string within MAX_PROVIDER_NAME_BYTES",
        ));
    }
    if name.len() > MAX_PROVIDER_NAME_BYTES {
        return Err(SkillHostError::new(
            SkillHostErrorCode::LimitExceeded,
            format!("provider_name <= {MAX_PROVIDER_NAME_BYTES} bytes"),
            format!("provider_name_len={}", name.len()),
            location,
            "shorten provider_name within MAX_PROVIDER_NAME_BYTES",
        ));
    }
    if name.as_bytes().iter().any(|b| b.is_ascii_control()) {
        return Err(SkillHostError::new(
            SkillHostErrorCode::InvalidConfig,
            "provider_name without ASCII control characters",
            "provider_name_has_control=true",
            location,
            "remove NUL or control characters from provider_name",
        ));
    }
    Ok(())
}

fn validate_actor(actor: &FsObservedActor, location: &'static str) -> Result<(), SkillHostError> {
    if actor.name.len() > MAX_ACTOR_NAME_BYTES {
        return Err(SkillHostError::new(
            SkillHostErrorCode::LimitExceeded,
            format!("actor.name <= {MAX_ACTOR_NAME_BYTES} bytes"),
            format!("actor_name_len={}", actor.name.len()),
            location,
            "shorten actor.name within MAX_ACTOR_NAME_BYTES",
        ));
    }
    if actor.name.as_bytes().contains(&0) {
        return Err(SkillHostError::new(
            SkillHostErrorCode::InvalidConfig,
            "actor.name without NUL bytes",
            "actor_name_has_nul=true",
            location,
            "remove NUL bytes from actor.name",
        ));
    }
    if let Some(ref host) = actor.host {
        if host.len() > MAX_ACTOR_HOST_BYTES {
            return Err(SkillHostError::new(
                SkillHostErrorCode::LimitExceeded,
                format!("actor.host <= {MAX_ACTOR_HOST_BYTES} bytes"),
                format!("actor_host_len={}", host.len()),
                location,
                "shorten actor.host within MAX_ACTOR_HOST_BYTES",
            ));
        }
        if host.as_bytes().contains(&0) {
            return Err(SkillHostError::new(
                SkillHostErrorCode::InvalidConfig,
                "actor.host without NUL bytes",
                "actor_host_has_nul=true",
                location,
                "remove NUL bytes from actor.host",
            ));
        }
    }
    Ok(())
}

fn validate_skill_config(
    config: &FileSystemSkillConfig,
    location: &'static str,
) -> Result<(), SkillHostError> {
    if config.custom_skill_dirs.len() > MAX_ASSEMBLY_WATCH_ROOTS {
        return Err(SkillHostError::new(
            SkillHostErrorCode::LimitExceeded,
            format!("custom_skill_dirs <= {MAX_ASSEMBLY_WATCH_ROOTS}"),
            format!("custom_skill_dirs_len={}", config.custom_skill_dirs.len()),
            location,
            "reduce custom_skill_dirs within MAX_ASSEMBLY_WATCH_ROOTS",
        ));
    }
    for dir in &config.custom_skill_dirs {
        validate_raw_path(dir, location)?;
    }
    if let Some(ref p) = config.dsh_home {
        validate_raw_path(p, location)?;
    }
    if let Some(ref p) = config.agents_home {
        validate_raw_path(p, location)?;
    }
    if let Some(ref p) = config.bundled_skill_dir {
        validate_raw_path(p, location)?;
    }
    validate_raw_path(&config.base_cwd, location)?;
    Ok(())
}

fn validate_watch_roots(
    roots: &[SkillWatchRoot],
    location: &'static str,
) -> Result<(), SkillHostError> {
    if roots.len() > MAX_ASSEMBLY_WATCH_ROOTS {
        return Err(SkillHostError::new(
            SkillHostErrorCode::LimitExceeded,
            format!("watch_roots <= {MAX_ASSEMBLY_WATCH_ROOTS}"),
            format!("watch_roots_len={}", roots.len()),
            location,
            "reduce injected watch_roots within MAX_ASSEMBLY_WATCH_ROOTS",
        ));
    }
    for root in roots {
        validate_raw_path(&root.path, location)?;
        if let Some(ref proj) = root.project_root {
            validate_raw_path(proj, location)?;
        }
    }
    Ok(())
}
