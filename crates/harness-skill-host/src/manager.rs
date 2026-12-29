//! Pure-`std` polling [`SkillWatchManager`] implementation.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/skill/skill-filesystem/src/index.ts:402-727`
//!     (`SkillWatchManager`: `observeRoots` owner dedup & project LRU eviction
//!     with invalidation on eviction, `observeHostMutation`, `dispose` quiesce,
//!     `retainRoot` `enabled` gate, `releaseRoot`, `queueInvalidation` coalescing)
//!   - `upstream/dsh/packages/skill/skill-filesystem/src/index.ts:785-820`
//!     (`isRelevantWatchEvent`, `isPotentialSkillPath`, `containedSegments`)
//! - **Precedent**:
//!   - `crates/harness-credentials-local-host/src/watch.rs` (pure-`std` bounded
//!     polling thread with `Condvar` wakeup, debounce window, `close(self)`
//!     quiesce, `Drop` defensive teardown, `catch_unwind` callback panic isolation)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/ownership.txt:39-48` & `AGENTS.md` §4 Invariant #4
//!     (`#[must_use]` consuming [`SkillWatchManager::close`] /
//!     [`SkillWatchManager::dispose`] joins the polling thread before returning)
//!   - `upstream/blood-guide/traps.txt:19-28` (Bar v2 bounded roots, checked
//!     arithmetic, zero `unwrap`/`expect`/`panic`, zero path leakage in `Debug`)

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use crate::error::{SkillHostError, SkillHostErrorCode};
use crate::snapshot::{snapshot_root, RootSnapshot};
use crate::{
    is_potential_skill_path_normalized, max_total_roots_for, normalize_lexical_path,
    validate_raw_path, validate_watch_config, SkillWatchConfig, SkillWatchRoot,
};

/// Boxed invalidation callback invoked when watched skill roots change or a
/// tracked project is evicted (`index.ts:415`).
pub type InvalidateCallback = Box<dyn Fn() + Send + Sync>;

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
enum OwnerKey {
    Shared(PathBuf),
    Project(PathBuf),
}

#[derive(Clone)]
struct RootEntry {
    /// Owner set mapping each retaining owner to its `skip_system` flag.
    /// Effective `skip_system` is `true` iff every retaining owner requests it.
    owners: BTreeMap<OwnerKey, bool>,
    /// Monotonic generation bumped on initial creation or effective `skip_system` change.
    generation: u64,
    /// Last settled metadata-only snapshot for this root.
    baseline: RootSnapshot,
    /// Candidate changed snapshot and timestamp when first observed unchanged.
    pending: Option<(RootSnapshot, Instant)>,
}

impl RootEntry {
    fn effective_skip_system(&self) -> bool {
        !self.owners.is_empty() && self.owners.values().all(|&skip| skip)
    }
}

#[derive(Clone)]
struct ProjectRecord {
    lru_seq: u64,
    paths: BTreeSet<PathBuf>,
}

#[derive(Clone)]
struct WatchState {
    roots: BTreeMap<PathBuf, RootEntry>,
    projects: BTreeMap<PathBuf, ProjectRecord>,
    lru_order: BTreeMap<u64, PathBuf>,
    next_lru_seq: u64,
    next_generation: u64,
}

impl WatchState {
    fn new() -> Self {
        Self {
            roots: BTreeMap::new(),
            projects: BTreeMap::new(),
            lru_order: BTreeMap::new(),
            next_lru_seq: 0,
            next_generation: 0,
        }
    }

    fn alloc_lru_seq(&mut self, location: &'static str) -> Result<u64, SkillHostError> {
        let next = self.next_lru_seq.checked_add(1).ok_or_else(|| {
            SkillHostError::new(
                SkillHostErrorCode::LimitExceeded,
                "LRU sequence counter below u64::MAX",
                "lru_seq=overflow",
                location,
                "recreate SkillWatchManager after exhausting sequence budget",
            )
        })?;
        self.next_lru_seq = next;
        Ok(next)
    }

    fn alloc_generation(&mut self, location: &'static str) -> Result<u64, SkillHostError> {
        let next = self.next_generation.checked_add(1).ok_or_else(|| {
            SkillHostError::new(
                SkillHostErrorCode::LimitExceeded,
                "root generation counter below u64::MAX",
                "generation=overflow",
                location,
                "recreate SkillWatchManager after exhausting generation budget",
            )
        })?;
        self.next_generation = next;
        Ok(next)
    }

    fn release_owner(&mut self, path: &Path, owner: &OwnerKey) {
        let remove_root = if let Some(entry) = self.roots.get_mut(path) {
            entry.owners.remove(owner);
            entry.owners.is_empty()
        } else {
            false
        };
        if remove_root {
            self.roots.remove(path);
        }
    }
}

struct WakeSignal {
    state: Mutex<WakeState>,
    cv: Condvar,
}

struct WakeState {
    stopped: bool,
    wake_seq: u64,
}

impl WakeSignal {
    fn new() -> Self {
        Self {
            state: Mutex::new(WakeState {
                stopped: false,
                wake_seq: 0,
            }),
            cv: Condvar::new(),
        }
    }

    fn request_stop(&self) {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.stopped = true;
        self.cv.notify_all();
    }

    fn notify_change(&self) {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if !guard.stopped {
            guard.wake_seq = guard.wake_seq.wrapping_add(1);
            self.cv.notify_all();
        }
    }

    fn is_stopped(&self) -> bool {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .stopped
    }

    /// Sleep up to `interval`, waking immediately on stop or root-set update.
    /// Returns `true` when stopped.
    fn wait_interval(&self, interval: Duration) -> bool {
        let Some(deadline) = Instant::now().checked_add(interval) else {
            return self.is_stopped();
        };
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let start_seq = guard.wake_seq;
        while !guard.stopped && guard.wake_seq == start_seq {
            let now = Instant::now();
            if now >= deadline {
                return false;
            }
            let remaining = deadline.saturating_duration_since(now);
            let (next_guard, _) = self
                .cv
                .wait_timeout(guard, remaining)
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            guard = next_guard;
        }
        guard.stopped
    }
}

struct SharedManager {
    config: SkillWatchConfig,
    max_total_roots: usize,
    state: Mutex<WatchState>,
    signal: WakeSignal,
    invalidate: InvalidateCallback,
}

impl SharedManager {
    fn invoke_invalidate(&self) {
        if self.signal.is_stopped() {
            return;
        }
        // Isolate callback panics so neither the polling thread nor callers are
        // poisoned and subsequent changes continue to be delivered.
        let _ = catch_unwind(AssertUnwindSafe(|| {
            (self.invalidate)();
        }));
    }
}

/// Pure-`std` polling projection of DSH `SkillWatchManager`
/// (`upstream/dsh/packages/skill/skill-filesystem/src/index.ts:402-727`).
///
/// - Tracks deduplicated skill roots with owner refcounting (`shared:<path>`
///   and `project:<project_root>`) and bounded project LRU eviction (`max_projects`).
/// - Enforces a checked Bar v2 upper bound on total retained roots
///   (`max_projects * 4 + 64`), failing closed without partial mutation.
/// - Polls metadata-only depth<=2 snapshots (`len` + `mtime`, never reading
///   file contents) and coalesces stabilized changes into a single
///   `invalidate` callback per stability window.
/// - When `config.enabled == false`, [`Self::observe_roots`] registers roots
///   without spawning a polling thread or emitting filesystem poll events;
///   [`Self::observe_host_mutation`] still invalidates matching paths (matching
///   upstream `index.ts:460-465`, which does not gate host mutations on `enabled`),
///   and project LRU eviction still invalidates (`index.ts:456`).
/// - Explicit consuming [`Self::close`] / [`Self::dispose`] stops and joins
///   the polling thread, guaranteeing strictly zero late callbacks after return
///   (Blood Invariant #4). `Drop` performs defensive stop + join teardown.
/// - `Debug` never echoes full filesystem paths.
#[must_use = "SkillWatchManager must be explicitly closed via close(self) or dispose(self) to stop watching and join the polling thread"]
pub struct SkillWatchManager {
    shared: Arc<SharedManager>,
    thread: Mutex<Option<JoinHandle<()>>>,
}

impl SkillWatchManager {
    /// Validate `config` and construct a [`SkillWatchManager`]
    /// (`index.ts:413-418,735-750`).
    ///
    /// Fails closed with a structured [`SkillHostError`] when any numeric bound
    /// is violated, even if `config.enabled == false`.
    pub fn new(
        config: SkillWatchConfig,
        invalidate: impl Fn() + Send + Sync + 'static,
    ) -> Result<Self, SkillHostError> {
        let location =
            "harness-skill-host::SkillWatchManager::new (skill-filesystem/src/index.ts:413-418,735-750)";
        validate_watch_config(config, location)?;
        let max_total_roots = max_total_roots_for(config.max_projects, location)?;
        let shared = Arc::new(SharedManager {
            config,
            max_total_roots,
            state: Mutex::new(WatchState::new()),
            signal: WakeSignal::new(),
            invalidate: Box::new(invalidate),
        });
        Ok(Self {
            shared,
            thread: Mutex::new(None),
        })
    }

    /// Return the validated configuration of this manager.
    pub fn config(&self) -> SkillWatchConfig {
        self.shared.config
    }

    /// Return the Bar v2 maximum number of retained roots for this manager.
    pub fn max_total_roots(&self) -> usize {
        self.shared.max_total_roots
    }

    /// Number of currently retained deduplicated skill roots.
    pub fn watched_root_count(&self) -> usize {
        self.shared
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .roots
            .len()
    }

    /// Number of currently tracked distinct project roots.
    pub fn watched_project_count(&self) -> usize {
        self.shared
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .projects
            .len()
    }

    /// Whether the background polling thread is currently spawned.
    pub fn is_polling_thread_running(&self) -> bool {
        self.thread
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .is_some()
    }

    /// Retain a slice of skill roots, deduplicating by normalized path,
    /// maintaining per-project LRU eviction up to `config.max_projects`, and
    /// enforcing the checked root-count ceiling (`index.ts:421-458`).
    ///
    /// Fail-closed atomicity: if any path is invalid or the post-eviction root
    /// count exceeds `max_total_roots`, this method returns `Err` without
    /// modifying existing retained roots or invoking `invalidate`.
    pub fn observe_roots(&self, roots: &[SkillWatchRoot]) -> Result<(), SkillHostError> {
        let location =
            "harness-skill-host::SkillWatchManager::observe_roots (skill-filesystem/src/index.ts:421-458)";
        if self.shared.signal.is_stopped() {
            return Ok(());
        }

        // Phase 1: validate and lexically normalize all caller paths (zero env/cwd).
        // Preserve first-seen project insertion order to match upstream JS Map semantics (`index.ts:424-441`).
        let mut normalized_shared: BTreeMap<PathBuf, bool> = BTreeMap::new();
        let mut project_order: Vec<PathBuf> = Vec::new();
        let mut grouped_projects: BTreeMap<PathBuf, BTreeMap<PathBuf, bool>> = BTreeMap::new();

        for root in roots {
            validate_raw_path(&root.path, location)?;
            let norm_path = normalize_lexical_path(&root.path);
            match &root.project_root {
                None => {
                    normalized_shared
                        .entry(norm_path)
                        .and_modify(|s| *s &= root.skip_system)
                        .or_insert(root.skip_system);
                }
                Some(project_root) => {
                    validate_raw_path(project_root, location)?;
                    let norm_project = normalize_lexical_path(project_root);
                    if !grouped_projects.contains_key(&norm_project) {
                        project_order.push(norm_project.clone());
                    }
                    grouped_projects
                        .entry(norm_project)
                        .or_default()
                        .entry(norm_path)
                        .and_modify(|s| *s &= root.skip_system)
                        .or_insert(root.skip_system);
                }
            }
        }

        // Phase 2: stage all mutations on a cloned WatchState so limit errors
        // fail closed without partial state mutation.
        let mut state_guard = self
            .shared
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if self.shared.signal.is_stopped() {
            return Ok(());
        }

        let mut staged = state_guard.clone();
        let mut needs_snapshot: BTreeSet<PathBuf> = BTreeSet::new();

        // Retain shared roots.
        for (path, skip_system) in normalized_shared {
            let owner = OwnerKey::Shared(path.clone());
            stage_retain_root(&mut staged, path, owner, skip_system, &mut needs_snapshot, location)?;
        }

        // Retain project-grouped roots in caller insertion order and refresh LRU order.
        for project_root in project_order {
            let Some(grouped) = grouped_projects.remove(&project_root) else {
                continue;
            };
            let owner = OwnerKey::Project(project_root.clone());
            let mut new_paths: BTreeSet<PathBuf> = BTreeSet::new();
            for (path, skip_system) in grouped {
                new_paths.insert(path.clone());
                stage_retain_root(
                    &mut staged,
                    path,
                    owner.clone(),
                    skip_system,
                    &mut needs_snapshot,
                    location,
                )?;
            }

            if let Some(prev) = staged.projects.remove(&project_root) {
                staged.lru_order.remove(&prev.lru_seq);
                // Release paths that no longer belong to this project so owners stay consistent.
                for stale_path in prev.paths.difference(&new_paths) {
                    let prev_skip = staged
                        .roots
                        .get(stale_path)
                        .map(RootEntry::effective_skip_system);
                    staged.release_owner(stale_path, &owner);
                    let skip_changed = prev_skip.is_some_and(|old_skip| {
                        staged
                            .roots
                            .get(stale_path)
                            .is_some_and(|e| e.effective_skip_system() != old_skip)
                    });
                    if skip_changed {
                        let new_gen = staged.alloc_generation(location)?;
                        if let Some(entry) = staged.roots.get_mut(stale_path) {
                            entry.generation = new_gen;
                            entry.pending = None;
                        }
                        needs_snapshot.insert(stale_path.clone());
                    }
                }
            }

            let seq = staged.alloc_lru_seq(location)?;
            staged.lru_order.insert(seq, project_root.clone());
            staged.projects.insert(
                project_root,
                ProjectRecord {
                    lru_seq: seq,
                    paths: new_paths,
                },
            );
        }

        // Evict oldest projects beyond `max_projects` (`index.ts:443-453`).
        let mut evicted_project = false;
        while staged.projects.len() > self.shared.config.max_projects {
            let Some((_seq, oldest_project)) = staged.lru_order.pop_first() else {
                break;
            };
            if let Some(record) = staged.projects.remove(&oldest_project) {
                let owner = OwnerKey::Project(oldest_project);
                for path in record.paths {
                    let prev_skip = staged
                        .roots
                        .get(&path)
                        .map(RootEntry::effective_skip_system);
                    staged.release_owner(&path, &owner);
                    let skip_changed = prev_skip.is_some_and(|old_skip| {
                        staged
                            .roots
                            .get(&path)
                            .is_some_and(|e| e.effective_skip_system() != old_skip)
                    });
                    if skip_changed {
                        let new_gen = staged.alloc_generation(location)?;
                        if let Some(entry) = staged.roots.get_mut(&path) {
                            entry.generation = new_gen;
                            entry.pending = None;
                        }
                        needs_snapshot.insert(path);
                    }
                }
                evicted_project = true;
            }
        }

        // Enforce Bar v2 total root ceiling fail-closed (`max_projects * 4 + 64`).
        if staged.roots.len() > self.shared.max_total_roots {
            return Err(SkillHostError::new(
                SkillHostErrorCode::LimitExceeded,
                format!("retained roots <= {}", self.shared.max_total_roots),
                format!("retained_roots={}", staged.roots.len()),
                location,
                "reduce distinct watched skill roots or raise max_projects within bounds",
            ));
        }

        // Capture synchronous baseline snapshots for newly added roots or roots
        // whose effective `skip_system` changed so mutations right after
        // `observe_roots` returns are never raced by baseline initialization.
        if self.shared.config.enabled {
            let follow_symlinks = self.shared.config.follow_symlinks;
            for path in needs_snapshot {
                if let Some(entry) = staged.roots.get_mut(&path) {
                    let skip_system = entry.effective_skip_system();
                    entry.baseline = snapshot_root(&path, skip_system, follow_symlinks);
                    entry.pending = None;
                }
            }
            if !staged.roots.is_empty() {
                self.ensure_polling_thread_locked(location)?;
            }
        }

        *state_guard = staged;
        drop(state_guard);

        if self.shared.config.enabled {
            self.shared.signal.notify_change();
        }
        if evicted_project {
            self.shared.invoke_invalidate();
        }
        Ok(())
    }

    /// Synchronously invalidate when a host-observed mutation path matches any
    /// retained root's [`crate::is_potential_skill_path`] predicate
    /// (`index.ts:460-465`).
    ///
    /// - Ignored when closing or when `path` is empty, contains NUL, exceeds
    ///   [`crate::MAX_PATH_BYTES`], or does not match any retained root.
    /// - Matches upstream `index.ts:460-465`: intentionally NOT gated on
    ///   `config.enabled` so explicit first-party writes still invalidate
    ///   registered roots even when background polling is disabled.
    pub fn observe_host_mutation(&self, path: impl AsRef<Path>) {
        if self.shared.signal.is_stopped() {
            return;
        }
        let raw = path.as_ref();
        let bytes = raw.as_os_str().as_encoded_bytes();
        if bytes.is_empty() || bytes.len() > crate::MAX_PATH_BYTES || bytes.contains(&0) {
            return;
        }
        let normalized = normalize_lexical_path(raw);

        let matched = {
            let guard = self
                .shared
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if self.shared.signal.is_stopped() {
                return;
            }
            guard.roots.iter().any(|(root_path, entry)| {
                is_potential_skill_path_normalized(
                    root_path,
                    entry.effective_skip_system(),
                    &normalized,
                )
            })
        };

        if matched {
            self.shared.invoke_invalidate();
        }
    }

    /// Consume this manager, stop the polling thread, join it, and guarantee
    /// strictly zero subsequent callback invocations (`index.ts:467-477`,
    /// Blood Invariant #4).
    pub fn close(mut self) {
        self.stop_and_join();
    }

    /// Alias of [`Self::close`] matching upstream `SkillWatchManager.dispose()`
    /// (`index.ts:467-477`).
    pub fn dispose(self) {
        self.close();
    }

    fn ensure_polling_thread_locked(&self, location: &'static str) -> Result<(), SkillHostError> {
        let mut thread_guard = self
            .thread
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if thread_guard.is_some() {
            return Ok(());
        }
        let shared = Arc::clone(&self.shared);
        let handle = thread::Builder::new()
            .name("harness-skill-watch".to_owned())
            .spawn(move || polling_loop(shared))
            .map_err(|err| {
                SkillHostError::from_io(
                    "spawn skill watcher polling thread",
                    &err,
                    location,
                    "check system thread limits and retry",
                )
            })?;
        *thread_guard = Some(handle);
        Ok(())
    }

    fn stop_and_join(&mut self) {
        self.shared.signal.request_stop();
        let handle = self
            .thread
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take();
        if let Some(join_handle) = handle {
            let _ = join_handle.join();
        }
        let mut state_guard = self
            .shared
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        state_guard.roots.clear();
        state_guard.projects.clear();
        state_guard.lru_order.clear();
    }
}

impl Drop for SkillWatchManager {
    fn drop(&mut self) {
        self.stop_and_join();
    }
}

impl fmt::Debug for SkillWatchManager {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (roots_count, projects_count) = {
            let guard = self
                .shared
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            (guard.roots.len(), guard.projects.len())
        };
        let running = self
            .thread
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .is_some();
        f.debug_struct("SkillWatchManager")
            .field("config", &self.shared.config)
            .field("max_total_roots", &self.shared.max_total_roots)
            .field("watched_roots_count", &roots_count)
            .field("watched_projects_count", &projects_count)
            .field("polling_thread_running", &running)
            .field("stopped", &self.shared.signal.is_stopped())
            .finish()
    }
}

fn stage_retain_root(
    staged: &mut WatchState,
    path: PathBuf,
    owner: OwnerKey,
    skip_system: bool,
    needs_snapshot: &mut BTreeSet<PathBuf>,
    location: &'static str,
) -> Result<(), SkillHostError> {
    if staged.roots.contains_key(&path) {
        let skip_changed = if let Some(entry) = staged.roots.get_mut(&path) {
            let prev_skip = entry.effective_skip_system();
            entry.owners.insert(owner, skip_system);
            entry.effective_skip_system() != prev_skip
        } else {
            false
        };
        if skip_changed {
            let new_gen = staged.alloc_generation(location)?;
            if let Some(entry) = staged.roots.get_mut(&path) {
                entry.generation = new_gen;
                entry.pending = None;
            }
            needs_snapshot.insert(path);
        }
        return Ok(());
    }

    let generation = staged.alloc_generation(location)?;
    let mut owners = BTreeMap::new();
    owners.insert(owner, skip_system);
    staged.roots.insert(
        path.clone(),
        RootEntry {
            owners,
            generation,
            baseline: RootSnapshot {
                presence: crate::snapshot::RootPresence::Absent,
            },
            pending: None,
        },
    );
    needs_snapshot.insert(path);
    Ok(())
}

fn polling_loop(shared: Arc<SharedManager>) {
    let poll_interval = Duration::from_millis(shared.config.poll_interval_ms);
    let stability_threshold = Duration::from_millis(shared.config.stability_threshold_ms);
    let follow_symlinks = shared.config.follow_symlinks;

    while !shared.signal.wait_interval(poll_interval) {
        if shared.signal.is_stopped() {
            break;
        }

        // Snapshot target list without holding the lock across filesystem I/O.
        let targets: Vec<(PathBuf, bool, u64)> = {
            let guard = shared
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            guard
                .roots
                .iter()
                .map(|(path, entry)| (path.clone(), entry.effective_skip_system(), entry.generation))
                .collect()
        };

        if targets.is_empty() {
            continue;
        }

        let mut probed: Vec<(PathBuf, u64, RootSnapshot)> = Vec::with_capacity(targets.len());
        for (path, skip_system, generation) in targets {
            if shared.signal.is_stopped() {
                return;
            }
            let snap = snapshot_root(&path, skip_system, follow_symlinks);
            probed.push((path, generation, snap));
        }

        if shared.signal.is_stopped() {
            return;
        }

        let now = Instant::now();
        let mut any_stabilized = false;

        {
            let mut guard = shared
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if shared.signal.is_stopped() {
                return;
            }

            for (path, generation, current_snap) in probed {
                let Some(entry) = guard.roots.get_mut(&path) else {
                    continue;
                };
                if entry.generation != generation {
                    continue;
                }

                if current_snap == entry.baseline {
                    entry.pending = None;
                    continue;
                }

                match &entry.pending {
                    Some((pending_snap, first_seen)) if pending_snap == &current_snap => {
                        if now.saturating_duration_since(*first_seen) >= stability_threshold {
                            entry.baseline = current_snap;
                            entry.pending = None;
                            any_stabilized = true;
                        }
                    }
                    _ => {
                        entry.pending = Some((current_snap, now));
                    }
                }
            }
        }

        // Coalesce all stabilized changes from this poll cycle into a single
        // `invalidate` callback outside the state lock (`index.ts:695-703`).
        if any_stabilized {
            shared.invoke_invalidate();
        }
    }
}
