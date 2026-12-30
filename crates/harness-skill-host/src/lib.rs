//! `harness-skill-host` — Pure-`std` host-filesystem polling watcher for skill
//! roots ([`SkillWatchManager`], [`SkillWatchConfig`], [`SkillWatchRoot`]) and
//! Cordis skill assembly ([`SkillsService`], [`FsObservedEvent`],
//! [`SkillFilesystemAssembly`]).
//!
//! Pure skill discovery, frontmatter parsing, and registry logic remain in
//! `harness-skill` (`caps = []`, zero direct `std::fs` calls). This host-boundary
//! crate owns bounded metadata-only polling (`declared_caps() == [Cap::Fs]`) and
//! Cordis `skills` / `skill-filesystem` / `fs/observed` assembly with zero
//! third-party dependencies.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/skill/skill-filesystem/src/index.ts:56-58,68-109`
//!     (`DEFAULT_WATCH_STABILITY_THRESHOLD_MS = 200`,
//!     `DEFAULT_WATCH_POLL_INTERVAL_MS = 100`, `DEFAULT_WATCH_MAX_PROJECTS = 128`,
//!     `Config` watch defaults: `watch = true`, `watchFollowSymlinks = true`)
//!   - `upstream/dsh/packages/skill/skill-filesystem/src/index.ts:402-727`
//!     (`SkillWatchManager`: `observeRoots`, owner deduplication, project LRU
//!     eviction + invalidation, `observeHostMutation`, `dispose` quiesce,
//!     `retainRoot` `enabled` gate, `releaseRoot`, `queueInvalidation` coalescing)
//!   - `upstream/dsh/packages/skill/skill-filesystem/src/index.ts:735-750,852-856`
//!     (`resolveWatchConfig`, `assertPositiveInteger`)
//!   - `upstream/dsh/packages/skill/skill-filesystem/src/index.ts:752-783`
//!     (`resolveRootWatchMode`: `preserveRootLink` when `followSymlinks === false`
//!     and root is a symlink, missing-root presence detection)
//!   - `upstream/dsh/packages/skill/skill-filesystem/src/index.ts:785-826`
//!     (`isRelevantWatchEvent`, `isPotentialSkillPath`, `containedSegments`,
//!     `mutationToolName`)
//!   - `upstream/dsh/packages/skill/skill-filesystem/src/index.ts:66-67,148-292`
//!     (`skill-filesystem` Cordis plugin `inject = ['skills']`, `apply`,
//!     `fs/observed` listener, `FileSystemSkillProvider` `list`/`get`/
//!     `observeHostMutation`/`dispose`)
//!   - `upstream/dsh/packages/skill/skill/src/index.ts:265-290,384-470`
//!     (`SkillRegistry` `'skills'` service, `registerProvider`)
//!   - `upstream/dsh/packages/fs/fs/src/index.ts:96-105` &
//!     `packages/fs/fs-observation-policy/src/index.ts:135-138` (`fs/observed`
//!     event and synchronous non-throwing listener contract)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/packages.txt:27-30` & `AGENTS.md` §4 Invariant #2
//!     (`declared_caps() -> vec![Cap::Fs]`; pure logic crate `harness-skill`
//!     stays untouched with `caps = []`)
//!   - `upstream/blood-guide/effects.txt:5-23` & Invariant #3 (explicit path
//!     injection; zero `env` or `cwd` defaults)
//!   - `upstream/blood-guide/ownership.txt:39-48` & Invariant #4 (`#[must_use]`
//!     consuming [`SkillWatchManager::close`] / [`SkillWatchManager::dispose`]
//!     joins the polling thread and guarantees zero late callbacks; `Drop`
//!     defensively tears down)
//!   - `upstream/blood-guide/style.txt:36-46` & `traps.txt:19-28` (closed error
//!     enum, Bar v2 positive bounds + poll anti-busy-wait floor + checked
//!     arithmetic + root/entry ceilings, metadata-only stat without reading file
//!     contents, redacted `Debug`/errors, zero `unwrap`/`expect`/`panic`,
//!     callback panic isolation via `catch_unwind`)
//! - **Known differences** (`docs/tasks/M2-batch39.yaml` M2-090 & `docs/tasks/M2-batch46.yaml` M2-097):
//!   - Pure-`std` bounded polling replaces `chokidar`/native `fs.watch` (zero new
//!     third-party dependencies); event latency is bounded by `poll + stability`,
//!     and `watchUsePolling` is omitted (always polling).
//!   - Upstream ancestor `watchFile` is projected to missing-root presence
//!     detection in the root snapshot; `canonicalizeWatchPath`/home-path
//!     resolution is omitted in favor of explicit path injection.
//!   - Snapshots fingerprint metadata (`len` + `mtime`) only and never read file
//!     contents; same-length same-mtime rewrites may go undetected (same class
//!     of limitation as chokidar `awaitWriteFinish`).
//!   - Cordis `skills` service, `skill-filesystem` plugin (`inject = ['skills']`),
//!     typed `fs/observed` event listener, and watcher-to-registry invalidation
//!     live in [`assembly`]; `execHosts` remote skill discovery and
//!     `agent/pre-step` hook remain deferred.

#![forbid(unsafe_code)]

pub mod assembly;
pub mod error;
pub mod manager;
mod snapshot;

use std::ffi::{OsStr, OsString};
use std::fmt;
use std::path::{Component, Path, PathBuf};

use harness_caps::Cap;

pub use assembly::{
    mutation_tool_name, FsObservationKind, FsObservedActor, FsObservedEvent, FsObservedPayload,
    SkillFilesystemAssembly, SkillsService, FS_OBSERVED_EVENT_NAME, MAX_ACTOR_HOST_BYTES,
    MAX_ACTOR_NAME_BYTES, MAX_ASSEMBLY_WATCH_ROOTS, MAX_PROVIDER_NAME_BYTES, SKILLS_SERVICE_NAME,
    SKILL_FILESYSTEM_INJECT, SKILL_FILESYSTEM_PLUGIN_NAME,
};
pub use error::{SkillHostError, SkillHostErrorCode};
pub use manager::{InvalidateCallback, SkillWatchManager};
pub use snapshot::MAX_ENTRIES_PER_ROOT;

/// Default watch enabled flag (`skill-filesystem/src/index.ts:103`).
pub const DEFAULT_WATCH_ENABLED: bool = true;

/// Default stability debounce threshold in milliseconds (`skill-filesystem/src/index.ts:56`).
pub const DEFAULT_WATCH_STABILITY_THRESHOLD_MS: u64 = 200;

/// Minimum allowed stability debounce threshold in milliseconds (`assertPositiveInteger`, `index.ts:852-856`).
pub const MIN_WATCH_STABILITY_THRESHOLD_MS: u64 = 1;

/// Maximum allowed stability debounce threshold in milliseconds (`M2-batch39` Bar v2 cap).
pub const MAX_WATCH_STABILITY_THRESHOLD_MS: u64 = 60_000;

/// Default polling interval in milliseconds (`skill-filesystem/src/index.ts:57`).
pub const DEFAULT_WATCH_POLL_INTERVAL_MS: u64 = 100;

/// Minimum allowed polling interval in milliseconds (Bar v2 anti-busy-wait floor).
pub const MIN_WATCH_POLL_INTERVAL_MS: u64 = 10;

/// Maximum allowed polling interval in milliseconds (`M2-batch39` Bar v2 cap).
pub const MAX_WATCH_POLL_INTERVAL_MS: u64 = 60_000;

/// Default maximum distinct watched projects (`skill-filesystem/src/index.ts:58`).
pub const DEFAULT_WATCH_MAX_PROJECTS: usize = 128;

/// Minimum allowed `max_projects` (`assertPositiveInteger`, `index.ts:852-856`).
pub const MIN_WATCH_MAX_PROJECTS: usize = 1;

/// Maximum allowed `max_projects` (`M2-batch39` Bar v2 cap).
pub const MAX_WATCH_MAX_PROJECTS: usize = 4_096;

/// Default symlink-following behavior (`skill-filesystem/src/index.ts:108`).
pub const DEFAULT_WATCH_FOLLOW_SYMLINKS: bool = true;

/// Bar v2 cap on explicit path length in bytes.
pub const MAX_PATH_BYTES: usize = 4_096;

/// Multiplier per project for the checked retained-roots ceiling (`max_projects * 4 + 64`).
pub const ROOT_LIMIT_PER_PROJECT_MULTIPLIER: usize = 4;

/// Fixed headroom for shared/custom/user/bundled roots in the retained-roots ceiling.
pub const ROOT_LIMIT_SHARED_HEADROOM: usize = 64;

/// Host capabilities required by this I/O-boundary crate (Blood Invariant #2).
pub fn declared_caps() -> Vec<Cap> {
    vec![Cap::Fs]
}

/// Configuration for [`SkillWatchManager`]
/// (`upstream/dsh/packages/skill/skill-filesystem/src/index.ts:56-58,103-108,735-750`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SkillWatchConfig {
    /// Whether background polling for observed roots is enabled (default `true`).
    pub enabled: bool,
    /// Milliseconds a changed root snapshot must remain stable before emitting
    /// `invalidate` (`1..=60_000`, default `200`).
    pub stability_threshold_ms: u64,
    /// Milliseconds between pure-`std` metadata poll sweeps (`10..=60_000`, default `100`).
    pub poll_interval_ms: u64,
    /// Maximum distinct project roots kept under LRU eviction (`1..=4_096`, default `128`).
    pub max_projects: usize,
    /// Whether watched symlinks follow their targets (default `true`).
    pub follow_symlinks: bool,
}

impl Default for SkillWatchConfig {
    fn default() -> Self {
        Self {
            enabled: DEFAULT_WATCH_ENABLED,
            stability_threshold_ms: DEFAULT_WATCH_STABILITY_THRESHOLD_MS,
            poll_interval_ms: DEFAULT_WATCH_POLL_INTERVAL_MS,
            max_projects: DEFAULT_WATCH_MAX_PROJECTS,
            follow_symlinks: DEFAULT_WATCH_FOLLOW_SYMLINKS,
        }
    }
}

impl SkillWatchConfig {
    /// Validate this configuration against positive-integer and Bar v2 upper/lower bounds.
    pub fn validate(&self) -> Result<(), SkillHostError> {
        validate_watch_config(
            *self,
            "harness-skill-host::SkillWatchConfig::validate (skill-filesystem/src/index.ts:735-750,852-856)",
        )
    }
}

/// Validate [`SkillWatchConfig`] (`resolveWatchConfig` / `assertPositiveInteger`,
/// `index.ts:735-750,852-856`, plus Bar v2 upper bounds and anti-busy-wait poll floor).
pub fn validate_watch_config(
    config: SkillWatchConfig,
    location: &'static str,
) -> Result<(), SkillHostError> {
    if config.stability_threshold_ms < MIN_WATCH_STABILITY_THRESHOLD_MS {
        return Err(SkillHostError::new(
            SkillHostErrorCode::InvalidConfig,
            format!("stability_threshold_ms >= {MIN_WATCH_STABILITY_THRESHOLD_MS}"),
            format!("stability_threshold_ms={}", config.stability_threshold_ms),
            location,
            "configure stability_threshold_ms as a positive integer within 1..=60000 ms",
        ));
    }
    if config.stability_threshold_ms > MAX_WATCH_STABILITY_THRESHOLD_MS {
        return Err(SkillHostError::new(
            SkillHostErrorCode::LimitExceeded,
            format!("stability_threshold_ms <= {MAX_WATCH_STABILITY_THRESHOLD_MS}"),
            format!("stability_threshold_ms={}", config.stability_threshold_ms),
            location,
            "configure stability_threshold_ms within 1..=60000 ms",
        ));
    }
    if config.poll_interval_ms < MIN_WATCH_POLL_INTERVAL_MS {
        return Err(SkillHostError::new(
            SkillHostErrorCode::InvalidConfig,
            format!("poll_interval_ms >= {MIN_WATCH_POLL_INTERVAL_MS}"),
            format!("poll_interval_ms={}", config.poll_interval_ms),
            location,
            "configure poll_interval_ms within 10..=60000 ms to avoid busy polling",
        ));
    }
    if config.poll_interval_ms > MAX_WATCH_POLL_INTERVAL_MS {
        return Err(SkillHostError::new(
            SkillHostErrorCode::LimitExceeded,
            format!("poll_interval_ms <= {MAX_WATCH_POLL_INTERVAL_MS}"),
            format!("poll_interval_ms={}", config.poll_interval_ms),
            location,
            "configure poll_interval_ms within 10..=60000 ms",
        ));
    }
    if config.max_projects < MIN_WATCH_MAX_PROJECTS {
        return Err(SkillHostError::new(
            SkillHostErrorCode::InvalidConfig,
            format!("max_projects >= {MIN_WATCH_MAX_PROJECTS}"),
            format!("max_projects={}", config.max_projects),
            location,
            "configure max_projects as a positive integer within 1..=4096",
        ));
    }
    if config.max_projects > MAX_WATCH_MAX_PROJECTS {
        return Err(SkillHostError::new(
            SkillHostErrorCode::LimitExceeded,
            format!("max_projects <= {MAX_WATCH_MAX_PROJECTS}"),
            format!("max_projects={}", config.max_projects),
            location,
            "configure max_projects within 1..=4096",
        ));
    }
    let _ = max_total_roots_for(config.max_projects, location)?;
    Ok(())
}

/// Compute the Bar v2 checked upper bound on total retained roots
/// (`max_projects * 4 + 64`).
pub(crate) fn max_total_roots_for(
    max_projects: usize,
    location: &'static str,
) -> Result<usize, SkillHostError> {
    max_projects
        .checked_mul(ROOT_LIMIT_PER_PROJECT_MULTIPLIER)
        .and_then(|v| v.checked_add(ROOT_LIMIT_SHARED_HEADROOM))
        .ok_or_else(|| {
            SkillHostError::new(
                SkillHostErrorCode::LimitExceeded,
                "max_projects * 4 + 64 within usize::MAX",
                format!("max_projects={max_projects}"),
                location,
                "configure max_projects within 1..=4096",
            )
        })
}

/// One explicitly injected skill root descriptor passed to
/// [`SkillWatchManager::observe_roots`] (`index.ts:111-118,421-458`).
///
/// `Debug` prints path byte lengths only and never echoes full filesystem paths.
#[derive(Clone, PartialEq, Eq)]
pub struct SkillWatchRoot {
    /// Explicit root directory path (no `env` or `cwd` fallback).
    pub path: PathBuf,
    /// Whether the `.system` child subtree is ignored (e.g. `user-dsh` root).
    pub skip_system: bool,
    /// Optional owning project root path used for LRU grouping and eviction.
    pub project_root: Option<PathBuf>,
}

impl SkillWatchRoot {
    /// Construct a shared skill root (`skip_system = false`, `project_root = None`).
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self {
            path: path.into(),
            skip_system: false,
            project_root: None,
        }
    }

    /// Set whether the `.system` child subtree is ignored.
    pub fn with_skip_system(mut self, skip_system: bool) -> Self {
        self.skip_system = skip_system;
        self
    }

    /// Associate this root with an owning project directory for LRU eviction.
    pub fn with_project_root(mut self, project_root: impl Into<PathBuf>) -> Self {
        self.project_root = Some(project_root.into());
        self
    }
}

impl fmt::Debug for SkillWatchRoot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SkillWatchRoot")
            .field("path_bytes", &self.path.as_os_str().as_encoded_bytes().len())
            .field("skip_system", &self.skip_system)
            .field(
                "project_root_bytes",
                &self
                    .project_root
                    .as_ref()
                    .map(|p| p.as_os_str().as_encoded_bytes().len()),
            )
            .finish()
    }
}

/// Pure predicate mirroring `isPotentialSkillPath`
/// (`upstream/dsh/packages/skill/skill-filesystem/src/index.ts:805-812`).
///
/// Returns `true` iff `path` is lexically contained inside `root.path` at:
/// - depth 1 with a `.md` filename (and not `.system` when `root.skip_system`), or
/// - depth 2 with filename `SKILL.md` (and first segment != `.system` when `root.skip_system`).
pub fn is_potential_skill_path(root: &SkillWatchRoot, path: &Path) -> bool {
    let root_bytes = root.path.as_os_str().as_encoded_bytes();
    let path_bytes = path.as_os_str().as_encoded_bytes();
    if root_bytes.is_empty()
        || root_bytes.len() > MAX_PATH_BYTES
        || root_bytes.contains(&0)
        || path_bytes.is_empty()
        || path_bytes.len() > MAX_PATH_BYTES
        || path_bytes.contains(&0)
    {
        return false;
    }
    let norm_root = normalize_lexical_path(&root.path);
    let norm_path = normalize_lexical_path(path);
    is_potential_skill_path_normalized(&norm_root, root.skip_system, &norm_path)
}

pub(crate) fn is_potential_skill_path_normalized(
    norm_root: &Path,
    skip_system: bool,
    norm_path: &Path,
) -> bool {
    let Some(segments) = contained_segments(norm_root, norm_path) else {
        return false;
    };
    if segments.is_empty() || segments.len() > 2 {
        return false;
    }
    if skip_system && segments.first().is_some_and(|s| s == OsStr::new(".system")) {
        return false;
    }
    match segments.as_slice() {
        [single] => snapshot::ends_with_md(single),
        [_, second] => second == OsStr::new("SKILL.md"),
        _ => false,
    }
}

fn contained_segments(norm_root: &Path, norm_path: &Path) -> Option<Vec<OsString>> {
    let rel = norm_path.strip_prefix(norm_root).ok()?;
    let mut segments = Vec::new();
    for comp in rel.components() {
        match comp {
            Component::Normal(seg) => segments.push(seg.to_os_string()),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => return None,
        }
    }
    Some(segments)
}

/// Pure lexical path normalization (zero `env` / `cwd` / filesystem access).
pub(crate) fn normalize_lexical_path(path: &Path) -> PathBuf {
    let mut has_root = false;
    let mut prefix: Option<OsString> = None;
    let mut normals: Vec<Component<'_>> = Vec::new();

    for comp in path.components() {
        match comp {
            Component::Prefix(p) => {
                prefix = Some(p.as_os_str().to_os_string());
            }
            Component::RootDir => {
                has_root = true;
            }
            Component::CurDir => {}
            Component::ParentDir => {
                if matches!(normals.last(), Some(Component::Normal(_))) {
                    normals.pop();
                } else if !has_root {
                    normals.push(Component::ParentDir);
                }
            }
            Component::Normal(seg) => {
                normals.push(Component::Normal(seg));
            }
        }
    }

    let mut out = PathBuf::new();
    if let Some(p) = prefix {
        out.push(p);
    }
    if has_root {
        out.push(Component::RootDir.as_os_str());
    }
    for comp in normals {
        out.push(comp.as_os_str());
    }
    if out.as_os_str().is_empty() {
        out.push(".");
    }
    out
}

pub(crate) fn validate_raw_path(path: &Path, location: &'static str) -> Result<(), SkillHostError> {
    let bytes = path.as_os_str().as_encoded_bytes();
    if bytes.is_empty() {
        return Err(SkillHostError::new(
            SkillHostErrorCode::InvalidPath,
            "explicit non-empty path",
            "path_bytes=0",
            location,
            "supply an explicit non-empty path without relying on env or cwd",
        ));
    }
    if bytes.len() > MAX_PATH_BYTES {
        return Err(SkillHostError::new(
            SkillHostErrorCode::InvalidPath,
            format!("path <= {MAX_PATH_BYTES} bytes"),
            format!("path_bytes={}", bytes.len()),
            location,
            "shorten the path within MAX_PATH_BYTES",
        ));
    }
    if bytes.contains(&0) {
        return Err(SkillHostError::new(
            SkillHostErrorCode::InvalidPath,
            "path without NUL bytes",
            "contains_nul=true",
            location,
            "remove NUL bytes from the path",
        ));
    }
    Ok(())
}
