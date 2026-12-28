//! Pure instruction-file discovery rules, path scoping, candidate-group deduplication, and
//! caller-injected in-memory provider seam.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/context/agent-instructions/src/files.ts:31-685`
//!     (`InstructionFile`, `LoadedInstructionFile`, `ProbedInstructionFile`,
//!     `ExecutionHostFiles`, `instructionFileKey`, `executionHostHomeFiles`,
//!     `RenderedInstructionSet`, `ScopeInstructionProbe`, `findProjectRoot`,
//!     `ancestorChain`, `descendantDirsBetween`, `relativeDisplay`,
//!     `dedupInstructionFilesByCandidateGroup`, `loadBaselineInstructionSet`,
//!     `scopeInstructionFile`, `probeScopeInstruction`, `readScopeInstruction`)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/effects.txt:5-23` & `AGENTS.md` §4 Invariant #3 (zero direct FS/OS
//!     I/O; callers inject content through `InstructionProvider` / `InMemoryInstructionProvider`)
//!   - `upstream/blood-guide/style.txt:36-46` (closed tri-state `ScopeInstructionProbe` and
//!     `ProviderEntryKind`)
//!   - `upstream/blood-guide/traps.txt:19-28` (bounded traversal `MAX_PATH_DEPTH`, checked sizes,
//!     redacted `Debug`)

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt;

use crate::config::{
    ResolvedConfig, ResolvedDiscoveryConfig, AGENTS_HOME_DIR_NAME, DSH_HOME_DIR_NAME,
};
use crate::digest::trimmed_instruction_digest;
use crate::paths::{
    display_join, is_posix_absolute, posix_dirname, posix_join, posix_normalize, posix_relative,
    posix_resolve, win32_join, MAX_PATH_DEPTH,
};
use crate::render::{
    decode_scope_key, escape_project_display_path, instruction_candidate_group,
    is_execution_host_home_directory, render_agent_instruction_set, scope_for_display_path,
    InstructionFile, InstructionHosts, LoadedInstructionFile, RenderBaselineOptions,
    RenderedAgentInstructions, AGENTS_GLOBAL_DIRECTORY, USER_GLOBAL_DIRECTORIES,
    USER_GLOBAL_DIRECTORY, USER_GLOBAL_FILE,
};

/// Execution host whose files the project provider reads while tool calls target its checkout
/// (`files.ts:82-91`).
///
/// Manual `Debug` redacts host id and home file paths.
#[derive(Clone, PartialEq, Eq)]
pub struct ExecutionHostFiles {
    /// Execution host handle.
    pub id: String,
    /// Absolute paths of user-global instruction files in its home directory.
    pub home_files: Vec<String>,
}

impl fmt::Debug for ExecutionHostFiles {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ExecutionHostFiles")
            .field("id_bytes", &self.id.len())
            .field("home_files_count", &self.home_files.len())
            .finish()
    }
}

/// Provider metadata for a probed scope candidate before content is read (`files.ts:57-61`).
///
/// Manual `Debug` redacts paths and version strings.
#[derive(Clone, PartialEq, Eq)]
pub struct ProbedInstructionFile {
    /// Absolute path on the owning host.
    pub absolute_path: String,
    /// Model-facing path label.
    pub display_path: String,
    /// Provider freshness token (`FsVersion`).
    pub version: String,
    /// Optional UTF-8 byte size reported by metadata probe.
    pub size: Option<usize>,
}

impl fmt::Debug for ProbedInstructionFile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProbedInstructionFile")
            .field("absolute_path_bytes", &self.absolute_path.len())
            .field("display_path_bytes", &self.display_path.len())
            .field("version_bytes", &self.version.len())
            .field("size", &self.size)
            .finish()
    }
}

/// Tri-state scope probe distinguishing confirmed absence from provider failure (`files.ts:169-172`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScopeInstructionProbe {
    /// Candidate exists as a regular file.
    Present(ProbedInstructionFile),
    /// Candidate is confirmed absent (missing or non-file).
    Absent,
    /// Provider failed or was temporarily unavailable.
    Unavailable,
}

/// Rendered baseline plus observed, deduplicated, and retained files (`files.ts:154-167`).
#[derive(Clone, PartialEq, Eq)]
pub struct RenderedInstructionSet {
    /// Rendered text and budget diagnostics.
    pub rendered: RenderedAgentInstructions,
    /// Successfully read candidates before content deduplication and byte budgeting.
    pub observed: Vec<LoadedInstructionFile>,
    /// Candidates dropped as trimmed-content duplicates of an earlier candidate in their group.
    pub deduped: Vec<LoadedInstructionFile>,
    /// Candidates retained after deduplication and byte budgeting.
    pub included: Vec<LoadedInstructionFile>,
}

impl fmt::Debug for RenderedInstructionSet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RenderedInstructionSet")
            .field("rendered", &self.rendered)
            .field("observed_count", &self.observed.len())
            .field("deduped_count", &self.deduped.len())
            .field("included_count", &self.included.len())
            .finish()
    }
}

/// Metadata returned by a pure [`InstructionProvider::stat`] call.
#[derive(Clone, PartialEq, Eq)]
pub struct ProviderFileInfo {
    /// Whether the target is a regular file (`true`) or another entry such as a directory (`false`).
    pub is_file: bool,
    /// Provider freshness token (`FsVersion`).
    pub version: String,
    /// Optional UTF-8 byte length.
    pub size: Option<usize>,
}

impl fmt::Debug for ProviderFileInfo {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProviderFileInfo")
            .field("is_file", &self.is_file)
            .field("version_bytes", &self.version.len())
            .field("size", &self.size)
            .finish()
    }
}

/// Outcome of probing a path on an [`InstructionProvider`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProviderStat {
    /// Path exists with metadata.
    Found(ProviderFileInfo),
    /// Path does not exist.
    NotFound,
    /// Provider error / unavailable.
    Unavailable,
}

/// Outcome of reading a file on an [`InstructionProvider`].
#[derive(Clone, PartialEq, Eq)]
pub enum ProviderRead {
    /// UTF-8 file contents.
    Content(String),
    /// File disappeared or exceeded `max_source_bytes` or could not be read.
    Unavailable,
}

impl fmt::Debug for ProviderRead {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Content(c) => f
                .debug_tuple("ProviderRead::Content")
                .field(&c.len())
                .finish(),
            Self::Unavailable => f.write_str("ProviderRead::Unavailable"),
        }
    }
}

/// Pure, synchronous, caller-injected filesystem seam (zero direct OS/FS I/O).
///
/// The future host-wiring batch can adapt `harness-fs` or remote snapshots to this seam.
pub trait InstructionProvider {
    /// Probe metadata for `absolute_path`.
    fn stat(&self, absolute_path: &str) -> ProviderStat;

    /// Read UTF-8 text of `absolute_path` bounded by `max_source_bytes`.
    fn read_bounded(&self, absolute_path: &str, max_source_bytes: usize) -> ProviderRead;
}

/// In-memory entry stored in [`InMemoryInstructionProvider`].
#[derive(Clone, PartialEq, Eq)]
pub enum InMemoryEntry {
    /// Regular instruction file with content and version token.
    File {
        /// Exact UTF-8 file contents.
        content: String,
        /// Provider version token.
        version: String,
        /// Optional reported size override (`None` reports `Some(content.len())`).
        reported_size: Option<Option<usize>>,
    },
    /// Directory or non-file marker (e.g. `.git` directory).
    Directory {
        /// Provider version token.
        version: String,
    },
    /// Path whose probe fails as `Unavailable`.
    Unavailable,
    /// Regular file whose stat succeeds but whose read fails as `Unavailable`.
    UnreadableFile {
        /// Provider version token.
        version: String,
        /// Reported size.
        size: Option<usize>,
    },
}

impl fmt::Debug for InMemoryEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::File { content, .. } => f
                .debug_struct("InMemoryEntry::File")
                .field("content_bytes", &content.len())
                .finish(),
            Self::Directory { .. } => f.write_str("InMemoryEntry::Directory"),
            Self::Unavailable => f.write_str("InMemoryEntry::Unavailable"),
            Self::UnreadableFile { size, .. } => f
                .debug_struct("InMemoryEntry::UnreadableFile")
                .field("size", size)
                .finish(),
        }
    }
}

/// Caller-injected in-memory [`InstructionProvider`] for pure discovery, snapshot, and
/// reconciliation without any filesystem I/O.
///
/// Manual `Debug` prints entry count only (redacts all paths and file contents).
#[derive(Clone, Default, PartialEq, Eq)]
pub struct InMemoryInstructionProvider {
    entries: BTreeMap<String, InMemoryEntry>,
}

impl InMemoryInstructionProvider {
    /// Create an empty in-memory provider.
    pub fn new() -> Self {
        Self {
            entries: BTreeMap::new(),
        }
    }

    /// Insert a regular file with an explicit version token.
    pub fn insert_file(
        &mut self,
        absolute_path: impl Into<String>,
        content: impl Into<String>,
        version: impl Into<String>,
    ) {
        self.entries.insert(
            absolute_path.into(),
            InMemoryEntry::File {
                content: content.into(),
                version: version.into(),
                reported_size: None,
            },
        );
    }

    /// Insert a directory (or non-file marker such as `/repo/.git`).
    pub fn insert_directory(
        &mut self,
        absolute_path: impl Into<String>,
        version: impl Into<String>,
    ) {
        self.entries.insert(
            absolute_path.into(),
            InMemoryEntry::Directory {
                version: version.into(),
            },
        );
    }

    /// Mark a path as temporarily unavailable on probe.
    pub fn insert_unavailable(&mut self, absolute_path: impl Into<String>) {
        self.entries
            .insert(absolute_path.into(), InMemoryEntry::Unavailable);
    }

    /// Insert a file that stats as present but fails during read.
    pub fn insert_unreadable_file(
        &mut self,
        absolute_path: impl Into<String>,
        version: impl Into<String>,
        size: Option<usize>,
    ) {
        self.entries.insert(
            absolute_path.into(),
            InMemoryEntry::UnreadableFile {
                version: version.into(),
                size,
            },
        );
    }

    /// Remove an entry.
    pub fn remove(&mut self, absolute_path: &str) -> bool {
        self.entries.remove(absolute_path).is_some()
    }

    /// Number of stored entries.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether the provider has zero entries.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

impl fmt::Debug for InMemoryInstructionProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InMemoryInstructionProvider")
            .field("entry_count", &self.entries.len())
            .finish()
    }
}

impl InstructionProvider for InMemoryInstructionProvider {
    fn stat(&self, absolute_path: &str) -> ProviderStat {
        match self.entries.get(absolute_path) {
            None => ProviderStat::NotFound,
            Some(InMemoryEntry::Unavailable) => ProviderStat::Unavailable,
            Some(InMemoryEntry::Directory { version }) => ProviderStat::Found(ProviderFileInfo {
                is_file: false,
                version: version.clone(),
                size: None,
            }),
            Some(InMemoryEntry::UnreadableFile { version, size }) => {
                ProviderStat::Found(ProviderFileInfo {
                    is_file: true,
                    version: version.clone(),
                    size: *size,
                })
            }
            Some(InMemoryEntry::File {
                content,
                version,
                reported_size,
            }) => ProviderStat::Found(ProviderFileInfo {
                is_file: true,
                version: version.clone(),
                size: reported_size.unwrap_or(Some(content.len())),
            }),
        }
    }

    fn read_bounded(&self, absolute_path: &str, max_source_bytes: usize) -> ProviderRead {
        match self.entries.get(absolute_path) {
            Some(InMemoryEntry::File { content, .. }) if content.len() <= max_source_bytes => {
                ProviderRead::Content(content.clone())
            }
            _ => ProviderRead::Unavailable,
        }
    }
}

/// Identify one instruction file across this machine and an execution host (`files.ts:100-103`).
pub fn instruction_file_key(absolute_path: &str, host: Option<&str>) -> String {
    match host {
        None => absolute_path.to_owned(),
        Some(h) => format!("{h}\0{absolute_path}"),
    }
}

/// List user-global instruction files in an execution host's home directory (`files.ts:112-115`).
pub fn execution_host_home_files(home: &str, platform: &str) -> Vec<String> {
    let join_fn = if platform == "win32" {
        win32_join
    } else {
        posix_join
    };
    [DSH_HOME_DIR_NAME, AGENTS_HOME_DIR_NAME]
        .iter()
        .map(|root| {
            let dir = join_fn(home, root);
            join_fn(&dir, USER_GLOBAL_FILE)
        })
        .collect()
}

/// Walk upward (depth-bounded by `MAX_PATH_DEPTH`) to the first directory containing a configured
/// root marker (`files.ts:261-275`).
///
/// Returns `Ok(root)` or `Err(())` when the provider returns `ProviderStat::Unavailable` while
/// probing a marker (matching upstream throw-on-unavailable).
pub fn find_project_root(
    cwd: &str,
    markers: &[String],
    provider: &dyn InstructionProvider,
) -> Result<String, ()> {
    let resolved_cwd = posix_normalize(cwd);
    let mut current = resolved_cwd.clone();
    for _ in 0..=MAX_PATH_DEPTH {
        for marker in markers {
            let marker_path = posix_join(&current, marker);
            match provider.stat(&marker_path) {
                ProviderStat::Found(_) => return Ok(current),
                ProviderStat::NotFound => continue,
                ProviderStat::Unavailable => return Err(()),
            }
        }
        let parent = posix_dirname(&current);
        if parent == current {
            return Ok(resolved_cwd);
        }
        current = parent;
    }
    Ok(resolved_cwd)
}

/// Build the inclusive root-to-cwd directory chain (`files.ts:283-295`), bounded by `MAX_PATH_DEPTH`.
pub fn ancestor_chain(root: &str, cwd: &str) -> Vec<String> {
    let mut chain = Vec::new();
    let mut current = posix_normalize(cwd);
    let resolved_root = posix_normalize(root);
    let mut steps = 0usize;
    while current != resolved_root && steps < MAX_PATH_DEPTH {
        chain.push(current.clone());
        let parent = posix_dirname(&current);
        if parent == current {
            break;
        }
        current = parent;
        steps += 1;
    }
    chain.push(resolved_root);
    chain.reverse();
    chain
}

/// Find descendant directories crossed between `root` (cwd) and `touched_path` (`files.ts:303-309`).
pub fn descendant_dirs_between(root: &str, touched_path: &str) -> Vec<String> {
    if touched_path.is_empty() {
        return Vec::new();
    }
    let resolved_root = posix_normalize(root);
    let target_path = if is_posix_absolute(touched_path) {
        posix_normalize(touched_path)
    } else {
        posix_resolve(&resolved_root, touched_path)
    };
    let target_dir = posix_dirname(&target_path);
    let rel = posix_relative(&resolved_root, &target_dir);
    if rel.is_empty() || rel == ".." || rel.starts_with("../") || is_posix_absolute(&rel) {
        return Vec::new();
    }
    let mut chain = ancestor_chain(&resolved_root, &target_dir);
    if !chain.is_empty() {
        chain.remove(0);
    }
    chain
}

/// Convert an absolute instruction path to its collision-free project display path
/// (`files.ts:317-319`).
pub fn relative_display(root: &str, path: &str) -> String {
    escape_project_display_path(&posix_relative(root, path))
}

struct UserGlobalRoot<'a> {
    directory: &'static str,
    home: &'a str,
    display: &'a str,
}

fn user_global_roots(config: &ResolvedDiscoveryConfig) -> [UserGlobalRoot<'_>; 2] {
    [
        UserGlobalRoot {
            directory: USER_GLOBAL_DIRECTORY,
            home: &config.dsh_home,
            display: &config.dsh_home_display,
        },
        UserGlobalRoot {
            directory: AGENTS_GLOBAL_DIRECTORY,
            home: &config.agents_home,
            display: &config.agents_home_display,
        },
    ]
}

/// Resolve the file and display paths for one logical instruction candidate (`files.ts:604-621`).
pub fn scope_instruction_file(
    scope: &str,
    project_root: &str,
    resolved: &ResolvedDiscoveryConfig,
) -> InstructionFile {
    let decoded = decode_scope_key(scope);
    if is_execution_host_home_directory(&decoded.directory) {
        let absolute_path = display_join(&decoded.directory, &decoded.candidate_name);
        return InstructionFile {
            display_path: absolute_path.clone(),
            absolute_path,
        };
    }
    for root in user_global_roots(resolved) {
        if root.directory == decoded.directory {
            let absolute_path = posix_join(root.home, &decoded.candidate_name);
            return InstructionFile {
                absolute_path,
                display_path: format!("{}/{}", root.display, decoded.candidate_name),
            };
        }
    }
    let dir = if decoded.directory == "." {
        posix_normalize(project_root)
    } else {
        posix_join(project_root, &decoded.directory)
    };
    let absolute_path = posix_join(&dir, &decoded.candidate_name);
    InstructionFile {
        display_path: relative_display(project_root, &absolute_path),
        absolute_path,
    }
}

/// Drop later candidates whose trimmed content duplicates an earlier candidate in the same
/// candidate group (`files.ts:471-487`).
pub fn dedup_instruction_files_by_candidate_group(
    files: &[LoadedInstructionFile],
) -> Vec<LoadedInstructionFile> {
    let mut kept_digests_by_group: HashMap<String, HashSet<String>> = HashMap::new();
    let mut kept = Vec::with_capacity(files.len());
    for file in files {
        let group = instruction_candidate_group(&scope_for_display_path(&file.display_path));
        let digests = kept_digests_by_group.entry(group).or_default();
        let digest = trimmed_instruction_digest(&file.content);
        if digests.contains(&digest) {
            continue;
        }
        digests.insert(digest);
        kept.push(file.clone());
    }
    kept
}

/// Probe current provider metadata for one per-candidate instruction scope (`files.ts:633-658`).
pub fn probe_scope_instruction(
    scope: &str,
    project_root: &str,
    resolved: &ResolvedDiscoveryConfig,
    provider: &dyn InstructionProvider,
) -> ScopeInstructionProbe {
    let candidate = scope_instruction_file(scope, project_root, resolved);
    match provider.stat(&candidate.absolute_path) {
        ProviderStat::Unavailable => ScopeInstructionProbe::Unavailable,
        ProviderStat::NotFound => ScopeInstructionProbe::Absent,
        ProviderStat::Found(info) if !info.is_file => ScopeInstructionProbe::Absent,
        ProviderStat::Found(info) => ScopeInstructionProbe::Present(ProbedInstructionFile {
            absolute_path: candidate.absolute_path,
            display_path: candidate.display_path,
            version: info.version,
            size: info.size,
        }),
    }
}

/// Read one already-probed scope candidate under `max_source_bytes` (`files.ts:668-685`).
pub fn read_scope_instruction(
    probed: &ProbedInstructionFile,
    max_source_bytes: usize,
    provider: &dyn InstructionProvider,
) -> Option<LoadedInstructionFile> {
    if let Some(size) = probed.size {
        if size > max_source_bytes {
            return None;
        }
    }
    match provider.read_bounded(&probed.absolute_path, max_source_bytes) {
        ProviderRead::Content(content) if content.len() <= max_source_bytes => {
            Some(LoadedInstructionFile {
                absolute_path: probed.absolute_path.clone(),
                display_path: probed.display_path.clone(),
                content,
                version: Some(probed.version.clone()),
            })
        }
        _ => None,
    }
}

struct DiscoveredWithProvider<'a> {
    absolute_path: String,
    display_path: String,
    version: String,
    size: Option<usize>,
    provider: &'a dyn InstructionProvider,
}

fn discover_with_providers<'a>(
    cwd: &str,
    project_root: Option<&str>,
    config: &ResolvedDiscoveryConfig,
    execution_host: Option<&ExecutionHostFiles>,
    user_global_provider: &'a dyn InstructionProvider,
    project_provider: &'a dyn InstructionProvider,
) -> Result<Vec<DiscoveredWithProvider<'a>>, ()> {
    let mut files: Vec<DiscoveredWithProvider<'a>> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    let project_host = execution_host.map(|h| h.id.as_str());

    let mut add_if_present = |absolute_path: String,
                              display_path: String,
                              provider: &'a dyn InstructionProvider,
                              host: Option<&str>| {
        if let ProviderStat::Found(info) = provider.stat(&absolute_path) {
            if !info.is_file {
                return;
            }
            let key = instruction_file_key(&absolute_path, host);
            if seen.insert(key) {
                files.push(DiscoveredWithProvider {
                    absolute_path,
                    display_path,
                    version: info.version,
                    size: info.size,
                    provider,
                });
            }
        }
    };

    for root in user_global_roots(config) {
        let abs = posix_join(root.home, USER_GLOBAL_FILE);
        let disp = format!("{}/{USER_GLOBAL_FILE}", root.display);
        add_if_present(abs, disp, user_global_provider, None);
    }

    if let Some(exec_host) = execution_host {
        for home_file in &exec_host.home_files {
            add_if_present(
                home_file.clone(),
                home_file.clone(),
                project_provider,
                project_host,
            );
        }
    }

    let resolved_cwd = posix_normalize(cwd);
    let resolved_root = match project_root {
        Some(r) => posix_normalize(r),
        None => find_project_root(&resolved_cwd, &config.project_root_markers, project_provider)?,
    };

    for dir in ancestor_chain(&resolved_root, &resolved_cwd) {
        for candidates in [
            &config.instruction_file_candidates,
            &config.local_instruction_file_candidates,
        ] {
            for candidate in candidates {
                let abs = posix_join(&dir, candidate);
                let disp = relative_display(&resolved_root, &abs);
                add_if_present(abs, disp, project_provider, project_host);
            }
        }
    }

    Ok(files)
}

/// Discover user-global and root-to-cwd instruction candidates in model precedence order
/// (`files.ts:413-415`) over caller-injected providers.
pub fn discover_baseline_instruction_files(
    cwd: &str,
    project_root: Option<&str>,
    config: &ResolvedDiscoveryConfig,
    execution_host: Option<&ExecutionHostFiles>,
    user_global_provider: &dyn InstructionProvider,
    project_provider: &dyn InstructionProvider,
) -> Result<Vec<InstructionFile>, ()> {
    let discovered = discover_with_providers(
        cwd,
        project_root,
        config,
        execution_host,
        user_global_provider,
        project_provider,
    )?;
    Ok(discovered
        .into_iter()
        .map(|d| InstructionFile {
            absolute_path: d.absolute_path,
            display_path: d.display_path,
        })
        .collect())
}

/// Options for loading a baseline instruction set (`files.ts:147-151,517-521`).
#[derive(Clone, PartialEq, Eq)]
pub struct BaselineLoadOptions<'a> {
    /// Working directory inside the project checkout.
    pub cwd: &'a str,
    /// Optional pre-discovered project root.
    pub project_root: Option<&'a str>,
    /// Whether this baseline replaces an earlier visible baseline.
    pub replace_previous_baseline: bool,
    /// Optional host labels for headings when host switching is active.
    pub hosts: Option<InstructionHosts>,
    /// Optional execution host info when project checkout lives on a remote host.
    pub execution_host: Option<ExecutionHostFiles>,
}

impl fmt::Debug for BaselineLoadOptions<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BaselineLoadOptions")
            .field("cwd_bytes", &self.cwd.len())
            .field("has_project_root", &self.project_root.is_some())
            .field("replace_previous_baseline", &self.replace_previous_baseline)
            .field("has_hosts", &self.hosts.is_some())
            .field("has_execution_host", &self.execution_host.is_some())
            .finish()
    }
}

/// Load, deduplicate, and render a baseline instruction set (`files.ts:517-568`) over
/// caller-injected providers.
pub fn load_baseline_instruction_set(
    config: &ResolvedConfig,
    options: &BaselineLoadOptions<'_>,
    user_global_provider: &dyn InstructionProvider,
    project_provider: &dyn InstructionProvider,
) -> Result<Option<RenderedInstructionSet>, ()> {
    if config.max_bytes == 0 || config.max_source_bytes == 0 {
        return Ok(None);
    }

    let discovered = discover_with_providers(
        options.cwd,
        options.project_root,
        &config.discovery,
        options.execution_host.as_ref(),
        user_global_provider,
        project_provider,
    )?;

    let mut loaded: Vec<LoadedInstructionFile> = Vec::with_capacity(discovered.len());
    for file in discovered {
        if let Some(size) = file.size {
            if size > config.max_source_bytes {
                continue;
            }
        }
        if let ProviderRead::Content(content) =
            file.provider.read_bounded(&file.absolute_path, config.max_source_bytes)
        {
            if content.len() <= config.max_source_bytes {
                loaded.push(LoadedInstructionFile {
                    absolute_path: file.absolute_path,
                    display_path: file.display_path,
                    content,
                    version: Some(file.version),
                });
            }
        }
    }

    let mut kept_digests_by_group: HashMap<String, HashSet<String>> = HashMap::new();
    let mut kept: Vec<LoadedInstructionFile> = Vec::with_capacity(loaded.len());
    let mut deduped: Vec<LoadedInstructionFile> = Vec::new();
    for file in &loaded {
        let group = instruction_candidate_group(&scope_for_display_path(&file.display_path));
        let digests = kept_digests_by_group.entry(group).or_default();
        let digest = trimmed_instruction_digest(&file.content);
        if digests.insert(digest) {
            kept.push(file.clone());
        } else {
            deduped.push(file.clone());
        }
    }
    if kept.is_empty() {
        if !options.replace_previous_baseline {
            return Ok(None);
        }
        let set = render_agent_instruction_set(
            &[],
            &RenderBaselineOptions {
                max_bytes: config.max_bytes,
                replace_previous_baseline: true,
                hosts: None,
            },
        );
        return Ok(Some(RenderedInstructionSet {
            rendered: set.rendered,
            observed: Vec::new(),
            deduped: Vec::new(),
            included: set.included,
        }));
    }

    let set = render_agent_instruction_set(
        &kept,
        &RenderBaselineOptions {
            max_bytes: config.max_bytes,
            replace_previous_baseline: options.replace_previous_baseline,
            hosts: options.hosts.clone(),
        },
    );

    Ok(Some(RenderedInstructionSet {
        rendered: set.rendered,
        observed: loaded,
        deduped,
        included: set.included,
    }))
}

/// Sanity helper ensuring user-global scope directory list matches upstream constant.
pub fn user_global_directories() -> &'static [&'static str; 2] {
    &USER_GLOBAL_DIRECTORIES
}
