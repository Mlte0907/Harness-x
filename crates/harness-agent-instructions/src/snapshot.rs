//! Pure-logic project instruction snapshot structures, capture over an injected provider, and
//! in-memory snapshot filesystem adapter.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/context/agent-instructions/src/snapshot.ts:14-283`
//!     (`ProjectSnapshotEntry`, `ProjectSnapshotRequest`, `ProjectInstructionSnapshot`,
//!     `inspectProjectInstructions`, `snapshotFileSystem`)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/style.txt:36-46` (closed enum `ProjectSnapshotEntry`)
//!   - `upstream/blood-guide/effects.txt:5-23` (zero direct FS/exec-host RPC I/O; operates on
//!     injected `InstructionProvider`)
//!   - `upstream/blood-guide/traps.txt:19-28` (checked/saturating message-budget arithmetic,
//!     bounded candidate counts, redacted `Debug`)

use std::collections::{BTreeMap, HashSet};
use std::fmt;

use crate::config::json_stringify_str;
use crate::error::{AgentInstructionsError, AgentInstructionsErrorCode};
use crate::files::{
    ancestor_chain, descendant_dirs_between, find_project_root, InstructionProvider,
    ProviderFileInfo, ProviderRead, ProviderStat,
};
use crate::paths::{posix_join, posix_normalize, posix_relative};

/// Maximum extra directories or touched paths accepted in one snapshot request (DoS cap).
pub const MAX_SNAPSHOT_PATHS: usize = 1_024;

/// Maximum total candidate paths probed in one snapshot run (DoS cap).
pub const MAX_SNAPSHOT_CANDIDATES: usize = 4_096;

/// Snapshot state of one candidate instruction file (`snapshot.ts:14-18`).
///
/// Absent candidates are omitted from the snapshot map. Manual `Debug` redacts version tokens
/// and instruction prose.
#[derive(Clone, PartialEq, Eq)]
pub enum ProjectSnapshotEntry {
    /// Candidate could not be probed or exceeded remaining message budget.
    Unavailable,
    /// Candidate version matched `expected_versions`, skipping content streaming.
    Unchanged {
        /// Provider freshness token.
        version: String,
        /// Optional UTF-8 byte size.
        size: Option<usize>,
    },
    /// Candidate exceeded `max_source_bytes`.
    Oversized {
        /// Provider freshness token.
        version: String,
        /// Observed UTF-8 byte size.
        size: usize,
    },
    /// Candidate content loaded within `max_source_bytes` and message budget.
    Loaded {
        /// Provider freshness token.
        version: String,
        /// Exact UTF-8 byte size.
        size: usize,
        /// UTF-8 instruction content.
        content: String,
    },
}

impl fmt::Debug for ProjectSnapshotEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unavailable => f.write_str("ProjectSnapshotEntry::Unavailable"),
            Self::Unchanged { size, .. } => f
                .debug_struct("ProjectSnapshotEntry::Unchanged")
                .field("size", size)
                .finish(),
            Self::Oversized { size, .. } => f
                .debug_struct("ProjectSnapshotEntry::Oversized")
                .field("size", size)
                .finish(),
            Self::Loaded { size, content, .. } => f
                .debug_struct("ProjectSnapshotEntry::Loaded")
                .field("size", size)
                .field("content_bytes", &content.len())
                .finish(),
        }
    }
}

/// Parameters for capturing a project checkout instruction snapshot (`snapshot.ts:21-46`).
///
/// Manual `Debug` redacts all paths and version tokens (prints counts/lengths only).
#[derive(Clone, PartialEq, Eq)]
pub struct ProjectSnapshotRequest {
    /// Working directory inside the checkout.
    pub cwd: String,
    /// Project root markers.
    pub project_root_markers: Vec<String>,
    /// Base same-directory instruction candidates.
    pub instruction_file_candidates: Vec<String>,
    /// Local-overlay same-directory instruction candidates.
    pub local_instruction_file_candidates: Vec<String>,
    /// Project-relative extra directories (from active or pending scopes).
    pub extra_directories: Vec<String>,
    /// Touched file paths whose descendant directories under `cwd` are probed.
    pub touched_paths: Vec<String>,
    /// Absolute paths of execution-host home files probed after project candidates.
    pub home_files: Vec<String>,
    /// Already-rendered provider version tokens keyed by project-relative path (or absolute path
    /// for `home_files`).
    pub expected_versions: BTreeMap<String, String>,
    /// JSON-encoded `relative(cwd, project_root)` for which `expected_versions` is valid.
    pub expected_relative_root: Option<String>,
    /// Maximum UTF-8 bytes read per file.
    pub max_source_bytes: usize,
}

impl fmt::Debug for ProjectSnapshotRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProjectSnapshotRequest")
            .field("cwd_bytes", &self.cwd.len())
            .field("markers_count", &self.project_root_markers.len())
            .field("base_candidates_count", &self.instruction_file_candidates.len())
            .field(
                "local_candidates_count",
                &self.local_instruction_file_candidates.len(),
            )
            .field("extra_directories_count", &self.extra_directories.len())
            .field("touched_paths_count", &self.touched_paths.len())
            .field("home_files_count", &self.home_files.len())
            .field("expected_versions_count", &self.expected_versions.len())
            .field("has_expected_relative_root", &self.expected_relative_root.is_some())
            .field("max_source_bytes", &self.max_source_bytes)
            .finish()
    }
}

/// Discovered project root and per-candidate snapshot entries (`snapshot.ts:49-52`).
///
/// Manual `Debug` redacts `project_root` and entry keys/contents.
#[derive(Clone, PartialEq, Eq)]
pub struct ProjectInstructionSnapshot {
    /// Discovered project root path.
    pub project_root: String,
    /// Snapshot entries keyed by absolute path.
    pub entries: BTreeMap<String, ProjectSnapshotEntry>,
}

impl fmt::Debug for ProjectInstructionSnapshot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProjectInstructionSnapshot")
            .field("project_root_bytes", &self.project_root.len())
            .field("entry_count", &self.entries.len())
            .finish()
    }
}

/// Capture a project instruction snapshot synchronously over an injected [`InstructionProvider`]
/// (`snapshot.ts:78-228`).
///
/// Probes deeper / more-specific candidates first so `max_message_bytes` retains the
/// highest-precedence files.
pub fn inspect_project_instructions(
    request: &ProjectSnapshotRequest,
    provider: &dyn InstructionProvider,
    max_message_bytes: Option<usize>,
) -> Result<ProjectInstructionSnapshot, AgentInstructionsError> {
    let location =
        "harness-agent-instructions::snapshot::inspect_project_instructions (upstream: snapshot.ts:78-228)";

    if request.extra_directories.len() > MAX_SNAPSHOT_PATHS
        || request.touched_paths.len() > MAX_SNAPSHOT_PATHS
        || request.home_files.len() > MAX_SNAPSHOT_PATHS
    {
        return Err(AgentInstructionsError::new(
            AgentInstructionsErrorCode::AgentInstructionsInvalidInput,
            "snapshot request path list exceeds maximum allowed count",
            format!("<= {MAX_SNAPSHOT_PATHS} entries per path list"),
            format!(
                "extra={}, touched={}, home={}",
                request.extra_directories.len(),
                request.touched_paths.len(),
                request.home_files.len()
            ),
            location,
            "bound extra_directories, touched_paths, and home_files to MAX_SNAPSHOT_PATHS",
        ));
    }

    let resolved_cwd = posix_normalize(&request.cwd);
    let project_root = find_project_root(&resolved_cwd, &request.project_root_markers, provider)
        .map_err(|()| {
            AgentInstructionsError::new(
                AgentInstructionsErrorCode::AgentInstructionsSnapshotUnavailable,
                "root marker probe unavailable during project snapshot",
                "available marker metadata probe",
                "provider returned Unavailable",
                location,
                "retry once the filesystem provider is available",
            )
        })?;

    let mut directories = ancestor_chain(&project_root, &resolved_cwd);
    for extra in &request.extra_directories {
        directories.push(posix_join(&project_root, extra));
    }
    for touched_path in &request.touched_paths {
        for dir in descendant_dirs_between(&resolved_cwd, touched_path) {
            directories.push(dir);
        }
    }

    // Home files lead the candidate list so reverse probing visits them last (`snapshot.ts:132`).
    let home_set: HashSet<&str> = request.home_files.iter().map(String::as_str).collect();
    let mut candidates: Vec<String> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    for home_file in &request.home_files {
        if seen.insert(home_file.clone()) && candidates.len() < MAX_SNAPSHOT_CANDIDATES {
            candidates.push(home_file.clone());
        }
    }
    'outer: for dir in &directories {
        for group in [
            &request.instruction_file_candidates,
            &request.local_instruction_file_candidates,
        ] {
            for candidate in group {
                let abs = posix_join(dir, candidate);
                if seen.insert(abs.clone()) {
                    if candidates.len() >= MAX_SNAPSHOT_CANDIDATES {
                        break 'outer;
                    }
                    candidates.push(abs);
                }
            }
        }
    }

    let relative_root_json = json_stringify_str(&posix_relative(&resolved_cwd, &project_root));
    let use_expected_versions = request
        .expected_relative_root
        .as_deref()
        .is_some_and(|expected| expected == relative_root_json);

    let mut remaining_bytes: Option<usize> = max_message_bytes.map(|limit| {
        let root_overhead = project_root.len().saturating_mul(2);
        limit
            .saturating_sub(4_096)
            .saturating_sub(root_overhead)
    });

    let mut entries: BTreeMap<String, ProjectSnapshotEntry> = BTreeMap::new();

    // Probe deeper/more-specific candidates first (`snapshot.ts:154`).
    for absolute_path in candidates.iter().rev() {
        let info = match provider.stat(absolute_path) {
            ProviderStat::Unavailable => {
                entries.insert(absolute_path.clone(), ProjectSnapshotEntry::Unavailable);
                continue;
            }
            ProviderStat::NotFound => continue,
            ProviderStat::Found(info) if !info.is_file => continue,
            ProviderStat::Found(info) => info,
        };

        let version_key = if home_set.contains(absolute_path.as_str()) {
            absolute_path.clone()
        } else {
            posix_relative(&project_root, absolute_path)
        };

        if use_expected_versions
            && request
                .expected_versions
                .get(&version_key)
                .is_some_and(|v| v == &info.version)
        {
            entries.insert(
                absolute_path.clone(),
                ProjectSnapshotEntry::Unchanged {
                    version: info.version,
                    size: info.size,
                },
            );
            continue;
        }

        if let Some(size) = info.size {
            if size > request.max_source_bytes {
                entries.insert(
                    absolute_path.clone(),
                    ProjectSnapshotEntry::Oversized {
                        version: info.version,
                        size,
                    },
                );
                continue;
            }
        }

        match provider.read_bounded(absolute_path, request.max_source_bytes) {
            ProviderRead::Unavailable => {
                entries.insert(absolute_path.clone(), ProjectSnapshotEntry::Unavailable);
            }
            ProviderRead::Content(content) => {
                let bytes = content.len();
                if bytes > request.max_source_bytes {
                    entries.insert(
                        absolute_path.clone(),
                        ProjectSnapshotEntry::Oversized {
                            version: info.version,
                            size: bytes,
                        },
                    );
                    continue;
                }
                let entry_bytes = absolute_path
                    .len()
                    .saturating_add(info.version.len())
                    .saturating_add(content.len())
                    .saturating_mul(2)
                    .saturating_add(128);
                if let Some(rem) = remaining_bytes.as_mut() {
                    if entry_bytes > *rem {
                        entries.insert(absolute_path.clone(), ProjectSnapshotEntry::Unavailable);
                        continue;
                    }
                    *rem -= entry_bytes;
                }
                entries.insert(
                    absolute_path.clone(),
                    ProjectSnapshotEntry::Loaded {
                        version: info.version,
                        size: bytes,
                        content,
                    },
                );
            }
        }
    }

    Ok(ProjectInstructionSnapshot {
        project_root,
        entries,
    })
}

/// In-memory [`InstructionProvider`] adapter backed by a [`ProjectInstructionSnapshot`] and an
/// optional fallback provider (`snapshot.ts:248-283`).
pub struct SnapshotProvider<'a> {
    snapshot: &'a ProjectInstructionSnapshot,
    fallback: Option<&'a dyn InstructionProvider>,
}

impl<'a> SnapshotProvider<'a> {
    /// Wrap a snapshot without a fallback provider.
    pub fn new(snapshot: &'a ProjectInstructionSnapshot) -> Self {
        Self {
            snapshot,
            fallback: None,
        }
    }

    /// Wrap a snapshot with a fallback provider for paths absent from `snapshot.entries`.
    pub fn with_fallback(
        snapshot: &'a ProjectInstructionSnapshot,
        fallback: &'a dyn InstructionProvider,
    ) -> Self {
        Self {
            snapshot,
            fallback: Some(fallback),
        }
    }
}

impl fmt::Debug for SnapshotProvider<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SnapshotProvider")
            .field("snapshot", &self.snapshot)
            .field("has_fallback", &self.fallback.is_some())
            .finish()
    }
}

impl InstructionProvider for SnapshotProvider<'_> {
    fn stat(&self, absolute_path: &str) -> ProviderStat {
        match self.snapshot.entries.get(absolute_path) {
            None => match self.fallback {
                Some(fb) => fb.stat(absolute_path),
                None => ProviderStat::NotFound,
            },
            Some(ProjectSnapshotEntry::Unavailable) => ProviderStat::Unavailable,
            Some(ProjectSnapshotEntry::Unchanged { version, size }) => {
                ProviderStat::Found(ProviderFileInfo {
                    is_file: true,
                    version: version.clone(),
                    size: *size,
                })
            }
            Some(ProjectSnapshotEntry::Oversized { version, size }) => {
                ProviderStat::Found(ProviderFileInfo {
                    is_file: true,
                    version: version.clone(),
                    size: Some(*size),
                })
            }
            Some(ProjectSnapshotEntry::Loaded { version, size, .. }) => {
                ProviderStat::Found(ProviderFileInfo {
                    is_file: true,
                    version: version.clone(),
                    size: Some(*size),
                })
            }
        }
    }

    fn read_bounded(&self, absolute_path: &str, max_source_bytes: usize) -> ProviderRead {
        match self.snapshot.entries.get(absolute_path) {
            None => match self.fallback {
                Some(fb) => fb.read_bounded(absolute_path, max_source_bytes),
                None => ProviderRead::Unavailable,
            },
            Some(ProjectSnapshotEntry::Loaded { content, .. })
                if content.len() <= max_source_bytes =>
            {
                ProviderRead::Content(content.clone())
            }
            _ => ProviderRead::Unavailable,
        }
    }
}
