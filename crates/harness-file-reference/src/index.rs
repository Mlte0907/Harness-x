//! Pure-`std` in-memory workspace file search index with explicit typestate `close(self)`.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/context/file-reference-local/src/search.ts:86-239`
//!     (`SettledIndex`, `WorkspaceFileSearch`, `list`, `invalidate`, `dispose`, `listDirectory`)
//!   - `upstream/dsh/packages/context/file-reference-local/src/list-workspace-entries.ts:69-141`
//!     (`maxEntries` cap, `excludedDirectories` filtering, non-recursive directory listing,
//!     `hidden` dotfile filtering, path containment without escaping root)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/ownership.txt:39-48` & `AGENTS.md` §4 Invariant #4 (`#[must_use]` +
//!     consuming `close(self) -> ClosedWorkspaceFileSearch`, whose `list()` returns `[]` matching
//!     upstream `dispose()` at `search.ts:137,168-172`)
//!   - `upstream/blood-guide/effects.txt:5-23` & `AGENTS.md` §4 Invariant #3 (pure `std`, zero
//!     filesystem/network/process/env I/O; entries are injected by the caller)
//!   - `AGENTS.md` §6 (manual `Debug` redacts all stored paths and excluded names)

use std::collections::HashSet;
use std::fmt;

use crate::config::FileSearchConfig;
use crate::error::FileReferenceError;
use crate::grammar::{MAX_PATH_BYTES, MAX_QUERY_BYTES};
use crate::ranking::{rank_candidates, visible_for_global_query};
use crate::types::{FileReferenceCandidate, FileReferenceKind};

/// Maximum `/` segment depth accepted for indexed paths and directory queries (DoS guard).
pub const MAX_PATH_DEPTH: usize = 128;

/// Normalize an injected entry path: convert `\` to `/`, trim leading `./` chains and trailing `/`.
/// Returns `None` if empty, contains NUL, escapes root (`..`), exceeds [`MAX_PATH_BYTES`], or
/// exceeds [`MAX_PATH_DEPTH`].
fn normalize_entry_path(raw: &str) -> Option<String> {
    if raw.is_empty() || raw.len() > MAX_PATH_BYTES || raw.contains('\0') {
        return None;
    }
    let replaced = raw.replace('\\', "/");
    let trimmed = replaced.trim_end_matches('/');
    if trimmed.is_empty() || trimmed.starts_with('/') {
        return None;
    }
    let mut segments: Vec<&str> = Vec::new();
    for seg in trimmed.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            return None;
        }
        if segments.len() >= MAX_PATH_DEPTH {
            return None;
        }
        segments.push(seg);
    }
    if segments.is_empty() {
        return None;
    }
    let normalized = segments.join("/");
    if normalized.len() > MAX_PATH_BYTES {
        return None;
    }
    Some(normalized)
}

/// Returns `true` if `candidate` is an excluded directory or resides inside an excluded directory
/// (`list-workspace-entries.ts:95,125`).
fn is_excluded_entry(path: &str, kind: FileReferenceKind, excluded: &HashSet<&str>) -> bool {
    if excluded.is_empty() {
        return false;
    }
    let mut iter = path.split('/').peekable();
    while let Some(seg) = iter.next() {
        let is_last = iter.peek().is_none();
        if !is_last {
            // Ancestor directory segment
            if excluded.contains(seg) {
                return true;
            }
        } else if kind == FileReferenceKind::Directory && excluded.contains(seg) {
            return true;
        }
    }
    false
}

/// Split a normalized relative path into `(parent_dir, basename)`.
fn split_parent_and_name(path: &str) -> (&str, &str) {
    match path.rfind('/') {
        Some(idx) => {
            let parent = path.get(..idx).unwrap_or("");
            let name = idx
                .checked_add(1)
                .and_then(|start| path.get(start..))
                .unwrap_or("");
            (parent, name)
        }
        None => ("", path),
    }
}

/// Lexically resolve a relative directory query (`directory`, ending in `/` or `""`) within the
/// workspace root, enforcing [`MAX_PATH_DEPTH`], root containment (`..` cannot escape root), and
/// `excluded_directories` (`list-workspace-entries.ts:87-105`).
///
/// Returns `Some(resolved_relative_dir)` (empty string for root, or `"a/b"` without trailing `/`),
/// or `None` if absolute, escapes root, exceeds depth, or traverses an excluded directory.
fn resolve_directory_scope(directory: &str, excluded: &HashSet<&str>) -> Option<String> {
    if directory.is_empty() {
        return Some(String::new());
    }
    if directory.len() > MAX_PATH_BYTES || directory.contains('\0') || directory.starts_with('/') {
        return None;
    }
    let mut stack: Vec<&str> = Vec::new();
    let mut raw_segments: usize = 0;
    for seg in directory.split('/') {
        raw_segments = raw_segments.saturating_add(1);
        if raw_segments > MAX_PATH_DEPTH.saturating_mul(2) {
            return None;
        }
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            // Cannot escape above workspace root (`list-workspace-entries.ts:90`).
            stack.pop()?;
            continue;
        }
        if stack.len() >= MAX_PATH_DEPTH {
            return None;
        }
        stack.push(seg);
    }
    for seg in &stack {
        if excluded.contains(seg) {
            return None;
        }
    }
    Some(stack.join("/"))
}

fn ingest_entries(
    config: &FileSearchConfig,
    entries: impl IntoIterator<Item = FileReferenceCandidate>,
) -> Vec<FileReferenceCandidate> {
    let excluded: HashSet<&str> = config
        .excluded_directories
        .iter()
        .map(String::as_str)
        .collect();
    let mut seen: HashSet<String> = HashSet::new();
    let mut stored: Vec<FileReferenceCandidate> = Vec::new();
    for entry in entries {
        if stored.len() >= config.max_entries {
            break;
        }
        let Some(norm_path) = normalize_entry_path(&entry.path) else {
            continue;
        };
        if is_excluded_entry(&norm_path, entry.kind, &excluded) {
            continue;
        }
        if !seen.insert(norm_path.clone()) {
            continue;
        }
        stored.push(FileReferenceCandidate {
            path: norm_path,
            kind: entry.kind,
        });
    }
    stored
}

/// Pure-`std` in-memory workspace file search index (`search.ts:100-239`).
///
/// Entries are injected by the caller (zero direct filesystem I/O). Must be explicitly finalized
/// with [`Self::close`] (`AGENTS.md` §4 Invariant #4).
#[must_use = "explicitly finalize with close(self)"]
pub struct InMemoryWorkspaceFileSearch {
    config: FileSearchConfig,
    entries: Vec<FileReferenceCandidate>,
    invalidations: u64,
    settled_at: u64,
}

impl fmt::Debug for InMemoryWorkspaceFileSearch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InMemoryWorkspaceFileSearch")
            .field("config", &self.config)
            .field("entry_count", &self.entries.len())
            .field("invalidation_count", &self.invalidations)
            .field("settled_at", &self.settled_at)
            .finish()
    }
}

impl InMemoryWorkspaceFileSearch {
    /// Validate `config` fail-closed and build an in-memory index from caller-injected entries
    /// (`search.ts:112-128`, `list-workspace-entries.ts:122-136`).
    ///
    /// Entries inside `excluded_directories` are omitted and do not consume `max_entries`.
    /// At most `config.max_entries` unique valid entries are retained.
    pub fn new(
        config: FileSearchConfig,
        entries: impl IntoIterator<Item = FileReferenceCandidate>,
    ) -> Result<Self, FileReferenceError> {
        config.validate()?;
        let stored = ingest_entries(&config, entries);
        Ok(Self {
            config,
            entries: stored,
            invalidations: 0,
            settled_at: 0,
        })
    }

    /// Build an in-memory index with [`FileSearchConfig::default`].
    pub fn with_defaults(entries: impl IntoIterator<Item = FileReferenceCandidate>) -> Self {
        let config = FileSearchConfig::default();
        let stored = ingest_entries(&config, entries);
        Self {
            config,
            entries: stored,
            invalidations: 0,
            settled_at: 0,
        }
    }

    /// Return the active configuration.
    pub fn config(&self) -> &FileSearchConfig {
        &self.config
    }

    /// Number of indexed entries currently retained.
    pub fn entry_count(&self) -> usize {
        self.entries.len()
    }

    /// Whether the index currently holds zero entries.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Monotonic invalidation counter (`search.ts:105`).
    pub fn invalidation_count(&self) -> u64 {
        self.invalidations
    }

    /// Invalidation counter observed when the current entries were settled (`search.ts:88`).
    pub fn settled_at(&self) -> u64 {
        self.settled_at
    }

    /// Whether [`Self::invalidate`] has been called since the entries were last settled
    /// (`search.ts:187`).
    pub fn is_stale(&self) -> bool {
        self.settled_at < self.invalidations
    }

    /// Mark the index stale (`search.ts:160-162`).
    ///
    /// Existing entries continue answering queries until replaced via [`Self::replace_entries`].
    pub fn invalidate(&mut self) {
        self.invalidations = self.invalidations.saturating_add(1);
    }

    /// Replace the settled entries (simulating a refresh after invalidation) and advance
    /// `settled_at` to the current `invalidation_count` (`search.ts:199-216`).
    pub fn replace_entries(&mut self, entries: impl IntoIterator<Item = FileReferenceCandidate>) {
        self.entries = ingest_entries(&self.config, entries);
        self.settled_at = self.invalidations;
    }

    /// Return ranked path candidates for `raw_query` (`search.ts:135-149`).
    ///
    /// - Backslashes `\` are normalized to `/`.
    /// - Empty queries or queries containing `/` list a single directory scope (non-recursive),
    ///   filtering `.`-prefixed children unless `fragment` starts with `.`, and ranking by
    ///   `fragment`.
    /// - Bare queries run global fuzzy ranking over indexed entries filtered by
    ///   [`visible_for_global_query`].
    pub fn list(&self, raw_query: &str) -> Vec<FileReferenceCandidate> {
        if raw_query.len() > MAX_QUERY_BYTES {
            return Vec::new();
        }
        let query = raw_query.replace('\\', "/");
        if query.is_empty() {
            return self.list_directory("", "");
        }
        if let Some(slash) = query.rfind('/') {
            let Some(split_pos) = slash.checked_add(1) else {
                return Vec::new();
            };
            let directory = query.get(..split_pos).unwrap_or("");
            let fragment = query.get(split_pos..).unwrap_or("");
            return self.list_directory(directory, fragment);
        }
        let visible: Vec<FileReferenceCandidate> = self
            .entries
            .iter()
            .filter(|candidate| visible_for_global_query(&candidate.path, &query))
            .cloned()
            .collect();
        rank_candidates(&visible, &query, self.config.max_results)
    }

    fn list_directory(&self, display_directory: &str, fragment: &str) -> Vec<FileReferenceCandidate> {
        let excluded: HashSet<&str> = self
            .config
            .excluded_directories
            .iter()
            .map(String::as_str)
            .collect();
        let Some(resolved_dir) = resolve_directory_scope(display_directory, &excluded) else {
            return Vec::new();
        };
        // A regular file is never a listable directory (`list-workspace-entries.ts:99`).
        if !resolved_dir.is_empty()
            && self
                .entries
                .iter()
                .any(|e| e.path == resolved_dir && e.kind == FileReferenceKind::File)
        {
            return Vec::new();
        }
        let include_hidden = fragment.starts_with('.');
        let mut children: Vec<FileReferenceCandidate> = Vec::new();
        for entry in &self.entries {
            let (parent, name) = split_parent_and_name(&entry.path);
            if parent != resolved_dir {
                continue;
            }
            if !include_hidden && name.starts_with('.') {
                continue;
            }
            let Some(cap) = display_directory.len().checked_add(name.len()) else {
                continue;
            };
            if cap > MAX_PATH_BYTES {
                continue;
            }
            let mut display_path = String::with_capacity(cap);
            display_path.push_str(display_directory);
            display_path.push_str(name);
            children.push(FileReferenceCandidate {
                path: display_path,
                kind: entry.kind,
            });
        }
        rank_candidates(&children, fragment, self.config.max_results)
    }

    /// Explicitly consume and finalize the index (`AGENTS.md` §4 Invariant #4, `search.ts:168-172`).
    ///
    /// Subsequent queries on the returned [`ClosedWorkspaceFileSearch`] deterministically return
    /// an empty `Vec`, matching upstream `dispose()`.
    pub fn close(mut self) -> ClosedWorkspaceFileSearch {
        self.entries.clear();
        ClosedWorkspaceFileSearch {
            invalidation_count: self.invalidations,
        }
    }
}

/// Typestate handle produced by [`InMemoryWorkspaceFileSearch::close`].
///
/// Queries deterministically return `Vec::new()` (`search.ts:137,168-172`).
#[derive(Clone, PartialEq, Eq)]
pub struct ClosedWorkspaceFileSearch {
    invalidation_count: u64,
}

impl fmt::Debug for ClosedWorkspaceFileSearch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClosedWorkspaceFileSearch")
            .field("closed", &true)
            .field("invalidation_count", &self.invalidation_count)
            .finish()
    }
}

impl ClosedWorkspaceFileSearch {
    /// Always returns an empty list (`search.ts:137`: `if (this.lifetime.signal.aborted) return []`).
    pub fn list(&self, _raw_query: &str) -> Vec<FileReferenceCandidate> {
        Vec::new()
    }

    /// Always returns `true`.
    pub const fn is_closed(&self) -> bool {
        true
    }

    /// Always returns `0`.
    pub const fn entry_count(&self) -> usize {
        0
    }

    /// Last observed invalidation count before closing.
    pub const fn invalidation_count(&self) -> u64 {
        self.invalidation_count
    }
}
