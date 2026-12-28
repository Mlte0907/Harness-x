//! Pure-`std` per-Session turn recorder state machine, capture coverage decisions, and
//! on-demand diff computation.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/deliverables/workspace-changes/src/recorder.ts:1-429`
//!     (`Paths`, `Baseline`, `ContentSource`, `FileSources`, `TurnRecord`, `TurnState`,
//!     `TurnRecorder::{moveTo, start, capture, observe, stopping, end, summary, diff, dispose}`,
//!     `record`, `compared`, `changedFile`)
//!   - Tests mirrored:
//!     `upstream/dsh/packages/deliverables/workspace-changes/tests/plugin.spec.ts:57-578`,
//!     `upstream/dsh/packages/deliverables/workspace-changes/tests/current-directory.spec.ts:1-86`
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/ownership.txt:39-48` & `AGENTS.md` §4 Invariant #4 (`#[must_use]` +
//!     consuming `dispose(self) -> DisposedTurnRecorder`)
//!   - `upstream/blood-guide/effects.txt:5-23` & `AGENTS.md` §4 Invariant #3 (pure synchronous
//!     state machine; git outputs, captures, and file contents are caller-injected)
//!   - `upstream/blood-guide/traps.txt:19-28` (checked line-count summation, capture/record DoS
//!     caps, fail-closed path confinement, zero panics)
//!   - `AGENTS.md` §6 (redacted `Debug` never leaks paths, contents, or tree IDs)

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use crate::capture::{same_capture, Capture};
use crate::compare::{compare_text, CompareBudget};
use crate::error::{WorkspaceChangesError, WorkspaceChangesErrorCode};
use crate::numstat::NumstatEntry;
use crate::paths::{
    compare_display, display_path_of, durable_path_of, is_inside, is_temporary_path,
    normalize_absolute_path, relative_posix, resolve_under_root,
};
use crate::types::{
    SnapshotPair, WorkspaceChangedFile, WorkspaceChangesConfig, WorkspaceChangesSummary,
    WorkspaceFileDiff, MAX_CAPTURES_PER_TURN, MAX_RECORDS_PER_SESSION,
};

/// Canonical paths resolved when a turn opens (`recorder.ts:30-37`).
#[derive(Clone, PartialEq, Eq)]
pub struct TurnPaths {
    /// Canonical Session working directory.
    pub cwd: String,
    /// Canonical home directory (empty string skips `~` abbreviation).
    pub home: String,
    /// Canonical and raw temporary roots whose scratch files outside the workspace are ignored.
    pub temporary_roots: Vec<String>,
}

impl fmt::Debug for TurnPaths {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TurnPaths")
            .field("cwd_bytes", &self.cwd.len())
            .field("home_bytes", &self.home.len())
            .field("temp_root_count", &self.temporary_roots.len())
            .finish()
    }
}

/// Turn-start snapshot state (`recorder.ts:74-78`).
#[derive(Clone, PartialEq, Eq)]
pub enum BaselineState {
    /// No usable snapshot (outside a repository, git unavailable, or filter policy fell back).
    None,
    /// Successful turn-start git snapshot.
    Snapshot {
        /// Repository top-level directory.
        root: String,
        /// Turn-start git tree ID.
        tree: String,
    },
    /// Repository exists but its baseline snapshot failed -> turn records nothing.
    Failed,
}

impl fmt::Debug for BaselineState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::None => f.write_str("BaselineState::None"),
            Self::Snapshot { root, tree } => f
                .debug_struct("BaselineState::Snapshot")
                .field("root_bytes", &root.len())
                .field("tree_len", &tree.len())
                .finish(),
            Self::Failed => f.write_str("BaselineState::Failed"),
        }
    }
}

/// Refusal reason decided at record time (`recorder.ts:56-59`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiffRefusal {
    /// Binary side.
    Binary,
    /// Oversized side.
    Oversized,
}

/// Where one readable side of a listed file's content lives (`recorder.ts:48-51`).
#[derive(Clone, PartialEq, Eq)]
pub enum ContentSource {
    /// A path inside a snapshot tree.
    Snapshot {
        /// Snapshot tree ID.
        tree: String,
        /// Repository-relative path.
        path: String,
    },
    /// File was absent on this side.
    Absent,
    /// Captured regular file copy.
    CapturedFile {
        /// SHA-1 hex digest.
        digest: String,
        /// Optional host storage path.
        storage_path: Option<String>,
    },
}

impl fmt::Debug for ContentSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Snapshot { tree, path } => f
                .debug_struct("ContentSource::Snapshot")
                .field("tree_len", &tree.len())
                .field("path_bytes", &path.len())
                .finish(),
            Self::Absent => f.write_str("ContentSource::Absent"),
            Self::CapturedFile {
                digest,
                storage_path,
            } => f
                .debug_struct("ContentSource::CapturedFile")
                .field("digest_len", &digest.len())
                .field("has_storage_path", &storage_path.is_some())
                .finish(),
        }
    }
}

/// Comparison source descriptor for one listed file (`recorder.ts:56-59`).
#[derive(Clone, PartialEq, Eq)]
pub enum FileSources {
    /// Refused at record time (`binary` or `oversized`).
    Refusal(DiffRefusal),
    /// Two readable sides to compare on demand.
    Pair {
        /// Turn-start side.
        before: ContentSource,
        /// Turn-end side.
        after: ContentSource,
    },
}

impl fmt::Debug for FileSources {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Refusal(r) => f.debug_tuple("FileSources::Refusal").field(r).finish(),
            Self::Pair { before, after } => f
                .debug_struct("FileSources::Pair")
                .field("before", before)
                .field("after", after)
                .finish(),
        }
    }
}

/// Caller-injected content of one side when computing an on-demand diff (`recorder.ts:241-244`).
#[derive(Clone, PartialEq, Eq)]
pub enum ResolvedDiffSide {
    /// File did not exist on this side.
    Absent,
    /// Snapshot blob exceeded `max_file_bytes`.
    Oversized,
    /// UTF-8 text content of the file.
    Text(String),
}

impl fmt::Debug for ResolvedDiffSide {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Absent => f.write_str("ResolvedDiffSide::Absent"),
            Self::Oversized => f.write_str("ResolvedDiffSide::Oversized"),
            Self::Text(s) => f
                .debug_struct("ResolvedDiffSide::Text")
                .field("text_bytes", &s.len())
                .finish(),
        }
    }
}

/// Captured end-of-turn snapshot for one uncovered path (`recorder.ts:375-378`).
#[derive(Clone, PartialEq, Eq)]
pub struct CapturedEndSide {
    /// Turn-end capture classification (`None` if path is no longer a regular file/absent).
    pub capture: Option<Capture>,
    /// UTF-8 text when `capture` is a non-binary `Capture::File`.
    pub text: Option<String>,
}

impl fmt::Debug for CapturedEndSide {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CapturedEndSide")
            .field("capture", &self.capture)
            .field("text_bytes", &self.text.as_ref().map(String::len))
            .finish()
    }
}

/// Caller-injected inputs for finalizing one turn's workspace changes (`recorder.ts:340-400`).
#[derive(Default)]
pub struct RecordTurnInput {
    /// Turn-end snapshot tree ID (`None` if no snapshot or filter discovery fell back at turn end).
    pub after_tree: Option<String>,
    /// `git diff-tree --numstat` entries between baseline and `after_tree`.
    pub git_diff: Vec<NumstatEntry>,
    /// Repository-relative gitlink paths (`160000` entries from `ls-files --stage`).
    pub gitlinks: BTreeSet<String>,
    /// Repository-relative ignored paths (`check-ignore` output).
    pub ignored: BTreeSet<String>,
    /// Turn-start UTF-8 texts keyed by canonical absolute path for captured non-binary files.
    pub before_texts: BTreeMap<String, String>,
    /// Turn-end captures keyed by canonical absolute path for uncovered captured files.
    pub after_captures: BTreeMap<String, CapturedEndSide>,
    /// Pure line-comparison budget.
    pub compare_budget: CompareBudget,
}

impl fmt::Debug for RecordTurnInput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RecordTurnInput")
            .field("has_after_tree", &self.after_tree.is_some())
            .field("git_diff_count", &self.git_diff.len())
            .field("gitlink_count", &self.gitlinks.len())
            .field("ignored_count", &self.ignored.len())
            .field("before_text_count", &self.before_texts.len())
            .field("after_capture_count", &self.after_captures.len())
            .finish()
    }
}

/// Pure capture coverage decision (`recorder.ts:361-379`).
///
/// Returns the subset of `captured_abs` paths that are NOT covered by git snapshots and should be
/// compared from their whole-file captures:
/// - Skips paths already listed by `git_diff` (`listed_abs`).
/// - Inside `root`:
///   - When `has_baseline` is true: excludes paths inside any `gitlink`, and includes only paths
///     reported in `ignored`.
///   - When `has_baseline` is false: includes every captured path inside `root`.
/// - Outside `root`: includes only paths NOT under `temporary_roots`.
pub fn decide_uncovered_captures(
    root: &str,
    temporary_roots: &[String],
    listed_abs: &BTreeSet<String>,
    captured_abs: &[String],
    has_baseline: bool,
    gitlinks: &BTreeSet<String>,
    ignored: &BTreeSet<String>,
) -> Result<Vec<String>, WorkspaceChangesError> {
    let norm_root = normalize_absolute_path(root)?;
    let mut resolved_gitlinks = Vec::new();
    if has_baseline {
        for link in gitlinks {
            resolved_gitlinks.push(resolve_under_root(&norm_root, link)?);
        }
    }

    let mut uncovered = Vec::new();
    for raw_abs in captured_abs {
        let abs = normalize_absolute_path(raw_abs)?;
        if listed_abs.contains(&abs) {
            continue;
        }
        if is_inside(&norm_root, &abs) {
            if has_baseline {
                if resolved_gitlinks.iter().any(|gl| is_inside(gl, &abs)) {
                    continue;
                }
                let rel = relative_posix(&norm_root, &abs)?;
                if ignored.contains(&rel) {
                    uncovered.push(abs);
                }
            } else {
                uncovered.push(abs);
            }
        } else if !is_temporary_path(&abs, temporary_roots) {
            uncovered.push(abs);
        }
    }
    Ok(uncovered)
}

#[derive(Clone)]
struct TurnRecord {
    summary: WorkspaceChangesSummary,
    sources: Vec<FileSources>,
}

struct TurnState {
    turn: u64,
    cwd: String,
    paths: Option<TurnPaths>,
    baseline: BaselineState,
    captures: BTreeMap<String, Capture>,
    last_tool_result_seq: Option<u64>,
    attempted_after_seq: Option<u64>,
    recorded_after_seq: Option<u64>,
}

impl TurnState {
    fn fresh(turn: u64, cwd: String) -> Self {
        Self {
            turn,
            cwd,
            paths: None,
            baseline: BaselineState::None,
            captures: BTreeMap::new(),
            last_tool_result_seq: None,
            attempted_after_seq: None,
            recorded_after_seq: None,
        }
    }
}

/// Pure-logic per-Session turn recorder (`recorder.ts:111-416`).
///
/// Must be explicitly terminated via [`TurnRecorder::dispose`] (`AGENTS.md` §4 Invariant #4).
#[must_use = "TurnRecorder owns per-Session change records and must be explicitly disposed via dispose(self)"]
pub struct TurnRecorder {
    cwd: String,
    config: WorkspaceChangesConfig,
    state: TurnState,
    records: BTreeMap<u64, TurnRecord>,
}

/// Terminal state produced by consuming [`TurnRecorder::dispose`] (`AGENTS.md` §4 Invariant #4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DisposedTurnRecorder {
    cleared_records: usize,
}

impl DisposedTurnRecorder {
    /// Always true on a disposed recorder.
    pub const fn is_disposed(&self) -> bool {
        true
    }

    /// Number of stored turn summaries dropped at disposal.
    pub const fn cleared_records(&self) -> usize {
        self.cleared_records
    }

    /// Disposed recorders never serve summaries (`recorder.ts:218-220,254-259`).
    pub fn summary(&self, _seq: u64) -> Option<&WorkspaceChangesSummary> {
        None
    }
}

impl TurnRecorder {
    /// Construct a live [`TurnRecorder`] for a Session's initial working directory.
    pub fn new(
        cwd: impl Into<String>,
        config: WorkspaceChangesConfig,
    ) -> Result<Self, WorkspaceChangesError> {
        config.validate()?;
        let raw_cwd = cwd.into();
        let norm_cwd = normalize_absolute_path(&raw_cwd)?;
        Ok(Self {
            cwd: norm_cwd,
            config,
            state: TurnState::fresh(0, String::new()),
            records: BTreeMap::new(),
        })
    }

    /// Current working directory used for subsequent turns.
    pub fn current_cwd(&self) -> &str {
        &self.cwd
    }

    /// Number of retained turn summaries.
    pub fn record_count(&self) -> usize {
        self.records.len()
    }

    /// Record that the Session moved to another working directory (`recorder.ts:135-137`).
    ///
    /// Affects turns started afterwards; the currently open turn retains the directory it opened in.
    pub fn move_to(&mut self, cwd: impl Into<String>) -> Result<(), WorkspaceChangesError> {
        let norm = normalize_absolute_path(&cwd.into())?;
        self.cwd = norm;
        Ok(())
    }

    /// Open a new turn with fresh per-turn state and baseline (`recorder.ts:143-159`).
    pub fn start_turn(
        &mut self,
        turn: u64,
        paths: Option<TurnPaths>,
        baseline: BaselineState,
    ) -> Result<(), WorkspaceChangesError> {
        let mut next = TurnState::fresh(turn, self.cwd.clone());
        if let Some(mut p) = paths {
            p.cwd = normalize_absolute_path(&p.cwd)?;
            if !p.home.is_empty() {
                p.home = normalize_absolute_path(&p.home)?;
            }
            for tr in &mut p.temporary_roots {
                *tr = normalize_absolute_path(tr)?;
            }
            next.paths = Some(p);
        }
        next.baseline = match baseline {
            BaselineState::Snapshot { root, tree } => BaselineState::Snapshot {
                root: normalize_absolute_path(&root)?,
                tree,
            },
            other => other,
        };
        self.state = next;
        Ok(())
    }

    /// Record a whole-file capture before a file-tool mutation (`recorder.ts:167-175`).
    ///
    /// Only the turn's first mutation of a canonical path is recorded. Returns `Ok(true)` if
    /// stored, `Ok(false)` if ignored (no active `paths` or already captured).
    pub fn record_capture(
        &mut self,
        canonical_abs: &str,
        capture: Capture,
    ) -> Result<bool, WorkspaceChangesError> {
        if self.state.paths.is_none() {
            return Ok(false);
        }
        let abs = normalize_absolute_path(canonical_abs)?;
        if self.state.captures.contains_key(&abs) {
            return Ok(false);
        }
        if self.state.captures.len() >= MAX_CAPTURES_PER_TURN {
            return Err(WorkspaceChangesError::new(
                WorkspaceChangesErrorCode::LimitExceeded,
                "turn capture count exceeded MAX_CAPTURES_PER_TURN",
                format!("at most {MAX_CAPTURES_PER_TURN} captured paths per turn"),
                format!("{} captured paths", self.state.captures.len()),
                "harness-workspace-changes::recorder::TurnRecorder::record_capture (Bar v2)",
                "cap distinct file mutations tracked in a single turn",
            ));
        }
        self.state.captures.insert(abs, capture);
        Ok(true)
    }

    /// Observe a settled `tool/result` event for `turn` at sequence `seq` (`recorder.ts:181-184`).
    pub fn observe_tool_result(&mut self, turn: u64, seq: u64) {
        if turn == self.state.turn {
            self.state.last_tool_result_seq = Some(seq);
        }
    }

    /// Whether `agent/turn-stopping` should attempt to record `turn` (`recorder.ts:191-195,342`).
    pub fn should_record_on_stopping(&self, turn: u64) -> bool {
        turn == self.state.turn
            && self.state.paths.is_some()
            && self.state.baseline != BaselineState::Failed
            && self.state.last_tool_result_seq.is_some()
    }

    /// Whether `turn/end` should record `turn` (`recorder.ts:201-205,342`).
    ///
    /// Skips a turn already attempted after its last settled tool result.
    pub fn should_record_on_end(&self, turn: u64) -> bool {
        if !self.should_record_on_stopping(turn) {
            return false;
        }
        match (
            self.state.attempted_after_seq,
            self.state.last_tool_result_seq,
        ) {
            (Some(attempted), Some(last)) => attempted < last,
            (None, Some(_)) => true,
            (_, None) => false,
        }
    }

    /// Captured canonical absolute paths accumulated in the currently open turn.
    pub fn captured_paths(&self) -> Vec<String> {
        self.state.captures.keys().cloned().collect()
    }

    /// Finalize and store a turn's change summary at announcement sequence `seq`
    /// (`recorder.ts:340-416`).
    ///
    /// Returns `Ok(None)` when no announcement should be emitted (e.g. failed baseline, no tool
    /// results, or empty changes with no earlier in-turn announcement to supersede).
    pub fn finalize_record(
        &mut self,
        seq: u64,
        input: RecordTurnInput,
    ) -> Result<Option<WorkspaceChangesSummary>, WorkspaceChangesError> {
        let Some(paths) = self.state.paths.clone() else {
            return Ok(None);
        };
        if self.state.baseline == BaselineState::Failed {
            return Ok(None);
        }
        let Some(last_seq) = self.state.last_tool_result_seq else {
            return Ok(None);
        };
        self.state.attempted_after_seq = Some(last_seq);

        // If baseline had a snapshot but turn-end snapshot fell back to None, summarize captures only (`recorder.ts:344-345`).
        let effective_snapshot = match (&self.state.baseline, &input.after_tree) {
            (BaselineState::Snapshot { root, tree }, Some(after_tree)) => {
                Some((root.clone(), tree.clone(), after_tree.clone()))
            }
            _ => None,
        };
        let root = effective_snapshot
            .as_ref()
            .map(|(r, _, _)| r.clone())
            .unwrap_or_else(|| paths.cwd.clone());

        let mut listed: BTreeMap<String, (WorkspaceChangedFile, FileSources)> = BTreeMap::new();
        let snapshot_pair = if let Some((ref repo_root, ref before_tree, ref after_tree)) =
            effective_snapshot
        {
            for entry in &input.git_diff {
                let absolute = resolve_under_root(repo_root, &entry.path)?;
                let file = build_changed_file(
                    &paths,
                    repo_root,
                    &absolute,
                    entry.added,
                    entry.deleted,
                    entry.binary,
                    false,
                )?;
                let sources = if entry.binary {
                    FileSources::Refusal(DiffRefusal::Binary)
                } else {
                    FileSources::Pair {
                        before: ContentSource::Snapshot {
                            tree: before_tree.clone(),
                            path: entry
                                .old_path
                                .clone()
                                .unwrap_or_else(|| entry.path.clone()),
                        },
                        after: ContentSource::Snapshot {
                            tree: after_tree.clone(),
                            path: entry.path.clone(),
                        },
                    }
                };
                listed.insert(absolute, (file, sources));
            }
            Some(SnapshotPair {
                before: before_tree.clone(),
                after: after_tree.clone(),
            })
        } else {
            None
        };

        let listed_abs: BTreeSet<String> = listed.keys().cloned().collect();
        let captured_abs: Vec<String> = self.state.captures.keys().cloned().collect();
        let uncovered = decide_uncovered_captures(
            &root,
            &paths.temporary_roots,
            &listed_abs,
            &captured_abs,
            effective_snapshot.is_some(),
            &input.gitlinks,
            &input.ignored,
        )?;

        for abs in uncovered {
            let Some(before_cap) = self.state.captures.get(&abs) else {
                continue;
            };
            let Some(after_side) = input.after_captures.get(&abs) else {
                continue;
            };
            let Some(ref after_cap) = after_side.capture else {
                continue;
            };
            if same_capture(before_cap, after_cap) {
                continue;
            }
            let entry = compare_captured_pair(
                &paths,
                &root,
                &abs,
                before_cap,
                after_cap,
                input.before_texts.get(&abs).map(String::as_str),
                after_side.text.as_deref(),
                input.compare_budget,
            )?;
            listed.insert(abs, entry);
        }

        let mut sorted: Vec<(WorkspaceChangedFile, FileSources)> = listed.into_values().collect();
        sorted.sort_by(|a, b| compare_display(&a.0.display, &b.0.display));

        // Empty list after an earlier in-turn record supersedes it (`recorder.ts:385`).
        if sorted.is_empty() && self.state.recorded_after_seq.is_none() {
            return Ok(None);
        }

        if !self.records.contains_key(&seq) && self.records.len() >= MAX_RECORDS_PER_SESSION {
            return Err(WorkspaceChangesError::new(
                WorkspaceChangesErrorCode::LimitExceeded,
                "session record count exceeded MAX_RECORDS_PER_SESSION",
                format!("at most {MAX_RECORDS_PER_SESSION} records per session"),
                format!("{} records", self.records.len()),
                "harness-workspace-changes::recorder::TurnRecorder::finalize_record (Bar v2)",
                "dispose old session recorders when sessions close",
            ));
        }

        let total = sorted.len();
        let mut total_added: u64 = 0;
        let mut total_deleted: u64 = 0;
        for (file, _) in &sorted {
            total_added = total_added.checked_add(file.added).ok_or_else(|| {
                WorkspaceChangesError::new(
                    WorkspaceChangesErrorCode::LimitExceeded,
                    "total added line count overflowed u64",
                    "u64-representable sum",
                    "u64 overflow in added sum",
                    "harness-workspace-changes::recorder::TurnRecorder::finalize_record (Bar v2)",
                    "bound per-file added line counts",
                )
            })?;
            total_deleted = total_deleted.checked_add(file.deleted).ok_or_else(|| {
                WorkspaceChangesError::new(
                    WorkspaceChangesErrorCode::LimitExceeded,
                    "total deleted line count overflowed u64",
                    "u64-representable sum",
                    "u64 overflow in deleted sum",
                    "harness-workspace-changes::recorder::TurnRecorder::finalize_record (Bar v2)",
                    "bound per-file deleted line counts",
                )
            })?;
        }

        let kept_len = total.min(self.config.max_files);
        let mut kept_files = Vec::with_capacity(kept_len);
        let mut kept_sources = Vec::with_capacity(kept_len);
        for (file, sources) in sorted.into_iter().take(kept_len) {
            kept_files.push(file);
            kept_sources.push(sources);
        }

        let summary = WorkspaceChangesSummary {
            turn: self.state.turn,
            cwd: self.state.cwd.clone(),
            files: kept_files,
            total,
            added: total_added,
            deleted: total_deleted,
            snapshot: snapshot_pair,
        };

        self.records.insert(
            seq,
            TurnRecord {
                summary: summary.clone(),
                sources: kept_sources,
            },
        );
        self.state.recorded_after_seq = Some(seq);
        Ok(Some(summary))
    }

    /// Look up the summary announced at event sequence `seq` (`recorder.ts:218-220`).
    pub fn summary(&self, seq: u64) -> Option<&WorkspaceChangesSummary> {
        self.records.get(&seq).map(|r| &r.summary)
    }

    /// Look up the listed file and its content sources for on-demand diff resolution
    /// (`recorder.ts:230-238`).
    pub fn diff_sources(&self, seq: u64, index: usize) -> Option<(&WorkspaceChangedFile, &FileSources)> {
        let record = self.records.get(&seq)?;
        let file = record.summary.files.get(index)?;
        let sources = record.sources.get(index)?;
        Some((file, sources))
    }

    /// Compute the [`WorkspaceFileDiff`] for `(seq, index)` from caller-supplied resolved sides
    /// (`recorder.ts:230-248`).
    pub fn compute_diff(
        &self,
        seq: u64,
        index: usize,
        before_side: ResolvedDiffSide,
        after_side: ResolvedDiffSide,
        budget: CompareBudget,
    ) -> Option<WorkspaceFileDiff> {
        let (file, sources) = self.diff_sources(seq, index)?;
        match sources {
            FileSources::Refusal(DiffRefusal::Binary) => Some(WorkspaceFileDiff::Binary {
                path: file.path.clone(),
                display: file.display.clone(),
            }),
            FileSources::Refusal(DiffRefusal::Oversized) => Some(WorkspaceFileDiff::Oversized {
                path: file.path.clone(),
                display: file.display.clone(),
            }),
            FileSources::Pair { .. } => {
                if matches!(before_side, ResolvedDiffSide::Oversized)
                    || matches!(after_side, ResolvedDiffSide::Oversized)
                {
                    return Some(WorkspaceFileDiff::Oversized {
                        path: file.path.clone(),
                        display: file.display.clone(),
                    });
                }
                let before_text = match &before_side {
                    ResolvedDiffSide::Text(s) => Some(s.as_str()),
                    ResolvedDiffSide::Absent => None,
                    ResolvedDiffSide::Oversized => unreachable!(),
                };
                let after_text = match &after_side {
                    ResolvedDiffSide::Text(s) => Some(s.as_str()),
                    ResolvedDiffSide::Absent => None,
                    ResolvedDiffSide::Oversized => unreachable!(),
                };
                let cmp = compare_text(before_text, after_text, budget);
                Some(WorkspaceFileDiff::Text {
                    path: file.path.clone(),
                    display: file.display.clone(),
                    before: before_text.is_some(),
                    after: after_text.is_some(),
                    hunks: cmp.hunks,
                    coarse: cmp.coarse,
                })
            }
        }
    }

    /// Explicitly consume and dispose this recorder, clearing all retained summaries
    /// (`recorder.ts:254-259`, `AGENTS.md` §4 Invariant #4).
    pub fn dispose(mut self) -> DisposedTurnRecorder {
        let cleared_records = self.records.len();
        self.records.clear();
        self.state.captures.clear();
        DisposedTurnRecorder { cleared_records }
    }
}

impl fmt::Debug for TurnRecorder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TurnRecorder")
            .field("cwd_bytes", &self.cwd.len())
            .field("active_turn", &self.state.turn)
            .field("capture_count", &self.state.captures.len())
            .field("record_count", &self.records.len())
            .finish()
    }
}

#[allow(clippy::too_many_arguments)]
fn compare_captured_pair(
    paths: &TurnPaths,
    root: &str,
    absolute: &str,
    before: &Capture,
    after: &Capture,
    before_text: Option<&str>,
    after_text: Option<&str>,
    budget: CompareBudget,
) -> Result<(WorkspaceChangedFile, FileSources), WorkspaceChangesError> {
    // Oversized outranks binary (`recorder.ts:409-413`, `plugin.spec.ts:458`).
    if matches!(before, Capture::Oversized) || matches!(after, Capture::Oversized) {
        let file = build_changed_file(paths, root, absolute, 0, 0, false, true)?;
        return Ok((file, FileSources::Refusal(DiffRefusal::Oversized)));
    }
    if before.is_binary() || after.is_binary() {
        let file = build_changed_file(paths, root, absolute, 0, 0, true, false)?;
        return Ok((file, FileSources::Refusal(DiffRefusal::Binary)));
    }

    let b_txt = match before {
        Capture::File { .. } => Some(before_text.unwrap_or("")),
        Capture::Absent => None,
        Capture::Oversized => unreachable!(),
    };
    let a_txt = match after {
        Capture::File { .. } => Some(after_text.unwrap_or("")),
        Capture::Absent => None,
        Capture::Oversized => unreachable!(),
    };
    let cmp = compare_text(b_txt, a_txt, budget);
    let file = build_changed_file(paths, root, absolute, cmp.added, cmp.deleted, false, false)?;
    Ok((
        file,
        FileSources::Pair {
            before: capture_to_source(before),
            after: capture_to_source(after),
        },
    ))
}

fn capture_to_source(capture: &Capture) -> ContentSource {
    match capture {
        Capture::Absent | Capture::Oversized => ContentSource::Absent,
        Capture::File {
            digest,
            storage_path,
            ..
        } => ContentSource::CapturedFile {
            digest: digest.clone(),
            storage_path: storage_path.clone(),
        },
    }
}

fn build_changed_file(
    paths: &TurnPaths,
    root: &str,
    absolute: &str,
    added: u64,
    deleted: u64,
    binary: bool,
    oversized: bool,
) -> Result<WorkspaceChangedFile, WorkspaceChangesError> {
    Ok(WorkspaceChangedFile {
        path: durable_path_of(absolute, &paths.cwd)?,
        display: display_path_of(absolute, &paths.cwd, root, &paths.home)?,
        added,
        deleted,
        binary,
        oversized,
    })
}
