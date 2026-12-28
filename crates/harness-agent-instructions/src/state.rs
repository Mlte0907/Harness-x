//! Session-visible workspace instruction state folding, metadata cache, dynamic reconciliation,
//! and consuming typestate lifecycle (`AGENTS.md` §4 Invariant #4).
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/context/agent-instructions/src/state.ts:42-490`
//!     (`name`, `AgentInstructionSource`, `InstructionVersionState`, `InstructionVersionUpdate`,
//!     `visibleInstructionChanges`, `baselineInstructionState`,
//!     `retainedInstructionVersionUpdates`, `applyInstructionVersionUpdates`,
//!     `reconcileInstructionContext`)
//!   - `upstream/dsh/packages/context/agent-instructions/src/index.ts:62-162`
//!     (`visibleBaselineSource`, `BaselinePreparation`, `expectedRelativeRoot`,
//!     `filePathFromExecution`)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/ownership.txt:39-48` & `AGENTS.md` §4 Invariant #4 (`#[must_use]`
//!     `InstructionSessionState` with consuming `close(self) -> ClosedInstructionSessionState`)
//!   - `upstream/blood-guide/effects.txt:5-23` (pure state folding & caller-injected providers)
//!   - `AGENTS.md` §6 (manual `Debug` redacts paths, digests, versions, and prose)

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fmt;

use crate::config::{workspace_baseline_identity, ResolvedConfig};
use crate::digest::{instruction_content_sha1, js_trim, trimmed_instruction_digest};
use crate::files::{
    ancestor_chain, descendant_dirs_between, find_project_root, instruction_file_key,
    probe_scope_instruction, read_scope_instruction, relative_display, scope_instruction_file,
    ExecutionHostFiles, InstructionProvider, ScopeInstructionProbe,
};
use crate::render::{
    candidate_scope_key, decode_scope_key, in_user_global_chain, instruction_candidate_group,
    instruction_scope_key, is_execution_host_home_directory, is_user_global_directory,
    render_instruction_changes, scope_for_display_path, AgentInstructionAction,
    AgentInstructionChange, ChangeRenderItem, InstructionHosts, LoadedInstructionFile,
    USER_GLOBAL_DIRECTORIES, USER_GLOBAL_FILE,
};

/// Plugin identifier matching DSH (`state.ts:42`).
pub const PLUGIN_NAME: &str = "agent-instructions";

/// Durable producer, file, and reconciliation facts for one workspace context (`state.ts:45-53`).
///
/// Manual `Debug` redacts baseline identity and changes.
#[derive(Clone, PartialEq, Eq)]
pub struct AgentInstructionSource {
    /// Marks a complete startup/resume baseline rather than a later delta.
    pub baseline: bool,
    /// Discovery, precedence, and budget identity for validating a resumed baseline.
    pub baseline_identity: Option<String>,
    /// Ordered state transitions represented in this message.
    pub changes: Vec<AgentInstructionChange>,
}

impl AgentInstructionSource {
    /// Build a non-baseline delta source.
    pub fn delta(changes: Vec<AgentInstructionChange>) -> Self {
        Self {
            baseline: false,
            baseline_identity: None,
            changes,
        }
    }

    /// Build a baseline source with its compatibility identity.
    pub fn baseline(identity: impl Into<String>, changes: Vec<AgentInstructionChange>) -> Self {
        Self {
            baseline: true,
            baseline_identity: Some(identity.into()),
            changes,
        }
    }
}

impl fmt::Debug for AgentInstructionSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AgentInstructionSource")
            .field("baseline", &self.baseline)
            .field("has_baseline_identity", &self.baseline_identity.is_some())
            .field("changes_count", &self.changes.len())
            .finish()
    }
}

/// Per-scope metadata cache; instruction prose is deliberately not retained (`state.ts:62-71`).
///
/// Manual `Debug` redacts paths, version tokens, and digests.
#[derive(Clone, PartialEq, Eq)]
pub struct InstructionVersionState {
    /// Model-facing path label.
    pub path: String,
    /// Provider freshness token (`FsVersion`).
    pub version: String,
    /// Exact UTF-8 SHA-1 digest.
    pub digest: String,
    /// Trimmed-content SHA-1 digest used for candidate-group duplicate suppression.
    pub trimmed_digest: String,
}

impl fmt::Debug for InstructionVersionState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InstructionVersionState")
            .field("path_bytes", &self.path.len())
            .field("version_bytes", &self.version.len())
            .field("digest_len", &self.digest.len())
            .field("trimmed_digest_len", &self.trimmed_digest.len())
            .finish()
    }
}

/// Metadata-cache transition associated with one rendered instruction change (`state.ts:77-81`).
#[derive(Clone, PartialEq, Eq)]
pub struct InstructionVersionUpdate {
    /// Associated state transition.
    pub change: AgentInstructionChange,
    /// Retained version state (`None` deletes the cached scope entry).
    pub state: Option<InstructionVersionState>,
}

impl fmt::Debug for InstructionVersionUpdate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InstructionVersionUpdate")
            .field("change", &self.change)
            .field("has_state", &self.state.is_some())
            .finish()
    }
}

/// What the last baseline load of a session decided (`index.ts:81-86`).
///
/// Manual `Debug` redacts identity, host id, and excluded scope keys.
#[derive(Clone, PartialEq, Eq)]
pub struct BaselinePreparation {
    /// Serialized `workspace_baseline_identity`.
    pub identity: String,
    /// Execution host handle, or `None` for the local host.
    pub host: Option<String>,
    /// Baseline scopes omitted by budget (and their duplicates).
    pub excluded_scopes: BTreeSet<String>,
}

impl fmt::Debug for BaselinePreparation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BaselinePreparation")
            .field("identity_bytes", &self.identity.len())
            .field("has_host", &self.host.is_some())
            .field("excluded_scopes_count", &self.excluded_scopes.len())
            .finish()
    }
}

/// Rendered reconciliation batch plus its deferred metadata-cache updates (`state.ts:84-87`).
#[derive(Clone, PartialEq, Eq)]
pub struct ReconciledInstructionBatch {
    /// Rendered model-facing text.
    pub text: String,
    /// Transitions represented in `text`.
    pub changes: Vec<AgentInstructionChange>,
    /// Retained cache updates corresponding to `changes`.
    pub version_updates: Vec<InstructionVersionUpdate>,
}

impl fmt::Debug for ReconciledInstructionBatch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReconciledInstructionBatch")
            .field("text_bytes", &self.text.len())
            .field("changes_count", &self.changes.len())
            .field("version_updates_count", &self.version_updates.len())
            .finish()
    }
}

/// Collect the latest visible instruction changes across durable history and claimed authority
/// messages (`state.ts:138-158`).
pub fn visible_instruction_changes(
    history: &[AgentInstructionSource],
    authority: &[AgentInstructionSource],
) -> BTreeMap<String, AgentInstructionChange> {
    let mut visible = BTreeMap::new();
    for source in history.iter().chain(authority.iter()) {
        for change in &source.changes {
            visible.insert(change.scope.clone(), change.clone());
        }
    }
    visible
}

/// Find the most recent baseline source across claimed authority messages (searched newest first)
/// and durable session history (`index.ts:62-78`).
pub fn visible_baseline_source<'a>(
    history: &'a [AgentInstructionSource],
    authority: &'a [AgentInstructionSource],
) -> Option<&'a AgentInstructionSource> {
    for source in authority.iter().rev() {
        if source.baseline {
            return Some(source);
        }
    }
    for source in history.iter().rev() {
        if source.baseline {
            return Some(source);
        }
    }
    None
}

/// Convert retained baseline files into comparison and metadata-cache state (`state.ts:165-190`).
pub fn baseline_instruction_state(
    files: &[LoadedInstructionFile],
) -> (
    BTreeMap<String, AgentInstructionChange>,
    BTreeMap<String, InstructionVersionState>,
) {
    let mut changes = BTreeMap::new();
    let mut versions = BTreeMap::new();
    for file in files {
        let digest = instruction_content_sha1(&file.content);
        let scope = instruction_scope_key(&file.display_path);
        let change = AgentInstructionChange {
            action: AgentInstructionAction::Set,
            scope: scope.clone(),
            path: file.display_path.clone(),
            digest: Some(digest.clone()),
        };
        changes.insert(scope.clone(), change);
        if let Some(ref version) = file.version {
            versions.insert(
                scope,
                InstructionVersionState {
                    path: file.display_path.clone(),
                    version: version.clone(),
                    digest,
                    trimmed_digest: trimmed_instruction_digest(&file.content),
                },
            );
        }
    }
    (changes, versions)
}

/// Compute the set of budget-excluded baseline scopes (`index.ts:273-290`).
///
/// Duplicates of represented content remain eligible for promotion during reconciliation; only
/// budget-omitted files and their duplicates are excluded.
pub fn compute_excluded_baseline_scopes(
    observed: &[LoadedInstructionFile],
    deduped: &[LoadedInstructionFile],
    included: &[LoadedInstructionFile],
) -> BTreeSet<String> {
    let (included_changes, _) = baseline_instruction_state(included);
    let (observed_changes, _) = baseline_instruction_state(observed);

    let mut included_digests_by_group: HashMap<String, HashSet<String>> = HashMap::new();
    for file in included {
        let group = instruction_candidate_group(&scope_for_display_path(&file.display_path));
        included_digests_by_group
            .entry(group)
            .or_default()
            .insert(trimmed_instruction_digest(&file.content));
    }

    let mut excluded: BTreeSet<String> = observed_changes.keys().cloned().collect();
    for scope in included_changes.keys() {
        excluded.remove(scope);
    }
    for file in deduped {
        let group = instruction_candidate_group(&scope_for_display_path(&file.display_path));
        if included_digests_by_group
            .get(&group)
            .is_some_and(|set| set.contains(&trimmed_instruction_digest(&file.content)))
        {
            excluded.remove(&instruction_scope_key(&file.display_path));
        }
    }
    excluded
}

/// Extract the JSON-encoded `relative(cwd, projectRoot)` from a prepared baseline identity when
/// compatible (`index.ts:88-97`).
pub fn expected_relative_root(
    visible_identity: Option<&str>,
    prepared_identity: Option<&str>,
    resolved: &ResolvedConfig,
) -> Option<String> {
    let prepared = prepared_identity?;
    if let Some(vis) = visible_identity {
        if vis != prepared {
            return None;
        }
    }
    const PREFIX: &str = "{\"projectRoot\":";
    let empty_id = workspace_baseline_identity(resolved, "", "");
    let suffix_start = PREFIX.len().checked_add(2)?;
    if empty_id.len() < suffix_start {
        return None;
    }
    let suffix = &empty_id[suffix_start..];
    let stripped = prepared.strip_prefix(PREFIX)?;
    let relative_json = stripped.strip_suffix(suffix)?;
    Some(relative_json.to_owned())
}

/// Keep only metadata-cache updates represented by rendered changes (`state.ts:207-212`).
pub fn retained_instruction_version_updates(
    updates: &[InstructionVersionUpdate],
    rendered_changes: &[AgentInstructionChange],
) -> Vec<InstructionVersionUpdate> {
    updates
        .iter()
        .filter(|update| rendered_changes.iter().any(|c| c == &update.change))
        .cloned()
        .collect()
}

/// Extract the touched file path from a successful `read`/`write`/`edit` tool call
/// (`index.ts:154-162`).
pub fn file_path_from_tool_call(tool_name: &str, file_path: Option<&str>) -> Option<String> {
    if !matches!(tool_name, "read" | "write" | "edit") {
        return None;
    }
    let trimmed = js_trim(file_path?);
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_owned())
    }
}

/// Options for one pure reconciliation pass (`state.ts:251-265`).
pub struct ReconcileOptions<'a> {
    /// Current working directory.
    pub cwd: &'a str,
    /// Optional pre-discovered project root.
    pub project_root: Option<&'a str>,
    /// Durable history sources.
    pub history: &'a [AgentInstructionSource],
    /// Claimed authority sources.
    pub authority: &'a [AgentInstructionSource],
    /// Pending scope-hint sources.
    pub scope_messages: &'a [AgentInstructionSource],
    /// File paths touched in this checkout.
    pub touched_paths: &'a [String],
    /// Whether baseline scopes participate in reconciliation.
    pub include_baseline_scopes: bool,
    /// Optional baseline scopes excluded due to budget omission.
    pub excluded_baseline_scopes: Option<&'a BTreeSet<String>>,
    /// Optional host labels for headings.
    pub hosts: Option<&'a InstructionHosts>,
    /// Optional execution host info.
    pub execution_host: Option<&'a ExecutionHostFiles>,
}

impl fmt::Debug for ReconcileOptions<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReconcileOptions")
            .field("cwd_bytes", &self.cwd.len())
            .field("has_project_root", &self.project_root.is_some())
            .field("history_count", &self.history.len())
            .field("authority_count", &self.authority.len())
            .field("scope_messages_count", &self.scope_messages.len())
            .field("touched_paths_count", &self.touched_paths.len())
            .field("include_baseline_scopes", &self.include_baseline_scopes)
            .field(
                "excluded_baseline_scopes_count",
                &self.excluded_baseline_scopes.map(BTreeSet::len),
            )
            .field("has_hosts", &self.hosts.is_some())
            .field("has_execution_host", &self.execution_host.is_some())
            .finish()
    }
}

fn relative_scope(project_root: &str, dir: &str) -> String {
    let scope = relative_display(project_root, dir);
    if scope.is_empty() {
        ".".to_owned()
    } else {
        scope
    }
}

/// Active per-session instruction version cache and baseline preparation state.
///
/// Follows `AGENTS.md` §4 Invariant #4 (explicit resource consumption): marked `#[must_use]`
/// and explicitly finalized with [`InstructionSessionState::close`].
/// Manual `Debug` redacts all cached paths, versions, and digests.
#[must_use = "InstructionSessionState must be explicitly closed via close(self)"]
#[derive(Clone, Default, PartialEq, Eq)]
pub struct InstructionSessionState {
    versions: BTreeMap<String, InstructionVersionState>,
    preparation: Option<BaselinePreparation>,
    reconciliation_count: u64,
}

impl fmt::Debug for InstructionSessionState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InstructionSessionState")
            .field("cached_scope_count", &self.versions.len())
            .field("has_preparation", &self.preparation.is_some())
            .field("reconciliation_count", &self.reconciliation_count)
            .finish()
    }
}

/// Closed terminal token returned by [`InstructionSessionState::close`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClosedInstructionSessionState {
    reconciliation_count: u64,
}

impl ClosedInstructionSessionState {
    /// Always returns `true` for a closed session state.
    pub const fn is_closed(&self) -> bool {
        true
    }

    /// Number of reconciliations performed before closure.
    pub const fn reconciliation_count(&self) -> u64 {
        self.reconciliation_count
    }

    /// Always returns `0` (all cached metadata dropped on close).
    pub const fn cached_scope_count(&self) -> usize {
        0
    }
}

impl InstructionSessionState {
    /// Create a fresh active session state.
    pub fn new() -> Self {
        Self::default()
    }

    /// Number of cached per-scope metadata entries.
    pub fn cached_scope_count(&self) -> usize {
        self.versions.len()
    }

    /// Look up cached metadata for a scope key.
    pub fn version_of(&self, scope: &str) -> Option<&InstructionVersionState> {
        self.versions.get(scope)
    }

    /// Current baseline preparation, if any.
    pub fn preparation(&self) -> Option<&BaselinePreparation> {
        self.preparation.as_ref()
    }

    /// Record the latest baseline preparation.
    pub fn set_preparation(&mut self, preparation: BaselinePreparation) {
        self.preparation = Some(preparation);
    }

    /// Merge baseline metadata entries into the session cache.
    pub fn seed_versions(&mut self, versions: BTreeMap<String, InstructionVersionState>) {
        for (scope, state) in versions {
            self.versions.insert(scope, state);
        }
    }

    /// Reset preparation and version cache when switching execution hosts (`index.ts:218-223`).
    pub fn reset_if_host_changed(&mut self, host: Option<&str>) {
        let matches = self
            .preparation
            .as_ref()
            .is_some_and(|prep| prep.host.as_deref() == host);
        if !matches {
            self.preparation = None;
            self.versions.clear();
        }
    }

    /// Apply deferred metadata-cache updates (`state.ts:220-233`).
    pub fn apply_version_updates(&mut self, updates: &[InstructionVersionUpdate]) {
        for update in updates {
            match &update.state {
                None => {
                    self.versions.remove(&update.change.scope);
                }
                Some(state) => {
                    self.versions
                        .insert(update.change.scope.clone(), state.clone());
                }
            }
        }
    }

    /// Total reconciliations executed on this session.
    pub const fn reconciliation_count(&self) -> u64 {
        self.reconciliation_count
    }

    /// Compare visible state against caller-injected providers and render transitions
    /// (`state.ts:245-490`).
    ///
    /// Returns `Ok(Some(batch))` when at least one transition fits the byte budget, `Ok(None)`
    /// when unchanged or notice-only, and `Err(())` only if root-marker probing was unavailable.
    pub fn reconcile(
        &mut self,
        resolved: &ResolvedConfig,
        user_global_provider: &dyn InstructionProvider,
        project_provider: &dyn InstructionProvider,
        options: &ReconcileOptions<'_>,
    ) -> Result<Option<ReconciledInstructionBatch>, ()> {
        self.reconciliation_count = self.reconciliation_count.saturating_add(1);
        let effective = visible_instruction_changes(options.history, options.authority);
        let project_root = match options.project_root {
            Some(r) => r.to_owned(),
            None => find_project_root(
                options.cwd,
                &resolved.discovery.project_root_markers,
                project_provider,
            )?,
        };

        // Maintain deterministic insertion order for scopes, mirroring JS Set order.
        let mut scopes: Vec<String> = Vec::new();
        let mut scopes_set: HashSet<String> = HashSet::new();
        let mut add_scope = |scope: String| {
            if scopes_set.insert(scope.clone()) {
                scopes.push(scope);
            }
        };

        let mut baseline_scopes: Vec<String> = Vec::new();
        let mut baseline_set: HashSet<String> = HashSet::new();
        let mut add_baseline = |scope: String| {
            if baseline_set.insert(scope.clone()) {
                baseline_scopes.push(scope);
            }
        };

        for &dir in &USER_GLOBAL_DIRECTORIES {
            add_baseline(candidate_scope_key(dir, USER_GLOBAL_FILE));
        }
        if let Some(exec_host) = options.execution_host {
            for home_file in &exec_host.home_files {
                add_baseline(instruction_scope_key(home_file));
            }
        }
        for dir in ancestor_chain(&project_root, options.cwd) {
            let scope_dir = relative_scope(&project_root, &dir);
            for cand in &resolved.discovery.instruction_file_candidates {
                add_baseline(candidate_scope_key(&scope_dir, cand));
            }
            for cand in &resolved.discovery.local_instruction_file_candidates {
                add_baseline(candidate_scope_key(&scope_dir, cand));
            }
        }

        if options.include_baseline_scopes {
            for scope in &baseline_scopes {
                add_scope(scope.clone());
            }
        }

        for msg in options.scope_messages {
            for change in &msg.changes {
                if !options.include_baseline_scopes && baseline_set.contains(&change.scope) {
                    continue;
                }
                add_scope(change.scope.clone());
            }
        }

        for scope in effective.keys() {
            if !options.include_baseline_scopes && baseline_set.contains(scope) {
                continue;
            }
            let decoded = decode_scope_key(scope);
            if in_user_global_chain(&decoded.directory) {
                add_scope(candidate_scope_key(&decoded.directory, USER_GLOBAL_FILE));
            } else {
                for cand in &resolved.discovery.instruction_file_candidates {
                    add_scope(candidate_scope_key(&decoded.directory, cand));
                }
                for cand in &resolved.discovery.local_instruction_file_candidates {
                    add_scope(candidate_scope_key(&decoded.directory, cand));
                }
            }
        }

        for touched in options.touched_paths {
            for dir in descendant_dirs_between(options.cwd, touched) {
                let scope_dir = relative_scope(&project_root, &dir);
                for cand in &resolved.discovery.instruction_file_candidates {
                    add_scope(candidate_scope_key(&scope_dir, cand));
                }
                for cand in &resolved.discovery.local_instruction_file_candidates {
                    add_scope(candidate_scope_key(&scope_dir, cand));
                }
            }
        }

        let home_file_set: HashSet<&str> = options
            .execution_host
            .map(|h| h.home_files.iter().map(String::as_str).collect())
            .unwrap_or_default();

        let source_of = |scope: &str| -> (&dyn InstructionProvider, Option<&str>) {
            if is_user_global_directory(&decode_scope_key(scope).directory) {
                (user_global_provider, None)
            } else {
                (project_provider, options.execution_host.map(|h| h.id.as_str()))
            }
        };

        let left_home_file = |scope: &str| -> bool {
            let decoded = decode_scope_key(scope);
            is_execution_host_home_directory(&decoded.directory)
                && !home_file_set.contains(
                    scope_instruction_file(scope, &project_root, &resolved.discovery)
                        .absolute_path
                        .as_str(),
                )
        };

        // Group scopes preserving first-seen group order.
        let mut group_order: Vec<String> = Vec::new();
        let mut scopes_by_group: HashMap<String, Vec<String>> = HashMap::new();
        for scope in scopes {
            let group = instruction_candidate_group(&decode_scope_key(&scope).directory);
            let entry = scopes_by_group.entry(group.clone()).or_insert_with(|| {
                group_order.push(group);
                Vec::new()
            });
            entry.push(scope);
        }

        let mut seen_files: HashSet<String> = HashSet::new();
        let mut kept_trimmed_by_group: HashMap<String, HashSet<String>> = HashMap::new();
        let mut items: Vec<ChangeRenderItem> = Vec::new();
        let mut version_updates: Vec<InstructionVersionUpdate> = Vec::new();

        for group in group_order {
            let group_scopes = match scopes_by_group.get(&group) {
                Some(v) => v,
                None => continue,
            };

            let mut probed_scopes: Vec<&str> = Vec::new();
            for scope in group_scopes {
                let excluded = options.excluded_baseline_scopes.is_some_and(|ex| {
                    baseline_set.contains(scope) && ex.contains(scope)
                });
                if excluded || left_home_file(scope) {
                    let previous = effective.get(scope);
                    if previous.is_none()
                        || previous.is_some_and(|p| p.action == AgentInstructionAction::Remove)
                    {
                        self.versions.remove(scope);
                    } else if let Some(prev) = previous {
                        push_removal(&mut items, &mut version_updates, scope, &prev.path, None);
                    }
                } else {
                    probed_scopes.push(scope.as_str());
                }
            }

            let item_start = items.len();
            let update_start = version_updates.len();
            let prior_versions: Vec<(String, Option<InstructionVersionState>)> = probed_scopes
                .iter()
                .map(|&s| (s.to_owned(), self.versions.get(s).cloned()))
                .collect();

            let mut group_failed = false;
            for &scope in &probed_scopes {
                let previous = effective.get(scope);
                let (provider, host) = source_of(scope);
                let probe = probe_scope_instruction(
                    scope,
                    &project_root,
                    &resolved.discovery,
                    provider,
                );
                let probed_file = match probe {
                    ScopeInstructionProbe::Unavailable => {
                        group_failed = true;
                        break;
                    }
                    ScopeInstructionProbe::Absent => {
                        if previous.is_none()
                            || previous.is_some_and(|p| p.action == AgentInstructionAction::Remove)
                        {
                            self.versions.remove(scope);
                        } else if let Some(prev) = previous {
                            push_removal(&mut items, &mut version_updates, scope, &prev.path, None);
                        }
                        continue;
                    }
                    ScopeInstructionProbe::Present(file) => file,
                };

                let file_key = instruction_file_key(&probed_file.absolute_path, host);
                if !seen_files.insert(file_key) {
                    continue;
                }

                if let Some(cached) = self.versions.get(scope).cloned() {
                    let metadata_unchanged = cached.path == probed_file.display_path
                        && cached.version == probed_file.version;
                    if metadata_unchanged {
                        let rendered = previous.is_some_and(|p| {
                            p.action != AgentInstructionAction::Remove
                                && p.path == cached.path
                                && p.digest.as_deref() == Some(cached.digest.as_str())
                        });
                        if rendered {
                            let digests = kept_trimmed_by_group.entry(group.clone()).or_default();
                            if !digests.insert(cached.trimmed_digest.clone()) {
                                if let Some(prev) = previous {
                                    push_removal(
                                        &mut items,
                                        &mut version_updates,
                                        scope,
                                        &prev.path,
                                        Some(cached),
                                    );
                                }
                            }
                            continue;
                        }
                        let hidden_dup = (previous.is_none()
                            || previous.is_some_and(|p| p.action == AgentInstructionAction::Remove))
                            && kept_trimmed_by_group
                                .get(&group)
                                .is_some_and(|set| set.contains(&cached.trimmed_digest));
                        if hidden_dup {
                            continue;
                        }
                    }
                }

                let Some(file) =
                    read_scope_instruction(&probed_file, resolved.max_source_bytes, provider)
                else {
                    group_failed = true;
                    break;
                };

                let current_digest = instruction_content_sha1(&file.content);
                let trimmed_digest = trimmed_instruction_digest(&file.content);
                let next_version = InstructionVersionState {
                    path: file.display_path.clone(),
                    version: probed_file.version.clone(),
                    digest: current_digest.clone(),
                    trimmed_digest: trimmed_digest.clone(),
                };

                let digests = kept_trimmed_by_group.entry(group.clone()).or_default();
                if !digests.insert(trimmed_digest) {
                    if let Some(prev) = previous.filter(|p| p.action != AgentInstructionAction::Remove)
                    {
                        push_removal(
                            &mut items,
                            &mut version_updates,
                            scope,
                            &prev.path,
                            Some(next_version),
                        );
                    } else {
                        self.versions.insert(scope.to_owned(), next_version);
                    }
                    continue;
                }

                if previous.is_some_and(|p| {
                    p.action != AgentInstructionAction::Remove
                        && p.path == file.display_path
                        && p.digest.as_deref() == Some(current_digest.as_str())
                }) {
                    self.versions.insert(scope.to_owned(), next_version);
                    continue;
                }

                let action = if previous.is_none()
                    || previous.is_some_and(|p| p.action == AgentInstructionAction::Remove)
                {
                    AgentInstructionAction::Set
                } else {
                    AgentInstructionAction::Replace
                };
                let change = AgentInstructionChange {
                    action,
                    scope: scope.to_owned(),
                    path: file.display_path.clone(),
                    digest: Some(current_digest),
                };
                items.push(ChangeRenderItem {
                    change: change.clone(),
                    file,
                });
                version_updates.push(InstructionVersionUpdate {
                    change,
                    state: Some(next_version),
                });
            }

            if group_failed {
                items.truncate(item_start);
                version_updates.truncate(update_start);
                for (candidate_scope, prior) in prior_versions {
                    match prior {
                        None => {
                            self.versions.remove(&candidate_scope);
                        }
                        Some(state) => {
                            self.versions.insert(candidate_scope, state);
                        }
                    }
                }
                for &scope in &probed_scopes {
                    let (_, host) = source_of(scope);
                    let abs =
                        scope_instruction_file(scope, &project_root, &resolved.discovery)
                            .absolute_path;
                    seen_files.insert(instruction_file_key(&abs, host));
                }
                kept_trimmed_by_group.remove(&group);
            }
        }

        if items.is_empty() {
            return Ok(None);
        }

        let rendered = render_instruction_changes(&items, resolved.max_bytes, options.hosts);
        if rendered.text.is_empty() || rendered.changes.is_empty() {
            return Ok(None);
        }

        let retained_updates =
            retained_instruction_version_updates(&version_updates, &rendered.changes);

        Ok(Some(ReconciledInstructionBatch {
            text: rendered.text,
            changes: rendered.changes,
            version_updates: retained_updates,
        }))
    }

    /// Explicitly consume and dispose this session state, dropping all cached metadata
    /// (`AGENTS.md` §4 Invariant #4).
    pub fn close(self) -> ClosedInstructionSessionState {
        let count = self.reconciliation_count;
        drop(self.versions);
        drop(self.preparation);
        ClosedInstructionSessionState {
            reconciliation_count: count,
        }
    }
}

fn push_removal(
    items: &mut Vec<ChangeRenderItem>,
    version_updates: &mut Vec<InstructionVersionUpdate>,
    scope: &str,
    path: &str,
    state: Option<InstructionVersionState>,
) {
    let change = AgentInstructionChange {
        action: AgentInstructionAction::Remove,
        scope: scope.to_owned(),
        path: path.to_owned(),
        digest: None,
    };
    items.push(ChangeRenderItem {
        change: change.clone(),
        file: LoadedInstructionFile::new(format!("removed:{scope}"), path, ""),
    });
    version_updates.push(InstructionVersionUpdate { change, state });
}
