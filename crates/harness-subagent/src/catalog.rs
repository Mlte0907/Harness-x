//! Parent-owned durable subagent catalog, recursive descendant discovery, and path resolution.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/subagent/subagent/src/catalog.ts:1-194`
//!     (`SUBAGENT_CATALOG_VERSION`, `SubagentCatalogEvent`, `SubagentCatalogState`,
//!     `establishCatalogChild`, `establishExternalCatalogChild`, `catalogNames`)
//!   - `upstream/dsh/packages/subagent/subagent/src/projection-types.ts:1-42`
//!     (`KnownSubagentCatalogFields`, `SubagentCatalogEntry`)
//!   - `upstream/dsh/packages/subagent/subagent/src/control-types.ts:27-57`
//!     (`SubagentCatalogRow`, `SubagentListEntry`)
//!   - `upstream/dsh/packages/subagent/subagent/src/list-children.ts:1-184`
//!     (`SubagentDescendantListEntry`, `listChildren`, `listDescendants`, `resolveAgentPath`)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/style.txt:36-46` (closed enums for catalog modes, activities, and
//!     branch diagnostics; cycle-safe DFS traversal)
//!   - `AGENTS.md` §4 Invariant #1 (append-only catalog event projection respecting
//!     `inherited_event_count`)

use std::collections::{BTreeMap, BTreeSet};

use harness_types::SessionId;

use crate::error::{SubagentError, SubagentErrorCode};
use crate::names::{is_agent_name, join_agent_path};

/// Catalog payload version emitted by local and external child creation (`catalog.ts:21`).
pub const SUBAGENT_CATALOG_VERSION: u32 = 3;

/// Mode-discriminated child metadata stored in a parent's catalog (`projection-types.ts:9-41`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SubagentCatalogMode {
    OneShot {
        label: Option<String>,
    },
    External {
        label: Option<String>,
        name: Option<String>,
    },
    Continuable {
        label: String,
        name: Option<String>,
    },
    Unknown {
        label: Option<String>,
    },
}

impl SubagentCatalogMode {
    pub fn name(&self) -> Option<&str> {
        match self {
            Self::External { name, .. } | Self::Continuable { name, .. } => name.as_deref(),
            Self::OneShot { .. } | Self::Unknown { .. } => None,
        }
    }

    pub fn label(&self) -> Option<&str> {
        match self {
            Self::OneShot { label } | Self::External { label, .. } | Self::Unknown { label } => {
                label.as_deref()
            }
            Self::Continuable { label, .. } => Some(label.as_str()),
        }
    }

    pub fn is_continuable(&self) -> bool {
        matches!(self, Self::Continuable { .. })
    }

    pub fn is_external(&self) -> bool {
        matches!(self, Self::External { .. })
    }

    pub fn is_unknown(&self) -> bool {
        matches!(self, Self::Unknown { .. })
    }
}

/// Versioned parent-owned `subagent/catalog` event (`catalog.ts:32-44`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubagentCatalogEvent {
    pub seq: u64,
    pub version: u32,
    pub child_id: SessionId,
    pub child_created_at: u64,
    pub mode: SubagentCatalogMode,
}

impl SubagentCatalogEvent {
    /// Validate version-to-mode compatibility and child naming rules (`catalog.ts:59-83`).
    pub fn validate(&self) -> Result<(), SubagentError> {
        let location =
            "harness-subagent::catalog::SubagentCatalogEvent::validate (upstream: packages/subagent/subagent/src/catalog.ts:59-83)";
        match (self.version, &self.mode) {
            (0, SubagentCatalogMode::OneShot { .. })
            | (0, SubagentCatalogMode::Continuable { name: None, .. })
            | (1, SubagentCatalogMode::OneShot { .. })
            | (1, SubagentCatalogMode::Continuable { name: None, .. })
            | (1, SubagentCatalogMode::Unknown { .. })
            | (2, SubagentCatalogMode::External { name: None, .. }) => Ok(()),
            (3, SubagentCatalogMode::Continuable { name: Some(n), .. })
            | (3, SubagentCatalogMode::External { name: Some(n), .. }) => {
                if !is_agent_name(n) {
                    return Err(SubagentError::new(
                        SubagentErrorCode::InvalidAgentName,
                        "valid v3 catalog agent name",
                        format!("invalid v3 catalog name \"{n}\""),
                        location,
                        "use 1-32 lowercase letters, digits, or hyphens starting with a letter, other than `lead`",
                    ));
                }
                Ok(())
            }
            _ => Err(SubagentError::new(
                SubagentErrorCode::InvalidAgentName,
                "valid version/mode combination for subagent/catalog",
                format!("unsupported catalog event version {} for mode {:?}", self.version, self.mode),
                location,
                "emit v3 named continuable/external catalog events or valid v0-v2 historical events",
            )),
        }
    }
}

/// One materialized direct-child discovery row (`projection-types.ts:33-41`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubagentCatalogEntry {
    pub id: SessionId,
    pub created_at: u64,
    pub mode: SubagentCatalogMode,
}

/// Fold state for one parent's catalog projection (`catalog.ts:56-59, 134-142`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubagentCatalogState {
    pub inherited_event_count: u64,
    pub entries: Vec<SubagentCatalogEntry>,
}

impl SubagentCatalogState {
    pub fn new(inherited_event_count: u64) -> Self {
        Self {
            inherited_event_count,
            entries: Vec::new(),
        }
    }

    /// Apply one `subagent/catalog` event, ignoring fork-inherited prefix events (`catalog.ts:137-140`).
    pub fn apply(&mut self, event: &SubagentCatalogEvent) -> Result<(), SubagentError> {
        if event.seq < self.inherited_event_count {
            return Ok(());
        }
        event.validate()?;
        self.entries.push(SubagentCatalogEntry {
            id: event.child_id.clone(),
            created_at: event.child_created_at,
            mode: event.mode.clone(),
        });
        Ok(())
    }
}

/// Collect the names recorded in one parent's catalog (`catalog.ts:187-193`).
pub fn catalog_names(entries: &[SubagentCatalogEntry]) -> BTreeSet<String> {
    entries
        .iter()
        .filter_map(|entry| entry.mode.name().map(str::to_owned))
        .collect()
}

/// Observed residency activity for recursive catalog listing (`control-types.ts:34`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SubagentActivity {
    Running,
    Inactive,
}

/// Failure classification when a branch catalog cannot be read or understood (`control-types.ts:54`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CatalogDiagnosticReason {
    Corrupt,
    Unsupported,
    Unavailable,
}

impl CatalogDiagnosticReason {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Corrupt => "corrupt",
            Self::Unsupported => "unsupported",
            Self::Unavailable => "unavailable",
        }
    }
}

/// One recursive catalog entry (`control-types.ts:41-56`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SubagentListEntry {
    Child {
        id: SessionId,
        mode: SubagentCatalogMode,
        activity: SubagentActivity,
        has_children: bool,
    },
    Diagnostic {
        id: SessionId,
        reason: CatalogDiagnosticReason,
    },
}

/// One catalog descendant with its direct parent, edge distance, and slash-separated path
/// (`list-children.ts:18-25`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubagentDescendantListEntry {
    pub entry: SubagentListEntry,
    pub parent_id: SessionId,
    pub depth: usize,
    pub path: Option<String>,
}

/// Pure in-memory parent-owned subagent catalog store supporting add/remove/query and recursive
/// pre-order traversal (`catalog.ts` + `list-children.ts`).
#[derive(Debug, Default, Clone)]
pub struct SubagentCatalogStore {
    catalogs: BTreeMap<SessionId, Vec<SubagentCatalogEntry>>,
    branch_errors: BTreeMap<SessionId, CatalogDiagnosticReason>,
    next_timestamp: u64,
}

impl SubagentCatalogStore {
    pub fn new() -> Self {
        Self::default()
    }

    fn alloc_timestamp(&mut self) -> u64 {
        self.next_timestamp += 1;
        self.next_timestamp
    }

    /// Record a named continuable direct child (`catalog.ts:152-166`).
    pub fn establish_continuable(
        &mut self,
        parent_id: &SessionId,
        child_id: SessionId,
        label: impl Into<String>,
        name: impl Into<String>,
    ) -> Result<SubagentCatalogEntry, SubagentError> {
        let name = name.into();
        if !is_agent_name(&name) {
            return Err(SubagentError::new(
                SubagentErrorCode::InvalidAgentName,
                "valid child agent name",
                format!("invalid catalog child name \"{name}\""),
                "harness-subagent::catalog::SubagentCatalogStore::establish_continuable (upstream: packages/subagent/subagent/src/catalog.ts:152-166)",
                "use a valid 1-32 char lowercase agent name",
            ));
        }
        let created_at = self.alloc_timestamp();
        let entry = SubagentCatalogEntry {
            id: child_id,
            created_at,
            mode: SubagentCatalogMode::Continuable {
                label: label.into(),
                name: Some(name),
            },
        };
        self.catalogs
            .entry(parent_id.clone())
            .or_default()
            .push(entry.clone());
        Ok(entry)
    }

    /// Record a named external direct child (`catalog.ts:175-184`).
    pub fn establish_external(
        &mut self,
        parent_id: &SessionId,
        child_id: SessionId,
        label: impl Into<String>,
        name: impl Into<String>,
    ) -> Result<SubagentCatalogEntry, SubagentError> {
        let name = name.into();
        if !is_agent_name(&name) {
            return Err(SubagentError::new(
                SubagentErrorCode::InvalidAgentName,
                "valid child agent name",
                format!("invalid catalog child name \"{name}\""),
                "harness-subagent::catalog::SubagentCatalogStore::establish_external (upstream: packages/subagent/subagent/src/catalog.ts:175-184)",
                "use a valid 1-32 char lowercase agent name",
            ));
        }
        let created_at = self.alloc_timestamp();
        let entry = SubagentCatalogEntry {
            id: child_id,
            created_at,
            mode: SubagentCatalogMode::External {
                label: Some(label.into()),
                name: Some(name),
            },
        };
        self.catalogs
            .entry(parent_id.clone())
            .or_default()
            .push(entry.clone());
        Ok(entry)
    }

    /// Insert a raw catalog entry (useful for historical one-shot / unknown / unnamed rows).
    pub fn insert_entry(&mut self, parent_id: &SessionId, entry: SubagentCatalogEntry) {
        self.catalogs
            .entry(parent_id.clone())
            .or_default()
            .push(entry);
    }

    /// Remove a direct child entry from `parent_id`'s catalog; returns `true` if removed.
    pub fn remove_child(&mut self, parent_id: &SessionId, child_id: &SessionId) -> bool {
        let Some(entries) = self.catalogs.get_mut(parent_id) else {
            return false;
        };
        let before = entries.len();
        entries.retain(|e| &e.id != child_id);
        entries.len() < before
    }

    /// Look up one direct child entry under `parent_id`.
    pub fn get_child(
        &self,
        parent_id: &SessionId,
        child_id: &SessionId,
    ) -> Option<&SubagentCatalogEntry> {
        self.catalogs
            .get(parent_id)?
            .iter()
            .find(|e| &e.id == child_id)
    }

    /// List direct children of `parent_id` in insertion/event order (`list-children.ts:36-62`).
    pub fn list_children(&self, parent_id: &SessionId) -> Result<&[SubagentCatalogEntry], SubagentError> {
        if let Some(reason) = self.branch_errors.get(parent_id) {
            return Err(SubagentError::new(
                SubagentErrorCode::SubagentControlQueryUnavailable,
                format!("readable catalog for session \"{parent_id}\""),
                format!("catalog read failed with diagnostic {}", reason.as_str()),
                "harness-subagent::catalog::SubagentCatalogStore::list_children (upstream: packages/subagent/subagent/src/list-children.ts:36-62)",
                "inspect persisted session store health",
            ));
        }
        Ok(self.catalogs.get(parent_id).map_or(&[], Vec::as_slice))
    }

    /// Mark a child catalog as unreadable (`Corrupt` or `Unavailable`) for branch-diagnostic tests.
    pub fn set_branch_error(&mut self, session_id: SessionId, reason: CatalogDiagnosticReason) {
        self.branch_errors.insert(session_id, reason);
    }

    /// Clear any injected branch read error.
    pub fn clear_branch_error(&mut self, session_id: &SessionId) {
        self.branch_errors.remove(session_id);
    }

    /// Walk reachable parent catalogs in stable pre-order (`list-children.ts:82-149`).
    ///
    /// - Preserves parent catalog order.
    /// - Protects against cycles with a `visited` set.
    /// - Treats `external` children as leaves.
    /// - Records `corrupt`/`unavailable` diagnostics when a child branch fails to read and stops
    ///   that branch only; records `unsupported` for `unknown` mode while still traversing children.
    pub fn list_descendants<F>(
        &self,
        root_session_id: &SessionId,
        mut is_resident: F,
    ) -> Result<Vec<SubagentDescendantListEntry>, SubagentError>
    where
        F: FnMut(&SessionId) -> bool,
    {
        let root_children = self.list_children(root_session_id)?;
        struct Pos<'a> {
            entry: &'a SubagentCatalogEntry,
            parent_id: SessionId,
            depth: usize,
            parent_path: Option<String>,
        }

        let mut stack: Vec<Pos<'_>> = root_children
            .iter()
            .rev()
            .map(|entry| Pos {
                entry,
                parent_id: root_session_id.clone(),
                depth: 1,
                parent_path: Some(String::new()),
            })
            .collect();
        let mut visited: BTreeSet<SessionId> = BTreeSet::new();
        visited.insert(root_session_id.clone());
        let mut out = Vec::new();

        while let Some(pos) = stack.pop() {
            if !visited.insert(pos.entry.id.clone()) {
                continue;
            }
            let path = join_agent_path(pos.parent_path.as_deref(), pos.entry.mode.name());
            let children = if pos.entry.mode.is_external() {
                &[][..]
            } else if let Some(&reason) = self.branch_errors.get(&pos.entry.id) {
                out.push(SubagentDescendantListEntry {
                    entry: SubagentListEntry::Diagnostic {
                        id: pos.entry.id.clone(),
                        reason,
                    },
                    parent_id: pos.parent_id,
                    depth: pos.depth,
                    path,
                });
                continue;
            } else {
                self.catalogs.get(&pos.entry.id).map_or(&[][..], Vec::as_slice)
            };

            if pos.entry.mode.is_unknown() {
                out.push(SubagentDescendantListEntry {
                    entry: SubagentListEntry::Diagnostic {
                        id: pos.entry.id.clone(),
                        reason: CatalogDiagnosticReason::Unsupported,
                    },
                    parent_id: pos.parent_id,
                    depth: pos.depth,
                    path: path.clone(),
                });
            } else {
                let activity = if is_resident(&pos.entry.id) {
                    SubagentActivity::Running
                } else {
                    SubagentActivity::Inactive
                };
                out.push(SubagentDescendantListEntry {
                    entry: SubagentListEntry::Child {
                        id: pos.entry.id.clone(),
                        mode: pos.entry.mode.clone(),
                        activity,
                        has_children: !children.is_empty(),
                    },
                    parent_id: pos.parent_id,
                    depth: pos.depth,
                    path: path.clone(),
                });
            }

            for child in children.iter().rev() {
                stack.push(Pos {
                    entry: child,
                    parent_id: pos.entry.id.clone(),
                    depth: pos.depth + 1,
                    parent_path: path.clone(),
                });
            }
        }
        Ok(out)
    }

    /// Resolve a slash-separated agent name path by walking catalogs along it
    /// (`list-children.ts:160-177`).
    pub fn resolve_agent_path(
        &self,
        root_session_id: &SessionId,
        name: &str,
    ) -> Result<Option<SessionId>, SubagentError> {
        let segments: Vec<&str> = name.split('/').collect();
        if !segments.iter().all(|s| is_agent_name(s)) {
            return Ok(None);
        }
        let mut current = root_session_id.clone();
        for (idx, segment) in segments.iter().enumerate() {
            let children = self.list_children(&current)?;
            let Some(child) = children.iter().find(|e| e.mode.name() == Some(*segment)) else {
                return Ok(None);
            };
            let is_last = idx + 1 == segments.len();
            if !is_last
                && !matches!(
                    child.mode,
                    SubagentCatalogMode::Continuable { .. } | SubagentCatalogMode::OneShot { .. }
                )
            {
                return Ok(None);
            }
            current = child.id.clone();
        }
        Ok(Some(current))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn catalog_state_ignores_inherited_prefix_and_validates_versions() {
        let mut state = SubagentCatalogState::new(5);
        let inherited = SubagentCatalogEvent {
            seq: 2,
            version: 3,
            child_id: SessionId::new("old-child").unwrap(),
            child_created_at: 1,
            mode: SubagentCatalogMode::Continuable {
                label: "old".to_owned(),
                name: Some("old-child".to_owned()),
            },
        };
        state.apply(&inherited).unwrap();
        assert!(state.entries.is_empty());

        let own = SubagentCatalogEvent {
            seq: 5,
            version: 3,
            child_id: SessionId::new("c1").unwrap(),
            child_created_at: 2,
            mode: SubagentCatalogMode::Continuable {
                label: "review".to_owned(),
                name: Some("reviewer".to_owned()),
            },
        };
        state.apply(&own).unwrap();
        assert_eq!(state.entries.len(), 1);
        assert!(catalog_names(&state.entries).contains("reviewer"));

        let bad_name = SubagentCatalogEvent {
            seq: 6,
            version: 3,
            child_id: SessionId::new("c2").unwrap(),
            child_created_at: 3,
            mode: SubagentCatalogMode::Continuable {
                label: "bad".to_owned(),
                name: Some("lead".to_owned()),
            },
        };
        assert_eq!(
            state.apply(&bad_name).unwrap_err().code,
            SubagentErrorCode::InvalidAgentName
        );
    }

    #[test]
    fn catalog_store_crud_preorder_descendants_diagnostics_and_path_resolution() {
        let root = SessionId::new("root").unwrap();
        let rev = SessionId::new("s-rev").unwrap();
        let chk = SessionId::new("s-chk").unwrap();
        let ext = SessionId::new("s-ext").unwrap();
        let broken = SessionId::new("s-broken").unwrap();

        let mut store = SubagentCatalogStore::new();
        store
            .establish_continuable(&root, rev.clone(), "review code", "reviewer")
            .unwrap();
        store
            .establish_continuable(&rev, chk.clone(), "check lint", "checker")
            .unwrap();
        store
            .establish_external(&root, ext.clone(), "ext job", "runner")
            .unwrap();
        store
            .establish_continuable(&root, broken.clone(), "corrupt branch", "broken")
            .unwrap();
        store.set_branch_error(broken.clone(), CatalogDiagnosticReason::Corrupt);

        // Pre-order traversal: reviewer -> reviewer/checker -> runner -> broken (diagnostic)
        let rows = store.list_descendants(&root, |id| id == &rev).unwrap();
        assert_eq!(rows.len(), 4);
        assert_eq!(rows[0].path.as_deref(), Some("reviewer"));
        assert_eq!(rows[0].depth, 1);
        assert!(matches!(
            rows[0].entry,
            SubagentListEntry::Child {
                activity: SubagentActivity::Running,
                has_children: true,
                ..
            }
        ));
        assert_eq!(rows[1].path.as_deref(), Some("reviewer/checker"));
        assert_eq!(rows[1].depth, 2);
        assert_eq!(rows[2].path.as_deref(), Some("runner"));
        assert_eq!(rows[3].path.as_deref(), Some("broken"));
        assert!(matches!(
            rows[3].entry,
            SubagentListEntry::Diagnostic {
                reason: CatalogDiagnosticReason::Corrupt,
                ..
            }
        ));

        // Path resolution
        assert_eq!(
            store.resolve_agent_path(&root, "reviewer/checker").unwrap(),
            Some(chk.clone())
        );
        // External leaf cannot be traversed further
        assert_eq!(store.resolve_agent_path(&root, "runner/sub").unwrap(), None);
        // Invalid segment returns None
        assert_eq!(store.resolve_agent_path(&root, "lead").unwrap(), None);

        // Remove & query
        assert!(store.get_child(&root, &ext).is_some());
        assert!(store.remove_child(&root, &ext));
        assert!(store.get_child(&root, &ext).is_none());
    }
}
