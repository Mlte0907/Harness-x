//! Workspace entity model, DSH `util/workspace-path` helpers, and `StorageHub`-backed
//! `WorkspaceRegistry`.
//!
//! Provenance:
//! - DSH: `upstream/dsh/packages/util/workspace-path/src/index.ts:88-145`
//!   (`relativeDirectoryUnder`, `workspaceTitleOf`, `pathPartsOf`).
//! - Blood: `upstream/blood-guide/effects.txt:5-23` (clock and storage injected; zero direct I/O).
//! - Own design (`own-design`): `WorkspaceEntity` confines workspace roots with `SafePath` and
//!   persists via non-session `StorageHub` under the `"workspaces"` domain.

use std::collections::BTreeMap;
use std::fmt;

use harness_caps::ClockCap;
use harness_types::{ErrorCode, HarnessError, SafePath};

use crate::hub::StorageHub;
use crate::kv::{encode_flat_string_object, parse_flat_string_object, StorageDomain, StorageKey};

/// Read the final non-empty segment of a workspace path for display
/// (`upstream/dsh/packages/util/workspace-path/src/index.ts:127-131`).
pub fn workspace_title_of(path: &str) -> &str {
    let trimmed = path.trim_end_matches(|c| c == '/' || c == '\\');
    match trimmed.rfind(|c| c == '/' || c == '\\') {
        Some(idx) => &trimmed[idx + 1..],
        None => trimmed,
    }
}

/// Split a path into `(directory_prefix_with_sep, final_segment)`
/// (`upstream/dsh/packages/util/workspace-path/src/index.ts:141-145`).
pub fn path_parts_of(path: &str) -> (&str, &str) {
    let trimmed = path.trim_end_matches(|c| c == '/' || c == '\\');
    if trimmed.is_empty() {
        return ("", path);
    }
    match trimmed.rfind(|c| c == '/' || c == '\\') {
        Some(idx) => (&trimmed[..=idx], &trimmed[idx + 1..]),
        None => ("", trimmed),
    }
}

/// Compute the normalized `/`-separated relative directory of an absolute `path` beneath `root`,
/// rejecting relative inputs, paths outside `root`, `root` itself, empty segments, and `..`
/// (`upstream/dsh/packages/util/workspace-path/src/index.ts:95-103`).
pub fn relative_directory_under(root: &str, path: &str) -> Option<String> {
    let norm_path = path.replace('\\', "/");
    if !is_abs_path(&norm_path) {
        return None;
    }
    let norm_root = root.replace('\\', "/");
    let root_trimmed = norm_root.trim_end_matches('/');
    let prefix = format!("{root_trimmed}/");
    let filtered: String = norm_path
        .split('/')
        .filter(|part| *part != ".")
        .collect::<Vec<_>>()
        .join("/");
    let caseless = is_windows_prefix(&prefix);
    let under = if caseless {
        filtered.len() >= prefix.len()
            && filtered.is_char_boundary(prefix.len())
            && filtered[..prefix.len()].eq_ignore_ascii_case(&prefix)
    } else {
        filtered.starts_with(&prefix)
    };
    if !under {
        return None;
    }
    let rel = filtered.get(prefix.len()..)?.trim_end_matches('/');
    if rel.is_empty() {
        return None;
    }
    if rel.split('/').any(|p| p.is_empty() || p == "..") {
        return None;
    }
    Some(rel.to_owned())
}

fn is_windows_prefix(s: &str) -> bool {
    let b = s.as_bytes();
    (b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && (b[2] == b'/' || b[2] == b'\\'))
        || s.starts_with("//")
        || s.starts_with("\\\\")
}

fn is_abs_path(s: &str) -> bool {
    s.starts_with('/') || is_windows_prefix(s)
}

/// Validated workspace entity identifier (`^[A-Za-z0-9][A-Za-z0-9._-]*$`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct WorkspaceId(String);

impl WorkspaceId {
    /// Validate and construct a [`WorkspaceId`].
    pub fn new(raw: impl AsRef<str>) -> Result<Self, HarnessError> {
        let key = StorageKey::new(raw.as_ref()).map_err(|_| {
            HarnessError::new(
                ErrorCode::InvalidId,
                "workspace id matching ^[A-Za-z0-9][A-Za-z0-9._-]*$ without `..`",
                format!("{:?}", raw.as_ref()),
                "harness-storage::workspace::WorkspaceId::new",
                "supply a non-empty alphanumeric workspace identifier",
            )
        })?;
        Ok(Self(key.as_str().to_owned()))
    }

    /// Borrow the workspace id string.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for WorkspaceId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Persisted workspace entity with `SafePath`-confined relative root and metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkspaceEntity {
    pub id: WorkspaceId,
    pub name: String,
    pub root_path: SafePath,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
    pub metadata: BTreeMap<String, String>,
}

impl WorkspaceEntity {
    /// Construct a new [`WorkspaceEntity`], deriving `name` via [`workspace_title_of`] when empty.
    pub fn new(
        id: WorkspaceId,
        name: Option<String>,
        root_path: SafePath,
        now_ms: u64,
    ) -> Self {
        let resolved_name = match name {
            Some(n) if !n.trim().is_empty() => n.trim().to_owned(),
            _ => workspace_title_of(root_path.as_str()).to_owned(),
        };
        Self {
            id,
            name: resolved_name,
            root_path,
            created_at_ms: now_ms,
            updated_at_ms: now_ms,
            metadata: BTreeMap::new(),
        }
    }

    fn encode(&self) -> String {
        let mut flat = BTreeMap::new();
        flat.insert("id".to_owned(), self.id.as_str().to_owned());
        flat.insert("name".to_owned(), self.name.clone());
        flat.insert("root_path".to_owned(), self.root_path.as_str().to_owned());
        flat.insert("created_at_ms".to_owned(), self.created_at_ms.to_string());
        flat.insert("updated_at_ms".to_owned(), self.updated_at_ms.to_string());
        for (k, v) in &self.metadata {
            flat.insert(format!("meta.{k}"), v.clone());
        }
        encode_flat_string_object(&flat)
    }

    fn decode(raw: &str) -> Result<Self, HarnessError> {
        let mut flat = parse_flat_string_object(raw)?;
        let take = |map: &mut BTreeMap<String, String>, key: &str| {
            map.remove(key).ok_or_else(|| {
                HarnessError::new(
                    ErrorCode::CorruptLog,
                    format!("field `{key}` in WorkspaceEntity record"),
                    format!("missing field `{key}`"),
                    "harness-storage::workspace::WorkspaceEntity::decode",
                    "ensure workspace record was written by WorkspaceRegistry",
                )
            })
        };
        let id = WorkspaceId::new(take(&mut flat, "id")?)?;
        let name = take(&mut flat, "name")?;
        let root_path = SafePath::new(take(&mut flat, "root_path")?)?;
        let created_at_ms: u64 = take(&mut flat, "created_at_ms")?.parse().map_err(|_| {
            HarnessError::new(
                ErrorCode::CorruptLog,
                "u64 `created_at_ms`",
                "unparseable timestamp",
                "harness-storage::workspace::WorkspaceEntity::decode",
                "repair corrupt workspace timestamp",
            )
        })?;
        let updated_at_ms: u64 = take(&mut flat, "updated_at_ms")?.parse().map_err(|_| {
            HarnessError::new(
                ErrorCode::CorruptLog,
                "u64 `updated_at_ms`",
                "unparseable timestamp",
                "harness-storage::workspace::WorkspaceEntity::decode",
                "repair corrupt workspace timestamp",
            )
        })?;
        let mut metadata = BTreeMap::new();
        for (k, v) in flat {
            if let Some(mk) = k.strip_prefix("meta.") {
                metadata.insert(mk.to_owned(), v);
            }
        }
        Ok(Self {
            id,
            name,
            root_path,
            created_at_ms,
            updated_at_ms,
            metadata,
        })
    }
}

/// Workspace entity registry backed by non-session [`StorageHub`] + injected [`ClockCap`].
pub struct WorkspaceRegistry<C: ClockCap> {
    hub: StorageHub,
    clock: C,
    domain: StorageDomain,
}

impl<C: ClockCap> WorkspaceRegistry<C> {
    /// Construct a [`WorkspaceRegistry`] storing entities in the `"workspaces"` domain.
    pub fn new(hub: StorageHub, clock: C) -> Self {
        Self {
            hub,
            clock,
            domain: StorageDomain::new("workspaces").expect("valid static domain"),
        }
    }

    /// Create and persist a new workspace entity; rejects duplicate workspace ids.
    pub fn create(
        &self,
        id: WorkspaceId,
        name: Option<String>,
        root_path: SafePath,
    ) -> Result<WorkspaceEntity, HarnessError> {
        let key = StorageKey::new(id.as_str())?;
        if self.hub.get(&self.domain, &key)?.is_some() {
            return Err(HarnessError::new(
                ErrorCode::InvalidInput,
                format!("unique workspace id `{id}`"),
                format!("workspace `{id}` already exists"),
                "harness-storage::workspace::WorkspaceRegistry::create",
                "choose a distinct WorkspaceId or update the existing workspace",
            ));
        }
        let now = self.clock.now_ms()?;
        let entity = WorkspaceEntity::new(id, name, root_path, now);
        self.hub.set(&self.domain, &key, &entity.encode())?;
        Ok(entity)
    }

    /// Fetch a workspace entity by id.
    pub fn get(&self, id: &WorkspaceId) -> Result<Option<WorkspaceEntity>, HarnessError> {
        let key = StorageKey::new(id.as_str())?;
        match self.hub.get(&self.domain, &key)? {
            Some(raw) => Ok(Some(WorkspaceEntity::decode(&raw)?)),
            None => Ok(None),
        }
    }

    /// List all persisted workspace entities in deterministic id order.
    pub fn list(&self) -> Result<Vec<WorkspaceEntity>, HarnessError> {
        let keys = self.hub.list_keys(&self.domain)?;
        let mut out = Vec::with_capacity(keys.len());
        for key in keys {
            if let Some(raw) = self.hub.get(&self.domain, &key)? {
                out.push(WorkspaceEntity::decode(&raw)?);
            }
        }
        Ok(out)
    }

    /// Update a metadata entry on an existing workspace entity and bump `updated_at_ms`.
    pub fn set_metadata(
        &self,
        id: &WorkspaceId,
        meta_key: impl Into<String>,
        meta_val: impl Into<String>,
    ) -> Result<WorkspaceEntity, HarnessError> {
        let key = StorageKey::new(id.as_str())?;
        let Some(raw) = self.hub.get(&self.domain, &key)? else {
            return Err(HarnessError::new(
                ErrorCode::NotFound,
                format!("existing workspace `{id}`"),
                format!("workspace `{id}` not found"),
                "harness-storage::workspace::WorkspaceRegistry::set_metadata",
                "create the workspace before updating metadata",
            ));
        };
        let mut entity = WorkspaceEntity::decode(&raw)?;
        entity.metadata.insert(meta_key.into(), meta_val.into());
        entity.updated_at_ms = self.clock.now_ms()?;
        self.hub.set(&self.domain, &key, &entity.encode())?;
        Ok(entity)
    }

    /// Delete a workspace entity by id, returning `true` if it existed.
    pub fn delete(&self, id: &WorkspaceId) -> Result<bool, HarnessError> {
        let key = StorageKey::new(id.as_str())?;
        self.hub.delete(&self.domain, &key)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;
    use crate::kv::{JsonlKvBackend, KvBackend, MemoryKvBackend};
    use harness_caps::SimHost;

    #[test]
    fn storage_domain_rejects_session_domains_and_key_rejects_traversal() {
        assert_eq!(
            StorageDomain::new("sessions").unwrap_err().code,
            ErrorCode::InvalidInput
        );
        assert_eq!(
            StorageDomain::new("session").unwrap_err().code,
            ErrorCode::InvalidInput
        );
        assert!(StorageDomain::new("workspaces").is_ok());
        assert!(StorageDomain::new("proj_cache-1").is_ok());

        for bad_key in ["", "../escape", "a/b", "a\\b", "foo..bar", ".hidden"] {
            assert_eq!(
                StorageKey::new(bad_key).unwrap_err().code,
                ErrorCode::InvalidInput
            );
        }
    }

    #[test]
    fn memory_and_jsonl_kv_backends_satisfy_same_contract_over_simhost() {
        let sim = Arc::new(SimHost::new(500));
        let jsonl = Arc::new(JsonlKvBackend::new(
            Arc::clone(&sim),
            SafePath::new("storages").unwrap(),
        ));
        let mem = Arc::new(MemoryKvBackend::new());

        let hub = StorageHub::new();
        hub.register_backend(Arc::clone(&mem) as Arc<dyn crate::KvBackend>)
            .unwrap();
        hub.register_backend(Arc::clone(&jsonl) as Arc<dyn crate::KvBackend>)
            .unwrap();

        let d_mem = StorageDomain::new("cache").unwrap();
        let d_disk = StorageDomain::new("persisted").unwrap();
        hub.bind_domain(&d_mem, "memory").unwrap();
        hub.bind_domain(&d_disk, "jsonl").unwrap();

        for dom in [&d_mem, &d_disk] {
            let k1 = StorageKey::new("item-1").unwrap();
            let k2 = StorageKey::new("item-2").unwrap();
            assert_eq!(hub.get(dom, &k1).unwrap(), None);

            hub.set(dom, &k1, "line1\n\"quoted\" 中文").unwrap();
            hub.set(dom, &k2, "v2").unwrap();
            assert_eq!(hub.get(dom, &k1).unwrap().as_deref(), Some("line1\n\"quoted\" 中文"));
            assert_eq!(hub.list_keys(dom).unwrap(), vec![k1.clone(), k2.clone()]);

            assert!(hub.delete(dom, &k1).unwrap());
            assert!(!hub.delete(dom, &k1).unwrap());
            assert_eq!(hub.get(dom, &k1).unwrap(), None);
            assert_eq!(hub.list_keys(dom).unwrap(), vec![k2.clone()]);
        }

        // Compaction rewrites JSONL cleanly while preserving live keys.
        assert_eq!(jsonl.compact(&d_disk).unwrap(), 1);
        assert_eq!(
            hub.get(&d_disk, &StorageKey::new("item-2").unwrap())
                .unwrap()
                .as_deref(),
            Some("v2")
        );
    }

    #[test]
    fn jsonl_kv_backend_fails_closed_when_fs_cap_denied() {
        let denied = SimHost::deny_all(0);
        let backend = JsonlKvBackend::new(denied, SafePath::new("storages").unwrap());
        let dom = StorageDomain::new("workspaces").unwrap();
        let key = StorageKey::new("ws1").unwrap();
        assert_eq!(
            backend.set(&dom, &key, "x").unwrap_err().code,
            ErrorCode::CapabilityDenied
        );
    }

    #[test]
    fn workspace_registry_crud_and_path_helpers_match_dsh_workspace_path() {
        assert_eq!(workspace_title_of("/a/b/my-repo/"), "my-repo");
        assert_eq!(workspace_title_of("C:\\work\\proj\\"), "proj");
        assert_eq!(path_parts_of("src/main.rs"), ("src/", "main.rs"));
        assert_eq!(
            relative_directory_under("/repo", "/repo/packages/./core/"),
            Some("packages/core".to_owned())
        );
        assert_eq!(relative_directory_under("/repo", "/repo/../etc"), None);
        assert_eq!(relative_directory_under("/repo", "relative/dir"), None);

        let sim = Arc::new(SimHost::new(1_000));
        let backend = Arc::new(JsonlKvBackend::new(
            Arc::clone(&sim),
            SafePath::new("storages").unwrap(),
        ));
        let hub = StorageHub::with_default(backend).unwrap();
        let reg = WorkspaceRegistry::new(hub, Arc::clone(&sim));

        let ws_id = WorkspaceId::new("ws-main").unwrap();
        let ws = reg
            .create(ws_id.clone(), None, SafePath::new("repos/harness-x").unwrap())
            .unwrap();
        assert_eq!(ws.name, "harness-x");
        assert_eq!(ws.created_at_ms, 1_000);

        // Duplicate id rejected.
        assert_eq!(
            reg.create(ws_id.clone(), None, SafePath::new("repos/other").unwrap())
                .unwrap_err()
                .code,
            ErrorCode::InvalidInput
        );

        sim.advance_ms(250);
        let updated = reg.set_metadata(&ws_id, "branch", "main").unwrap();
        assert_eq!(updated.updated_at_ms, 1_250);
        assert_eq!(updated.metadata.get("branch").map(String::as_str), Some("main"));

        let listed = reg.list().unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0], updated);

        assert!(reg.delete(&ws_id).unwrap());
        assert_eq!(reg.get(&ws_id).unwrap(), None);
    }

    #[test]
    fn b2_kv_parse_flat_string_object_rejects_malformed_unicode_escapes_without_panic() {
        for bad in [
            r#"{"op":"set","k":"k1","v":"\u中a"}"#,
            r#"{"op":"set","k":"k1","v":"\u00中"}"#,
            r#"{"op":"set","k":"k1","v":"\u🚀"}"#,
            r#"{"op":"set","k":"k1","v":"\u+123"}"#,
            r#"{"op":"set","k":"k1","v":"\uD83D\u中a"}"#,
            r#"{"op":"set","k":"k1","v":"\uD83D\u+E80"}"#,
        ] {
            let err = parse_flat_string_object(bad).unwrap_err();
            assert_eq!(err.code, ErrorCode::CorruptLog);
        }

        // Also exercise through JsonlKvBackend replay path.
        let sim = Arc::new(SimHost::new(0));
        let backend = JsonlKvBackend::new(Arc::clone(&sim), SafePath::new("storages").unwrap());
        let dom = StorageDomain::new("corrupt").unwrap();
        let path = backend.domain_path(&dom).unwrap();
        harness_caps::FsCap::write_string(
            sim.as_ref(),
            &path,
            "{\"op\":\"set\",\"k\":\"k1\",\"v\":\"\\u中a\"}\n",
        )
        .unwrap();
        let err = backend
            .get(&dom, &StorageKey::new("k1").unwrap())
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::CorruptLog);

        // Valid unicode & surrogate pair still decodes cleanly.
        let ok = parse_flat_string_object(r#"{"v":"\u0041\uD83D\uDE80"}"#).unwrap();
        assert_eq!(ok.get("v").map(String::as_str), Some("A🚀"));
    }

    #[test]
    fn b2_relative_directory_under_handles_multibyte_utf8_prefix_boundary_without_panic() {
        // `prefix = "C:/work/"` has byte length 8, which lands inside the second `'中'` in `"C:/中中中/sub"`.
        assert_eq!(relative_directory_under("C:/work", "C:/中中中/sub"), None);
        assert_eq!(
            relative_directory_under("C:\\work", "C:\\🚀abc\\sub"),
            None
        );
        // Valid Windows case-insensitive prefix matching and UTF-8 root continue to work.
        assert_eq!(
            relative_directory_under("C:/work", "c:/WORK/packages/core/"),
            Some("packages/core".to_owned())
        );
        assert_eq!(
            relative_directory_under("C:/中文", "c:/中文/sub"),
            Some("sub".to_owned())
        );
    }
}
