//! `harness-storage` — Workspace entities and non-session KV storage hub/backends over
//! injected `FsCap` / `ClockCap` with `SafePath` confinement (pure `std`, zero
//! third-party deps; workspace deps only).
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/util/workspace-path/src/index.ts:88-145` (`relativeDirectoryUnder`,
//!     `workspaceTitleOf`, `pathPartsOf`)
//!   - `upstream/dsh/packages/bundle/base/cordis.patch.yml:196-205` (`storage` hub, `storage-json`
//!     under `storages/`, `storage-domain` schema-validated domain routing)
//!   - `upstream/dsh/packages/storage/storage/src/{index,registry,error}.ts` (`StorageService`
//!     Cordis hub, `BackendRegistry` type-erased registry + stale-safe guards, `mount_form`/`form`,
//!     `STORAGE_SERVICE_NAME`, `storage_backend_service_key`)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/effects.txt:5-23` (zero ambient I/O: all filesystem & clock access
//!     via injected `FsCap` and `ClockCap`, Invariant #3; Cordis hub [`StorageService`] performs
//!     zero I/O)
//!   - `upstream/blood-guide/packages.txt:27-30` (capability-gated `FsCap` refuses ungranted writes;
//!     [`declared_caps`] returns `[]` for the zero-I/O hub, Invariant #2)
//!   - `upstream/blood-guide/ownership.txt:39-48` (consuming `close(self)` on [`StorageService`],
//!     Invariant #4)
//!   - `AGENTS.md` §6 (structured five-field `HarnessError` / `StorageHubError`)
//! - **Own design (`own-design`)**:
//!   - `StorageDomain` rejects reserved session-log domains (`"session"`, `"sessions"`) so
//!     non-session mutable KV storage stays strictly separated from append-only `harness-log`
//!     session transcripts (Invariant #1).
//!   - `JsonlKvBackend<F: FsCap>` persists domain KV mutations as append-only JSONL records
//!     (`set` / `delete` tombstones) under a `SafePath` root with deterministic replay and
//!     optional compaction, working identically over `SimHost` and `LiveHost`.
//!   - `WorkspaceEntity` stores workspace-relative `SafePath` roots and persists through
//!     `StorageHub`.

#![forbid(unsafe_code)]

pub mod hub;
pub mod kv;
pub mod service;
pub mod workspace;

pub use hub::StorageHub;
pub use kv::{JsonlKvBackend, KvBackend, MemoryKvBackend, StorageDomain, StorageKey};
pub use service::{
    declared_caps, storage_backend_service_key, BackendRegistrationGuard, FormMountGuard,
    StorageHubError, StorageHubErrorCode, StorageService, MAX_HUB_NAME_BYTES, MAX_MOUNTED_FORMS,
    MAX_REGISTERED_BACKENDS, STORAGE_SERVICE_NAME,
};
pub use workspace::{
    path_parts_of, relative_directory_under, workspace_title_of, WorkspaceEntity, WorkspaceId,
    WorkspaceRegistry,
};
