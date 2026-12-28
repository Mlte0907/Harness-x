//! `harness-storage` — Workspace entities and non-session KV storage hub/backends over
//! injected `FsCap` / `ClockCap` with `SafePath` confinement (pure `std`, zero external deps).
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/util/workspace-path/src/index.ts:88-145` (`relativeDirectoryUnder`,
//!     `workspaceTitleOf`, `pathPartsOf`)
//!   - `upstream/dsh/packages/bundle/base/cordis.patch.yml:196-205` (`storage` hub, `storage-json`
//!     under `storages/`, `storage-domain` schema-validated domain routing)
//!   - Note: `packages/workspace/` and `packages/storage/` source trees are not present in the
//!     local sparse checkout of `upstream/dsh/packages/`; the Rust API below aligns with
//!     `docs/harnessx-plan-v3.md` §3 (`workspace/ + storage/` -> non-session storage hub +
//!     workspace entities) and `util/workspace-path/src/index.ts` (recorded in `known_differences`).
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/effects.txt:5-23` (zero ambient I/O: all filesystem & clock access
//!     via injected `FsCap` and `ClockCap`, Invariant #3)
//!   - `upstream/blood-guide/packages.txt:28` (capability-gated `FsCap` refuses ungranted writes,
//!     Invariant #2)
//!   - `AGENTS.md` §6 (structured five-field `HarnessError`)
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
pub mod workspace;

pub use hub::StorageHub;
pub use kv::{JsonlKvBackend, KvBackend, MemoryKvBackend, StorageDomain, StorageKey};
pub use workspace::{
    path_parts_of, relative_directory_under, workspace_title_of, WorkspaceEntity, WorkspaceId,
    WorkspaceRegistry,
};
