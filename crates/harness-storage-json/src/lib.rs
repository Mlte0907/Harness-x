//! `harness-storage-json` — Host-filesystem atomic JSON storage backend
//! (`single` and `per-record` layouts) for HarnessX: `write_atomic`,
//! `fsync_directory`, `JsonStorageBackend`, `SingleJsonUnit`, and
//! `PerRecordJsonUnit`.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/storage/storage-json/src/atomic.ts:18-51`
//!     (`writeAtomic` sibling `O_EXCL` 0o600 temp file + sync + rename + POSIX
//!     `fsyncDirectory` + cleanup on failure)
//!   - `upstream/dsh/packages/storage/storage-json/src/single-unit.ts:26-155`
//!     (`openSingleUnit` lazy materialization on `ENOENT`, `state.version = descriptor.version`,
//!     `SingleJsonUnit`: `loadAll`, `putRecord`, `deleteRecord`, `deleteRecords`,
//!     `setGlobal`, `close`, memory rollback on failed publish, no-op delete skip)
//!   - `upstream/dsh/packages/storage/storage-json/src/per-record-unit.ts:18-353`
//!     (`SAFE_KEY_RE`, `openPerRecordUnit`, stateless `PerRecordJsonUnit`,
//!     `loadAll` re-reading tree, `bootstrapLegacyUnit`, staged batch deletion
//!     with restore / `unknown-state` quarantine, `backupRecord`, `setGlobal`,
//!     `close`)
//!   - `upstream/dsh/packages/storage/storage-json/src/index.ts:17-119`
//!     (`name = 'storage-json'`, `inject = ['storage']`, `Config.root` explicit
//!     with no default, `JsonStorageBackend`, `open`, `openPerRecordUnit`
//!     dispatch, duplicate-open rejection, `mkdir(root, { recursive: true, mode: 0o700 })`,
//!     `onClose`, `close`, `validateDescriptor`, `apply` Cordis plugin registration
//!     & `storage.backend.json` provision)
//!   - `upstream/dsh/packages/storage/storage-json/src/format.ts:15-129`
//!     (reused via `harness_storage_domain::{UnitState, parse, serialize, parse_record, serialize_record}`)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/packages.txt:27-30` & `AGENTS.md` §4 Invariant #2
//!     (`declared_caps() -> vec![Cap::Fs]`)
//!   - `upstream/blood-guide/effects.txt:5-23` & Invariant #3 (host filesystem
//!     I/O confined to this crate; `root` and `backup_record` `stamp` explicitly
//!     injected, zero `env`/`cwd`/clock reads)
//!   - `upstream/blood-guide/ownership.txt:39-48` & Invariant #4 (`#[must_use]`
//!     consuming `close(self)` on [`JsonStorageBackend`], [`JsonStorageService`],
//!     [`SingleJsonUnit`], and [`PerRecordJsonUnit`], plus linear-style temp-file guard)
//!   - `upstream/blood-guide/style.txt:36-46` & `traps.txt:19-28` (closed error
//!     enum, Bar v2 stat-before-read size cap, checked arithmetic, directory scan
//!     and total record caps, zero panics on public APIs, redacted `Debug` and
//!     error fields)
//! - **Known differences** (`docs/tasks/M2-batch34.yaml`, `docs/tasks/M2-batch35.yaml`, `docs/tasks/M2-batch44.yaml`, `docs/tasks/M2-batch45.yaml`):
//!   - Synchronous pure-`std` API rather than upstream async/Promise + `inFlight`
//!     drain; consuming `close(self)` typestate replaces the `closed` flag on the
//!     handle itself, `&mut JsonStorageBackend` excludes concurrent `open` races
//!     without an `opening` promise map, and [`JsonStorageService`] adapts the
//!     backend behind `Mutex<Option<JsonStorageBackend>>` for shared Cordis access.
//!   - Cordis registration (`apply`/`inject` -> `JsonStorageService::plugin`,
//!     `STORAGE_JSON_PLUGIN_NAME`, `JSON_BACKEND_NAME`, `STORAGE_JSON_INJECT`)
//!     landed in M2-batch44 (`docs/tasks/M2-batch44.yaml`); [`SingleJsonUnit`] and
//!     [`PerRecordJsonUnit`] implement `harness_storage_domain::DomainUnit` in
//!     M2-batch45 (`docs/tasks/M2-batch45.yaml`) so `storage-domain` mounts over
//!     `storage-json` through `StorageService` (`PerRecordJsonUnit::set_backup_stamp`
//!     injects the 12-digit backup stamp with zero clock read).
//!   - Sibling temp names use `pid + atomic sequence + attempt (no clock read)`
//!     with bounded `O_EXCL` retries instead of `crypto.randomUUID()`, avoiding
//!     new third-party dependencies and without claiming cryptographic randomness.
//!   - [`PerRecordJsonUnit::backup_record`] takes an explicit 12-digit
//!     `YYYYMMDDHHmm` stamp instead of reading wall-clock time (`new Date()`),
//!     preserving `declared_caps() == [Cap::Fs]`.
//!   - Per-record legacy bootstrap skips records whose keys fail
//!     `is_valid_per_record_key` rather than joining untrusted keys into paths.
//!   - Symlink hardening (batch34 Advisory A2): per-record record/`global.json`/
//!     legacy symlinks read as absent (never followed); unit and declared table
//!     directory symlinks fail closed on load/write/delete/backup; `write_atomic`
//!     rename replaces a symlink file itself without following its target.
//!   - Windows `fsync_directory` is a no-op (aligned with `atomic.ts:42-50`), and
//!     rename failure cleans up the temp file via `TmpFileGuard`; real Windows
//!     host verification is tracked in cross-platform CI/host batches (batch34 A1).

#![forbid(unsafe_code)]

pub mod atomic;
pub mod backend;
pub mod error;
pub mod per_record;
pub mod service;

use harness_caps::Cap;

pub use atomic::{
    fsync_directory, write_atomic, write_atomic_with_limit, DEFAULT_MAX_FILE_BYTES,
    MAX_PATH_BYTES, MAX_TMP_CREATE_ATTEMPTS,
};
pub use backend::{
    JsonStorageBackend, SingleJsonUnit, UnitSnapshot, MAX_DELETE_BATCH_KEYS, MAX_OPEN_UNITS,
};
pub use error::{StorageJsonError, StorageJsonErrorCode};
pub use per_record::{PerRecordJsonUnit, BACKUP_STAMP_LEN, MAX_DIR_SCAN_ENTRIES};
pub use service::{
    JsonStorageService, JSON_BACKEND_NAME, STORAGE_JSON_INJECT, STORAGE_JSON_PLUGIN_NAME,
};

/// Host capabilities required by this I/O-boundary crate (Invariant #2).
pub fn declared_caps() -> Vec<Cap> {
    vec![Cap::Fs]
}
