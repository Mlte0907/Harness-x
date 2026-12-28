//! `harness-storage-json` — Host-filesystem atomic JSON storage backend
//! (`single` layout) for HarnessX: `write_atomic`, `fsync_directory`,
//! `JsonStorageBackend`, and `SingleJsonUnit`.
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
//!   - `upstream/dsh/packages/storage/storage-json/src/index.ts:24-103`
//!     (`Config.root` explicit with no default, `JsonStorageBackend`, `open`,
//!     duplicate-open rejection, `mkdir(root, { recursive: true, mode: 0o700 })`,
//!     `onClose`, `close`, `validateDescriptor`)
//!   - `upstream/dsh/packages/storage/storage-json/src/format.ts:15-96`
//!     (reused via `harness_storage_domain::{UnitState, parse, serialize}`)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/packages.txt:27-30` & `AGENTS.md` §4 Invariant #2
//!     (`declared_caps() -> vec![Cap::Fs]`)
//!   - `upstream/blood-guide/effects.txt:5-23` & Invariant #3 (host filesystem
//!     I/O confined to this crate; `root` explicitly injected, zero `env`/`cwd`
//!     defaults)
//!   - `upstream/blood-guide/ownership.txt:39-48` & Invariant #4 (`#[must_use]`
//!     consuming `close(self)` on [`JsonStorageBackend`] and [`SingleJsonUnit`],
//!     plus linear-style temp-file guard)
//!   - `upstream/blood-guide/style.txt:36-46` & `traps.txt:19-28` (closed error
//!     enum, Bar v2 stat-before-read size cap, checked arithmetic, zero panics on
//!     public APIs, redacted `Debug` and error fields)
//! - **Known differences** (`docs/tasks/M2-batch34.yaml`):
//!   - Synchronous pure-`std` API rather than upstream async/Promise + `inFlight`
//!     drain; consuming `close(self)` typestate replaces the `closed` flag on the
//!     handle itself, and `&mut JsonStorageBackend` excludes concurrent `open`
//!     races without an `opening` promise map.
//!   - `per-record` layout and Cordis registration (`apply`/`inject`) are
//!     deferred to later host batches (`per-record` fails closed with
//!     [`StorageJsonErrorCode::UnsupportedLayout`]).
//!   - Sibling temp names use `pid + atomic sequence + attempt (no clock read)`
//!     with bounded `O_EXCL` retries instead of `crypto.randomUUID()`, avoiding
//!     new third-party dependencies and without claiming cryptographic randomness.

#![forbid(unsafe_code)]

pub mod atomic;
pub mod backend;
pub mod error;

use harness_caps::Cap;

pub use atomic::{
    fsync_directory, write_atomic, write_atomic_with_limit, DEFAULT_MAX_FILE_BYTES,
    MAX_PATH_BYTES, MAX_TMP_CREATE_ATTEMPTS,
};
pub use backend::{
    JsonStorageBackend, SingleJsonUnit, UnitSnapshot, MAX_DELETE_BATCH_KEYS, MAX_OPEN_UNITS,
};
pub use error::{StorageJsonError, StorageJsonErrorCode};

/// Host capabilities required by this I/O-boundary crate (Invariant #2).
pub fn declared_caps() -> Vec<Cap> {
    vec![Cap::Fs]
}
