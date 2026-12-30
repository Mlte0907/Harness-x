//! `harness-storage-sqlite` — Host SQLite storage backend (`rusqlite` bundled,
//! `load_extension` disabled) and `storage-sqlite` Cordis plugin for HarnessX:
//! [`SqliteStorageConfig`], [`SqliteDatabaseTarget`], [`SqliteStorageBackend`],
//! and [`SqliteKvUnit`] (implementing `harness_storage_domain::DomainUnit`).
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/storage/storage-sqlite/src/schema.ts:20-119`
//!     (`STORAGE_SQLITE_SCHEMA_VERSION`, `JournalMode`, `createDatabaseFile`
//!     `O_EXCL`/`0o600`, `openDatabase` `0o700` parent dir / pragmas /
//!     `user_version` stamp last, `units`/`unit_globals` STRICT DDL,
//!     `recordTableName` — pure constants/decisions reused from
//!     `harness-storage-domain` without duplication)
//!   - `upstream/dsh/packages/storage/storage-sqlite/src/unit.ts:1-215`
//!     (`SqliteKvUnit`: `loadAll`, `putRecord`, `deleteRecord`, `deleteRecords`,
//!     `setGlobal`, compatible-version atomic stamp on first effective mutation,
//!     missing-key delete no-stamp, rollback & retained `unknown-state`, `close`)
//!   - `upstream/dsh/packages/storage/storage-sqlite/src/index.ts:22-182`
//!     (`name = 'storage-sqlite'`, `inject = ['storage']`, `Config`,
//!     `SqliteStorageBackend`, `openUnit`, `close`, `apply` Cordis plugin
//!     registration & `storage.backend.sqlite` provision)
//!   - `upstream/dsh/packages/storage/storage/src/backend.ts:10,47-168`
//!     (`KvUnitDescriptor`, `KvUnit`, row-store unit-wide versioning for both
//!     `single` and `per-record` layout requests, omitted `backupRecord`)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/packages.txt:27-30` & `AGENTS.md` §4 Invariant #2
//!     (`declared_caps() -> vec![Cap::Fs]`; Cordis mount refuses without Grant)
//!   - `upstream/blood-guide/effects.txt:5-23` & Invariant #3 (explicit
//!     [`SqliteStorageConfig`] path/target and `journal_mode` injection; zero
//!     `env`/`cwd`/clock reads; `rusqlite` dependency exception confined strictly
//!     to this crate with `load_extension` disabled)
//!   - `upstream/blood-guide/ownership.txt:39-48` & Invariant #4 (`#[must_use]`
//!     consuming `close(self)` on [`SqliteStorageBackend`] and [`SqliteKvUnit`],
//!     plus `DomainUnit::close(self: Box<Self>)`)
//!   - `upstream/blood-guide/style.txt:36-46` & `traps.txt:19-28` (closed error
//!     and target enums, Bar v2 path/key/batch/open-unit/record/JSON bounds via
//!     `harness-types`, checked arithmetic, mutex poison recovery without panics,
//!     zero record values/keys/paths in `Debug` or errors)
//! - **Known differences** (`docs/tasks/M2-batch47.yaml`):
//!   - Synchronous API replaces upstream async/Promise (`index.ts`/`unit.ts`);
//!     a single `Mutex<Option<Connection>>` serializes operations across the
//!     backend and its open units, and [`SqliteStorageBackend::open`] opens and
//!     configures the database eagerly rather than deferring behind a `ready`
//!     Promise.
//!   - `rusqlite` (`default-features = false, features = ["bundled"]`,
//!     `load_extension` disabled) replaces `node:sqlite`'s built-in `DatabaseSync`;
//!     this third-party dependency exception is restricted strictly to
//!     `harness-storage-sqlite`.
//!   - Explicit [`SqliteStorageConfig`] and [`SqliteDatabaseTarget`] (`Memory`
//!     vs `File(PathBuf)`) replace schemastery `Config` validation and Node
//!     `path.resolve(path)` (no `cwd`/`env` ambient resolution); `SQLITE_OPEN_URI`
//!     is disabled on open so filenames are never interpreted as SQLite URIs.
//!   - Prepared SQL statements are prepared per locked call from pre-validated
//!     physical table SQL strings (`TableSql`) instead of storing long-lived
//!     borrowed `Statement<'conn>` handles, avoiding `unsafe` self-references
//!     (`#![forbid(unsafe_code)]`).
//!   - Bar v2 bounds (`MAX_PATH_BYTES`, `MAX_OPEN_UNITS`, `MAX_DELETE_BATCH_KEYS`,
//!     `MAX_RECORD_KEY_BYTES`, `MAX_TOTAL_RECORDS`, and `harness-types` bounded
//!     JSON parse/encode limits) are local hardening; upstream imposes no caps.

#![forbid(unsafe_code)]

pub mod backend;
pub mod error;
pub mod schema;
pub mod unit;

use harness_caps::Cap;

pub use backend::{
    SqliteStorageBackend, MAX_OPEN_UNITS, SQLITE_BACKEND_NAME, STORAGE_SQLITE_INJECT,
    STORAGE_SQLITE_PLUGIN_NAME,
};
pub use error::{StorageSqliteError, StorageSqliteErrorCode};
pub use harness_storage_domain::{
    decide_sqlite_user_version, record_table_name, JournalMode, SqliteUserVersionDecision,
    STORAGE_SQLITE_SCHEMA_VERSION,
};
pub use schema::{SqliteDatabaseTarget, SqliteStorageConfig, IN_MEMORY_PATH, MAX_PATH_BYTES};
pub use unit::{SqliteKvUnit, SqliteUnitSnapshot, MAX_DELETE_BATCH_KEYS};

/// Host capabilities required by this I/O-boundary crate (Invariant #2).
pub fn declared_caps() -> Vec<Cap> {
    vec![Cap::Fs]
}
