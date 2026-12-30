//! `SqliteStorageBackend` and `storage-sqlite` Cordis plugin assembly
//! (`inject = ['storage']`, registers `'sqlite'` on `StorageService`, provides
//! `'storage.backend.sqlite'`).
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/storage/storage-sqlite/src/index.ts:22-26`
//!     (`name = 'storage-sqlite'`, `inject = ['storage']`)
//!   - `upstream/dsh/packages/storage/storage-sqlite/src/index.ts:56-166`
//!     (`SqliteStorageBackend`: shared single connection, `openUnit` validation
//!     / double-open guard / closed & retained failure checks :99-122,
//!     `units` version stamp insertion or `version-mismatch` check against
//!     `compatibleVersions` :130-142, `u_<unit>_<table>` STRICT table creation
//!     :143-151, idempotent `close` closing open units then database :155-165)
//!   - `upstream/dsh/packages/storage/storage-sqlite/src/index.ts:168-182`
//!     (`apply(ctx, config)`: register `'sqlite'` inside `ctx.effect`, dispose
//!     unregisters first then closes backend, provide `storageBackendServiceKey('sqlite')`)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/packages.txt:27-30` & `AGENTS.md` §4 Invariant #2
//!     (`declared_caps() == [Cap::Fs]`; Cordis mount rejected without `Cap::Fs` Grant)
//!   - `upstream/blood-guide/effects.txt:5-23` & Invariant #3 (explicit
//!     [`SqliteStorageConfig`] injection; zero `env`/`cwd`/clock reads)
//!   - `upstream/blood-guide/ownership.txt:39-48` & Invariant #4 (`#[must_use]`
//!     consuming `close(self)` on [`SqliteStorageBackend`] plus idempotent
//!     `shutdown()` wired into Cordis fiber disposal)
//!   - `upstream/blood-guide/traps.txt:19-28` (Bar v2 [`MAX_OPEN_UNITS`] bound,
//!     mutex poison recovery without panics, redacted `Debug`/errors)

use std::collections::BTreeMap;
use std::fmt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use harness_cordis::{FnPlugin, Inject};
use harness_storage::{
    storage_backend_service_key, StorageHubError, StorageService, STORAGE_SERVICE_NAME,
};
use harness_storage_domain::{record_table_name, validate_unit_descriptor, KvUnitDescriptor};
use harness_types::{JsonEncodeOptions, JsonLimits};
use rusqlite::{Connection, OptionalExtension};

use crate::declared_caps;
use crate::error::{StorageSqliteError, StorageSqliteErrorCode};
use crate::schema::{open_database, SqliteStorageConfig};
use crate::unit::{SqliteKvUnit, TableSql};

/// Cordis plugin name (`storage-sqlite/src/index.ts:23`).
pub const STORAGE_SQLITE_PLUGIN_NAME: &str = "storage-sqlite";

/// Registry backend name registered on [`StorageService`]
/// (`storage-sqlite/src/index.ts:170,178`).
pub const SQLITE_BACKEND_NAME: &str = "sqlite";

/// Required Cordis service dependencies declared by `storage-sqlite`
/// (`storage-sqlite/src/index.ts:25`).
pub const STORAGE_SQLITE_INJECT: [&str; 1] = [STORAGE_SERVICE_NAME];

/// Bar v2 cap on simultaneously open units tracked by one [`SqliteStorageBackend`].
pub const MAX_OPEN_UNITS: usize = 256;

const SELECT_UNIT_VERSION_SQL: &str = "SELECT version FROM units WHERE name = ?1";
const INSERT_UNIT_VERSION_SQL: &str = "INSERT INTO units (name, version) VALUES (?1, ?2)";

pub(crate) struct BackendState {
    pub(crate) conn: Option<Connection>,
    pub(crate) open_units: BTreeMap<String, Arc<AtomicBool>>,
    pub(crate) closed: bool,
    pub(crate) failure: Option<StorageSqliteError>,
    #[cfg(test)]
    pub(crate) fail_rollback: bool,
}

pub(crate) struct BackendInner {
    pub(crate) state: Mutex<BackendState>,
    pub(crate) json_limits: JsonLimits,
    pub(crate) encode_options: JsonEncodeOptions,
}

/// Host SQLite storage backend owning one `rusqlite::Connection` behind a
/// mutex and tracking open units (`storage-sqlite/src/index.ts:56-166`).
///
/// Shared safely as `Arc<SqliteStorageBackend>` across Cordis `provide_arc`,
/// [`StorageService::register_backend`], and multiple open [`SqliteKvUnit`]s.
/// Consuming [`Self::close`] or shared [`Self::shutdown`] idempotently closes
/// all open units and releases the database connection (Invariant #4).
///
/// `Debug` never prints the full filesystem path.
#[must_use = "SqliteStorageBackend must be explicitly closed via close(self), shutdown(), or Cordis fiber disposal"]
pub struct SqliteStorageBackend {
    config: SqliteStorageConfig,
    inner: Arc<BackendInner>,
}

impl fmt::Debug for SqliteStorageBackend {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (closed, failed, open_units_len) = {
            let state = self
                .inner
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            (state.closed, state.failure.is_some(), state.open_units.len())
        };
        f.debug_struct("SqliteStorageBackend")
            .field("config", &self.config)
            .field("open_units_len", &open_units_len)
            .field("closed", &closed)
            .field("failed", &failed)
            .finish()
    }
}

impl SqliteStorageBackend {
    /// Open and configure a SQLite database with default bounded JSON limits
    /// (`storage-sqlite/src/index.ts:69-76`, `schema.ts:58-107`).
    pub fn open(config: SqliteStorageConfig) -> Result<Self, StorageSqliteError> {
        Self::open_with_limits(config, JsonLimits::default(), JsonEncodeOptions::default())
    }

    /// Open and configure a SQLite database with custom Bar v2 JSON parse and
    /// encode limits.
    pub fn open_with_limits(
        config: SqliteStorageConfig,
        json_limits: JsonLimits,
        encode_options: JsonEncodeOptions,
    ) -> Result<Self, StorageSqliteError> {
        const LOC: &str =
            "harness-storage-sqlite::backend::SqliteStorageBackend::open_with_limits";
        if json_limits.max_bytes == 0
            || json_limits.max_nodes == 0
            || encode_options.max_bytes == 0
        {
            return Err(StorageSqliteError::new(
                StorageSqliteErrorCode::InvalidInput,
                "positive json_limits.max_bytes, json_limits.max_nodes, and encode_options.max_bytes",
                format!(
                    "parse_max_bytes={}, parse_max_nodes={}, encode_max_bytes={}",
                    json_limits.max_bytes, json_limits.max_nodes, encode_options.max_bytes
                ),
                LOC,
                "supply non-zero JSON parse and encode bounds",
            ));
        }
        let conn = open_database(&config)?;
        Ok(Self {
            config,
            inner: Arc::new(BackendInner {
                state: Mutex::new(BackendState {
                    conn: Some(conn),
                    open_units: BTreeMap::new(),
                    closed: false,
                    failure: None,
                    #[cfg(test)]
                    fail_rollback: false,
                }),
                json_limits,
                encode_options,
            }),
        })
    }

    /// Borrow the explicit configuration used to open this backend.
    pub fn config(&self) -> &SqliteStorageConfig {
        &self.config
    }

    /// Whether [`Self::shutdown`] / [`Self::close`] has closed this backend.
    pub fn is_closed(&self) -> bool {
        let state = self
            .inner
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        state.closed || state.conn.is_none()
    }

    /// Whether this backend is quarantined due to an unrecoverable rollback
    /// failure (`unknown-state`).
    pub fn is_failed(&self) -> bool {
        let state = self
            .inner
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        !state.closed && state.failure.is_some()
    }

    /// Number of currently open unit handles on this backend (`0` after close).
    pub fn open_unit_count(&self) -> usize {
        let state = self
            .inner
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        state.open_units.len()
    }

    /// Open one KV unit, validating its descriptor, enforcing the double-open
    /// guard and per-unit `units.version` compatibility check, and creating its
    /// `u_<unit>_<table>` STRICT record tables (`storage-sqlite/src/index.ts:99-153`).
    pub fn open_unit(
        &self,
        descriptor: KvUnitDescriptor,
    ) -> Result<SqliteKvUnit, StorageSqliteError> {
        const LOC: &str =
            "harness-storage-sqlite::backend::SqliteStorageBackend::open_unit (storage-sqlite/src/index.ts:99-153)";
        let mut state = self
            .inner
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());

        if state.closed || state.conn.is_none() {
            return Err(StorageSqliteError::new(
                StorageSqliteErrorCode::Closed,
                "open SqliteStorageBackend",
                "closed=true",
                LOC,
                "open units only on an active SqliteStorageBackend before close",
            ));
        }
        if let Some(ref failure) = state.failure {
            return Err(failure.clone());
        }

        if validate_unit_descriptor(&descriptor).is_err() {
            return Err(StorageSqliteError::new(
                StorageSqliteErrorCode::InvalidInput,
                "valid KvUnitDescriptor (UNIT_NAME_RE names, valid versions, distinct tables)",
                format!(
                    "unit_name_len={}, tables_len={}",
                    descriptor.name.len(),
                    descriptor.tables.len()
                ),
                LOC,
                "fix unit/table names, version bounds, or duplicate entries before opening",
            ));
        }

        if state.open_units.contains_key(&descriptor.name) {
            return Err(StorageSqliteError::new(
                StorageSqliteErrorCode::AlreadyOpen,
                format!("unit '{}' not already open on this backend", descriptor.name),
                format!("unit={}, open_units_len={}", descriptor.name, state.open_units.len()),
                LOC,
                "close the existing SqliteKvUnit handle before reopening the same unit",
            ));
        }
        if state.open_units.len() >= MAX_OPEN_UNITS {
            return Err(StorageSqliteError::new(
                StorageSqliteErrorCode::LimitExceeded,
                format!("open unit count < {MAX_OPEN_UNITS}"),
                format!("open_units_len={}", state.open_units.len()),
                LOC,
                "close unused SqliteKvUnit handles before opening more units",
            ));
        }

        let Some(conn) = state.conn.as_ref() else {
            return Err(StorageSqliteError::new(
                StorageSqliteErrorCode::Closed,
                "open SQLite connection",
                "closed=true",
                LOC,
                "open units only on an active SqliteStorageBackend",
            ));
        };

        let existing_version: Option<i64> = conn
            .query_row(SELECT_UNIT_VERSION_SQL, [&descriptor.name], |row| row.get(0))
            .optional()
            .map_err(|err| {
                StorageSqliteError::from_sqlite(
                    "query units version row",
                    &err,
                    LOC,
                    "ensure the units metadata table exists and is readable",
                )
            })?;

        let stored_version = match existing_version {
            None => {
                conn.execute(
                    INSERT_UNIT_VERSION_SQL,
                    rusqlite::params![&descriptor.name, descriptor.version],
                )
                .map_err(|err| {
                    StorageSqliteError::from_sqlite(
                        "insert unit version row",
                        &err,
                        LOC,
                        "verify the database is writable and units table is intact",
                    )
                })?;
                descriptor.version
            }
            Some(version) => {
                let compatible = version == descriptor.version
                    || descriptor
                        .compatible_versions
                        .as_deref()
                        .is_some_and(|list| list.contains(&version));
                if !compatible {
                    return Err(StorageSqliteError::new(
                        StorageSqliteErrorCode::VersionMismatch,
                        format!(
                            "unit '{}' version {} or listed in compatible_versions",
                            descriptor.name, descriptor.version
                        ),
                        format!(
                            "storage_error=version-mismatch, unit={}, stored_version={version}, descriptor_version={}",
                            descriptor.name, descriptor.version
                        ),
                        LOC,
                        "open with a matching version or declare the stored version in compatible_versions",
                    ));
                }
                version
            }
        };

        let mut table_sqls = BTreeMap::new();
        for table in &descriptor.tables {
            let physical = record_table_name(&descriptor.name, table).map_err(|_| {
                StorageSqliteError::new(
                    StorageSqliteErrorCode::InvalidInput,
                    "UNIT_NAME_RE unit and table names",
                    format!(
                        "unit={}, table_len={}",
                        descriptor.name,
                        table.len()
                    ),
                    LOC,
                    "use valid UNIT_NAME_RE unit and table names",
                )
            })?;
            let create_sql = format!(
                "CREATE TABLE IF NOT EXISTS \"{physical}\" (\n  key   TEXT PRIMARY KEY,\n  value TEXT NOT NULL\n) STRICT"
            );
            conn.execute_batch(&create_sql).map_err(|err| {
                StorageSqliteError::from_sqlite(
                    "create unit record table",
                    &err,
                    LOC,
                    "clear any conflicting SQLite object and ensure the database is writable",
                )
            })?;
            table_sqls.insert(table.clone(), TableSql::new(&physical));
        }

        let unit_closed = Arc::new(AtomicBool::new(false));
        state
            .open_units
            .insert(descriptor.name.clone(), Arc::clone(&unit_closed));

        Ok(SqliteKvUnit::new(
            descriptor,
            table_sqls,
            stored_version,
            unit_closed,
            Arc::clone(&self.inner),
        ))
    }

    /// Build a Cordis [`FnPlugin`] for `storage-sqlite`
    /// (`storage-sqlite/src/index.ts:22-26,168-182`).
    ///
    /// - `name`: [`STORAGE_SQLITE_PLUGIN_NAME`] (`"storage-sqlite"`)
    /// - `inject`: required [`STORAGE_SQLITE_INJECT`] (`["storage"]`)
    /// - `provide`: `[storage_backend_service_key("sqlite")]` (`["storage.backend.sqlite"]`)
    /// - `declared_caps`: `[Cap::Fs]` (Invariant #2: mount rejected without Grant)
    /// - `apply`: locates [`StorageService`], registers `"sqlite"` inside
    ///   `ctx.effect` (disposal unregisters first, then shuts down the backend),
    ///   then calls `ctx.provide_arc("storage.backend.sqlite", backend)`.
    /// - On `duplicate-backend`, registration fails before the disposer is
    ///   registered, leaving the first registration intact and **not** closing
    ///   the failing plugin's `backend`.
    pub fn plugin(backend: Arc<Self>) -> FnPlugin {
        let service_key = storage_backend_service_key(SQLITE_BACKEND_NAME);
        let apply_backend = Arc::clone(&backend);
        FnPlugin::new(STORAGE_SQLITE_PLUGIN_NAME, move |ctx| {
            const LOC: &str =
                "harness-storage-sqlite::backend::SqliteStorageBackend::plugin (storage-sqlite/src/index.ts:168-182)";
            if apply_backend.is_closed() {
                return Err(StorageSqliteError::new(
                    StorageSqliteErrorCode::Closed,
                    "open SqliteStorageBackend when mounting storage-sqlite plugin",
                    "closed=true",
                    LOC,
                    "construct a fresh SqliteStorageBackend before mounting the storage-sqlite plugin",
                )
                .into_harness_error());
            }

            let hub = ctx.locate::<StorageService>(STORAGE_SERVICE_NAME)?;
            let effect_backend = Arc::clone(&apply_backend);
            let _ = ctx.effect("storage-sqlite:backend", move |scope| {
                let guard = hub
                    .register_backend(SQLITE_BACKEND_NAME, Arc::clone(&effect_backend))
                    .map_err(StorageHubError::into_harness_error)?;
                let dispose_backend = Arc::clone(&effect_backend);
                scope.defer("storage-sqlite:unregister-and-shutdown", move || {
                    guard.unregister();
                    dispose_backend.shutdown();
                    Ok(())
                });
                Ok(())
            })?;

            let key = storage_backend_service_key(SQLITE_BACKEND_NAME);
            let _ = ctx.provide_arc(&key, Arc::clone(&apply_backend))?;
            Ok(())
        })
        .with_inject(Inject::required(STORAGE_SQLITE_INJECT))
        .with_provide([service_key])
        .with_declared_caps(declared_caps())
    }

    /// Idempotently close every open unit and release the SQLite connection
    /// (`storage-sqlite/src/index.ts:155-165`).
    pub fn shutdown(&self) {
        let conn = {
            let mut state = self
                .inner
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            state.closed = true;
            for flag in state.open_units.values() {
                flag.store(true, Ordering::Release);
            }
            state.open_units.clear();
            state.conn.take()
        };
        if let Some(conn) = conn {
            let _ = conn.close();
        }
    }

    /// Explicitly close this backend, consuming `self` (Invariant #4;
    /// `upstream/blood-guide/ownership.txt:39-48`).
    pub fn close(self) {
        self.shutdown();
    }

    #[cfg(test)]
    pub(crate) fn set_fail_rollback_for_test(&self, fail: bool) {
        let mut state = self
            .inner
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        state.fail_rollback = fail;
    }

    #[cfg(test)]
    pub(crate) fn exec_raw_for_test(&self, sql: &str) {
        let state = self
            .inner
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let conn = state.conn.as_ref().expect("connection open in test");
        conn.execute_batch(sql).expect("raw SQL in test");
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    use harness_storage_domain::{
        DomainFacility, DomainFacilityConfig, DomainSpec, DomainUnit, UnitLayout,
    };
    use harness_types::{ErrorCode, JsonValue};

    use super::*;

    static UNIT_TEST_SEQ: AtomicU64 = AtomicU64::new(1);

    struct TempDb {
        dir: PathBuf,
        db_path: PathBuf,
    }

    impl TempDb {
        fn new(label: &str) -> Self {
            let pid = std::process::id();
            let seq = UNIT_TEST_SEQ.fetch_add(1, Ordering::Relaxed);
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            let dir = std::env::temp_dir().join(format!(
                "harness-storage-sqlite-unit-{label}-{pid}-{nanos:x}-{seq:x}"
            ));
            fs::create_dir_all(&dir).expect("create temp test dir");
            let db_path = dir.join("storage.db");
            Self { dir, db_path }
        }
    }

    impl Drop for TempDb {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.dir);
        }
    }

    fn specimen_descriptor(name: &str, version: i64, compat: Option<Vec<i64>>) -> KvUnitDescriptor {
        KvUnitDescriptor {
            name: name.to_owned(),
            version,
            tables: vec!["records".to_owned()],
            has_global: true,
            layout: Some(UnitLayout::Single),
            compatible_versions: compat,
        }
    }

    #[test]
    fn rollback_failure_on_batch_delete_quarantines_backend_until_closed() {
        let tmp = TempDb::new("rollback-delete");
        let cfg = SqliteStorageConfig::file(&tmp.db_path).expect("config");
        let backend = SqliteStorageBackend::open(cfg.clone()).expect("open");
        let mut unit = backend
            .open_unit(specimen_descriptor("specimen", 1, None))
            .expect("open unit");
        let mut sibling = backend
            .open_unit(specimen_descriptor("sibling", 1, None))
            .expect("open sibling");
        unit.put_record("records", "a", JsonValue::Int(1)).expect("put a");
        unit.put_record("records", "b", JsonValue::Int(2)).expect("put b");

        backend.exec_raw_for_test(
            "CREATE TRIGGER block_b BEFORE DELETE ON \"u_specimen_records\" \
             WHEN old.key = 'b' BEGIN SELECT RAISE(ABORT, 'blocked'); END",
        );
        backend.set_fail_rollback_for_test(true);

        let failure = unit
            .delete_records("records", &["a", "b"])
            .expect_err("rollback failure must report unknown-state");
        assert_eq!(failure.code, StorageSqliteErrorCode::UnknownState);
        assert!(failure.found.contains("unknown-state"));
        assert!(backend.is_failed());

        // Failing unit, sibling unit, and backend.open_unit all reject with the retained failure.
        assert_eq!(unit.load_all().unwrap_err(), failure);
        assert_eq!(
            unit.put_record("records", "c", JsonValue::Int(3)).unwrap_err(),
            failure
        );
        assert_eq!(sibling.load_all().unwrap_err(), failure);
        assert_eq!(
            sibling
                .put_record("records", "x", JsonValue::Int(9))
                .unwrap_err(),
            failure
        );
        assert_eq!(
            backend
                .open_unit(specimen_descriptor("later", 1, None))
                .unwrap_err(),
            failure
        );

        // Closing unit transitions that handle to Closed (closed precedes unknown-state).
        unit.shutdown();
        assert_eq!(unit.load_all().unwrap_err().code, StorageSqliteErrorCode::Closed);
        unit.close();
        sibling.close();

        // Backend close releases the connection; reopening sees clean pre-tx state.
        backend.close();
        let reopened = SqliteStorageBackend::open(cfg).expect("reopen after close");
        let check = reopened
            .open_unit(specimen_descriptor("specimen", 1, None))
            .expect("reopen specimen");
        let snap = check.load_all().expect("load_all");
        assert_eq!(
            snap.tables.get("records").and_then(|t| t.get("a")),
            Some(&JsonValue::Int(1))
        );
        assert_eq!(
            snap.tables.get("records").and_then(|t| t.get("b")),
            Some(&JsonValue::Int(2))
        );
        check.close();
        reopened.close();
    }

    #[test]
    fn rollback_failure_on_compatible_version_stamp_quarantines_backend_and_domain() {
        let tmp = TempDb::new("rollback-stamp");
        let cfg = SqliteStorageConfig::file(&tmp.db_path).expect("config");

        // Seed v1 record then close.
        let seed = SqliteStorageBackend::open(cfg.clone()).expect("open seed");
        let mut u1 = seed
            .open_unit(specimen_descriptor("specimen", 1, None))
            .expect("open v1");
        u1.put_record("records", "saved", JsonValue::Int(1))
            .expect("put saved");
        u1.close();
        seed.close();

        // Open v2 (compatible with v1) through DomainFacility so Domain quarantine is also verified.
        let backend = Arc::new(SqliteStorageBackend::open(cfg.clone()).expect("open v2"));
        backend.exec_raw_for_test(
            "CREATE TRIGGER reject_unit_version BEFORE UPDATE ON units \
             BEGIN SELECT RAISE(ABORT, 'version write failed'); END",
        );
        backend.set_fail_rollback_for_test(true);

        let backend_ref = Arc::clone(&backend);
        let facility = DomainFacility::new(
            DomainFacilityConfig::new(SQLITE_BACKEND_NAME).expect("domain cfg"),
            move |_name, desc| {
                let unit = backend_ref
                    .open_unit(desc)
                    .map_err(StorageSqliteError::into_harness_error)?;
                Ok(Box::new(unit) as Box<dyn DomainUnit>)
            },
        )
        .expect("facility");

        let domain = facility
            .open(DomainSpec {
                name: "specimen".to_owned(),
                version: 2,
                layout: Some(UnitLayout::Single),
                compatible_versions: Some(vec![1]),
                invalid_records: None,
                global: None,
                tables: vec!["records".to_owned()],
            })
            .expect("open domain v2");

        let err = domain
            .put("records", "new_k", JsonValue::Int(2))
            .expect_err("version stamp rollback failure must surface unknown-state");
        assert_eq!(err.code, ErrorCode::InvalidState);
        assert!(err.found.contains("unknown-state"));
        assert!(domain.is_quarantined());
        assert!(backend.is_failed());

        // Subsequent domain reads/writes reject with unknown-state until domain closes.
        let read_err = domain
            .get("records", "saved")
            .expect_err("quarantined domain must reject reads");
        assert!(read_err.found.contains("unknown-state"));

        domain.close();
        facility.close();
        backend.shutdown();

        // Reopen fresh backend -> v1 stamp and saved record remain untouched.
        let verify = SqliteStorageBackend::open(cfg).expect("reopen verify");
        let u_check = verify
            .open_unit(specimen_descriptor("specimen", 1, None))
            .expect("v1 still compatible because stamp did not commit");
        let snap = u_check.load_all().expect("load_all");
        assert_eq!(
            snap.tables.get("records").and_then(|t| t.get("saved")),
            Some(&JsonValue::Int(1))
        );
        assert_eq!(snap.tables.get("records").and_then(|t| t.get("new_k")), None);
        u_check.close();
        verify.close();
    }

    #[test]
    fn open_database_applies_foreign_keys_and_all_journal_modes_on_live_connection() {
        for mode in harness_storage_domain::JournalMode::ALL {
            let tmp = TempDb::new(&format!("jm-{}", mode.as_str()));
            let cfg = SqliteStorageConfig::file(&tmp.db_path)
                .expect("cfg")
                .with_journal_mode(mode);
            let backend = SqliteStorageBackend::open(cfg).expect("open");
            {
                let state = backend
                    .inner
                    .state
                    .lock()
                    .unwrap_or_else(|p| p.into_inner());
                let conn = state.conn.as_ref().expect("open conn");
                let fk: i64 = conn
                    .query_row("PRAGMA foreign_keys", [], |r| r.get(0))
                    .expect("query foreign_keys");
                assert_eq!(fk, 1, "PRAGMA foreign_keys must be ON");
                let jm: String = conn
                    .query_row("PRAGMA journal_mode", [], |r| r.get(0))
                    .expect("query journal_mode");
                assert_eq!(
                    jm.to_ascii_lowercase(),
                    mode.as_str(),
                    "active connection journal_mode must match configured mode"
                );
            }
            backend.close();
        }
    }
}
