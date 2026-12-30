//! One opened SQLite KV unit (`SqliteKvUnit`) implementing `DomainUnit`.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/storage/storage-sqlite/src/unit.ts:1-215`
//!     (`SqliteKvUnit`: per-table `u_<unit>_<table>` SQL + `unit_globals`,
//!     `loadAll` with `malformed-medium` on bad JSON :66-108, `putRecord` :110-116,
//!     `deleteRecord` :118-123, `deleteRecords` deduplicated in one transaction :125-136,
//!     `setGlobal` with undeclared global rejection :138-146, transactional
//!     `write` committing compatible-version stamp with first effective mutation
//!     while missing-key deletes do not stamp :148-157, rollback + retained
//!     `unknown-state` quarantine on rollback failure :158-175, `close` :177-183,
//!     `ensureOpen` closed-before-usable check :199-205, `statementsFor` :207-213)
//!   - `upstream/dsh/packages/storage/storage/src/backend.ts:88-168`
//!     (`KvUnit` durability, batch delete, `unknown-state`, omitted `backupRecord`)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/ownership.txt:39-48` & `AGENTS.md` §4 Invariant #4
//!     (`#[must_use]` consuming `close(self)` on [`SqliteKvUnit`] and
//!     `DomainUnit::close(self: Box<Self>)`)
//!   - `upstream/blood-guide/traps.txt:19-28` (bounded `harness-types` JSON
//!     parse/encode, fail-closed non-finite float rejection, checked record/batch
//!     counts, mutex poison recovery without panics, redacted `Debug`/errors)

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use harness_storage_domain::{
    DomainSnapshot, DomainUnit, KvUnitDescriptor, MAX_RECORD_KEY_BYTES, MAX_TOTAL_RECORDS,
};
use harness_types::{encode_json_with_options, parse_json_with_limits, HarnessError, JsonValue};
use rusqlite::{Connection, OptionalExtension};

use crate::backend::{BackendInner, BackendState};
use crate::error::{StorageSqliteError, StorageSqliteErrorCode};

/// Bar v2 cap on keys accepted in a single [`SqliteKvUnit::delete_records`] batch.
pub const MAX_DELETE_BATCH_KEYS: usize = MAX_TOTAL_RECORDS;

const UPSERT_GLOBAL_SQL: &str =
    "INSERT INTO unit_globals (unit, value) VALUES (?1, ?2) ON CONFLICT(unit) DO UPDATE SET value = excluded.value";
const SELECT_GLOBAL_SQL: &str = "SELECT value FROM unit_globals WHERE unit = ?1";
const UPDATE_UNIT_VERSION_SQL: &str = "UPDATE units SET version = ?1 WHERE name = ?2";

#[derive(Clone)]
pub(crate) struct TableSql {
    pub(crate) upsert: String,
    pub(crate) remove: String,
    pub(crate) select_all: String,
}

impl TableSql {
    /// Construct SQL statements for one physical table name already validated
    /// through `harness_storage_domain::record_table_name` (`UNIT_NAME_RE`).
    pub(crate) fn new(physical: &str) -> Self {
        Self {
            upsert: format!(
                "INSERT INTO \"{physical}\" (key, value) VALUES (?1, ?2) ON CONFLICT(key) DO UPDATE SET value = excluded.value"
            ),
            remove: format!("DELETE FROM \"{physical}\" WHERE key = ?1"),
            select_all: format!("SELECT key, value FROM \"{physical}\""),
        }
    }
}

/// Snapshot returned by [`SqliteKvUnit::load_all`] (`unit.ts:66-96`).
///
/// `Debug` redacts all record keys, record values, and global values to counts
/// and JSON kinds only.
#[derive(Clone, PartialEq)]
pub struct SqliteUnitSnapshot {
    /// Declared tables mapped to their key/value records.
    pub tables: BTreeMap<String, BTreeMap<String, JsonValue>>,
    /// Global singleton value (`JsonValue::Null` when unset or undeclared).
    pub global: JsonValue,
}

impl fmt::Debug for SqliteUnitSnapshot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let total_records = self
            .tables
            .values()
            .fold(0usize, |acc, m| acc.saturating_add(m.len()));
        f.debug_struct("SqliteUnitSnapshot")
            .field("tables_len", &self.tables.len())
            .field("total_records", &total_records)
            .field("global_kind", &self.global.kind_name())
            .finish()
    }
}

/// Live handle to one opened SQLite KV unit (`storage-sqlite/src/unit.ts:28-215`).
///
/// Consumed on [`SqliteKvUnit::close`] (or `DomainUnit::close`) to release its
/// open-name slot on the owning [`crate::SqliteStorageBackend`] (Invariant #4).
/// `Debug` never prints keys, values, or filesystem paths.
#[must_use = "SqliteKvUnit must be explicitly closed via close(self) to release its backend slot"]
pub struct SqliteKvUnit {
    descriptor: KvUnitDescriptor,
    tables: BTreeMap<String, TableSql>,
    needs_version_stamp: bool,
    unit_closed: Arc<AtomicBool>,
    backend: Arc<BackendInner>,
}

impl fmt::Debug for SqliteKvUnit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SqliteKvUnit")
            .field("unit_name", &self.descriptor.name)
            .field("version", &self.descriptor.version)
            .field("has_global", &self.descriptor.has_global)
            .field("tables_len", &self.tables.len())
            .field("needs_version_stamp", &self.needs_version_stamp)
            .field("closed", &self.is_closed())
            .finish()
    }
}

impl SqliteKvUnit {
    pub(crate) fn new(
        descriptor: KvUnitDescriptor,
        tables: BTreeMap<String, TableSql>,
        stored_version: i64,
        unit_closed: Arc<AtomicBool>,
        backend: Arc<BackendInner>,
    ) -> Self {
        let needs_version_stamp = stored_version != descriptor.version;
        Self {
            descriptor,
            tables,
            needs_version_stamp,
            unit_closed,
            backend,
        }
    }

    /// Static descriptor for this unit.
    pub fn descriptor(&self) -> &KvUnitDescriptor {
        &self.descriptor
    }

    /// Whether this unit has been closed directly or via backend shutdown.
    pub fn is_closed(&self) -> bool {
        self.unit_closed.load(Ordering::Acquire)
    }

    /// Whether this unit was opened from an accepted older compatible version
    /// and has not yet stamped `descriptor.version` on an effective write.
    pub fn needs_version_stamp(&self) -> bool {
        self.needs_version_stamp
    }

    /// Read the full current snapshot across all declared tables and the global
    /// slot (`unit.ts:66-96`).
    ///
    /// Unparsable JSON text in any stored record or `unit_globals` row fails
    /// with [`StorageSqliteErrorCode::MalformedMedium`].
    pub fn load_all(&self) -> Result<SqliteUnitSnapshot, StorageSqliteError> {
        const LOC: &str =
            "harness-storage-sqlite::unit::SqliteKvUnit::load_all (storage-sqlite/src/unit.ts:66-96)";
        let state = self
            .backend
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        self.check_usable(&state, LOC)?;
        let Some(conn) = state.conn.as_ref() else {
            return Err(closed_error(LOC));
        };

        let mut tables = BTreeMap::new();
        let mut total_records: usize = 0;

        for (table_name, table_sql) in &self.tables {
            let mut stmt = conn.prepare(&table_sql.select_all).map_err(|err| {
                StorageSqliteError::from_sqlite(
                    "prepare table select",
                    &err,
                    LOC,
                    "ensure the unit table exists and the database is readable",
                )
            })?;

            let mut rows = stmt.query([]).map_err(|err| {
                StorageSqliteError::from_sqlite(
                    "query table records",
                    &err,
                    LOC,
                    "verify the unit table is readable",
                )
            })?;

            let mut records = BTreeMap::new();
            while let Some(row) = rows.next().map_err(|err| {
                StorageSqliteError::from_sqlite(
                    "read table row",
                    &err,
                    LOC,
                    "verify the SQLite table is not corrupted",
                )
            })? {
                let next_total = total_records.checked_add(1).ok_or_else(|| {
                    StorageSqliteError::new(
                        StorageSqliteErrorCode::LimitExceeded,
                        format!("total records <= {MAX_TOTAL_RECORDS}"),
                        "total_records=overflow",
                        LOC,
                        "compact or split unit tables within MAX_TOTAL_RECORDS",
                    )
                })?;
                if next_total > MAX_TOTAL_RECORDS {
                    return Err(StorageSqliteError::new(
                        StorageSqliteErrorCode::LimitExceeded,
                        format!("total records <= {MAX_TOTAL_RECORDS}"),
                        format!("total_records={next_total}"),
                        LOC,
                        "compact or split unit tables within MAX_TOTAL_RECORDS",
                    ));
                }
                total_records = next_total;

                let key: String = row.get(0).map_err(|err| map_column_read_err(&self.descriptor.name, "table_key", &err, LOC))?;
                if key.len() > MAX_RECORD_KEY_BYTES {
                    return Err(StorageSqliteError::new(
                        StorageSqliteErrorCode::LimitExceeded,
                        format!("record key <= {MAX_RECORD_KEY_BYTES} bytes"),
                        format!("key_bytes={}", key.len()),
                        LOC,
                        "bound stored record keys within MAX_RECORD_KEY_BYTES",
                    ));
                }
                let raw_value: String = row.get(1).map_err(|err| map_column_read_err(&self.descriptor.name, "table_value", &err, LOC))?;
                let parsed =
                    parse_json_with_limits(&raw_value, self.backend.json_limits).map_err(|err| {
                        StorageSqliteError::from_json_parse(
                            &self.descriptor.name,
                            "table_record",
                            &err,
                            LOC,
                        )
                    })?;
                records.insert(key, parsed);
            }
            tables.insert(table_name.clone(), records);
        }

        let mut global = JsonValue::Null;
        if self.descriptor.has_global {
            let maybe_raw: Option<String> = conn
                .query_row(SELECT_GLOBAL_SQL, [&self.descriptor.name], |row| row.get(0))
                .optional()
                .map_err(|err| map_column_read_err(&self.descriptor.name, "global_slot", &err, LOC))?;
            if let Some(raw_global) = maybe_raw {
                global = parse_json_with_limits(&raw_global, self.backend.json_limits).map_err(
                    |err| {
                        StorageSqliteError::from_json_parse(
                            &self.descriptor.name,
                            "global_slot",
                            &err,
                            LOC,
                        )
                    },
                )?;
            }
        }

        Ok(SqliteUnitSnapshot { tables, global })
    }

    /// Durably insert or overwrite one record (`unit.ts:110-116`).
    ///
    /// If opened from a compatible older version, atomically commits the write
    /// and stamps `descriptor.version` in one `BEGIN IMMEDIATE` transaction.
    pub fn put_record(
        &mut self,
        table: &str,
        key: &str,
        value: JsonValue,
    ) -> Result<(), StorageSqliteError> {
        const LOC: &str =
            "harness-storage-sqlite::unit::SqliteKvUnit::put_record (storage-sqlite/src/unit.ts:110-116)";
        let mut state = self
            .backend
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        self.check_usable(&state, LOC)?;
        let upsert_sql = self.table_sql(table, LOC)?.upsert.clone();
        validate_key_len(key, LOC)?;

        let encoded = encode_json_with_options(&value, self.backend.encode_options)
            .map_err(|err| StorageSqliteError::from_json_encode(&err, LOC))?;

        write_locked(
            &self.descriptor,
            &mut self.needs_version_stamp,
            &mut state,
            false,
            LOC,
            |conn| conn.execute(&upsert_sql, rusqlite::params![key, &encoded]),
        )
    }

    /// Durably delete one record (`unit.ts:118-123`).
    ///
    /// Missing keys are no-ops and do not advance a pending compatible-version stamp.
    pub fn delete_record(&mut self, table: &str, key: &str) -> Result<(), StorageSqliteError> {
        const LOC: &str =
            "harness-storage-sqlite::unit::SqliteKvUnit::delete_record (storage-sqlite/src/unit.ts:118-123)";
        let mut state = self
            .backend
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        self.check_usable(&state, LOC)?;
        let remove_sql = self.table_sql(table, LOC)?.remove.clone();
        validate_key_len(key, LOC)?;

        write_locked(
            &self.descriptor,
            &mut self.needs_version_stamp,
            &mut state,
            false,
            LOC,
            |conn| conn.execute(&remove_sql, [key]),
        )
    }

    /// Durably delete several records as one atomic transaction (`unit.ts:125-136`).
    ///
    /// Duplicate keys are deduplicated before execution; empty batches return
    /// immediately; missing-key-only batches do not advance a pending version stamp.
    pub fn delete_records<S: AsRef<str>>(
        &mut self,
        table: &str,
        keys: &[S],
    ) -> Result<(), StorageSqliteError> {
        const LOC: &str =
            "harness-storage-sqlite::unit::SqliteKvUnit::delete_records (storage-sqlite/src/unit.ts:125-136)";
        let mut state = self
            .backend
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        self.check_usable(&state, LOC)?;
        let remove_sql = self.table_sql(table, LOC)?.remove.clone();

        if keys.len() > MAX_DELETE_BATCH_KEYS {
            return Err(StorageSqliteError::new(
                StorageSqliteErrorCode::LimitExceeded,
                format!("delete batch size <= {MAX_DELETE_BATCH_KEYS}"),
                format!("keys_len={}", keys.len()),
                LOC,
                "split large deletions into smaller batches",
            ));
        }
        let mut unique_keys = BTreeSet::new();
        for key in keys {
            let k = key.as_ref();
            validate_key_len(k, LOC)?;
            unique_keys.insert(k);
        }
        if unique_keys.is_empty() {
            return Ok(());
        }

        write_locked(
            &self.descriptor,
            &mut self.needs_version_stamp,
            &mut state,
            true,
            LOC,
            |conn| {
                let mut stmt = conn.prepare(&remove_sql)?;
                let mut total_changes: usize = 0;
                for key in unique_keys {
                    let changed = stmt.execute([key])?;
                    total_changes = total_changes.saturating_add(changed);
                }
                Ok(total_changes)
            },
        )
    }

    /// Durably write the unit's global singleton slot (`unit.ts:138-146`).
    ///
    /// Fails with [`StorageSqliteErrorCode::GlobalNotDeclared`] if
    /// `descriptor.has_global` is `false`.
    pub fn set_global(&mut self, value: JsonValue) -> Result<(), StorageSqliteError> {
        const LOC: &str =
            "harness-storage-sqlite::unit::SqliteKvUnit::set_global (storage-sqlite/src/unit.ts:138-146)";
        let mut state = self
            .backend
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        self.check_usable(&state, LOC)?;
        if !self.descriptor.has_global {
            return Err(StorageSqliteError::new(
                StorageSqliteErrorCode::GlobalNotDeclared,
                "unit descriptor with has_global=true",
                "has_global=false",
                LOC,
                "declare has_global=true on the unit descriptor before calling set_global",
            ));
        }

        let encoded = encode_json_with_options(&value, self.backend.encode_options)
            .map_err(|err| StorageSqliteError::from_json_encode(&err, LOC))?;
        let unit_name = self.descriptor.name.clone();

        write_locked(
            &self.descriptor,
            &mut self.needs_version_stamp,
            &mut state,
            false,
            LOC,
            |conn| conn.execute(UPSERT_GLOBAL_SQL, rusqlite::params![&unit_name, &encoded]),
        )
    }

    /// Idempotently close this unit and release its open-name slot on the
    /// owning backend (`unit.ts:177-183`).
    ///
    /// Subsequent operations on this handle return [`StorageSqliteErrorCode::Closed`].
    pub fn shutdown(&self) {
        if !self.unit_closed.swap(true, Ordering::AcqRel) {
            let mut state = self
                .backend
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if let Some(flag) = state.open_units.get(&self.descriptor.name) {
                if Arc::ptr_eq(flag, &self.unit_closed) {
                    state.open_units.remove(&self.descriptor.name);
                }
            }
        }
    }

    /// Consume this unit handle and release its open-name slot on the owning
    /// backend (`unit.ts:177-183`; Blood `ownership.txt:39-48` Invariant #4).
    pub fn close(self) {
        self.shutdown();
    }

    fn check_usable(
        &self,
        state: &BackendState,
        location: &'static str,
    ) -> Result<(), StorageSqliteError> {
        // Order matches `unit.ts:199-205` and `backend.ts:127-128`:
        // closed check precedes retained unknown-state failure.
        if self.unit_closed.load(Ordering::Acquire) || state.closed || state.conn.is_none() {
            return Err(closed_error(location));
        }
        if let Some(ref failure) = state.failure {
            return Err(failure.clone());
        }
        Ok(())
    }

    fn table_sql(
        &self,
        table: &str,
        location: &'static str,
    ) -> Result<&TableSql, StorageSqliteError> {
        self.tables.get(table).ok_or_else(|| {
            StorageSqliteError::new(
                StorageSqliteErrorCode::UndeclaredTable,
                "table declared in KvUnitDescriptor.tables",
                format!(
                    "unit={}, table_name_len={}",
                    self.descriptor.name,
                    table.len()
                ),
                location,
                "declare the table in KvUnitDescriptor.tables before reading or writing it",
            )
        })
    }

}

/// Commit batches and compatible-version updates atomically; missing-key
/// deletes leave the version stamp unchanged (`unit.ts:148-175`).
fn write_locked<F>(
    descriptor: &KvUnitDescriptor,
    needs_version_stamp: &mut bool,
    state: &mut BackendState,
    transactional: bool,
    location: &'static str,
    operation: F,
) -> Result<(), StorageSqliteError>
where
    F: FnOnce(&Connection) -> Result<usize, rusqlite::Error>,
{
    let Some(conn) = state.conn.as_ref() else {
        return Err(closed_error(location));
    };

    if !*needs_version_stamp && !transactional {
        operation(conn).map_err(|err| {
            StorageSqliteError::from_sqlite(
                "execute write statement",
                &err,
                location,
                "check database writability and constraints",
            )
        })?;
        return Ok(());
    }

    if let Err(begin_err) = conn.execute_batch("BEGIN IMMEDIATE") {
        return Err(StorageSqliteError::from_sqlite(
            "begin immediate transaction",
            &begin_err,
            location,
            "retry once any concurrent SQLite writer releases its lock",
        ));
    }

    let tx_result: Result<bool, rusqlite::Error> = (|| {
        let changes = operation(conn)?;
        let changed = changes > 0;
        if *needs_version_stamp && changed {
            conn.execute(
                UPDATE_UNIT_VERSION_SQL,
                rusqlite::params![descriptor.version, &descriptor.name],
            )?;
        }
        conn.execute_batch("COMMIT")?;
        Ok(changed)
    })();

    match tx_result {
        Ok(changed) => {
            if changed {
                *needs_version_stamp = false;
            }
            Ok(())
        }
        Err(write_err) => {
            if !conn.is_autocommit() {
                let rollback_result = execute_rollback(conn, state);
                if let Err(rollback_err) = rollback_result {
                    let failure = StorageSqliteError::unknown_state_rollback(
                        &descriptor.name,
                        &write_err,
                        &rollback_err,
                        location,
                    );
                    state.failure = Some(failure.clone());
                    return Err(failure);
                }
            }
            Err(StorageSqliteError::from_sqlite(
                "execute transactional write",
                &write_err,
                location,
                "transaction was rolled back cleanly; inspect constraints or locks and retry",
            ))
        }
    }
}

fn execute_rollback(conn: &Connection, state: &BackendState) -> Result<(), rusqlite::Error> {
    #[cfg(test)]
    if state.fail_rollback {
        return Err(rusqlite::Error::SqliteFailure(
            rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_ERROR),
            Some("injected rollback failure".to_owned()),
        ));
    }
    #[cfg(not(test))]
    let _ = state;
    conn.execute_batch("ROLLBACK")
}

fn closed_error(location: &'static str) -> StorageSqliteError {
    StorageSqliteError::new(
        StorageSqliteErrorCode::Closed,
        "open SqliteKvUnit and owning SqliteStorageBackend",
        "closed=true",
        location,
        "open a fresh unit handle on an open SqliteStorageBackend",
    )
}

fn validate_key_len(key: &str, location: &'static str) -> Result<(), StorageSqliteError> {
    if key.len() > MAX_RECORD_KEY_BYTES {
        return Err(StorageSqliteError::new(
            StorageSqliteErrorCode::LimitExceeded,
            format!("record key <= {MAX_RECORD_KEY_BYTES} bytes"),
            format!("key_bytes={}", key.len()),
            location,
            "shorten the record key within MAX_RECORD_KEY_BYTES",
        ));
    }
    Ok(())
}

fn map_column_read_err(
    unit_name: &str,
    slot_kind: &'static str,
    err: &rusqlite::Error,
    location: &'static str,
) -> StorageSqliteError {
    match err {
        rusqlite::Error::InvalidColumnType(_, _, _)
        | rusqlite::Error::FromSqlConversionFailure(_, _, _)
        | rusqlite::Error::Utf8Error(_, _) => StorageSqliteError::new(
            StorageSqliteErrorCode::MalformedMedium,
            format!("valid UTF-8 TEXT column in unit '{unit_name}' {slot_kind}"),
            format!("storage_error=malformed-medium, unit={unit_name}, slot={slot_kind}"),
            location,
            "ensure SQLite record and global columns contain valid UTF-8 TEXT JSON",
        ),
        other => StorageSqliteError::from_sqlite(
            "read column value",
            other,
            location,
            "verify the SQLite database is readable and intact",
        ),
    }
}

impl DomainUnit for SqliteKvUnit {
    fn load_all(&self) -> Result<DomainSnapshot, HarnessError> {
        let snap = SqliteKvUnit::load_all(self).map_err(StorageSqliteError::into_harness_error)?;
        let global = match snap.global {
            JsonValue::Null => None,
            other => Some(other),
        };
        Ok(DomainSnapshot {
            tables: snap.tables,
            global,
        })
    }

    fn put_record(&mut self, table: &str, key: &str, value: JsonValue) -> Result<(), HarnessError> {
        SqliteKvUnit::put_record(self, table, key, value)
            .map_err(StorageSqliteError::into_harness_error)
    }

    fn delete_record(&mut self, table: &str, key: &str) -> Result<(), HarnessError> {
        SqliteKvUnit::delete_record(self, table, key)
            .map_err(StorageSqliteError::into_harness_error)
    }

    fn delete_records(&mut self, table: &str, keys: &[String]) -> Result<(), HarnessError> {
        SqliteKvUnit::delete_records(self, table, keys)
            .map_err(StorageSqliteError::into_harness_error)
    }

    fn set_global(&mut self, value: JsonValue) -> Result<(), HarnessError> {
        SqliteKvUnit::set_global(self, value).map_err(StorageSqliteError::into_harness_error)
    }

    fn close(self: Box<Self>) {
        SqliteKvUnit::close(*self);
    }
}

impl Drop for SqliteKvUnit {
    fn drop(&mut self) {
        self.shutdown();
    }
}
