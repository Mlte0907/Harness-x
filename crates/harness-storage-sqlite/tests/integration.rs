use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

use harness_storage_domain::{KvUnitDescriptor, UnitLayout, MAX_RECORD_KEY_BYTES};
use harness_storage_sqlite::{
    JournalMode, SqliteDatabaseTarget, SqliteStorageBackend, SqliteStorageConfig,
    StorageSqliteErrorCode, IN_MEMORY_PATH, MAX_PATH_BYTES, STORAGE_SQLITE_SCHEMA_VERSION,
};
use harness_types::{JsonEncodeOptions, JsonLimits, JsonValue};
use rusqlite::Connection;

static TEST_DIR_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(label: &str) -> Self {
        let pid = std::process::id();
        let seq = TEST_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let path = std::env::temp_dir().join(format!(
            "harness-storage-sqlite-int-{label}-{pid}-{nanos:x}-{seq:x}"
        ));
        fs::create_dir_all(&path).expect("create temp test dir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        #[cfg(unix)]
        {
            let _ = fs::set_permissions(&self.path, fs::Permissions::from_mode(0o700));
            if let Ok(entries) = fs::read_dir(&self.path) {
                for entry in entries.flatten() {
                    let p = entry.path();
                    if p.is_dir() {
                        let _ = fs::set_permissions(&p, fs::Permissions::from_mode(0o700));
                    }
                }
            }
        }
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn descriptor(name: &str, version: i64, has_global: bool) -> KvUnitDescriptor {
    KvUnitDescriptor {
        name: name.to_owned(),
        version,
        tables: vec!["records".to_owned(), "meta".to_owned()],
        has_global,
        layout: Some(UnitLayout::Single),
        compatible_versions: None,
    }
}

#[test]
fn in_memory_roundtrip_and_prototype_keys() {
    let cfg = SqliteStorageConfig::in_memory();
    assert!(cfg.is_memory());
    assert!(cfg.path().is_none());
    assert_eq!(cfg.journal_mode(), JournalMode::Wal);
    assert_eq!(
        SqliteStorageConfig::from_path(IN_MEMORY_PATH).expect("from_path :memory:"),
        cfg
    );

    let backend = SqliteStorageBackend::open(cfg).expect("open in-memory");
    let mut unit = backend
        .open_unit(descriptor("specimen", 1, true))
        .expect("open unit");
    assert!(!unit.needs_version_stamp());

    unit.put_record("records", "__proto__", JsonValue::object([("evil", JsonValue::Bool(true))]))
        .expect("put __proto__");
    unit.put_record("records", "constructor", JsonValue::Int(7))
        .expect("put constructor");
    unit.set_global(JsonValue::String("global_val".into()))
        .expect("set global");

    let snap = unit.load_all().expect("load_all");
    assert_eq!(
        snap.tables.get("records").and_then(|t| t.get("__proto__")),
        Some(&JsonValue::object([("evil", JsonValue::Bool(true))]))
    );
    assert_eq!(
        snap.tables.get("records").and_then(|t| t.get("constructor")),
        Some(&JsonValue::Int(7))
    );
    assert_eq!(snap.tables.get("meta").map(|t| t.len()), Some(0));
    assert_eq!(snap.global, JsonValue::String("global_val".into()));

    unit.delete_record("records", "constructor")
        .expect("delete constructor");
    unit.delete_records("records", &["__proto__", "__proto__", "absent"])
        .expect("delete batch with duplicates");
    let after = unit.load_all().expect("load_all after delete");
    assert_eq!(after.tables.get("records").map(|t| t.len()), Some(0));

    unit.close();
    backend.close();
}

#[test]
fn real_file_roundtrip_persistence_strict_schema_and_unix_permissions() {
    let dir = TempDir::new("persist-strict");
    let nested_dir = dir.path().join("nested_owner_only");
    let db_path = nested_dir.join("storage.db");

    let cfg = SqliteStorageConfig::file(&db_path).expect("file config");
    assert_eq!(cfg.path(), Some(db_path.as_path()));
    assert!(!cfg.is_memory());

    let backend = SqliteStorageBackend::open(cfg.clone()).expect("open db");

    #[cfg(unix)]
    {
        let dir_mode = fs::metadata(&nested_dir)
            .expect("stat parent dir")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(dir_mode, 0o700, "newly created parent dir must be 0o700");

        let file_mode = fs::metadata(&db_path)
            .expect("stat db file")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(file_mode, 0o600, "newly created db file must be 0o600");
    }

    let mut unit = backend
        .open_unit(descriptor("specimen", 1, true))
        .expect("open specimen");
    unit.put_record("records", "k1", JsonValue::object([("n", JsonValue::Int(1))]))
        .expect("put k1");
    unit.put_record("records", "k2", JsonValue::object([("n", JsonValue::Int(2))]))
        .expect("put k2");
    unit.put_record("records", "k3", JsonValue::object([("n", JsonValue::Int(3))]))
        .expect("put k3");
    unit.put_record("meta", "tag", JsonValue::String("v1".into()))
        .expect("put meta");
    unit.set_global(JsonValue::Array(vec![JsonValue::Int(10), JsonValue::Int(20)]))
        .expect("set global");

    // Overwrite k1, delete k2, batch-delete k3 + duplicates + missing, empty batch no-op.
    unit.put_record("records", "k1", JsonValue::object([("n", JsonValue::Int(11))]))
        .expect("overwrite k1");
    unit.delete_record("records", "k2").expect("delete k2");
    unit.delete_record("records", "never_existed")
        .expect("delete missing");
    unit.delete_records("records", &["k3", "k3", "missing"])
        .expect("batch delete");
    unit.delete_records("records", &[] as &[&str])
        .expect("empty batch delete");

    unit.close();
    backend.close();

    // Inspect raw SQLite schema & metadata directly.
    {
        let raw = Connection::open(&db_path).expect("raw open");
        let uv: u32 = raw
            .query_row("PRAGMA user_version", [], |row| row.get(0))
            .expect("user_version");
        assert_eq!(uv, STORAGE_SQLITE_SCHEMA_VERSION);

        for table in ["units", "unit_globals", "u_specimen_records", "u_specimen_meta"] {
            let sql: String = raw
                .query_row(
                    "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = ?1",
                    [table],
                    |row| row.get(0),
                )
                .expect("table sql");
            assert!(
                sql.contains("STRICT"),
                "table {table} must be STRICT, got: {sql}"
            );
        }

        let unit_ver: i64 = raw
            .query_row("SELECT version FROM units WHERE name = 'specimen'", [], |row| {
                row.get(0)
            })
            .expect("unit version");
        assert_eq!(unit_ver, 1);
    }

    // Reopen backend on same file -> all durable state survives.
    let reopened = SqliteStorageBackend::open(cfg).expect("reopen db");
    let unit2 = reopened
        .open_unit(descriptor("specimen", 1, true))
        .expect("reopen specimen");
    let snap = unit2.load_all().expect("load persisted");
    assert_eq!(snap.tables.get("records").map(|t| t.len()), Some(1));
    assert_eq!(
        snap.tables.get("records").and_then(|t| t.get("k1")),
        Some(&JsonValue::object([("n", JsonValue::Int(11))]))
    );
    assert_eq!(
        snap.tables.get("meta").and_then(|t| t.get("tag")),
        Some(&JsonValue::String("v1".into()))
    );
    assert_eq!(
        snap.global,
        JsonValue::Array(vec![JsonValue::Int(10), JsonValue::Int(20)])
    );
    unit2.close();
    reopened.close();
}

#[cfg(unix)]
#[test]
fn existing_file_preserves_mode_and_unwritable_dir_propagates_io_error() {
    let dir = TempDir::new("unix-modes");
    let existing = dir.path().join("existing.db");
    fs::write(&existing, b"").expect("create empty existing file");
    fs::set_permissions(&existing, fs::Permissions::from_mode(0o644)).expect("chmod 0644");

    let backend =
        SqliteStorageBackend::open(SqliteStorageConfig::file(&existing).unwrap()).expect("open");
    let mut unit = backend
        .open_unit(descriptor("specimen", 1, false))
        .expect("open unit");
    unit.put_record("records", "k", JsonValue::Int(1)).expect("put");
    unit.close();
    backend.close();

    let mode = fs::metadata(&existing)
        .expect("stat existing")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o644, "existing database file mode must be preserved");

    // Parent path obstructed by a regular file must propagate IoError (works even as root).
    let blocker = dir.path().join("blocker_file");
    fs::write(&blocker, b"not a directory").expect("create blocker file");

    let err = SqliteStorageBackend::open(
        SqliteStorageConfig::file(blocker.join("blocked.db")).unwrap(),
    )
    .expect_err("open under regular-file parent must fail");
    assert_eq!(err.code, StorageSqliteErrorCode::IoError);
}

#[test]
fn user_version_mismatch_rejects_without_migrating() {
    let dir = TempDir::new("user-version");
    let db_path = dir.path().join("storage.db");
    {
        let raw = Connection::open(&db_path).expect("raw open");
        raw.execute_batch("PRAGMA user_version = 999")
            .expect("stamp 999");
    }

    let err = SqliteStorageBackend::open(SqliteStorageConfig::file(&db_path).unwrap())
        .expect_err("user_version=999 must fail");
    assert_eq!(err.code, StorageSqliteErrorCode::VersionMismatch);
    assert!(err.found.contains("version-mismatch"));

    // Verify it was NOT migrated or overwritten.
    let raw = Connection::open(&db_path).expect("raw reopen");
    let uv: i64 = raw
        .query_row("PRAGMA user_version", [], |row| row.get(0))
        .expect("read user_version");
    assert_eq!(uv, 999);
}

#[test]
fn failed_materialization_leaves_user_version_unstamped_and_recovers() {
    let dir = TempDir::new("obstructed");
    let db_path = dir.path().join("storage.db");

    // Create an index named `unit_globals` so CREATE TABLE IF NOT EXISTS unit_globals fails
    // AFTER `units` succeeds (`sqlite-backend.spec.ts:348-383`).
    {
        let raw = Connection::open(&db_path).expect("raw open");
        raw.execute_batch(
            "CREATE TABLE squatter (x TEXT); CREATE INDEX unit_globals ON squatter(x);",
        )
        .expect("create squatter index");
    }

    let err = SqliteStorageBackend::open(SqliteStorageConfig::file(&db_path).unwrap())
        .expect_err("obstructed schema setup must fail");
    assert_eq!(err.code, StorageSqliteErrorCode::SqliteError);

    // Medium must remain unstamped (`user_version == 0`).
    {
        let raw = Connection::open(&db_path).expect("raw inspect");
        let uv: i64 = raw
            .query_row("PRAGMA user_version", [], |row| row.get(0))
            .expect("user_version");
        assert_eq!(uv, 0, "failed open must not stamp user_version");
        raw.execute_batch("DROP INDEX unit_globals")
            .expect("clear obstruction");
    }

    // Reopening after clearing obstruction succeeds and stamps user_version = 1.
    let backend =
        SqliteStorageBackend::open(SqliteStorageConfig::file(&db_path).unwrap()).expect("recover");
    let mut unit = backend
        .open_unit(descriptor("specimen", 1, true))
        .expect("open unit");
    unit.put_record("records", "k", JsonValue::Int(42))
        .expect("put");
    assert_eq!(
        unit.load_all()
            .expect("load_all")
            .tables
            .get("records")
            .and_then(|t| t.get("k")),
        Some(&JsonValue::Int(42))
    );
    unit.close();
    backend.close();
}

#[test]
fn compatible_older_version_stamps_atomically_on_first_effective_mutation_only() {
    for layout in [UnitLayout::Single, UnitLayout::PerRecord] {
        for mode in ["put", "delete_records", "set_global"] {
            let dir = TempDir::new(&format!("compat-{layout}-{mode}"));
            let db_path = dir.path().join("storage.db");
            let cfg = SqliteStorageConfig::file(&db_path).unwrap();

            // Seed v1 unit.
            let v1_desc = KvUnitDescriptor {
                name: "specimen".to_owned(),
                version: 1,
                tables: vec!["records".to_owned()],
                has_global: true,
                layout: Some(layout),
                compatible_versions: None,
            };
            let seed = SqliteStorageBackend::open(cfg.clone()).expect("seed open");
            let mut u1 = seed.open_unit(v1_desc.clone()).expect("open v1");
            u1.put_record("records", "saved", JsonValue::Int(1))
                .expect("put saved");
            u1.close();
            seed.close();

            let observer = Connection::open(&db_path).expect("observer open");
            let read_ver = || -> i64 {
                observer
                    .query_row("SELECT version FROM units WHERE name = 'specimen'", [], |r| {
                        r.get(0)
                    })
                    .expect("select version")
            };
            assert_eq!(read_ver(), 1);

            // Reopen as v2 with compatible_versions=[1].
            let v2_desc = KvUnitDescriptor {
                version: 2,
                compatible_versions: Some(vec![1]),
                ..v1_desc.clone()
            };
            let backend = SqliteStorageBackend::open(cfg.clone()).expect("open v2");
            let mut u2 = backend.open_unit(v2_desc).expect("open v2 compat");
            assert!(u2.needs_version_stamp());

            // Reads and missing-key deletes must NOT stamp v2.
            let snap = u2.load_all().expect("load v1 data under v2");
            assert_eq!(
                snap.tables.get("records").and_then(|t| t.get("saved")),
                Some(&JsonValue::Int(1))
            );
            u2.delete_record("records", "missing")
                .expect("missing single delete");
            u2.delete_records("records", &["missing_a", "missing_b"])
                .expect("missing batch delete");
            u2.delete_records("records", &[] as &[&str])
                .expect("empty batch delete");
            assert_eq!(read_ver(), 1, "no-op reads/deletes must not advance stamp");
            assert!(u2.needs_version_stamp());

            // First effective mutation commits data AND stamps version=2 in one transaction.
            match mode {
                "put" => u2
                    .put_record("records", "new_k", JsonValue::Int(2))
                    .expect("put new_k"),
                "delete_records" => u2
                    .delete_records("records", &["saved", "missing", "saved"])
                    .expect("delete saved"),
                "set_global" => u2
                    .set_global(JsonValue::Bool(true))
                    .expect("set global"),
                _ => unreachable!(),
            }
            assert_eq!(read_ver(), 2, "effective {mode} must stamp v2");
            assert!(!u2.needs_version_stamp());
            u2.close();
            backend.close();
            drop(observer);

            // Old v1 reader without compatible_versions must now reject with VersionMismatch.
            let old_reader = SqliteStorageBackend::open(cfg).expect("open old reader");
            let err = old_reader
                .open_unit(v1_desc)
                .expect_err("v1 must reject stamped v2 unit");
            assert_eq!(err.code, StorageSqliteErrorCode::VersionMismatch);
            old_reader.close();
        }
    }
}

#[test]
fn busy_begin_and_trigger_abort_or_rollback_preserve_data_and_stamp_then_retry() {
    for action in ["ABORT", "ROLLBACK"] {
        let dir = TempDir::new(&format!("trigger-{action}"));
        let db_path = dir.path().join("storage.db");
        let cfg = SqliteStorageConfig::file(&db_path).unwrap();

        // Seed v1 with keys a and b.
        let seed = SqliteStorageBackend::open(cfg.clone()).expect("seed");
        let mut u1 = seed.open_unit(descriptor("specimen", 1, true)).expect("u1");
        u1.put_record("records", "a", JsonValue::Int(1)).expect("a");
        u1.put_record("records", "b", JsonValue::Int(2)).expect("b");
        u1.close();
        seed.close();

        let observer = Connection::open(&db_path).expect("observer");
        let backend = SqliteStorageBackend::open(cfg.clone()).expect("open");
        let mut u2 = backend
            .open_unit(KvUnitDescriptor {
                name: "specimen".to_owned(),
                version: 2,
                tables: vec!["records".to_owned()],
                has_global: true,
                layout: Some(UnitLayout::Single),
                compatible_versions: Some(vec![1]),
            })
            .expect("open v2");

        // 1. Busy BEGIN IMMEDIATE (verified once on ABORT iteration; rusqlite default busy_timeout applies).
        if action == "ABORT" {
            observer
                .execute_batch("BEGIN IMMEDIATE")
                .expect("observer begin");
            let busy_err = u2
                .put_record("records", "c", JsonValue::Int(3))
                .expect_err("busy begin must fail");
            assert_eq!(busy_err.code, StorageSqliteErrorCode::SqliteError);
            assert!(busy_err.found.contains("DatabaseBusy"));
            assert!(u2.needs_version_stamp());
            observer.execute_batch("ROLLBACK").expect("observer rollback");
        }

        // 2. Trigger on DELETE failing on 'b' rolls back 'a' deletion AND version stamp.
        observer
            .execute_batch(&format!(
                "CREATE TRIGGER block_b BEFORE DELETE ON \"u_specimen_records\" \
                 WHEN old.key = 'b' BEGIN SELECT RAISE({action}, 'blocked'); END"
            ))
            .expect("create delete trigger");
        let del_err = u2
            .delete_records("records", &["a", "b"])
            .expect_err("trigger must abort delete_records");
        assert_eq!(del_err.code, StorageSqliteErrorCode::SqliteError);
        assert!(u2.needs_version_stamp());
        let snap = u2.load_all().expect("load after rolled-back batch");
        assert_eq!(snap.tables.get("records").map(|t| t.len()), Some(2));
        let ver: i64 = observer
            .query_row("SELECT version FROM units WHERE name = 'specimen'", [], |r| {
                r.get(0)
            })
            .expect("ver");
        assert_eq!(ver, 1);

        // Drop delete trigger, add trigger on UPDATE units -> rolls back put_record data too.
        observer
            .execute_batch("DROP TRIGGER block_b")
            .expect("drop block_b");
        observer
            .execute_batch(&format!(
                "CREATE TRIGGER block_ver BEFORE UPDATE ON units \
                 BEGIN SELECT RAISE({action}, 'version blocked'); END"
            ))
            .expect("create ver trigger");
        let stamp_err = u2
            .put_record("records", "c", JsonValue::Int(3))
            .expect_err("trigger on units update must roll back put_record");
        assert_eq!(stamp_err.code, StorageSqliteErrorCode::SqliteError);
        assert!(u2.needs_version_stamp());
        assert_eq!(
            u2.load_all()
                .expect("load after rolled-back put")
                .tables
                .get("records")
                .and_then(|t| t.get("c")),
            None
        );

        // Drop trigger -> retry succeeds and stamps v2.
        observer
            .execute_batch("DROP TRIGGER block_ver")
            .expect("drop block_ver");
        u2.delete_records("records", &["a", "b"])
            .expect("retry batch delete");
        assert!(!u2.needs_version_stamp());
        assert_eq!(
            u2.load_all().expect("load empty").tables.get("records").map(|t| t.len()),
            Some(0)
        );
        let ver_after: i64 = observer
            .query_row("SELECT version FROM units WHERE name = 'specimen'", [], |r| {
                r.get(0)
            })
            .expect("ver after");
        assert_eq!(ver_after, 2);

        u2.close();
        backend.close();
    }
}

#[test]
fn double_open_rejected_close_reopens_and_closed_rejects() {
    let backend = SqliteStorageBackend::open(SqliteStorageConfig::in_memory()).expect("open");
    let desc = descriptor("specimen", 1, true);

    let u1 = backend.open_unit(desc.clone()).expect("first open");
    assert_eq!(backend.open_unit_count(), 1);
    let dup_err = backend
        .open_unit(desc.clone())
        .expect_err("double open must reject");
    assert_eq!(dup_err.code, StorageSqliteErrorCode::AlreadyOpen);

    // shutdown() releases slot and marks this handle Closed.
    u1.shutdown();
    assert!(u1.is_closed());
    assert_eq!(backend.open_unit_count(), 0);
    assert_eq!(
        u1.load_all().unwrap_err().code,
        StorageSqliteErrorCode::Closed
    );
    u1.close();

    // Reopen works cleanly after close.
    let mut u2 = backend.open_unit(desc.clone()).expect("reopen");
    u2.put_record("records", "k", JsonValue::Int(1)).expect("put");
    u2.close();
    assert_eq!(backend.open_unit_count(), 0);

    // Backend shutdown closes all live units and rejects future opens.
    let mut u3 = backend.open_unit(desc.clone()).expect("open u3");
    backend.shutdown();
    backend.shutdown(); // idempotent
    assert!(backend.is_closed());
    assert!(u3.is_closed());
    assert_eq!(backend.open_unit_count(), 0);
    assert_eq!(
        backend.open_unit(desc).unwrap_err().code,
        StorageSqliteErrorCode::Closed
    );
    assert_eq!(
        u3.load_all().unwrap_err().code,
        StorageSqliteErrorCode::Closed
    );
    assert_eq!(
        u3.put_record("records", "x", JsonValue::Int(2))
            .unwrap_err()
            .code,
        StorageSqliteErrorCode::Closed
    );
    assert_eq!(
        u3.delete_record("records", "x").unwrap_err().code,
        StorageSqliteErrorCode::Closed
    );
    assert_eq!(
        u3.delete_records("records", &["x"]).unwrap_err().code,
        StorageSqliteErrorCode::Closed
    );
    assert_eq!(
        u3.set_global(JsonValue::Bool(true)).unwrap_err().code,
        StorageSqliteErrorCode::Closed
    );
    u3.close();
    backend.close();
}

#[test]
fn malformed_json_non_finite_float_undeclared_slots_and_bar_v2_limits() {
    let dir = TempDir::new("malformed-limits");
    let db_path = dir.path().join("storage.db");
    let cfg = SqliteStorageConfig::file(&db_path).unwrap();

    // Config validation: empty, NUL byte, > MAX_PATH_BYTES, file(":memory:").
    assert_eq!(
        SqliteStorageConfig::file("").unwrap_err().code,
        StorageSqliteErrorCode::InvalidInput
    );
    assert_eq!(
        SqliteStorageConfig::file("bad\0path.db").unwrap_err().code,
        StorageSqliteErrorCode::InvalidInput
    );
    assert_eq!(
        SqliteStorageConfig::file("a".repeat(MAX_PATH_BYTES + 1))
            .unwrap_err()
            .code,
        StorageSqliteErrorCode::LimitExceeded
    );
    assert_eq!(
        SqliteStorageConfig::file(IN_MEMORY_PATH).unwrap_err().code,
        StorageSqliteErrorCode::InvalidInput
    );
    assert_eq!(
        SqliteStorageBackend::open_with_limits(
            SqliteStorageConfig::in_memory(),
            JsonLimits::new(8, 10, 0),
            JsonEncodeOptions::default(),
        )
        .unwrap_err()
        .code,
        StorageSqliteErrorCode::InvalidInput
    );

    // Seed good record + global, then test undeclared table, no global slot, non-finite floats, key limit.
    let backend = SqliteStorageBackend::open(cfg.clone()).expect("open");
    assert_eq!(
        backend
            .open_unit(descriptor("Bad-Name", 1, false))
            .unwrap_err()
            .code,
        StorageSqliteErrorCode::InvalidInput
    );

    let mut no_global = backend
        .open_unit(descriptor("noglob", 1, false))
        .expect("open noglob");
    assert_eq!(
        no_global.set_global(JsonValue::Int(1)).unwrap_err().code,
        StorageSqliteErrorCode::GlobalNotDeclared
    );
    assert_eq!(
        no_global
            .put_record("undeclared", "k", JsonValue::Int(1))
            .unwrap_err()
            .code,
        StorageSqliteErrorCode::UndeclaredTable
    );
    assert_eq!(
        no_global
            .put_record("records", "k", JsonValue::Float(f64::NAN))
            .unwrap_err()
            .code,
        StorageSqliteErrorCode::InvalidInput
    );
    assert_eq!(
        no_global
            .put_record("records", "k", JsonValue::Float(f64::INFINITY))
            .unwrap_err()
            .code,
        StorageSqliteErrorCode::InvalidInput
    );
    let oversized_key = "k".repeat(MAX_RECORD_KEY_BYTES + 1);
    assert_eq!(
        no_global
            .put_record("records", &oversized_key, JsonValue::Int(1))
            .unwrap_err()
            .code,
        StorageSqliteErrorCode::LimitExceeded
    );
    no_global.close();

    let mut u = backend
        .open_unit(descriptor("specimen", 1, true))
        .expect("open specimen");
    u.put_record("records", "good", JsonValue::Int(1))
        .expect("put good");
    u.set_global(JsonValue::Int(2)).expect("set global");
    assert_eq!(
        u.set_global(JsonValue::Float(f64::NEG_INFINITY))
            .unwrap_err()
            .code,
        StorageSqliteErrorCode::InvalidInput
    );
    u.close();
    backend.close();

    // Corrupt record JSON -> MalformedMedium.
    {
        let raw = Connection::open(&db_path).expect("raw open");
        raw.execute(
            "UPDATE u_specimen_records SET value = '{not json' WHERE key = 'good'",
            [],
        )
        .expect("corrupt record");
    }
    let b2 = SqliteStorageBackend::open(cfg.clone()).expect("reopen b2");
    let u2 = b2.open_unit(descriptor("specimen", 1, true)).expect("open u2");
    let err_rec = u2.load_all().expect_err("corrupt record must fail");
    assert_eq!(err_rec.code, StorageSqliteErrorCode::MalformedMedium);
    assert!(err_rec.found.contains("malformed-medium"));
    u2.close();
    b2.close();

    // Repair record JSON, corrupt global JSON -> MalformedMedium.
    {
        let raw = Connection::open(&db_path).expect("raw open");
        raw.execute(
            "UPDATE u_specimen_records SET value = '1' WHERE key = 'good'",
            [],
        )
        .expect("repair record");
        raw.execute(
            "UPDATE unit_globals SET value = '][' WHERE unit = 'specimen'",
            [],
        )
        .expect("corrupt global");
    }
    let b3 = SqliteStorageBackend::open(cfg.clone()).expect("reopen b3");
    let u3 = b3.open_unit(descriptor("specimen", 1, true)).expect("open u3");
    let err_glob = u3.load_all().expect_err("corrupt global must fail");
    assert_eq!(err_glob.code, StorageSqliteErrorCode::MalformedMedium);
    u3.close();
    b3.close();

    // Tight JSON encode/parse byte limits fail closed with LimitExceeded.
    let tight = SqliteStorageBackend::open_with_limits(
        SqliteStorageConfig::in_memory(),
        JsonLimits::new(8, 16, 16),
        JsonEncodeOptions::new(8, 16),
    )
    .expect("open tight");
    let mut ut = tight
        .open_unit(descriptor("tight", 1, false))
        .expect("open tight unit");
    assert_eq!(
        ut.put_record("records", "k", JsonValue::String("x".repeat(32)))
            .unwrap_err()
            .code,
        StorageSqliteErrorCode::LimitExceeded
    );
    ut.close();
    tight.close();
}

#[test]
fn journal_modes_and_redaction_of_paths_keys_and_values() {
    let dir = TempDir::new("journal-redact");

    // Verify all 4 durable journal modes open, write, and persist cleanly;
    // WAL persists in the SQLite file header while rollback-journal modes are per-connection.
    for mode in JournalMode::ALL {
        let path = dir.path().join(format!("mode_{}.db", mode.as_str()));
        let cfg = SqliteStorageConfig::file(&path)
            .unwrap()
            .with_journal_mode(mode);
        let backend = SqliteStorageBackend::open(cfg.clone()).expect("open with mode");
        let mut u = backend
            .open_unit(descriptor("specimen", 1, false))
            .expect("open unit");
        u.put_record("records", "k", JsonValue::Int(1)).expect("put");
        u.close();
        backend.close();

        if mode == JournalMode::Wal {
            let raw = Connection::open(&path).expect("raw inspect");
            let active_mode: String = raw
                .query_row("PRAGMA journal_mode", [], |r| r.get(0))
                .expect("query journal_mode");
            assert_eq!(active_mode.to_ascii_lowercase(), "wal");
        }

        let reopened = SqliteStorageBackend::open(cfg).expect("reopen with mode");
        let u2 = reopened
            .open_unit(descriptor("specimen", 1, false))
            .expect("reopen unit");
        assert_eq!(
            u2.load_all()
                .expect("load_all")
                .tables
                .get("records")
                .and_then(|t| t.get("k")),
            Some(&JsonValue::Int(1))
        );
        u2.close();
        reopened.close();
    }

    // Sentinel redaction check across Config, Target, Backend, Unit, Snapshot, and Errors.
    let path_sentinel = "SECRET_SQLITE_PATH_SENTINEL_991";
    let key_sentinel = "SECRET_KEY_SENTINEL_992";
    let val_sentinel = "SECRET_VAL_SENTINEL_993";
    let glob_sentinel = "SECRET_GLOB_SENTINEL_994";

    let secret_path = dir.path().join(path_sentinel).join("db.sqlite");
    let cfg = SqliteStorageConfig::file(&secret_path).expect("cfg");
    assert!(matches!(cfg.target(), SqliteDatabaseTarget::File(_)));
    let cfg_dbg = format!("{cfg:?}");
    assert!(!cfg_dbg.contains(path_sentinel));

    let backend = SqliteStorageBackend::open(cfg).expect("open");
    let backend_dbg = format!("{backend:?}");
    assert!(!backend_dbg.contains(path_sentinel));

    let mut unit = backend
        .open_unit(descriptor("specimen", 1, true))
        .expect("open unit");
    unit.put_record("records", key_sentinel, JsonValue::String(val_sentinel.into()))
        .expect("put sentinel");
    unit.set_global(JsonValue::String(glob_sentinel.into()))
        .expect("set global sentinel");
    let unit_dbg = format!("{unit:?}");
    let snap = unit.load_all().expect("load_all");
    let snap_dbg = format!("{snap:?}");

    for text in [&cfg_dbg, &backend_dbg, &unit_dbg, &snap_dbg] {
        for sentinel in [path_sentinel, key_sentinel, val_sentinel, glob_sentinel] {
            assert!(
                !text.contains(sentinel),
                "Debug output leaked sentinel {sentinel}: {text}"
            );
        }
    }

    // Corrupt DB row with sentinel text -> error Debug/Display must not echo it.
    let bad_payload = format!("{{not_json_{val_sentinel}");
    {
        let raw = Connection::open(&secret_path).expect("raw open");
        raw.execute(
            "UPDATE u_specimen_records SET value = ?1 WHERE key = ?2",
            rusqlite::params![&bad_payload, key_sentinel],
        )
        .expect("corrupt row");
    }
    let err = unit.load_all().expect_err("corrupt row must fail");
    let err_dbg = format!("{err:?}");
    let err_disp = format!("{err}");
    let h_err = err.into_harness_error();
    let h_dbg = format!("{h_err:?}");
    let h_disp = format!("{h_err}");
    for text in [&err_dbg, &err_disp, &h_dbg, &h_disp] {
        for sentinel in [path_sentinel, key_sentinel, val_sentinel, glob_sentinel] {
            assert!(
                !text.contains(sentinel),
                "Error output leaked sentinel {sentinel}: {text}"
            );
        }
    }

    unit.close();
    backend.close();
}
