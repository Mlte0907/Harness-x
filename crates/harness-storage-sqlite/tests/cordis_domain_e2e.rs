use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use harness_caps::{Cap, CapabilityGate, Grant, HostCaps, SimHost};
use harness_cordis::{Context, Service};
use harness_storage::{
    storage_backend_service_key, StorageHubError, StorageHubErrorCode, StorageService,
    STORAGE_SERVICE_NAME,
};
use harness_storage_domain::{
    DomainChanged, DomainFacility, DomainFacilityConfig, DomainGlobalSpec, DomainSpec, DomainUnit,
    DomainValidator, InvalidRecordsPolicy, KvUnitDescriptor, UnitLayout, DOMAIN_FORM_NAME,
    STORAGE_DOMAIN_SERVICE_NAME,
};
use harness_storage_sqlite::{
    declared_caps, SqliteStorageBackend, SqliteStorageConfig, StorageSqliteError,
    StorageSqliteErrorCode, SQLITE_BACKEND_NAME, STORAGE_SQLITE_INJECT, STORAGE_SQLITE_PLUGIN_NAME,
};
use harness_types::{ErrorCode, HarnessError, JsonValue};

static E2E_DIR_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(label: &str) -> Self {
        let pid = std::process::id();
        let seq = E2E_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let path = std::env::temp_dir().join(format!(
            "harness-storage-sqlite-e2e-{label}-{pid}-{nanos:x}-{seq:x}"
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
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn root_with_fs_grant() -> Context {
    let sim = Arc::new(SimHost::new(1_000));
    let gate = CapabilityGate::from_grants("root", [Grant::direct([Cap::Fs, Cap::Clock])]);
    Context::root_with_host(sim as Arc<dyn HostCaps>, gate)
}

fn unit_descriptor(name: &str) -> KvUnitDescriptor {
    KvUnitDescriptor {
        name: name.to_owned(),
        version: 1,
        tables: vec!["items".to_owned()],
        has_global: true,
        layout: Some(UnitLayout::Single),
        compatible_versions: None,
    }
}

fn hub_sqlite_opener(
    hub: Arc<StorageService>,
) -> impl Fn(&str, KvUnitDescriptor) -> Result<Box<dyn DomainUnit>, HarnessError> + Send + Sync + 'static
{
    move |backend_name: &str, descriptor: KvUnitDescriptor| {
        let backend = hub
            .get_backend::<SqliteStorageBackend>(backend_name)
            .map_err(StorageHubError::into_harness_error)?;
        let unit = backend
            .open_unit(descriptor)
            .map_err(StorageSqliteError::into_harness_error)?;
        Ok(Box::new(unit) as Box<dyn DomainUnit>)
    }
}

#[test]
fn plugin_constants_and_mount_guards_for_hub_grants_and_closed_backend() {
    assert_eq!(STORAGE_SQLITE_PLUGIN_NAME, "storage-sqlite");
    assert_eq!(SQLITE_BACKEND_NAME, "sqlite");
    assert_eq!(STORAGE_SQLITE_INJECT, ["storage"]);
    assert_eq!(declared_caps(), vec![Cap::Fs]);

    let root = root_with_fs_grant();

    // 1. Missing storage hub -> inject unsatisfied, fails before apply, backend stays open.
    let backend_no_hub =
        Arc::new(SqliteStorageBackend::open(SqliteStorageConfig::in_memory()).unwrap());
    let err_no_hub = root
        .plugin_with_grants(
            SqliteStorageBackend::plugin(Arc::clone(&backend_no_hub)),
            [Grant::direct([Cap::Fs])],
        )
        .expect_err("mounting storage-sqlite without storage hub must fail");
    assert_eq!(err_no_hub.code, ErrorCode::NotFound);
    assert!(!backend_no_hub.is_closed());
    assert!(!root.has(&storage_backend_service_key("sqlite")).unwrap());

    // Mount hub now (zero grants required).
    let hub = Arc::new(StorageService::new());
    let hub_fiber = root
        .plugin(StorageService::plugin(Arc::clone(&hub)))
        .expect("mount storage hub");

    // 2. Missing Cap::Fs grant (default caps=[]) -> rejected by Invariant #2.
    let backend_no_grant =
        Arc::new(SqliteStorageBackend::open(SqliteStorageConfig::in_memory()).unwrap());
    let err_no_grant = root
        .plugin(SqliteStorageBackend::plugin(Arc::clone(&backend_no_grant)))
        .expect_err("storage-sqlite without Cap::Fs grant must fail");
    assert_eq!(err_no_grant.code, ErrorCode::CapabilityDenied);
    assert!(!backend_no_grant.is_closed());
    assert!(hub.names().is_empty());

    // 3. Wrong capability grant (Cap::Clock instead of Cap::Fs) -> still rejected.
    let err_wrong_grant = root
        .plugin_with_grants(
            SqliteStorageBackend::plugin(Arc::clone(&backend_no_grant)),
            [Grant::direct([Cap::Clock])],
        )
        .expect_err("storage-sqlite with only Cap::Clock must fail");
    assert_eq!(err_wrong_grant.code, ErrorCode::CapabilityDenied);
    assert!(!backend_no_grant.is_closed());
    assert!(hub.names().is_empty());

    // 4. Mounting an already-closed backend fails closed without registering.
    let backend_closed =
        Arc::new(SqliteStorageBackend::open(SqliteStorageConfig::in_memory()).unwrap());
    backend_closed.shutdown();
    let err_closed = root
        .plugin_with_grants(
            SqliteStorageBackend::plugin(Arc::clone(&backend_closed)),
            [Grant::direct([Cap::Fs])],
        )
        .expect_err("mounting closed SqliteStorageBackend must fail");
    assert_eq!(err_closed.code, ErrorCode::InvalidState);
    assert!(hub.names().is_empty());
    assert!(!root.has(&storage_backend_service_key("sqlite")).unwrap());

    backend_no_hub.shutdown();
    backend_no_grant.shutdown();
    hub_fiber.dispose().expect("dispose hub");
}

#[test]
fn cordis_e2e_register_duplicate_and_dispose_order() {
    let dir = TempDir::new("cordis-lifecycle");
    let root = root_with_fs_grant();

    let hub = Arc::new(StorageService::new());
    let hub_fiber = root
        .plugin(StorageService::plugin(Arc::clone(&hub)))
        .expect("mount hub");

    let db_path = dir.path().join("main.db");
    let sqlite_1 = Arc::new(
        SqliteStorageBackend::open(SqliteStorageConfig::file(&db_path).unwrap())
            .expect("open sqlite 1"),
    );
    let sqlite_fiber_1 = root
        .plugin_with_grants(
            SqliteStorageBackend::plugin(Arc::clone(&sqlite_1)),
            [Grant::direct([Cap::Fs])],
        )
        .expect("mount storage-sqlite plugin");

    // Hub get_backend('sqlite') and ctx.locate('storage.backend.sqlite') return the same Arc.
    let located_hub = root
        .locate::<StorageService>(STORAGE_SERVICE_NAME)
        .expect("locate hub");
    assert_eq!(located_hub.names(), vec!["sqlite".to_owned()]);
    let from_hub = located_hub
        .get_backend::<SqliteStorageBackend>(SQLITE_BACKEND_NAME)
        .expect("get sqlite backend from hub");
    let from_ctx = root
        .locate::<SqliteStorageBackend>(&storage_backend_service_key(SQLITE_BACKEND_NAME))
        .expect("locate storage.backend.sqlite");
    assert!(Arc::ptr_eq(&from_hub, &sqlite_1));
    assert!(Arc::ptr_eq(&from_ctx, &sqlite_1));

    let mut live_unit = from_hub
        .open_unit(unit_descriptor("prefs"))
        .expect("open prefs");
    live_unit
        .put_record("items", "theme", JsonValue::String("nord".into()))
        .expect("put theme");

    // Duplicate registration fails with duplicate-backend:
    // first registration stays intact and failing second backend is NOT closed.
    let sqlite_2 = Arc::new(
        SqliteStorageBackend::open(SqliteStorageConfig::file(dir.path().join("second.db")).unwrap())
            .expect("open sqlite 2"),
    );
    let dup_err = root
        .plugin_with_grants(
            SqliteStorageBackend::plugin(Arc::clone(&sqlite_2)),
            [Grant::direct([Cap::Fs])],
        )
        .expect_err("second storage-sqlite plugin must fail duplicate-backend");
    assert_eq!(dup_err.code, ErrorCode::InvalidState);
    assert!(dup_err.found.contains("already registered"));
    assert!(
        !sqlite_2.is_closed(),
        "failing duplicate plugin must not close its backend"
    );
    assert!(Arc::ptr_eq(
        &hub.get_backend::<SqliteStorageBackend>("sqlite").unwrap(),
        &sqlite_1
    ));
    assert!(Arc::ptr_eq(
        &root
            .locate::<SqliteStorageBackend>("storage.backend.sqlite")
            .unwrap(),
        &sqlite_1
    ));

    // Dispose first sqlite fiber: unregisters from hub FIRST, removes service key, closes backend.
    sqlite_fiber_1.dispose().expect("dispose sqlite fiber 1");
    assert!(hub.names().is_empty());
    assert_eq!(
        hub.get_backend::<SqliteStorageBackend>("sqlite")
            .unwrap_err()
            .code,
        StorageHubErrorCode::BackendNotFound
    );
    assert_eq!(
        root.locate::<SqliteStorageBackend>("storage.backend.sqlite")
            .unwrap_err()
            .code,
        ErrorCode::NotFound
    );
    assert!(sqlite_1.is_closed());
    assert_eq!(
        live_unit.load_all().unwrap_err().code,
        StorageSqliteErrorCode::Closed
    );
    live_unit.close();

    // Now the second (unclosed) backend mounts cleanly.
    let sqlite_fiber_2 = root
        .plugin_with_grants(
            SqliteStorageBackend::plugin(Arc::clone(&sqlite_2)),
            [Grant::direct([Cap::Fs])],
        )
        .expect("mount second sqlite backend after first disposed");
    assert_eq!(hub.names(), vec!["sqlite".to_owned()]);
    assert!(Arc::ptr_eq(
        &hub.get_backend::<SqliteStorageBackend>("sqlite").unwrap(),
        &sqlite_2
    ));

    // Disposing hub first does NOT close sqlite_2; disposing sqlite_fiber_2 afterwards closes it cleanly.
    hub_fiber.dispose().expect("dispose hub fiber");
    assert!(hub.is_closed());
    assert!(!hub.check());
    assert!(
        !sqlite_2.is_closed(),
        "hub disposal must not close owning backend plugin"
    );

    sqlite_fiber_2
        .dispose()
        .expect("dispose sqlite fiber 2 after hub");
    assert!(sqlite_2.is_closed());
}

#[test]
fn three_plugin_e2e_storage_hub_sqlite_and_domain_facility_persist_and_reopen() {
    struct StringOnlyValidator;
    impl DomainValidator for StringOnlyValidator {
        fn validate_record(
            &self,
            _table: &str,
            _key: &str,
            value: JsonValue,
        ) -> Result<JsonValue, HarnessError> {
            match value {
                JsonValue::String(_) => Ok(value),
                _ => Err(HarnessError::new(
                    ErrorCode::InvalidInput,
                    "string record",
                    "non-string",
                    "test::StringOnlyValidator",
                    "store string values only",
                )),
            }
        }
    }

    let dir = TempDir::new("three-plugins");
    let db_path = dir.path().join("domain_store.db");

    let spec = DomainSpec {
        name: "workspace_prefs".to_owned(),
        version: 1,
        layout: Some(UnitLayout::Single),
        compatible_versions: None,
        invalid_records: None,
        global: Some(DomainGlobalSpec {
            accepts_null: false,
            initial: JsonValue::String("default_profile".into()),
        }),
        tables: vec!["prefs".to_owned()],
    };

    // Session 1: mount all 3 plugins, write through DomainFacility routed to "sqlite", then tear down.
    {
        let root = root_with_fs_grant();
        let hub = Arc::new(StorageService::new());
        let hub_fiber = root
            .plugin(StorageService::plugin(Arc::clone(&hub)))
            .expect("mount hub");

        let sqlite = Arc::new(
            SqliteStorageBackend::open(SqliteStorageConfig::file(&db_path).unwrap())
                .expect("open sqlite"),
        );
        let sqlite_fiber = root
            .plugin_with_grants(
                SqliteStorageBackend::plugin(Arc::clone(&sqlite)),
                [Grant::direct([Cap::Fs])],
            )
            .expect("mount storage-sqlite");

        let domain_cfg = DomainFacilityConfig::new(SQLITE_BACKEND_NAME).expect("domain cfg");
        let facility = Arc::new(
            DomainFacility::new(domain_cfg, hub_sqlite_opener(Arc::clone(&hub)))
                .expect("create facility"),
        );
        let domain_fiber = root
            .plugin(DomainFacility::plugin(Arc::clone(&facility)))
            .expect("mount storage-domain without grants");

        let from_hub = hub
            .form::<DomainFacility>(DOMAIN_FORM_NAME)
            .expect("resolve domain form");
        let from_ctx = root
            .locate::<DomainFacility>(STORAGE_DOMAIN_SERVICE_NAME)
            .expect("locate storageDomain");
        assert!(Arc::ptr_eq(&from_hub, &facility));
        assert!(Arc::ptr_eq(&from_ctx, &facility));

        let events: Arc<Mutex<Vec<DomainChanged>>> = Arc::new(Mutex::new(Vec::new()));
        let events_ref = Arc::clone(&events);
        let _guard = from_hub
            .on_changed(move |evt| {
                events_ref.lock().unwrap().push(evt.clone());
                Ok(())
            })
            .expect("register listener");

        let dom = from_hub.open(spec.clone()).expect("open domain");
        assert_eq!(sqlite.open_unit_count(), 1);
        assert_eq!(
            dom.get_global().expect("initial global"),
            JsonValue::String("default_profile".into())
        );

        let prefs = dom.table("prefs").expect("prefs table");
        prefs
            .put("theme", JsonValue::String("gruvbox".into()))
            .expect("put theme");
        prefs
            .put("tab_width", JsonValue::Int(2))
            .expect("put tab_width");
        prefs
            .put("ephemeral", JsonValue::Bool(true))
            .expect("put ephemeral");
        prefs
            .update("tab_width", |v| match v {
                JsonValue::Int(n) => JsonValue::Int(n * 2),
                other => other.clone(),
            })
            .expect("update tab_width");
        assert_eq!(prefs.delete_many(&["ephemeral", "missing"]).unwrap(), 1);
        dom.set_global(JsonValue::String("prod_profile".into()))
            .expect("set global");
        assert_eq!(events.lock().unwrap().len(), 6);

        // Dispose in reverse order: domain -> sqlite -> hub.
        domain_fiber.dispose().expect("dispose domain");
        assert!(dom.is_closed());
        assert_eq!(sqlite.open_unit_count(), 0);
        sqlite_fiber.dispose().expect("dispose sqlite");
        assert!(sqlite.is_closed());
        hub_fiber.dispose().expect("dispose hub");
    }

    // Session 2: fresh Cordis root + fresh SqliteStorageBackend on same file -> durable state persists.
    {
        let root = root_with_fs_grant();
        let hub = Arc::new(StorageService::new());
        let hub_fiber = root
            .plugin(StorageService::plugin(Arc::clone(&hub)))
            .expect("mount hub 2");

        let sqlite = Arc::new(
            SqliteStorageBackend::open(SqliteStorageConfig::file(&db_path).unwrap())
                .expect("reopen sqlite"),
        );
        let sqlite_fiber = root
            .plugin_with_grants(
                SqliteStorageBackend::plugin(Arc::clone(&sqlite)),
                [Grant::direct([Cap::Fs])],
            )
            .expect("mount storage-sqlite 2");

        let facility = Arc::new(
            DomainFacility::new(
                DomainFacilityConfig::new(SQLITE_BACKEND_NAME).unwrap(),
                hub_sqlite_opener(Arc::clone(&hub)),
            )
            .expect("create facility 2"),
        );
        let domain_fiber = root
            .plugin(DomainFacility::plugin(Arc::clone(&facility)))
            .expect("mount storage-domain 2");

        let reopened = facility.open(spec.clone()).expect("reopen domain");
        assert_eq!(
            reopened.get("prefs", "theme").unwrap(),
            Some(JsonValue::String("gruvbox".into()))
        );
        assert_eq!(
            reopened.get("prefs", "tab_width").unwrap(),
            Some(JsonValue::Int(4))
        );
        assert_eq!(reopened.get("prefs", "ephemeral").unwrap(), None);
        assert_eq!(
            reopened.get_global().unwrap(),
            JsonValue::String("prod_profile".into())
        );
        reopened.close();
        assert_eq!(sqlite.open_unit_count(), 0);

        // Row store omits backup_record: backup-and-skip falls back to rejecting invalid-record
        // and cleanly releases the SQLite unit slot.
        let strict_spec = DomainSpec {
            invalid_records: Some(InvalidRecordsPolicy::BackupAndSkip),
            ..spec
        };
        let err = facility
            .open_with_validator(strict_spec, &StringOnlyValidator)
            .expect_err("row store backup-and-skip must fall back to invalid-record rejection");
        assert_eq!(err.code, ErrorCode::CorruptLog);
        assert!(err.found.contains("invalid-record"));
        assert_eq!(
            sqlite.open_unit_count(),
            0,
            "failed domain open must release SQLite unit slot"
        );

        domain_fiber.dispose().expect("dispose domain 2");
        sqlite_fiber.dispose().expect("dispose sqlite 2");
        hub_fiber.dispose().expect("dispose hub 2");
    }
}
