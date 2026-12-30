use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

use harness_caps::{Cap, CapabilityGate, Grant, HostCaps, SimHost};
use harness_cordis::Context;
use harness_storage::{
    storage_backend_service_key, StorageHubError, StorageHubErrorCode, StorageService,
    STORAGE_SERVICE_NAME,
};
use harness_storage_domain::{
    DomainChanged, DomainFacility, DomainFacilityConfig, DomainGlobalSpec, DomainSpec, DomainUnit,
    DomainValidator, InvalidRecordsPolicy, KvUnitDescriptor, UnitLayout, DOMAIN_FORM_NAME,
    STORAGE_DOMAIN_SERVICE_NAME,
};
use harness_storage_json::{
    JsonStorageService, StorageJsonError, JSON_BACKEND_NAME,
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
            "harness-storage-domain-e2e-{label}-{pid}-{nanos:x}-{seq:x}"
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
        }
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn root_with_fs_grant() -> Context {
    let sim = Arc::new(SimHost::new(1_000));
    let gate = CapabilityGate::from_grants("root", [Grant::direct([Cap::Fs])]);
    Context::root_with_host(sim as Arc<dyn HostCaps>, gate)
}

fn hub_json_opener(
    hub: Arc<StorageService>,
    backup_stamp: Option<&'static str>,
) -> impl Fn(&str, KvUnitDescriptor) -> Result<Box<dyn DomainUnit>, HarnessError> + Send + Sync + 'static
{
    move |backend_name: &str, descriptor: KvUnitDescriptor| {
        let backend = hub
            .get_backend::<JsonStorageService>(backend_name)
            .map_err(StorageHubError::into_harness_error)?;
        match descriptor.layout {
            Some(UnitLayout::PerRecord) => {
                let mut unit = backend
                    .open_per_record(descriptor)
                    .map_err(StorageJsonError::into_harness_error)?;
                if let Some(stamp) = backup_stamp {
                    unit.set_backup_stamp(stamp)
                        .map_err(StorageJsonError::into_harness_error)?;
                }
                Ok(Box::new(unit) as Box<dyn DomainUnit>)
            }
            None | Some(UnitLayout::Single) => {
                let unit = backend
                    .open(descriptor)
                    .map_err(StorageJsonError::into_harness_error)?;
                Ok(Box::new(unit) as Box<dyn DomainUnit>)
            }
        }
    }
}

#[test]
fn three_plugin_e2e_hub_json_and_domain_roundtrip_and_disposal() {
    let dir = TempDir::new("three-plugins");
    let root = root_with_fs_grant();

    // 1. Mount storage hub (caps=[]).
    let hub = Arc::new(StorageService::new());
    let hub_fiber = root
        .plugin(StorageService::plugin(Arc::clone(&hub)))
        .expect("mount storage hub");

    // 2. Mount storage-json backend plugin (requires Cap::Fs).
    let json_svc = Arc::new(
        JsonStorageService::new(dir.path().join("store")).expect("create json storage service"),
    );
    let json_fiber = root
        .plugin_with_grants(
            JsonStorageService::plugin(Arc::clone(&json_svc)),
            [Grant::direct([Cap::Fs])],
        )
        .expect("mount storage-json plugin");

    // 3. Mount storage-domain plugin (caps=[], injects ['storage', 'storage.backend.json']).
    let domain_cfg = DomainFacilityConfig::new(JSON_BACKEND_NAME).expect("domain config");
    let facility = Arc::new(
        DomainFacility::new(domain_cfg, hub_json_opener(Arc::clone(&hub), None))
            .expect("create DomainFacility"),
    );
    let domain_fiber = root
        .plugin(DomainFacility::plugin(Arc::clone(&facility)))
        .expect("mount storage-domain plugin without grants");

    // 4. hub.form::<DomainFacility>('domain') and ctx.locate('storageDomain') are the same Arc.
    let located_hub = root
        .locate::<StorageService>(STORAGE_SERVICE_NAME)
        .expect("locate storage hub");
    let from_hub = located_hub
        .form::<DomainFacility>(DOMAIN_FORM_NAME)
        .expect("resolve domain form from hub");
    let from_ctx = root
        .locate::<DomainFacility>(STORAGE_DOMAIN_SERVICE_NAME)
        .expect("locate storageDomain from ctx");
    assert!(Arc::ptr_eq(&from_hub, &facility));
    assert!(Arc::ptr_eq(&from_ctx, &facility));
    assert!(Arc::ptr_eq(&from_hub, &from_ctx));

    // 5. Open a single-layout domain routed through hub -> JsonStorageService,
    //    write records + global, observe changed events, close, then reopen and read back.
    let events: Arc<Mutex<Vec<DomainChanged>>> = Arc::new(Mutex::new(Vec::new()));
    let events_ref = Arc::clone(&events);
    let _fac_listener = from_hub
        .on_changed(move |evt| {
            events_ref.lock().unwrap().push(evt.clone());
            Ok(())
        })
        .expect("register facility listener");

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

    let dom = from_hub.open(spec.clone()).expect("open single domain");
    assert_eq!(json_svc.open_unit_count(), 1);
    assert_eq!(
        dom.get_global().expect("initial global"),
        JsonValue::String("default_profile".into())
    );
    // Initial global was NOT materialized yet.
    assert!(!dir.path().join("store/workspace_prefs.json").exists());

    let prefs = dom.table("prefs").expect("prefs table");
    prefs
        .put("theme", JsonValue::String("solarized".into()))
        .expect("put theme");
    prefs
        .put("font_size", JsonValue::Int(14))
        .expect("put font_size");
    prefs
        .update("font_size", |v| match v {
            JsonValue::Int(n) => JsonValue::Int(n + 2),
            other => other.clone(),
        })
        .expect("update font_size");
    dom.set_global(JsonValue::String("work_profile".into()))
        .expect("set global");

    assert!(dir.path().join("store/workspace_prefs.json").exists());
    assert_eq!(events.lock().unwrap().len(), 4);

    // Close domain -> backend unit slot released; reopen reads back durable state from disk.
    dom.close();
    assert_eq!(json_svc.open_unit_count(), 0);
    assert_eq!(from_hub.open_count(), 0);

    let reopened = from_ctx.open(spec).expect("reopen domain");
    assert_eq!(json_svc.open_unit_count(), 1);
    assert_eq!(
        reopened.get("prefs", "theme").expect("read theme"),
        Some(JsonValue::String("solarized".into()))
    );
    assert_eq!(
        reopened.get("prefs", "font_size").expect("read font_size"),
        Some(JsonValue::Int(16))
    );
    assert_eq!(
        reopened.get_global().expect("read persisted global"),
        JsonValue::String("work_profile".into())
    );

    // 6. Dispose domain fiber -> form disappears, open domain closed, backend unit slot released.
    domain_fiber.dispose().expect("dispose storage-domain fiber");
    assert!(reopened.is_closed());
    assert_eq!(from_hub.open_count(), 0);
    assert_eq!(json_svc.open_unit_count(), 0);
    assert!(reopened
        .get("prefs", "theme")
        .unwrap_err()
        .found
        .contains("closed"));
    assert_eq!(
        hub.form::<DomainFacility>(DOMAIN_FORM_NAME)
            .unwrap_err()
            .code,
        StorageHubErrorCode::FormNotMounted
    );
    assert_eq!(
        root.locate::<DomainFacility>(STORAGE_DOMAIN_SERVICE_NAME)
            .unwrap_err()
            .code,
        ErrorCode::NotFound
    );

    // 7. Dispose storage-json fiber -> backend unregistered from hub & service removed & closed.
    json_fiber.dispose().expect("dispose storage-json fiber");
    assert!(hub.names().is_empty());
    assert_eq!(
        hub.get_backend::<JsonStorageService>(JSON_BACKEND_NAME)
            .unwrap_err()
            .code,
        StorageHubErrorCode::BackendNotFound
    );
    assert_eq!(
        root.locate::<JsonStorageService>(&storage_backend_service_key(JSON_BACKEND_NAME))
            .unwrap_err()
            .code,
        ErrorCode::NotFound
    );
    assert!(json_svc.is_closed());

    // 8. Dispose hub fiber.
    hub_fiber.dispose().expect("dispose storage hub fiber");
    assert!(hub.is_closed());
}

#[test]
fn per_record_domain_unit_supports_backup_and_skip_and_single_falls_back_to_reject() {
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

    let dir = TempDir::new("per-record-backup");
    let root = root_with_fs_grant();

    let hub = Arc::new(StorageService::new());
    let hub_fiber = root
        .plugin(StorageService::plugin(Arc::clone(&hub)))
        .expect("mount hub");

    let store_root = dir.path().join("store");
    let json_svc = Arc::new(JsonStorageService::new(&store_root).expect("new json svc"));
    let json_fiber = root
        .plugin_with_grants(
            JsonStorageService::plugin(Arc::clone(&json_svc)),
            [Grant::direct([Cap::Fs])],
        )
        .expect("mount json");

    let facility = Arc::new(
        DomainFacility::new(
            DomainFacilityConfig::new(JSON_BACKEND_NAME).unwrap(),
            hub_json_opener(Arc::clone(&hub), Some("202612300102")),
        )
        .unwrap(),
    );
    let domain_fiber = root
        .plugin(DomainFacility::plugin(Arc::clone(&facility)))
        .expect("mount domain");

    // Seed a per-record domain with one valid and one invalid record, then close.
    let pr_spec = DomainSpec {
        name: "cache_pr".to_owned(),
        version: 1,
        layout: Some(UnitLayout::PerRecord),
        compatible_versions: None,
        invalid_records: Some(InvalidRecordsPolicy::BackupAndSkip),
        global: Some(DomainGlobalSpec {
            accepts_null: false,
            initial: JsonValue::String("init".into()),
        }),
        tables: vec!["docs".to_owned()],
    };
    let seeded = facility.open(pr_spec.clone()).expect("open pr for seed");
    seeded
        .put("docs", "good_doc", JsonValue::String("ok".into()))
        .expect("put good_doc");
    seeded
        .put("docs", "bad_doc", JsonValue::Int(12345))
        .expect("put bad_doc");
    seeded.close();

    // Reopen with StringOnlyValidator -> PerRecordJsonUnit backs up bad_doc and skips it!
    let opened = facility
        .open_with_validator(pr_spec, &StringOnlyValidator)
        .expect("per-record backup-and-skip should succeed");
    assert_eq!(
        opened.get("docs", "good_doc").unwrap(),
        Some(JsonValue::String("ok".into()))
    );
    assert_eq!(opened.get("docs", "bad_doc").unwrap(), None);
    assert!(
        store_root
            .join("cache_pr/docs/bad_doc.json.bak.202612300102")
            .exists(),
        "bad_doc must be moved to backup file"
    );
    assert!(!store_root.join("cache_pr/docs/bad_doc.json").exists());
    opened.close();

    // Same pattern on single layout -> SingleJsonUnit does not support backup_record, so open rejects!
    let single_spec = DomainSpec {
        name: "cache_single".to_owned(),
        version: 1,
        layout: Some(UnitLayout::Single),
        compatible_versions: None,
        invalid_records: Some(InvalidRecordsPolicy::BackupAndSkip),
        global: None,
        tables: vec!["docs".to_owned()],
    };
    let seeded_s = facility
        .open(single_spec.clone())
        .expect("open single for seed");
    seeded_s
        .put("docs", "bad_doc", JsonValue::Int(999))
        .expect("put bad_doc single");
    seeded_s.close();

    let err = facility
        .open_with_validator(single_spec, &StringOnlyValidator)
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::CorruptLog);
    assert!(err.found.contains("invalid-record"));
    assert_eq!(
        json_svc.open_unit_count(),
        0,
        "failed open must close underlying SingleJsonUnit and release slot"
    );

    domain_fiber.dispose().expect("dispose domain");
    json_fiber.dispose().expect("dispose json");
    hub_fiber.dispose().expect("dispose hub");
}
