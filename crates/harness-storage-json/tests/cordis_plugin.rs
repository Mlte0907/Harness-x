use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

use harness_caps::{Cap, CapabilityGate, Grant, HostCaps, SimHost};
use harness_cordis::{Context, Service};
use harness_storage::{
    storage_backend_service_key, StorageHubErrorCode, StorageService, STORAGE_SERVICE_NAME,
};
use harness_storage_domain::{KvUnitDescriptor, UnitLayout};
use harness_storage_json::{
    declared_caps, JsonStorageService, StorageJsonErrorCode, JSON_BACKEND_NAME,
    STORAGE_JSON_INJECT, STORAGE_JSON_PLUGIN_NAME,
};
use harness_types::{ErrorCode, JsonValue};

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
            "harness-storage-json-cordis-{label}-{pid}-{nanos:x}-{seq:x}"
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

fn root_with_fs_grant() -> Context {
    let sim = Arc::new(SimHost::new(1_000));
    let gate = CapabilityGate::from_grants("root", [Grant::direct([Cap::Fs, Cap::Clock])]);
    Context::root_with_host(sim as Arc<dyn HostCaps>, gate)
}

fn single_descriptor(name: &str) -> KvUnitDescriptor {
    KvUnitDescriptor {
        name: name.into(),
        version: 1,
        tables: vec!["items".into()],
        has_global: true,
        layout: Some(UnitLayout::Single),
        compatible_versions: None,
    }
}

fn per_record_descriptor(name: &str) -> KvUnitDescriptor {
    KvUnitDescriptor {
        name: name.into(),
        version: 1,
        tables: vec!["records".into()],
        has_global: true,
        layout: Some(UnitLayout::PerRecord),
        compatible_versions: None,
    }
}

#[test]
fn plugin_constants_and_service_debug_redaction() {
    assert_eq!(STORAGE_JSON_PLUGIN_NAME, "storage-json");
    assert_eq!(JSON_BACKEND_NAME, "json");
    assert_eq!(STORAGE_JSON_INJECT, ["storage"]);
    assert_eq!(declared_caps(), vec![Cap::Fs]);

    // Explicit root rejects empty path.
    let err = JsonStorageService::new("").expect_err("empty root must fail");
    assert_eq!(err.code, StorageJsonErrorCode::InvalidInput);

    let dir = TempDir::new("debug-redact");
    let root = dir.path().join("secret-storage-root-marker");
    let svc = JsonStorageService::new(&root).expect("construct service");
    assert_eq!(svc.root(), root.as_path());
    assert_eq!(svc.open_unit_count(), 0);
    assert!(!svc.is_closed());

    let dbg_open = format!("{svc:?}");
    assert!(dbg_open.contains("root_bytes"));
    assert!(dbg_open.contains("open_units_len: 0"));
    assert!(dbg_open.contains("closed: false"));
    assert!(
        !dbg_open.contains("secret-storage-root-marker"),
        "Debug must not leak full root path"
    );

    svc.shutdown();
    assert!(svc.is_closed());
    let dbg_closed = format!("{svc:?}");
    assert!(dbg_closed.contains("closed: true"));
    assert!(!dbg_closed.contains("secret-storage-root-marker"));
    svc.close();
}

#[test]
fn json_service_delegates_open_errors_and_enforces_closed_state() {
    let dir = TempDir::new("delegate");
    let svc = JsonStorageService::new(dir.path().join("store")).expect("new service");

    // Layout mismatch and invalid descriptor propagate existing JsonStorageBackend errors.
    let err_layout = svc
        .open(per_record_descriptor("pr_bad"))
        .expect_err("open() rejects per-record layout");
    assert_eq!(err_layout.code, StorageJsonErrorCode::UnsupportedLayout);

    let err_pr_layout = svc
        .open_per_record(single_descriptor("s_bad"))
        .expect_err("open_per_record() rejects single layout");
    assert_eq!(err_pr_layout.code, StorageJsonErrorCode::UnsupportedLayout);

    let err_invalid = svc
        .open(single_descriptor("INVALID-NAME"))
        .expect_err("invalid descriptor rejected");
    assert_eq!(err_invalid.code, StorageJsonErrorCode::MalformedMedium);

    // Open single + per-record units and verify duplicate-open rejection and open count.
    let mut u_single = svc.open(single_descriptor("u_single")).expect("open single");
    let mut u_pr = svc
        .open_per_record(per_record_descriptor("u_pr"))
        .expect("open per-record");
    assert_eq!(svc.open_unit_count(), 2);

    let err_dup = svc
        .open(single_descriptor("u_single"))
        .expect_err("duplicate open rejected");
    assert_eq!(err_dup.code, StorageJsonErrorCode::AlreadyOpen);

    u_single
        .put_record("items", "k1", JsonValue::String("v1".into()))
        .expect("put single");
    u_pr.put_record("records", "r1", JsonValue::Int(42))
        .expect("put per-record");

    // Idempotent shutdown closes backend; open units and future opens report Closed.
    svc.shutdown();
    svc.shutdown();
    assert!(svc.is_closed());
    assert_eq!(svc.open_unit_count(), 0);

    let err_open_after = svc
        .open(single_descriptor("u_after"))
        .expect_err("open after shutdown must fail");
    assert_eq!(err_open_after.code, StorageJsonErrorCode::Closed);

    let err_pr_after = svc
        .open_per_record(per_record_descriptor("u_pr_after"))
        .expect_err("open_per_record after shutdown must fail");
    assert_eq!(err_pr_after.code, StorageJsonErrorCode::Closed);

    assert_eq!(
        u_single.load_all().expect_err("single unit closed").code,
        StorageJsonErrorCode::Closed
    );
    assert_eq!(
        u_pr.load_all().expect_err("per-record unit closed").code,
        StorageJsonErrorCode::Closed
    );

    u_single.close();
    u_pr.close();
    svc.close();
}

#[test]
fn cordis_mount_enforces_fs_grant_and_storage_inject_dependency() {
    let dir = TempDir::new("grants-inject");
    let root = root_with_fs_grant();

    // 1. Missing storage hub -> inject unsatisfied, fails before apply, service stays open.
    let svc_no_hub = Arc::new(JsonStorageService::new(dir.path().join("no_hub")).unwrap());
    let err_no_hub = root
        .plugin_with_grants(
            JsonStorageService::plugin(Arc::clone(&svc_no_hub)),
            [Grant::direct([Cap::Fs])],
        )
        .expect_err("mounting storage-json without storage hub must fail");
    assert_eq!(err_no_hub.code, ErrorCode::NotFound);
    assert!(!svc_no_hub.is_closed());
    assert!(!root.has(&storage_backend_service_key("json")).unwrap());

    // Mount hub now (no grants needed).
    let hub = Arc::new(StorageService::new());
    let hub_fiber = root
        .plugin(StorageService::plugin(Arc::clone(&hub)))
        .expect("mount hub without grants");

    // 2. Missing Cap::Fs grant (default caps=[]) -> rejected by Invariant #2.
    let svc_no_grant = Arc::new(JsonStorageService::new(dir.path().join("no_grant")).unwrap());
    let err_no_grant = root
        .plugin(JsonStorageService::plugin(Arc::clone(&svc_no_grant)))
        .expect_err("storage-json without Cap::Fs grant must fail");
    assert_eq!(err_no_grant.code, ErrorCode::CapabilityDenied);
    assert!(!svc_no_grant.is_closed());
    assert!(hub.names().is_empty());

    // 3. Wrong capability grant (Cap::Clock instead of Cap::Fs) -> still rejected.
    let err_wrong_grant = root
        .plugin_with_grants(
            JsonStorageService::plugin(Arc::clone(&svc_no_grant)),
            [Grant::direct([Cap::Clock])],
        )
        .expect_err("storage-json with only Cap::Clock must fail");
    assert_eq!(err_wrong_grant.code, ErrorCode::CapabilityDenied);
    assert!(!svc_no_grant.is_closed());
    assert!(hub.names().is_empty());

    // 4. Mounting an already-closed JsonStorageService fails closed without registering.
    let svc_closed = Arc::new(JsonStorageService::new(dir.path().join("closed")).unwrap());
    svc_closed.shutdown();
    let err_closed = root
        .plugin_with_grants(
            JsonStorageService::plugin(Arc::clone(&svc_closed)),
            [Grant::direct([Cap::Fs])],
        )
        .expect_err("mounting closed JsonStorageService must fail");
    assert_eq!(err_closed.code, ErrorCode::InvalidState);
    assert!(hub.names().is_empty());
    assert!(!root.has(&storage_backend_service_key("json")).unwrap());

    svc_no_hub.shutdown();
    svc_no_grant.shutdown();
    hub_fiber.dispose().expect("dispose hub");
}

#[test]
fn cordis_e2e_hub_and_json_roundtrip_duplicate_and_disposal_lifecycle() {
    let dir = TempDir::new("e2e");
    let root = root_with_fs_grant();

    // 1. Mount hub + json plugins.
    let hub = Arc::new(StorageService::new());
    let hub_fiber = root
        .plugin(StorageService::plugin(Arc::clone(&hub)))
        .expect("mount hub");

    let store_root = dir.path().join("json_store");
    let json_svc = Arc::new(JsonStorageService::new(&store_root).expect("create json service"));
    let json_fiber = root
        .plugin_with_grants(
            JsonStorageService::plugin(Arc::clone(&json_svc)),
            [Grant::direct([Cap::Fs])],
        )
        .expect("mount json plugin with Cap::Fs");

    // 2. Hub get_backend('json') and ctx locate('storage.backend.json') return the exact same Arc.
    let located_hub = root
        .locate::<StorageService>(STORAGE_SERVICE_NAME)
        .expect("locate hub");
    assert!(Arc::ptr_eq(&located_hub, &hub));
    assert_eq!(located_hub.names(), vec!["json".to_owned()]);

    let from_hub = located_hub
        .get_backend::<JsonStorageService>(JSON_BACKEND_NAME)
        .expect("resolve json backend from hub");
    let from_cordis = root
        .locate::<JsonStorageService>(&storage_backend_service_key(JSON_BACKEND_NAME))
        .expect("locate storage.backend.json");
    assert!(Arc::ptr_eq(&from_hub, &json_svc));
    assert!(Arc::ptr_eq(&from_cordis, &json_svc));
    assert!(Arc::ptr_eq(&from_hub, &from_cordis));

    // 3. Open a single-layout unit, write/read round-trip, close and reopen to prove durability.
    let mut unit = from_hub
        .open(single_descriptor("prefs"))
        .expect("open prefs unit");
    unit.put_record("items", "theme", JsonValue::String("dark".into()))
        .expect("put theme");
    unit.set_global(JsonValue::Int(2)).expect("set global");
    let snap = unit.load_all().expect("load_all");
    assert_eq!(
        snap.tables.get("items").and_then(|t| t.get("theme")),
        Some(&JsonValue::String("dark".into()))
    );
    assert_eq!(snap.global, JsonValue::Int(2));
    unit.close();

    // Reopen via Cordis-located handle and keep open across fiber disposal.
    let live_unit = from_cordis
        .open(single_descriptor("prefs"))
        .expect("reopen prefs unit");
    let persisted = live_unit.load_all().expect("load persisted");
    assert_eq!(
        persisted.tables.get("items").and_then(|t| t.get("theme")),
        Some(&JsonValue::String("dark".into()))
    );
    assert_eq!(persisted.global, JsonValue::Int(2));

    // 4. Mounting a second json plugin fails with duplicate-backend:
    //    first registration untouched, failing service NOT closed.
    let json_svc_2 = Arc::new(
        JsonStorageService::new(dir.path().join("json_store_2")).expect("create second json svc"),
    );
    let dup_err = root
        .plugin_with_grants(
            JsonStorageService::plugin(Arc::clone(&json_svc_2)),
            [Grant::direct([Cap::Fs])],
        )
        .expect_err("second json plugin must fail duplicate-backend");
    assert_eq!(dup_err.code, ErrorCode::InvalidState);
    assert!(dup_err.found.contains("already registered"));
    assert!(
        !json_svc_2.is_closed(),
        "failing duplicate plugin must not close its JsonStorageService"
    );
    // First backend remains registered & provided untouched.
    assert!(Arc::ptr_eq(
        &hub.get_backend::<JsonStorageService>("json").unwrap(),
        &json_svc
    ));
    assert!(Arc::ptr_eq(
        &root
            .locate::<JsonStorageService>("storage.backend.json")
            .unwrap(),
        &json_svc
    ));

    // 5. Dispose first json fiber -> unregistered from hub, removed from Cordis, service closed,
    //    open() rejected, previously opened unit observes Closed.
    json_fiber.dispose().expect("dispose json fiber");
    assert!(hub.names().is_empty());
    let missing_err = hub
        .get_backend::<JsonStorageService>("json")
        .expect_err("json must be unregistered after dispose");
    assert_eq!(missing_err.code, StorageHubErrorCode::BackendNotFound);
    assert!(missing_err.found.contains("none"));
    assert_eq!(
        root.locate::<JsonStorageService>("storage.backend.json")
            .expect_err("storage.backend.json must be removed")
            .code,
        ErrorCode::NotFound
    );
    assert!(json_svc.is_closed());
    assert_eq!(
        json_svc
            .open(single_descriptor("after_dispose"))
            .expect_err("open after dispose must fail")
            .code,
        StorageJsonErrorCode::Closed
    );
    assert_eq!(
        live_unit
            .load_all()
            .expect_err("previously opened unit must see Closed")
            .code,
        StorageJsonErrorCode::Closed
    );
    live_unit.close();

    // 6. Now the second (unclosed) json service can mount cleanly onto the same hub.
    let json_fiber_2 = root
        .plugin_with_grants(
            JsonStorageService::plugin(Arc::clone(&json_svc_2)),
            [Grant::direct([Cap::Fs])],
        )
        .expect("mount second json service after first disposed");
    assert_eq!(hub.names(), vec!["json".to_owned()]);
    assert!(Arc::ptr_eq(
        &hub.get_backend::<JsonStorageService>("json").unwrap(),
        &json_svc_2
    ));

    // 7. Dispose hub fiber first -> hub closed, check=false, register/mount rejected.
    //    Disposing json_fiber_2 afterwards still cleanly shuts down json_svc_2 without panic.
    hub_fiber.dispose().expect("dispose hub fiber");
    assert!(hub.is_closed());
    assert!(!hub.check());
    assert_eq!(
        hub.register_backend("another", Arc::clone(&json_svc_2))
            .expect_err("register after hub dispose")
            .code,
        StorageHubErrorCode::Closed
    );
    assert!(
        !json_svc_2.is_closed(),
        "hub shutdown must not close owning plugin's backend"
    );

    json_fiber_2
        .dispose()
        .expect("dispose json fiber after hub already disposed");
    assert!(json_svc_2.is_closed());
}

#[test]
fn cordis_e2e_per_record_layout_roundtrip_and_post_dispose_closed() {
    let dir = TempDir::new("e2e-per-record");
    let root = root_with_fs_grant();

    let hub = Arc::new(StorageService::new());
    let hub_fiber = root
        .plugin(StorageService::plugin(Arc::clone(&hub)))
        .expect("mount hub");

    let json_svc =
        Arc::new(JsonStorageService::new(dir.path().join("pr_store")).expect("new json svc"));
    let json_fiber = root
        .plugin_with_grants(
            JsonStorageService::plugin(Arc::clone(&json_svc)),
            [Grant::direct([Cap::Fs])],
        )
        .expect("mount json plugin");

    let backend = hub
        .get_backend::<JsonStorageService>(JSON_BACKEND_NAME)
        .expect("get json backend");
    let mut unit = backend
        .open_per_record(per_record_descriptor("entries"))
        .expect("open per-record unit");
    unit.put_record("records", "rec_1", JsonValue::String("hello".into()))
        .expect("put per-record");
    unit.set_global(JsonValue::Bool(true))
        .expect("set per-record global");

    let snap = unit.load_all().expect("load_all per-record");
    assert_eq!(
        snap.tables.get("records").and_then(|t| t.get("rec_1")),
        Some(&JsonValue::String("hello".into()))
    );
    assert_eq!(snap.global, JsonValue::Bool(true));

    json_fiber.dispose().expect("dispose json fiber");
    assert!(hub.names().is_empty());
    assert!(json_svc.is_closed());
    assert_eq!(
        unit.load_all()
            .expect_err("per-record unit must fail Closed after fiber dispose")
            .code,
        StorageJsonErrorCode::Closed
    );

    unit.close();
    hub_fiber.dispose().expect("dispose hub fiber");
}
