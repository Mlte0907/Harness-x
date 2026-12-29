use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use harness_cordis::{Context, Service};
use harness_storage::{
    declared_caps, storage_backend_service_key, StorageHubErrorCode, StorageService,
    MAX_HUB_NAME_BYTES, MAX_MOUNTED_FORMS, MAX_REGISTERED_BACKENDS, STORAGE_SERVICE_NAME,
};
use harness_types::ErrorCode;

#[derive(Debug)]
struct DummyBackendA {
    id: &'static str,
    closed: AtomicBool,
}

impl DummyBackendA {
    fn new(id: &'static str) -> Self {
        Self {
            id,
            closed: AtomicBool::new(false),
        }
    }
}

#[derive(Debug)]
struct DummyBackendB {
    tag: u64,
}

#[derive(Debug)]
struct DummyFormA {
    label: &'static str,
}

#[derive(Debug)]
struct DummyFormB {
    version: u32,
}

#[test]
fn hub_constants_caps_and_error_codes_match_contract() {
    assert_eq!(STORAGE_SERVICE_NAME, "storage");
    assert_eq!(storage_backend_service_key("json"), "storage.backend.json");
    assert_eq!(
        storage_backend_service_key("sqlite"),
        "storage.backend.sqlite"
    );
    assert!(declared_caps().is_empty());

    for code in StorageHubErrorCode::ALL {
        assert_eq!(StorageHubErrorCode::parse(code.as_str()), Some(code));
        assert_eq!(code.to_string(), code.as_str());
    }
    assert_eq!(StorageHubErrorCode::parse("unknown-code"), None);
}

#[test]
fn hub_plugin_mounts_without_grants_and_disposes_to_closed() {
    // Deny-all root context with zero Grants must still allow mounting the zero-IO hub.
    let root = Context::root();
    let hub = Arc::new(StorageService::new());
    assert_eq!(hub.name(), "storage");
    assert!(hub.check());
    assert!(!hub.is_closed());

    let fiber = root
        .plugin(StorageService::plugin(Arc::clone(&hub)))
        .expect("hub plugin mounts with empty declared_caps and no grants");

    let located = root
        .locate::<StorageService>(STORAGE_SERVICE_NAME)
        .expect("locate storage hub");
    assert!(Arc::ptr_eq(&located, &hub));
    assert!(located.check());

    // Dispose hub fiber -> hub closes, check becomes false, locate fails, register/mount rejected.
    fiber.dispose().expect("dispose hub fiber");
    assert!(hub.is_closed());
    assert!(!hub.check());

    let locate_err = root
        .locate::<StorageService>(STORAGE_SERVICE_NAME)
        .expect_err("hub must be gone after fiber dispose");
    assert_eq!(locate_err.code, ErrorCode::NotFound);

    let reg_err = hub
        .register_backend("json", Arc::new(DummyBackendA::new("a")))
        .expect_err("register after hub dispose must fail");
    assert_eq!(reg_err.code, StorageHubErrorCode::Closed);
    assert_eq!(reg_err.into_harness_error().code, ErrorCode::InvalidState);

    let mount_err = hub
        .mount_form("domain", Arc::new(DummyFormA { label: "d" }))
        .expect_err("mount after hub dispose must fail");
    assert_eq!(mount_err.code, StorageHubErrorCode::Closed);
}

#[test]
fn hub_manual_shutdown_hides_service_via_service_check() {
    let root = Context::root();
    let hub = Arc::new(StorageService::new());
    let fiber = root
        .plugin(StorageService::plugin(Arc::clone(&hub)))
        .expect("mount hub");

    assert!(root.locate::<StorageService>(STORAGE_SERVICE_NAME).is_ok());

    hub.shutdown();
    assert!(hub.is_closed());
    assert!(!hub.check());
    // Service::check() returning false hides the service from strict locate immediately.
    let err = root
        .locate::<StorageService>(STORAGE_SERVICE_NAME)
        .expect_err("strict locate must fail when Service::check() is false");
    assert_eq!(err.code, ErrorCode::NotFound);

    // Calling shutdown again and disposing fiber are both idempotent.
    hub.shutdown();
    fiber.dispose().expect("dispose after manual shutdown");
}

#[test]
fn backend_registry_coexistence_duplicates_not_found_type_mismatch_and_stale_guard() {
    let hub = StorageService::new();

    // Empty registry not-found reports `none`.
    let err_empty = hub
        .get_backend::<DummyBackendA>("json")
        .expect_err("missing backend on empty hub");
    assert_eq!(err_empty.code, StorageHubErrorCode::BackendNotFound);
    assert!(err_empty.found.contains("none"));
    assert_eq!(err_empty.into_harness_error().code, ErrorCode::NotFound);

    // Register two distinct backend types in unsorted order -> names() is sorted.
    let b_sqlite = Arc::new(DummyBackendB { tag: 7 });
    let b_json = Arc::new(DummyBackendA::new("json-1"));
    let g_sqlite = hub
        .register_backend("sqlite", Arc::clone(&b_sqlite))
        .expect("register sqlite");
    let g_json = hub
        .register_backend("json", Arc::clone(&b_json))
        .expect("register json");
    assert_eq!(g_json.name(), "json");
    assert_eq!(hub.names(), vec!["json".to_owned(), "sqlite".to_owned()]);

    // Both types resolve accurately.
    let got_json = hub
        .get_backend::<DummyBackendA>("json")
        .expect("get json");
    assert!(Arc::ptr_eq(&got_json, &b_json));
    assert_eq!(got_json.id, "json-1");
    let got_sqlite = hub
        .get_backend::<DummyBackendB>("sqlite")
        .expect("get sqlite");
    assert!(Arc::ptr_eq(&got_sqlite, &b_sqlite));
    assert_eq!(got_sqlite.tag, 7);

    // Not-found on non-empty registry includes registered names list.
    let err_missing = hub
        .get_backend::<DummyBackendA>("memory")
        .expect_err("missing backend on populated hub");
    assert_eq!(err_missing.code, StorageHubErrorCode::BackendNotFound);
    assert!(err_missing.found.contains("json, sqlite"));

    // Type mismatch fails structured without panic.
    let err_type = hub
        .get_backend::<DummyBackendB>("json")
        .expect_err("wrong type must fail cleanly");
    assert_eq!(err_type.code, StorageHubErrorCode::TypeMismatch);
    assert_eq!(err_type.into_harness_error().code, ErrorCode::InvalidInput);

    // Duplicate backend rejected without disturbing existing registration.
    let b_json_dup = Arc::new(DummyBackendA::new("json-dup"));
    let err_dup = hub
        .register_backend("json", Arc::clone(&b_json_dup))
        .expect_err("duplicate backend must fail");
    assert_eq!(err_dup.code, StorageHubErrorCode::DuplicateBackend);
    assert_eq!(err_dup.into_harness_error().code, ErrorCode::InvalidState);
    assert!(Arc::ptr_eq(
        &hub.get_backend::<DummyBackendA>("json").unwrap(),
        &b_json
    ));

    // Unregister does NOT close the backend, is idempotent, and stale guard never removes successor.
    assert!(g_json.unregister());
    assert!(!b_json.closed.load(Ordering::SeqCst));
    assert!(!g_json.unregister(), "repeat unregister must be idempotent");

    let b_json_2 = Arc::new(DummyBackendA::new("json-2"));
    let g_json_2 = hub
        .register_backend("json", Arc::clone(&b_json_2))
        .expect("re-register json");
    // Firing stale guard g_json must NOT remove b_json_2.
    assert!(!g_json.unregister());
    assert!(Arc::ptr_eq(
        &hub.get_backend::<DummyBackendA>("json").unwrap(),
        &b_json_2
    ));

    // Shutdown clears registry without closing backends; existing guards remain safe no-ops.
    hub.shutdown();
    assert!(hub.names().is_empty());
    assert!(!b_json_2.closed.load(Ordering::SeqCst));
    assert!(!g_json_2.unregister());
    assert!(!g_sqlite.unregister());
    hub.close();
}

#[test]
fn form_mount_get_duplicate_not_found_type_mismatch_and_stale_guard() {
    let hub = StorageService::new();

    let err_missing = hub
        .form::<DummyFormA>("domain")
        .expect_err("unmounted form");
    assert_eq!(err_missing.code, StorageHubErrorCode::FormNotMounted);
    assert_eq!(err_missing.into_harness_error().code, ErrorCode::NotFound);

    let f1 = Arc::new(DummyFormA { label: "domain-1" });
    let g1 = hub.mount_form("domain", Arc::clone(&f1)).expect("mount domain");
    assert_eq!(g1.name(), "domain");
    assert_eq!(hub.form_names(), vec!["domain".to_owned()]);

    let got = hub.form::<DummyFormA>("domain").expect("resolve domain");
    assert!(Arc::ptr_eq(&got, &f1));
    assert_eq!(got.label, "domain-1");

    let err_dup = hub
        .mount_form("domain", Arc::new(DummyFormA { label: "dup" }))
        .expect_err("duplicate mount");
    assert_eq!(err_dup.code, StorageHubErrorCode::DuplicateMount);
    assert_eq!(err_dup.into_harness_error().code, ErrorCode::InvalidState);

    let err_type = hub
        .form::<DummyFormB>("domain")
        .expect_err("type mismatch on form");
    assert_eq!(err_type.code, StorageHubErrorCode::TypeMismatch);

    // Unmount + remount + stale guard safety.
    assert!(g1.unmount());
    assert!(!g1.unmount(), "repeat unmount must be idempotent");
    let f2 = Arc::new(DummyFormB { version: 2 });
    let g2 = hub.mount_form("domain", Arc::clone(&f2)).expect("remount domain");
    assert!(!g1.unmount(), "stale form guard must not unmount successor");
    let got2 = hub.form::<DummyFormB>("domain").expect("resolve remounted domain");
    assert!(Arc::ptr_eq(&got2, &f2));
    assert_eq!(got2.version, 2);

    // Consuming close(self) clears forms and leaves existing guard safe.
    hub.close();
    assert!(!g2.unmount());
}

#[test]
fn hub_name_validation_and_capacity_limits_fail_closed() {
    let hub = StorageService::new();

    let too_long = "a".repeat(MAX_HUB_NAME_BYTES + 1);
    let invalid_names = [
        "",
        " ",
        " json",
        "json ",
        "a.b",
        "a:b",
        "../secret/path",
        "dir/file",
        "bad\0null",
        "non_ascii_π",
        too_long.as_str(),
    ];
    for bad in invalid_names {
        let err_b = hub
            .register_backend(bad, Arc::new(DummyBackendB { tag: 1 }))
            .expect_err("invalid backend name must fail");
        assert_eq!(err_b.code, StorageHubErrorCode::InvalidName);
        assert!(
            !format!("{err_b:?}").contains("../secret/path"),
            "Debug must not echo raw invalid name"
        );

        let err_g = hub
            .get_backend::<DummyBackendB>(bad)
            .expect_err("get_backend with invalid name must fail");
        assert_eq!(err_g.code, StorageHubErrorCode::InvalidName);

        let err_m = hub
            .mount_form(bad, Arc::new(DummyFormB { version: 1 }))
            .expect_err("mount_form with invalid name must fail");
        assert_eq!(err_m.code, StorageHubErrorCode::InvalidName);

        let err_f = hub
            .form::<DummyFormB>(bad)
            .expect_err("form with invalid name must fail");
        assert_eq!(err_f.code, StorageHubErrorCode::InvalidName);
    }

    // Fill backends up to MAX_REGISTERED_BACKENDS.
    let mut backend_guards = Vec::new();
    for i in 0..MAX_REGISTERED_BACKENDS {
        let g = hub
            .register_backend(&format!("b_{i}"), Arc::new(DummyBackendB { tag: i as u64 }))
            .expect("register within backend cap");
        backend_guards.push(g);
    }
    let err_cap_b = hub
        .register_backend("b_overflow", Arc::new(DummyBackendB { tag: 999 }))
        .expect_err("exceeding MAX_REGISTERED_BACKENDS must fail");
    assert_eq!(err_cap_b.code, StorageHubErrorCode::LimitExceeded);
    assert_eq!(err_cap_b.into_harness_error().code, ErrorCode::InvalidInput);

    // Unregistering one frees a slot.
    assert!(backend_guards[0].unregister());
    let g_extra_b = hub
        .register_backend("b_replacement", Arc::new(DummyBackendB { tag: 1000 }))
        .expect("slot freed after unregister");

    // Fill forms up to MAX_MOUNTED_FORMS.
    let mut form_guards = Vec::new();
    for i in 0..MAX_MOUNTED_FORMS {
        let g = hub
            .mount_form(&format!("f_{i}"), Arc::new(DummyFormB { version: i as u32 }))
            .expect("mount within form cap");
        form_guards.push(g);
    }
    let err_cap_f = hub
        .mount_form("f_overflow", Arc::new(DummyFormB { version: 999 }))
        .expect_err("exceeding MAX_MOUNTED_FORMS must fail");
    assert_eq!(err_cap_f.code, StorageHubErrorCode::LimitExceeded);

    // Unmounting one frees a slot.
    assert!(form_guards[0].unmount());
    let g_extra_f = hub
        .mount_form("f_replacement", Arc::new(DummyFormB { version: 1000 }))
        .expect("form slot freed after unmount");

    // Debug prints counts only.
    let dbg_str = format!("{hub:?}");
    assert!(dbg_str.contains("StorageService"));
    assert!(dbg_str.contains("backends_len"));
    assert!(dbg_str.contains("forms_len"));

    hub.close();
    assert!(!g_extra_b.unregister());
    assert!(!g_extra_f.unmount());
}
