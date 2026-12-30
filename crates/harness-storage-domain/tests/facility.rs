use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use harness_caps::{Cap, CapabilityGate, Grant, HostCaps, SimHost};
use harness_cordis::{Context, Plugin, Service};
use harness_storage::{
    storage_backend_service_key, StorageHubErrorCode, StorageService, STORAGE_SERVICE_NAME,
};
use harness_storage_domain::{
    declared_caps, domain_unknown_state_error, DomainChanged, DomainError, DomainErrorCode,
    DomainFacility, DomainFacilityConfig, DomainGlobalSpec, DomainSnapshot, DomainSpec, DomainUnit,
    DomainValidator, InvalidRecordsPolicy, KvUnitDescriptor, DOMAIN_FORM_NAME,
    MAX_CHANGED_LISTENERS, MAX_DOMAIN_ROUTES, MAX_OPEN_DOMAINS, STORAGE_DOMAIN_PLUGIN_NAME,
    STORAGE_DOMAIN_SERVICE_NAME,
};
use harness_types::{ErrorCode, HarnessError, JsonValue};

fn test_root() -> Context {
    let sim = Arc::new(SimHost::new(1_000));
    let gate = CapabilityGate::from_grants("root", [Grant::direct([Cap::Fs])]);
    Context::root_with_host(sim as Arc<dyn HostCaps>, gate)
}

fn spec_with_global(name: &str, tables: &[&str], initial: JsonValue) -> DomainSpec {
    DomainSpec {
        name: name.to_owned(),
        version: 1,
        layout: None,
        compatible_versions: None,
        invalid_records: None,
        global: Some(DomainGlobalSpec {
            accepts_null: false,
            initial,
        }),
        tables: tables.iter().map(|s| (*s).to_owned()).collect(),
    }
}

fn spec_no_global(name: &str, tables: &[&str]) -> DomainSpec {
    DomainSpec {
        name: name.to_owned(),
        version: 1,
        layout: None,
        compatible_versions: None,
        invalid_records: None,
        global: None,
        tables: tables.iter().map(|s| (*s).to_owned()).collect(),
    }
}

#[derive(Default)]
struct MockUnitState {
    snapshot: DomainSnapshot,
    puts: usize,
    deletes: usize,
    delete_batches: usize,
    global_sets: usize,
    backups: Vec<(String, String)>,
    closed: bool,
    fail_load: Option<HarnessError>,
    fail_put: Option<HarnessError>,
    fail_delete: Option<HarnessError>,
    fail_delete_batch: Option<HarnessError>,
    fail_set_global: Option<HarnessError>,
    supports_backup: bool,
    panic_on_load: bool,
    panic_on_put: bool,
    on_close_hook: Option<Box<dyn FnOnce() + Send>>,
}

struct MockUnit {
    state: Arc<Mutex<MockUnitState>>,
}

impl MockUnit {
    fn new(state: Arc<Mutex<MockUnitState>>) -> Self {
        Self { state }
    }
}

impl DomainUnit for MockUnit {
    fn load_all(&self) -> Result<DomainSnapshot, HarnessError> {
        let should_panic = {
            let state = self
                .state
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            state.panic_on_load
        };
        if should_panic {
            panic!("mock unit load_all panic");
        }
        let state = self
            .state
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        if let Some(err) = &state.fail_load {
            return Err(err.clone());
        }
        Ok(state.snapshot.clone())
    }

    fn put_record(&mut self, table: &str, key: &str, value: JsonValue) -> Result<(), HarnessError> {
        let should_panic = {
            let state = self
                .state
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            state.panic_on_put
        };
        if should_panic {
            panic!("mock unit put_record panic");
        }
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        if let Some(err) = &state.fail_put {
            return Err(err.clone());
        }
        state.puts += 1;
        state
            .snapshot
            .tables
            .entry(table.to_owned())
            .or_default()
            .insert(key.to_owned(), value);
        Ok(())
    }

    fn delete_record(&mut self, table: &str, key: &str) -> Result<(), HarnessError> {
        let mut state = self.state.lock().unwrap();
        if let Some(err) = &state.fail_delete {
            return Err(err.clone());
        }
        state.deletes += 1;
        if let Some(t) = state.snapshot.tables.get_mut(table) {
            t.remove(key);
        }
        Ok(())
    }

    fn delete_records(&mut self, table: &str, keys: &[String]) -> Result<(), HarnessError> {
        let mut state = self.state.lock().unwrap();
        if let Some(err) = &state.fail_delete_batch {
            return Err(err.clone());
        }
        state.delete_batches += 1;
        if let Some(t) = state.snapshot.tables.get_mut(table) {
            for k in keys {
                t.remove(k);
            }
        }
        Ok(())
    }

    fn set_global(&mut self, value: JsonValue) -> Result<(), HarnessError> {
        let mut state = self.state.lock().unwrap();
        if let Some(err) = &state.fail_set_global {
            return Err(err.clone());
        }
        state.global_sets += 1;
        state.snapshot.global = Some(value);
        Ok(())
    }

    fn backup_record(&mut self, table: &str, key: &str) -> Result<Option<String>, HarnessError> {
        let mut state = self.state.lock().unwrap();
        if !state.supports_backup {
            return Ok(None);
        }
        state.backups.push((table.to_owned(), key.to_owned()));
        if let Some(t) = state.snapshot.tables.get_mut(table) {
            t.remove(key);
        }
        Ok(Some(format!("{table}/{key}.json.bak.000000000000")))
    }

    fn close(self: Box<Self>) {
        let hook = {
            let mut state = self.state.lock().unwrap();
            state.closed = true;
            state.on_close_hook.take()
        };
        if let Some(h) = hook {
            h();
        }
    }
}

#[test]
fn config_constants_validation_routing_and_service_keys() {
    assert_eq!(STORAGE_DOMAIN_PLUGIN_NAME, "storage-domain");
    assert_eq!(DOMAIN_FORM_NAME, "domain");
    assert_eq!(STORAGE_DOMAIN_SERVICE_NAME, "storageDomain");
    assert!(declared_caps().is_empty());

    // Reject empty, oversized, or disallowed backend names.
    assert_eq!(
        DomainFacilityConfig::new("").unwrap_err().code,
        ErrorCode::InvalidInput
    );
    assert_eq!(
        DomainFacilityConfig::new("bad.name").unwrap_err().code,
        ErrorCode::InvalidInput
    );
    assert_eq!(
        DomainFacilityConfig::new("bad:name").unwrap_err().code,
        ErrorCode::InvalidInput
    );
    assert_eq!(
        DomainFacilityConfig::new("a".repeat(200)).unwrap_err().code,
        ErrorCode::InvalidInput
    );

    // Reject bad route domain or backend names.
    assert_eq!(
        DomainFacilityConfig::new("json")
            .unwrap()
            .with_route("BadDomain", "sqlite")
            .unwrap_err()
            .code,
        ErrorCode::InvalidInput
    );
    assert_eq!(
        DomainFacilityConfig::new("json")
            .unwrap()
            .with_route("sessions", "bad backend")
            .unwrap_err()
            .code,
        ErrorCode::InvalidInput
    );

    // Reject routes exceeding MAX_DOMAIN_ROUTES.
    let mut oversized_routes = BTreeMap::new();
    for i in 0..=MAX_DOMAIN_ROUTES {
        oversized_routes.insert(format!("dom_{i}"), "json".to_owned());
    }
    let bad_cfg = DomainFacilityConfig {
        backend: "json".to_owned(),
        routes: oversized_routes,
    };
    assert_eq!(bad_cfg.validate().unwrap_err().code, ErrorCode::InvalidInput);

    // Valid routing & deduplicated deterministic backend_service_keys.
    let cfg = DomainFacilityConfig::new("json")
        .unwrap()
        .with_route("zeta", "sqlite")
        .unwrap()
        .with_route("alpha", "json")
        .unwrap()
        .with_route("beta", "alpha_store")
        .unwrap();
    assert_eq!(cfg.route_for("zeta"), "sqlite");
    assert_eq!(cfg.route_for("alpha"), "json");
    assert_eq!(cfg.route_for("beta"), "alpha_store");
    assert_eq!(cfg.route_for("unrouted"), "json");
    assert_eq!(
        cfg.backend_service_keys(),
        vec![
            "storage.backend.alpha_store".to_owned(),
            "storage.backend.json".to_owned(),
            "storage.backend.sqlite".to_owned(),
        ]
    );
}

#[test]
fn facility_open_routing_reservation_cleanup_and_limits() {
    let seen_routes: Arc<Mutex<Vec<(String, String)>>> = Arc::new(Mutex::new(Vec::new()));
    let fail_once = Arc::new(AtomicBool::new(true));
    let load_fail_state = Arc::new(Mutex::new(MockUnitState {
        fail_load: Some(HarnessError::new(
            ErrorCode::CorruptLog,
            "valid unit",
            "corrupt",
            "test",
            "fix",
        )),
        ..Default::default()
    }));
    let panic_opener_once = Arc::new(AtomicBool::new(true));

    let cfg = DomainFacilityConfig::new("json")
        .unwrap()
        .with_route("special", "sqlite")
        .unwrap();

    let routes_ref = Arc::clone(&seen_routes);
    let fail_once_ref = Arc::clone(&fail_once);
    let load_fail_ref = Arc::clone(&load_fail_state);
    let panic_ref = Arc::clone(&panic_opener_once);
    let facility = DomainFacility::new(cfg, move |backend, desc: KvUnitDescriptor| {
        routes_ref
            .lock()
            .unwrap()
            .push((backend.to_owned(), desc.name.clone()));
        if desc.name == "fail_opener" && fail_once_ref.swap(false, Ordering::AcqRel) {
            return Err(DomainError::new(
                DomainErrorCode::FacetUnsupported,
                "no kv facet",
                "test::opener",
                "use a kv backend",
            )
            .into_harness_error());
        }
        if desc.name == "panic_opener" && panic_ref.swap(false, Ordering::AcqRel) {
            panic!("opener exploded");
        }
        if desc.name == "fail_load" {
            return Ok(Box::new(MockUnit::new(Arc::clone(&load_fail_ref))));
        }
        Ok(Box::new(MockUnit::new(Arc::new(Mutex::new(
            MockUnitState::default(),
        )))))
    })
    .unwrap();

    // 1. Invalid spec rejected by define_domain before calling opener.
    let mut bad_spec = spec_no_global("BAD_NAME", &["t"]);
    assert_eq!(
        facility.open(bad_spec.clone()).unwrap_err().code,
        ErrorCode::InvalidInput
    );
    bad_spec.name = "good_name".to_owned();
    bad_spec.global = Some(DomainGlobalSpec {
        accepts_null: true,
        initial: JsonValue::Int(0),
    });
    assert_eq!(
        facility.open(bad_spec).unwrap_err().code,
        ErrorCode::InvalidInput
    );
    assert!(seen_routes.lock().unwrap().is_empty());

    // 2. Opener failure releases reservation so retry succeeds.
    let err = facility
        .open(spec_no_global("fail_opener", &["t"]))
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::InvalidInput);
    assert!(err.found.contains("facet-unsupported"));
    let retry_ok = facility.open(spec_no_global("fail_opener", &["t"])).unwrap();
    retry_ok.close();

    // 3. Opener panic is isolated and releases reservation so retry succeeds.
    let err_panic = facility
        .open(spec_no_global("panic_opener", &["t"]))
        .unwrap_err();
    assert_eq!(err_panic.code, ErrorCode::EffectFailed);
    let retry_panic = facility
        .open(spec_no_global("panic_opener", &["t"]))
        .unwrap();
    retry_panic.close();

    // 4. load_all failure closes the opened unit and releases reservation.
    let err_load = facility
        .open(spec_no_global("fail_load", &["t"]))
        .unwrap_err();
    assert_eq!(err_load.code, ErrorCode::CorruptLog);
    assert!(
        load_fail_state.lock().unwrap().closed,
        "unit must be closed on load_all failure"
    );
    load_fail_state.lock().unwrap().fail_load = None;
    load_fail_state.lock().unwrap().closed = false;
    let recovered = facility.open(spec_no_global("fail_load", &["t"])).unwrap();
    recovered.close();

    // 5. Routing + already-open rejection + get() + deterministic open_names().
    let d_z = facility.open(spec_no_global("zeta", &["t"])).unwrap();
    let d_s = facility.open(spec_no_global("special", &["t"])).unwrap();
    let err_dup = facility.open(spec_no_global("special", &["t"])).unwrap_err();
    assert_eq!(err_dup.code, ErrorCode::InvalidState);
    assert!(err_dup.found.contains("already-open"));

    assert_eq!(
        facility.open_names(),
        vec!["special".to_owned(), "zeta".to_owned()]
    );
    assert_eq!(facility.open_count(), 2);
    assert!(facility.get("special").is_some());
    assert!(facility.get("missing").is_none());
    assert!(facility.get("INVALID").is_none());

    // Verify routes passed to opener.
    let routes = seen_routes.lock().unwrap();
    assert!(routes.contains(&("json".to_owned(), "zeta".to_owned())));
    assert!(routes.contains(&("sqlite".to_owned(), "special".to_owned())));
    drop(routes);

    d_z.close();
    d_s.close();
    assert_eq!(facility.open_count(), 0);
    facility.close();
}

#[test]
fn facility_open_enforces_max_open_domains() {
    let cfg = DomainFacilityConfig::new("json").unwrap();
    let facility = DomainFacility::new(cfg, |_b, _d| {
        Ok(Box::new(MockUnit::new(Arc::new(Mutex::new(
            MockUnitState::default(),
        )))))
    })
    .unwrap();

    let mut handles = Vec::with_capacity(MAX_OPEN_DOMAINS);
    for i in 0..MAX_OPEN_DOMAINS {
        handles.push(
            facility
                .open(spec_no_global(&format!("d_{i}"), &["t"]))
                .unwrap(),
        );
    }
    let err = facility
        .open(spec_no_global("d_overflow", &["t"]))
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::InvalidState);

    // close_all releases every open domain and allows reopening.
    facility.close_all();
    assert_eq!(facility.open_count(), 0);
    assert!(handles[0].is_closed());
    let reopened = facility.open(spec_no_global("d_0", &["t"])).unwrap();
    reopened.close();
    facility.close();
}

#[test]
fn open_filters_undeclared_tables_serves_initial_global_and_runs_validator_backup_and_skip() {
    struct PositiveIntValidator;
    impl DomainValidator for PositiveIntValidator {
        fn validate_record(
            &self,
            _table: &str,
            _key: &str,
            value: JsonValue,
        ) -> Result<JsonValue, HarnessError> {
            match value {
                JsonValue::Int(n) if n > 0 => Ok(JsonValue::Int(n)),
                _ => Err(HarnessError::new(
                    ErrorCode::InvalidInput,
                    "positive int",
                    "non-positive",
                    "test::validator",
                    "fix",
                )),
            }
        }

        fn validate_global(&self, value: JsonValue) -> Result<JsonValue, HarnessError> {
            match value {
                JsonValue::Int(n) if n > 0 => Ok(JsonValue::Int(n)),
                _ => Err(HarnessError::new(
                    ErrorCode::InvalidInput,
                    "positive global int",
                    "bad global",
                    "test::validator",
                    "fix",
                )),
            }
        }
    }

    let mut initial_tables = BTreeMap::new();
    let mut items = BTreeMap::new();
    items.insert("good".to_owned(), JsonValue::Int(7));
    items.insert("bad".to_owned(), JsonValue::Int(-1));
    initial_tables.insert("items".to_owned(), items);
    let mut extra = BTreeMap::new();
    extra.insert("x".to_owned(), JsonValue::Int(99));
    initial_tables.insert("undeclared_table".to_owned(), extra);

    let unit_state = Arc::new(Mutex::new(MockUnitState {
        snapshot: DomainSnapshot {
            tables: initial_tables,
            global: None,
        },
        supports_backup: false,
        ..Default::default()
    }));

    let cfg = DomainFacilityConfig::new("json").unwrap();
    let unit_ref = Arc::clone(&unit_state);
    let facility = DomainFacility::new(cfg, move |_b, _d| {
        Ok(Box::new(MockUnit::new(Arc::clone(&unit_ref))))
    })
    .unwrap();

    // 1. Without backup support, backup-and-skip falls back to rejecting invalid-record and closes unit.
    let mut spec = spec_with_global("cache", &["items"], JsonValue::Int(42));
    spec.invalid_records = Some(InvalidRecordsPolicy::BackupAndSkip);
    let err = facility
        .open_with_validator(spec.clone(), &PositiveIntValidator)
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::CorruptLog);
    assert!(err.found.contains("invalid-record"));
    assert!(unit_state.lock().unwrap().closed);

    // 2. With backup support enabled, bad record is backed up & skipped, undeclared table ignored,
    //    and absent global serves `initial` without writing to unit.
    {
        let mut s = unit_state.lock().unwrap();
        s.closed = false;
        s.supports_backup = true;
    }
    let dom = facility
        .open_with_validator(spec.clone(), &PositiveIntValidator)
        .unwrap();
    assert_eq!(dom.table_names(), vec!["items".to_owned()]);
    assert!(dom.table("undeclared_table").is_err());
    assert_eq!(dom.get("items", "good").unwrap(), Some(JsonValue::Int(7)));
    assert_eq!(dom.get("items", "bad").unwrap(), None);
    assert_eq!(dom.get_global().unwrap(), JsonValue::Int(42));
    {
        let s = unit_state.lock().unwrap();
        assert_eq!(s.global_sets, 0, "initial global must not be materialized");
        assert_eq!(s.backups, vec![("items".to_owned(), "bad".to_owned())]);
    }
    dom.close();

    // 3. Invalid stored global ALWAYS rejects even with backup-and-skip + supports_backup.
    {
        let mut s = unit_state.lock().unwrap();
        s.closed = false;
        s.snapshot.global = Some(JsonValue::Int(-5));
    }
    let err_g = facility
        .open_with_validator(spec, &PositiveIntValidator)
        .unwrap_err();
    assert_eq!(err_g.code, ErrorCode::CorruptLog);
    assert!(err_g.found.contains("invalid-record"));
    assert!(unit_state.lock().unwrap().closed);

    facility.close();
}

#[test]
fn domain_handle_commit_before_memory_events_update_panic_and_quarantine() {
    let unit_state = Arc::new(Mutex::new(MockUnitState::default()));
    let unit_ref = Arc::clone(&unit_state);
    let facility = DomainFacility::new(DomainFacilityConfig::new("json").unwrap(), move |_b, _d| {
        Ok(Box::new(MockUnit::new(Arc::clone(&unit_ref))))
    })
    .unwrap();

    let events: Arc<Mutex<Vec<DomainChanged>>> = Arc::new(Mutex::new(Vec::new()));
    let events_fac = Arc::clone(&events);
    let _fac_guard = facility
        .on_changed(move |evt| {
            events_fac.lock().unwrap().push(evt.clone());
            Ok(())
        })
        .unwrap();

    let domain = facility
        .open(spec_with_global("prefs", &["items"], JsonValue::Int(0)))
        .unwrap();
    let table = domain.table("items").unwrap();
    let global = domain.global().unwrap();

    // Register a listener that returns Err AND one that panics AND one that reads memory inside callback.
    let _err_guard = domain
        .on_changed(|_| {
            Err(HarnessError::new(
                ErrorCode::EffectFailed,
                "ok",
                "listener_err",
                "test",
                "ignore",
            ))
        })
        .unwrap();
    let _panic_guard = domain
        .on_changed(|_| {
            panic!("listener panicked");
        })
        .unwrap();

    let dom_for_cb = domain.clone();
    let observed_sizes = Arc::new(Mutex::new(Vec::new()));
    let sizes_ref = Arc::clone(&observed_sizes);
    let read_guard = domain
        .on_changed(move |_| {
            // Must not deadlock and must see post-commit state.
            let sz = dom_for_cb.size("items").unwrap();
            sizes_ref.lock().unwrap().push(sz);
            Ok(())
        })
        .unwrap();

    // 1. Put succeeds despite failing/panicking listeners; memory updated before event.
    table.put("k1", JsonValue::String("v1".into())).unwrap();
    table.put("k2", JsonValue::String("v2".into())).unwrap();
    table.put("k3", JsonValue::String("v3".into())).unwrap();
    assert_eq!(table.size().unwrap(), 3);
    assert_eq!(table.keys().unwrap(), vec!["k1", "k2", "k3"]);
    assert_eq!(
        table.entries().unwrap(),
        vec![
            ("k1".to_owned(), JsonValue::String("v1".into())),
            ("k2".to_owned(), JsonValue::String("v2".into())),
            ("k3".to_owned(), JsonValue::String("v3".into())),
        ]
    );
    assert_eq!(*observed_sizes.lock().unwrap(), vec![1, 2, 3]);
    assert_eq!(events.lock().unwrap().len(), 3);

    // 2. Unit write failure leaves memory unchanged and emits zero events.
    unit_state.lock().unwrap().fail_put = Some(HarnessError::new(
        ErrorCode::IoError,
        "disk write",
        "enospc",
        "test",
        "free space",
    ));
    let ev_before = events.lock().unwrap().len();
    assert_eq!(
        table.put("k1", JsonValue::String("corrupted".into())).unwrap_err().code,
        ErrorCode::IoError
    );
    assert_eq!(
        table.get("k1").unwrap(),
        Some(JsonValue::String("v1".into()))
    );
    assert_eq!(events.lock().unwrap().len(), ev_before);
    unit_state.lock().unwrap().fail_put = None;

    // 3. Missing delete is a no-op (no unit write, no event, returns false).
    let del_before = unit_state.lock().unwrap().deletes;
    assert!(!table.delete("absent").unwrap());
    assert_eq!(unit_state.lock().unwrap().deletes, del_before);
    assert_eq!(events.lock().unwrap().len(), ev_before);

    // 4. delete_many deduplicates, ignores absent, updates ALL memory BEFORE first listener runs.
    observed_sizes.lock().unwrap().clear();
    let removed = table.delete_many(&["k1", "absent", "k1", "k2"]).unwrap();
    assert_eq!(removed, 2);
    assert_eq!(table.size().unwrap(), 1);
    assert_eq!(
        *observed_sizes.lock().unwrap(),
        vec![1, 1],
        "both delete_many listeners must observe final post-batch size=1"
    );
    assert_eq!(table.delete_many(&["absent", "also_absent"]).unwrap(), 0);

    // 5. Update: missing-key, panicking transform isolation (no poison, no unit write, no event), and success.
    let err_missing = table
        .update("missing", |v| v.clone())
        .unwrap_err();
    assert_eq!(err_missing.code, ErrorCode::NotFound);
    assert!(err_missing.found.contains("missing-key"));

    let puts_before = unit_state.lock().unwrap().puts;
    let ev_before_panic = events.lock().unwrap().len();
    let err_panic = table
        .update("k3", |_| panic!("transform boom"))
        .unwrap_err();
    assert_eq!(err_panic.code, ErrorCode::EffectFailed);
    assert_eq!(unit_state.lock().unwrap().puts, puts_before);
    assert_eq!(events.lock().unwrap().len(), ev_before_panic);
    assert_eq!(
        table.get("k3").unwrap(),
        Some(JsonValue::String("v3".into()))
    );

    let updated = table
        .update("k3", |_| JsonValue::String("v3_next".into()))
        .unwrap();
    assert_eq!(updated, JsonValue::String("v3_next".into()));
    assert_eq!(
        table.get("k3").unwrap(),
        Some(JsonValue::String("v3_next".into()))
    );

    // 6. Global get/set and event with table="", key="".
    assert_eq!(global.get().unwrap(), JsonValue::Int(0));
    global.set(JsonValue::Int(99)).unwrap();
    assert_eq!(global.get().unwrap(), JsonValue::Int(99));
    let last_event = events.lock().unwrap().last().cloned().unwrap();
    assert!(last_event.is_global());

    // 7. Dispose listener guard stops callbacks.
    assert!(read_guard.dispose());
    observed_sizes.lock().unwrap().clear();
    table.put("k4", JsonValue::Bool(true)).unwrap();
    assert!(observed_sizes.lock().unwrap().is_empty());

    // 8. unknown-state error quarantines reads and writes, while close() still succeeds.
    unit_state.lock().unwrap().fail_delete_batch = Some(domain_unknown_state_error(
        "test::delete_records",
        "close and inspect",
    ));
    let err_q = table.delete_many(&["k3"]).unwrap_err();
    assert_eq!(err_q.code, ErrorCode::InvalidState);
    assert!(err_q.found.contains("unknown-state"));
    assert!(domain.is_quarantined());
    assert!(table.get("k3").unwrap_err().found.contains("unknown-state"));
    assert!(table
        .put("k5", JsonValue::Int(1))
        .unwrap_err()
        .found
        .contains("unknown-state"));

    // Close wins over quarantine (`domain.ts:294`), releases unit and facility reservation.
    domain.shutdown();
    domain.shutdown(); // idempotent
    assert!(domain.is_closed());
    assert!(!domain.is_quarantined());
    assert!(unit_state.lock().unwrap().closed);
    assert!(table.get("k3").unwrap_err().found.contains("closed"));
    assert!(table
        .put("k5", JsonValue::Int(1))
        .unwrap_err()
        .found
        .contains("closed"));
    assert!(global.get().unwrap_err().found.contains("closed"));
    assert!(domain
        .on_changed(|_| Ok(()))
        .unwrap_err()
        .found
        .contains("closed"));
    assert_eq!(facility.open_count(), 0);

    // Can reopen after close.
    unit_state.lock().unwrap().closed = false;
    unit_state.lock().unwrap().fail_delete_batch = None;
    let reopened = facility
        .open(spec_with_global("prefs", &["items"], JsonValue::Int(0)))
        .unwrap();
    reopened.close();

    // Shutdown facility rejects future opens.
    facility.shutdown();
    assert!(facility.is_closed());
    assert!(!facility.check());
    let err_closed = facility
        .open(spec_no_global("after_shutdown", &["t"]))
        .unwrap_err();
    assert_eq!(err_closed.code, ErrorCode::InvalidState);
    assert!(err_closed.found.contains("closed"));
}

#[test]
fn listener_limit_no_global_rejection_and_debug_redaction() {
    let facility = DomainFacility::new(DomainFacilityConfig::new("json").unwrap(), |_b, _d| {
        Ok(Box::new(MockUnit::new(Arc::new(Mutex::new(
            MockUnitState::default(),
        )))))
    })
    .unwrap();

    let domain = facility.open(spec_no_global("secrets", &["kv"])).unwrap();
    assert!(!domain.has_global());
    assert_eq!(domain.global().unwrap_err().code, ErrorCode::InvalidInput);
    assert_eq!(
        domain.get_global().unwrap_err().code,
        ErrorCode::InvalidInput
    );
    assert_eq!(
        domain
            .set_global(JsonValue::Int(1))
            .unwrap_err()
            .code,
        ErrorCode::InvalidInput
    );

    domain
        .put(
            "kv",
            "SECRET_KEY_MARKER",
            JsonValue::String("TOP_SECRET_VALUE_999".into()),
        )
        .unwrap();

    let mut guards = Vec::with_capacity(MAX_CHANGED_LISTENERS);
    for _ in 0..MAX_CHANGED_LISTENERS {
        guards.push(domain.on_changed(|_| Ok(())).unwrap());
    }
    assert_eq!(
        domain.on_changed(|_| Ok(())).unwrap_err().code,
        ErrorCode::InvalidState
    );

    let dom_dbg = format!("{domain:?}");
    let fac_dbg = format!("{facility:?}");
    let tbl_dbg = format!("{:?}", domain.table("kv").unwrap());
    for dbg in [&dom_dbg, &fac_dbg, &tbl_dbg] {
        assert!(!dbg.contains("SECRET_KEY_MARKER"));
        assert!(!dbg.contains("TOP_SECRET_VALUE_999"));
    }
    assert!(fac_dbg.contains("backend: \"json\""));
    assert!(fac_dbg.contains("routes_len: 0"));
    assert!(fac_dbg.contains("open_domains_len: 1"));
    assert!(fac_dbg.contains("closed: false"));

    drop(guards);
    domain.close();
    facility.close();
}

#[test]
fn cordis_plugin_inject_mount_duplicate_and_dispose_order() {
    let root = test_root();
    let cfg = DomainFacilityConfig::new("json")
        .unwrap()
        .with_route("cache", "sqlite")
        .unwrap();

    let facility_meta = Arc::new(
        DomainFacility::new(cfg.clone(), |_b, _d| {
            Ok(Box::new(MockUnit::new(Arc::new(Mutex::new(
                MockUnitState::default(),
            )))))
        })
        .unwrap(),
    );
    let plugin = DomainFacility::plugin(Arc::clone(&facility_meta));
    assert_eq!(plugin.name(), STORAGE_DOMAIN_PLUGIN_NAME);
    assert_eq!(
        plugin.provide(),
        vec![STORAGE_DOMAIN_SERVICE_NAME.to_owned()]
    );
    assert!(plugin.declared_caps().is_empty());
    let inject_names: Vec<String> = plugin.inject().names().map(str::to_owned).collect();
    assert_eq!(
        inject_names,
        vec![
            STORAGE_SERVICE_NAME.to_owned(),
            storage_backend_service_key("json"),
            storage_backend_service_key("sqlite"),
        ]
    );

    // 1. Missing hub -> inject unsatisfied, fails without side effects.
    assert_eq!(
        root.plugin(plugin).unwrap_err().code,
        ErrorCode::NotFound
    );
    assert!(!facility_meta.is_closed());

    // Mount hub, still missing backend services -> inject unsatisfied.
    let hub = Arc::new(StorageService::new());
    let hub_fiber = root
        .plugin(StorageService::plugin(Arc::clone(&hub)))
        .unwrap();
    assert_eq!(
        root.plugin(DomainFacility::plugin(Arc::clone(&facility_meta)))
            .unwrap_err()
            .code,
        ErrorCode::NotFound
    );
    assert!(hub.form_names().is_empty());

    // Provide only json backend, still missing sqlite backend -> inject unsatisfied.
    let _json_prov = root
        .provide_arc(&storage_backend_service_key("json"), Arc::new(()))
        .unwrap();
    assert_eq!(
        root.plugin(DomainFacility::plugin(Arc::clone(&facility_meta)))
            .unwrap_err()
            .code,
        ErrorCode::NotFound
    );
    assert!(hub.form_names().is_empty());

    // Provide sqlite backend too.
    let _sqlite_prov = root
        .provide_arc(&storage_backend_service_key("sqlite"), Arc::new(()))
        .unwrap();

    // 2. Track exact dispose order: close_all MUST run BEFORE unmount (`index.ts:229-233`).
    let form_still_mounted_during_unit_close = Arc::new(AtomicBool::new(false));
    let close_count = Arc::new(AtomicUsize::new(0));
    let hub_for_close = Arc::clone(&hub);
    let mounted_flag = Arc::clone(&form_still_mounted_during_unit_close);
    let close_count_ref = Arc::clone(&close_count);

    let facility = Arc::new(
        DomainFacility::new(cfg.clone(), move |_b, _d| {
            let hub_c = Arc::clone(&hub_for_close);
            let flag_c = Arc::clone(&mounted_flag);
            let cnt_c = Arc::clone(&close_count_ref);
            let state = Arc::new(Mutex::new(MockUnitState {
                on_close_hook: Some(Box::new(move || {
                    cnt_c.fetch_add(1, Ordering::AcqRel);
                    if hub_c.form::<DomainFacility>(DOMAIN_FORM_NAME).is_ok() {
                        flag_c.store(true, Ordering::Release);
                    }
                })),
                ..Default::default()
            }));
            Ok(Box::new(MockUnit::new(state)))
        })
        .unwrap(),
    );

    // Mount with zero grants (declared_caps == []).
    let domain_fiber = root
        .plugin(DomainFacility::plugin(Arc::clone(&facility)))
        .expect("mount storage-domain with caps=[]");

    let from_hub = hub.form::<DomainFacility>(DOMAIN_FORM_NAME).unwrap();
    let from_ctx = root
        .locate::<DomainFacility>(STORAGE_DOMAIN_SERVICE_NAME)
        .unwrap();
    assert!(Arc::ptr_eq(&from_hub, &facility));
    assert!(Arc::ptr_eq(&from_ctx, &facility));

    // Open a domain that remains open until fiber disposal.
    let live_domain = from_hub
        .open(spec_no_global("live_dom", &["items"]))
        .unwrap();
    assert_eq!(facility.open_count(), 1);

    // 3. Duplicate mount fails with duplicate-mount; first stays intact and failing facility is NOT closed.
    let dup_facility = Arc::new(
        DomainFacility::new(cfg, |_b, _d| {
            Ok(Box::new(MockUnit::new(Arc::new(Mutex::new(
                MockUnitState::default(),
            )))))
        })
        .unwrap(),
    );
    let dup_err = root
        .plugin(DomainFacility::plugin(Arc::clone(&dup_facility)))
        .unwrap_err();
    assert_eq!(dup_err.code, ErrorCode::InvalidState);
    assert!(dup_err.found.contains("already mounted"));
    assert!(
        !dup_facility.is_closed(),
        "failing duplicate mount must not close the failing facility"
    );
    assert!(Arc::ptr_eq(
        &hub.form::<DomainFacility>(DOMAIN_FORM_NAME).unwrap(),
        &facility
    ));
    assert!(!live_domain.is_closed());

    // 4. Dispose domain fiber -> closes leftover domain BEFORE unmounting form.
    domain_fiber.dispose().unwrap();
    assert_eq!(close_count.load(Ordering::Acquire), 1);
    assert!(
        form_still_mounted_during_unit_close.load(Ordering::Acquire),
        "dispose must call close_all() BEFORE guard.unmount()"
    );
    assert!(live_domain.is_closed());
    assert_eq!(facility.open_count(), 0);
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

    // Clean up remaining facilities/fibers.
    dup_facility.shutdown();
    // Mounting an already-closed facility fails closed without mounting form or providing service.
    let err_closed_mount = root
        .plugin(DomainFacility::plugin(Arc::clone(&dup_facility)))
        .unwrap_err();
    assert_eq!(err_closed_mount.code, ErrorCode::InvalidState);
    assert!(err_closed_mount.found.contains("closed"));
    assert!(hub.form_names().is_empty());

    facility_meta.shutdown();
    facility.shutdown();
    hub_fiber.dispose().unwrap();
}

#[test]
fn unit_load_all_and_put_panics_are_isolated_without_leaking_reservation_or_mutating_memory() {
    let load_panic_state = Arc::new(Mutex::new(MockUnitState {
        panic_on_load: true,
        ..Default::default()
    }));
    let put_panic_state = Arc::new(Mutex::new(MockUnitState {
        panic_on_put: true,
        ..Default::default()
    }));
    let load_ref = Arc::clone(&load_panic_state);
    let put_ref = Arc::clone(&put_panic_state);

    let facility = DomainFacility::new(DomainFacilityConfig::new("json").unwrap(), move |_b, d| {
        if d.name == "panic_load" {
            return Ok(Box::new(MockUnit::new(Arc::clone(&load_ref))));
        }
        Ok(Box::new(MockUnit::new(Arc::clone(&put_ref))))
    })
    .unwrap();

    // load_all panic closes unit, releases reservation, and allows retry.
    let err_load = facility
        .open(spec_no_global("panic_load", &["t"]))
        .unwrap_err();
    assert_eq!(err_load.code, ErrorCode::EffectFailed);
    assert!(load_panic_state.lock().unwrap().closed);
    load_panic_state.lock().unwrap().panic_on_load = false;
    load_panic_state.lock().unwrap().closed = false;
    let recovered = facility.open(spec_no_global("panic_load", &["t"])).unwrap();
    recovered.close();

    // put_record panic leaves memory unchanged, does not poison lock, and allows subsequent writes.
    let dom = facility.open(spec_no_global("panic_put", &["t"])).unwrap();
    let err_put = dom.put("t", "k1", JsonValue::Int(1)).unwrap_err();
    assert_eq!(err_put.code, ErrorCode::EffectFailed);
    assert_eq!(dom.get("t", "k1").unwrap(), None);

    put_panic_state.lock().unwrap().panic_on_put = false;
    dom.put("t", "k1", JsonValue::Int(2)).unwrap();
    assert_eq!(dom.get("t", "k1").unwrap(), Some(JsonValue::Int(2)));

    dom.close();
    facility.close();
}
