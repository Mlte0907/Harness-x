use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;

#[cfg(unix)]
use std::os::unix::fs::{symlink, PermissionsExt};

use harness_caps::{Cap, CapabilityGate, Grant, HostCaps, SimHost};
use harness_config::{
    apply_entry_patches, parse_patches_yaml, parse_yaml_bounded, ConfigEntry, ConfigValue,
    PatchOp, YamlLimits,
};
use harness_cordis::{Context, FiberState, Plugin, Service};
use harness_host_fs::{acquire_file_lock, FileLockOptions};
use harness_types::ErrorCode;

use crate::yaml_render::render_patch_sequence_yaml;
use crate::*;

static TEMP_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempWorkspace {
    root: PathBuf,
    profile_dir: PathBuf,
    home_dir: PathBuf,
    patch_path: PathBuf,
    home_patch_path: PathBuf,
}

impl TempWorkspace {
    fn new(label: &str) -> Self {
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let root = std::env::temp_dir().join(format!("harness-cfg-editor-{label}-{pid}-{seq}"));
        let profile_dir = root.join("profiles").join("default");
        let home_dir = root.join("home");
        fs::create_dir_all(&profile_dir).expect("create temp profile dir");
        fs::create_dir_all(&home_dir).expect("create temp home dir");
        let patch_path = profile_dir.join(PROFILE_PATCH_FILENAME);
        let home_patch_path = home_dir.join(PROFILE_PATCH_FILENAME);
        Self {
            root,
            profile_dir,
            home_dir,
            patch_path,
            home_patch_path,
        }
    }

    fn profile_context(&self, overlay_paths: Vec<PathBuf>) -> ProfileContext {
        ProfileContext::new(ProfileContextInput {
            name: "default".to_owned(),
            runtime_version: Some("0.4.0-rc.1".to_owned()),
            package_manager: None,
            dir: self.profile_dir.clone(),
            patch_path: self.patch_path.clone(),
            install_anchor: self.root.join("install").join("package.json"),
            cwd: self.root.clone(),
            home: self.home_dir.clone(),
            started_bundles: vec!["@deepseek-ai/dsh-base".to_owned()],
            overlay_paths,
            telemetry_disabled_env: None,
            telemetry_mode_env: None,
        })
        .expect("valid profile context")
    }

    fn read_profile_patch(&self) -> String {
        fs::read_to_string(&self.patch_path).expect("read profile patch")
    }

    fn read_home_patch(&self) -> String {
        fs::read_to_string(&self.home_patch_path).expect("read home patch")
    }
}

impl Drop for TempWorkspace {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn map_of<const N: usize>(pairs: [(&str, ConfigValue); N]) -> BTreeMap<String, ConfigValue> {
    pairs
        .into_iter()
        .map(|(k, v)| (k.to_owned(), v))
        .collect()
}

fn entry_row(id: Option<&str>, name: &str, config: Option<ConfigValue>) -> ConfigEntry {
    let mut entry = ConfigEntry::new(name);
    entry.id = id.map(str::to_owned);
    entry.config = config;
    entry
}

fn insert_root(entries: Vec<ConfigEntry>) -> PatchOp {
    PatchOp::Insert {
        target_group_id: None,
        entries,
    }
}

#[derive(Default)]
struct HarnessState {
    entries: Vec<LoaderEntrySnapshot>,
    bundle_layers: Vec<Vec<PatchOp>>,
    overlay_layers: Vec<Vec<PatchOp>>,
    next_instance_id: u64,
    /// When `Some`, replaces an entry's `instance_id` during the next reconcile.
    replace_instance_ids: BTreeSet<String>,
    /// Hook executed before normal reconcile logic: `Fn(&[PatchOp], &[String]) -> Option<Result<(), ConfigEditorError>>`.
    reconcile_hook: Option<
        Box<
            dyn FnMut(&[PatchOp], &[String], &mut Vec<LoaderEntrySnapshot>) -> Option<Result<(), ConfigEditorError>>
                + Send
                + Sync,
        >,
    >,
    /// Validate active config hook.
    validate_hook: Option<
        Box<
            dyn Fn(&LoaderEntrySnapshot, &BTreeMap<String, ConfigValue>) -> Result<(), ConfigEditorError>
                + Send
                + Sync,
        >,
    >,
    reconcile_calls: Vec<(Vec<PatchOp>, Vec<String>)>,
    restore_warnings: Vec<(String, ConfigEditorErrorCode)>,
    panic_on_restore_warn: bool,
}

impl HarnessState {
    fn new(bundle_layers: Vec<Vec<PatchOp>>) -> Arc<Mutex<Self>> {
        let mut st = Self {
            bundle_layers,
            next_instance_id: 1,
            ..Self::default()
        };
        let initial_patches: Vec<PatchOp> = st
            .bundle_layers
            .iter()
            .flat_map(|l| l.iter().cloned())
            .collect();
        st.apply_patches_to_entries(&initial_patches);
        Arc::new(Mutex::new(st))
    }

    fn apply_patches_to_entries(&mut self, patches: &[PatchOp]) {
        let composed = apply_entry_patches(&[], std::slice::from_ref(&patches.to_vec()));
        let flat = flatten_entries(&composed.entries).expect("flatten entries");
        let prev_by_id: BTreeMap<String, u64> = self
            .entries
            .iter()
            .filter_map(|e| e.id.clone().map(|id| (id, e.instance_id)))
            .collect();

        let mut next_entries = Vec::new();
        for row in flat {
            let id = row.id.clone();
            let instance_id = match id.as_deref() {
                Some(id_str)
                    if prev_by_id.contains_key(id_str)
                        && !self.replace_instance_ids.contains(id_str) =>
                {
                    prev_by_id[id_str]
                }
                _ => {
                    let allocated = self.next_instance_id;
                    self.next_instance_id += 1;
                    allocated
                }
            };
            let cfg = match row.config.as_ref() {
                Some(ConfigValue::Map(m)) => m.clone(),
                _ => BTreeMap::new(),
            };
            let fiber_state = if row.disabled {
                None
            } else if cfg.contains_key("fail") {
                Some(FiberState::Failed)
            } else if row.name == "cordis:waiting" {
                Some(FiberState::Pending)
            } else {
                Some(FiberState::Active)
            };
            next_entries.push(LoaderEntrySnapshot::new(
                instance_id,
                id,
                row.name.clone(),
                true,
                cfg,
                fiber_state,
            ));
        }
        self.entries = next_entries;
    }

    fn row(&self, id: &str) -> LoaderEntrySnapshot {
        self.entries
            .iter()
            .find(|e| e.id.as_deref() == Some(id))
            .cloned()
            .expect("entry present")
    }
}

struct MockLoader {
    state: Arc<Mutex<HarnessState>>,
}

impl LoaderSnapshotProvider for MockLoader {
    fn entries(&self) -> Result<Vec<LoaderEntrySnapshot>, ConfigEditorError> {
        let st = self.state.lock().expect("lock mock state");
        Ok(st.entries.clone())
    }

    fn bundle_layers(&self) -> Result<Vec<Vec<PatchOp>>, ConfigEditorError> {
        let st = self.state.lock().expect("lock mock state");
        Ok(st.bundle_layers.clone())
    }

    fn overlay_layers(&self) -> Result<Vec<Vec<PatchOp>>, ConfigEditorError> {
        let st = self.state.lock().expect("lock mock state");
        Ok(st.overlay_layers.clone())
    }

    fn validate_active_config(
        &self,
        entry: &LoaderEntrySnapshot,
        next_config: &BTreeMap<String, ConfigValue>,
    ) -> Result<(), ConfigEditorError> {
        let st = self.state.lock().expect("lock mock state");
        if let Some(hook) = st.validate_hook.as_ref() {
            return hook(entry, next_config);
        }
        if next_config.contains_key("invalid") {
            return Err(ConfigEditorError::new(
                ConfigEditorErrorCode::ValidationFailed,
                "valid probe config",
                "invalid probe field rejected",
                "test::validate_active_config",
            ));
        }
        Ok(())
    }
}

impl ProfileReconciler for MockLoader {
    fn reconcile(
        &self,
        patches: &[PatchOp],
        required_ids: &[String],
    ) -> Result<(), ConfigEditorError> {
        let (hook_opt, mut entries_copy) = {
            let mut st = self.state.lock().expect("lock mock state");
            st.reconcile_calls
                .push((patches.to_vec(), required_ids.to_vec()));
            (st.reconcile_hook.take(), st.entries.clone())
        };

        if let Some(mut hook) = hook_opt {
            // Execute hook outside the mock Mutex so a test hook simulating a panic does not
            // poison the mock harness itself while verifying ConfigEditorService's lock health.
            let hook_result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                hook(patches, required_ids, &mut entries_copy)
            }));
            {
                let mut st = self.state.lock().expect("lock mock state");
                st.entries = entries_copy;
                st.reconcile_hook = Some(hook);
            }
            match hook_result {
                Ok(Some(res)) => return res,
                Ok(None) => {}
                Err(payload) => std::panic::resume_unwind(payload),
            }
        }

        let mut st = self.state.lock().expect("lock mock state");
        st.apply_patches_to_entries(patches);

        for req_id in required_ids {
            if let Some(entry) = st
                .entries
                .iter()
                .find(|e| e.id.as_deref() == Some(req_id.as_str()))
            {
                // Upstream contract: a row switched off (fiber_state == None) need not start;
                // an enabled row (fiber_state == Some(Failed|Pending)) must become Active.
                if let Some(state) = entry.fiber_state {
                    if state != FiberState::Active {
                        return Err(ConfigEditorError::new(
                            ConfigEditorErrorCode::ReconcileFailed,
                            "required row active after reconcile",
                            format!("row \"{req_id}\" state={state:?}"),
                            "test::reconcile",
                        ));
                    }
                }
            }
        }
        Ok(())
    }

    fn warn_restore_reconcile_failed(&self, message: &str, err: &ConfigEditorError) {
        let panic_now = {
            let mut st = self.state.lock().expect("lock mock state");
            st.restore_warnings.push((message.to_owned(), err.code));
            st.panic_on_restore_warn
        };
        if panic_now {
            panic!("RESTORE_WARN_PANIC_SENTINEL");
        }
    }
}

fn build_service(
    ws: &TempWorkspace,
    bundle_layers: Vec<Vec<PatchOp>>,
    overlay_paths: Vec<PathBuf>,
) -> (ConfigEditorService, Arc<Mutex<HarnessState>>) {
    let state = HarnessState::new(bundle_layers);
    let mock = Arc::new(MockLoader {
        state: Arc::clone(&state),
    });
    let svc = ConfigEditorService::new(
        ws.profile_context(overlay_paths),
        Arc::clone(&mock) as Arc<dyn LoaderSnapshotProvider>,
        mock as Arc<dyn ProfileReconciler>,
    )
    .expect("construct ConfigEditorService");
    (svc, state)
}

#[test]
fn configuration_projection_matches_batch52_pure_logic() {
    let ws = TempWorkspace::new("proj");
    let bundle = vec![insert_root(vec![
        entry_row(
            Some("base"),
            "cordis:probe",
            Some(ConfigValue::Map(map_of([(
                "label",
                ConfigValue::String("bundle".to_owned()),
            )]))),
        ),
        entry_row(
            Some("home-target"),
            "cordis:probe",
            Some(ConfigValue::Map(map_of([(
                "level",
                ConfigValue::Int(1),
            )]))),
        ),
    ])];

    let profile_yaml = "- id: base\n  name: cordis:probe\n  config:\n    label: profile\n- insert:\n    - id: added\n      name: cordis:probe\n      config:\n        enabled: true\n";
    let home_yaml = "- id: home-target\n  name: cordis:probe\n  config:\n    level: 9\n";
    fs::write(&ws.patch_path, profile_yaml).expect("write profile patch");
    fs::write(&ws.home_patch_path, home_yaml).expect("write home patch");

    let (svc, state) = build_service(&ws, vec![bundle.clone()], vec![]);
    {
        let mut st = state.lock().unwrap();
        let profile_ops = parse_patches_yaml("profile", profile_yaml, YamlLimits::default()).unwrap();
        let home_ops = parse_patches_yaml("home", home_yaml, YamlLimits::default()).unwrap();
        let mut all = bundle.clone();
        all.extend(profile_ops);
        all.extend(home_ops);
        st.apply_patches_to_entries(&all);
        // Add non-include and duplicate-id entries to verify addressable filtering matches batch 52.
        st.entries.push(LoaderEntrySnapshot::new(
            900,
            Some("nested"),
            "cordis:nested",
            false,
            BTreeMap::new(),
            Some(FiberState::Active),
        ));
        st.entries.push(LoaderEntrySnapshot::new(
            901,
            Some("dup"),
            "cordis:dup",
            true,
            BTreeMap::new(),
            Some(FiberState::Active),
        ));
        st.entries.push(LoaderEntrySnapshot::new(
            902,
            Some("dup"),
            "cordis:dup",
            true,
            BTreeMap::new(),
            Some(FiberState::Active),
        ));
    }

    let entries = svc.entries().expect("addressable entries");
    let ids: Vec<Option<&str>> = entries.iter().map(|e| e.id.as_deref()).collect();
    assert_eq!(ids, vec![Some("base"), Some("home-target"), Some("added")]);

    let service_cfg = svc.configuration().expect("service configuration");
    let pure_identities: Vec<EntryIdentity> = entries
        .iter()
        .map(|e| EntryIdentity::new(e.id.clone().unwrap(), e.name.clone()))
        .collect();
    let profile_ops = parse_patches_yaml("profile", profile_yaml, YamlLimits::default()).unwrap();
    let home_ops = parse_patches_yaml("home", home_yaml, YamlLimits::default()).unwrap();
    let pure_cfg =
        project_configuration(&pure_identities, &[bundle], &profile_ops, &home_ops).unwrap();

    assert_eq!(service_cfg, pure_cfg);
    assert_eq!(service_cfg[0].target, TargetLayer::Profile);
    assert!(!service_cfg[0].inserted);
    assert_eq!(service_cfg[1].target, TargetLayer::Home);
    assert_eq!(
        service_cfg[1].inherited,
        map_of([("level", ConfigValue::Int(1))])
    );
    assert_eq!(
        service_cfg[1].override_config,
        map_of([("level", ConfigValue::Int(9))])
    );
    assert!(service_cfg[2].inserted);
}

#[test]
fn insert_edit_row_and_duplicate_rejection_create_missing_patch_with_0o600() {
    let ws = TempWorkspace::new("insert");
    let (svc, state) = build_service(&ws, vec![], vec![]);
    assert!(!ws.patch_path.exists());

    svc.insert(InsertRow::new(
        "first",
        "cordis:probe",
        map_of([("label", ConfigValue::String("one".to_owned()))]),
    ))
    .expect("insert first");
    assert!(ws.patch_path.exists());

    #[cfg(unix)]
    {
        let mode = fs::metadata(&ws.patch_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    // Second insert appends to trailing insert item.
    svc.insert(InsertRow::new("second", "cordis:probe", BTreeMap::new()))
        .expect("insert second");
    let ops = parse_patches_yaml("profile", &ws.read_profile_patch(), YamlLimits::default()).unwrap();
    assert_eq!(ops.len(), 1);
    match &ops[0] {
        PatchOp::Insert {
            target_group_id: None,
            entries,
        } => {
            assert_eq!(entries.len(), 2);
            assert_eq!(entries[0].id.as_deref(), Some("first"));
            assert_eq!(entries[1].id.as_deref(), Some("second"));
        }
        other => panic!("expected single trailing Insert, got {other:?}"),
    }

    // Edit `first` creates trailing override; inserting `third` starts a new Insert item.
    let first_snap = state.lock().unwrap().row("first");
    svc.edit_row(&first_snap, |_, _| {
        map_of([("label", ConfigValue::String("edited".to_owned()))])
    })
    .expect("edit_row first");
    svc.insert(InsertRow::new("third", "cordis:probe", BTreeMap::new()))
        .expect("insert third");

    let ops = parse_patches_yaml("profile", &ws.read_profile_patch(), YamlLimits::default()).unwrap();
    assert_eq!(ops.len(), 3);
    assert!(matches!(ops[0], PatchOp::Insert { .. }));
    assert!(matches!(ops[1], PatchOp::Override { ref id, .. } if id == "first"));
    assert!(matches!(ops[2], PatchOp::Insert { .. }));

    // Duplicate id rejected without modifying file.
    let before = ws.read_profile_patch();
    let dup_err = svc
        .insert(InsertRow::new("first", "cordis:probe", BTreeMap::new()))
        .unwrap_err();
    assert_eq!(dup_err.code, ConfigEditorErrorCode::EntryAlreadyExists);
    assert!(dup_err.found.contains("first"));
    assert_eq!(ws.read_profile_patch(), before);

    // Invalid empty/NUL row inputs rejected cleanly.
    assert_eq!(
        svc.insert(InsertRow::new("  ", "cordis:probe", BTreeMap::new()))
            .unwrap_err()
            .code,
        ConfigEditorErrorCode::EmptyField
    );
    assert_eq!(
        svc.insert(InsertRow::new("x\0y", "cordis:probe", BTreeMap::new()))
            .unwrap_err()
            .code,
        ConfigEditorErrorCode::ContainsNul
    );
}

#[test]
fn edit_requires_active_while_edit_row_supports_disabled_failed_and_reset_to_inherited() {
    let ws = TempWorkspace::new("edit-modes");
    let bundle = vec![insert_root(vec![
        entry_row(
            Some("active-row"),
            "cordis:probe",
            Some(ConfigValue::Map(map_of([(
                "label",
                ConfigValue::String("bundle".to_owned()),
            )]))),
        ),
        entry_row(
            Some("broken"),
            "cordis:probe",
            Some(ConfigValue::Map(map_of([(
                "fail",
                ConfigValue::String("first failure".to_owned()),
            )]))),
        ),
        entry_row(Some("off"), "cordis:probe", Some(ConfigValue::Map(BTreeMap::new()))),
    ])];
    fs::write(&ws.patch_path, "- id: off\n  disabled: true\n").expect("write disabled patch");

    let (svc, state) = build_service(&ws, vec![bundle.clone()], vec![]);
    {
        let mut st = state.lock().unwrap();
        let mut all = bundle.clone();
        all.extend(
            parse_patches_yaml("profile", &ws.read_profile_patch(), YamlLimits::default()).unwrap(),
        );
        st.apply_patches_to_entries(&all);
    }

    // Disabled row (`fiber_state == None`): `edit` fails with EntryUnavailable, `edit_row` stores unvalidated config.
    let off_snap = state.lock().unwrap().row("off");
    assert_eq!(off_snap.fiber_state, None);
    assert_eq!(
        svc.edit(&off_snap, |_, _| BTreeMap::new()).unwrap_err().code,
        ConfigEditorErrorCode::EntryUnavailable
    );
    svc.edit_row(&off_snap, |_, _| {
        map_of([("invalid", ConfigValue::Bool(true))])
    })
    .expect("edit_row on disabled row bypasses active validation");
    let off_after = state.lock().unwrap().row("off");
    assert_eq!(off_after.config, map_of([("invalid", ConfigValue::Bool(true))]));

    // Failed row (`fiber_state == Some(Failed)`): `edit` fails with PluginNotActive, `edit_row` fixes & starts it.
    let broken_snap = state.lock().unwrap().row("broken");
    assert_eq!(broken_snap.fiber_state, Some(FiberState::Failed));
    assert_eq!(
        svc.edit(&broken_snap, |_, _| BTreeMap::new())
            .unwrap_err()
            .code,
        ConfigEditorErrorCode::PluginNotActive
    );
    svc.edit_row(&broken_snap, |_, _| {
        map_of([("label", ConfigValue::String("fixed".to_owned()))])
    })
    .expect("edit_row fixes failed row");
    assert_eq!(
        state.lock().unwrap().row("broken").fiber_state,
        Some(FiberState::Active)
    );

    // Active row: invalid config rejected by `validate_active_config` before touching disk.
    let active_snap = state.lock().unwrap().row("active-row");
    let before = ws.read_profile_patch();
    assert_eq!(
        svc.edit_row(&active_snap, |_, _| {
            map_of([("invalid", ConfigValue::Bool(true))])
        })
        .unwrap_err()
        .code,
        ConfigEditorErrorCode::ValidationFailed
    );
    assert_eq!(ws.read_profile_patch(), before);

    // Active row: edit overrides config, then resetting to `inherited` strips the override item cleanly.
    svc.edit(&active_snap, |cur, inh| {
        assert_eq!(cur, inh);
        map_of([("label", ConfigValue::String("profile".to_owned()))])
    })
    .expect("edit active row");
    assert!(ws.read_profile_patch().contains("label: profile"));

    let active_snap2 = state.lock().unwrap().row("active-row");
    svc.edit(&active_snap2, |_cur, inh| inh.clone())
        .expect("reset active row to inherited");
    let ops = parse_patches_yaml("profile", &ws.read_profile_patch(), YamlLimits::default()).unwrap();
    assert!(!ops
        .iter()
        .any(|p| matches!(p, PatchOp::Override { id, .. } if id == "active-row")));

    // Resetting `off` (which also has `disabled: true`) to inherited strips `config` but keeps `disabled: true`!
    let off_snap2 = state.lock().unwrap().row("off");
    svc.edit_row(&off_snap2, |_cur, inh| inh.clone())
        .expect("reset disabled row config to inherited");
    let ops = parse_patches_yaml("profile", &ws.read_profile_patch(), YamlLimits::default()).unwrap();
    let off_override = ops
        .iter()
        .find(|p| matches!(p, PatchOp::Override { id, .. } if id == "off"))
        .expect("off disabled override preserved");
    assert!(matches!(
        off_override,
        PatchOp::Override {
            disabled: Some(true),
            config: None,
            ..
        }
    ));

    // Externally disabled during `synchronize`: `edit` sees fiber_state active before sync, inactive after -> PluginNotActive.
    let active_snap3 = state.lock().unwrap().row("active-row");
    let disabled_text = format!("{}- id: active-row\n  disabled: true\n", ws.read_profile_patch());
    fs::write(&ws.patch_path, &disabled_text).expect("externally disable active-row");
    assert_eq!(
        svc.edit(&active_snap3, |_, _| BTreeMap::new())
            .unwrap_err()
            .code,
        ConfigEditorErrorCode::PluginNotActive
    );
}

#[test]
fn remove_deletes_profile_inserts_and_overrides_and_rejects_bundle_higher_and_missing_entries() {
    let ws = TempWorkspace::new("remove");
    let bundle = vec![insert_root(vec![entry_row(
        Some("base"),
        "cordis:probe",
        Some(ConfigValue::Map(BTreeMap::new())),
    )])];
    fs::write(
        &ws.home_patch_path,
        "- insert:\n    - id: home-added\n      name: cordis:probe\n      config: {}\n",
    )
    .expect("write home insert");

    let (svc, state) = build_service(&ws, vec![bundle.clone()], vec![]);
    svc.insert(InsertRow::new("added", "cordis:probe", BTreeMap::new()))
        .expect("insert added");
    svc.insert(InsertRow::new("kept", "cordis:probe", BTreeMap::new()))
        .expect("insert kept");
    let added_snap = state.lock().unwrap().row("added");
    svc.edit_row(&added_snap, |_, _| {
        map_of([("label", ConfigValue::String("override".to_owned()))])
    })
    .expect("override added");

    // Removing `added` deletes both its insert row and its override, keeping `kept`.
    let added_snap2 = state.lock().unwrap().row("added");
    svc.remove(&added_snap2).expect("remove added");
    let ops = parse_patches_yaml("profile", &ws.read_profile_patch(), YamlLimits::default()).unwrap();
    assert_eq!(ops.len(), 1);
    assert!(matches!(
        &ops[0],
        PatchOp::Insert { entries, .. } if entries.len() == 1 && entries[0].id.as_deref() == Some("kept")
    ));

    // Bundle row with profile override: remove rejects with NotInsertedByProfile and keeps override intact.
    let base_snap = state.lock().unwrap().row("base");
    svc.edit_row(&base_snap, |_, _| {
        map_of([("label", ConfigValue::String("keep-me".to_owned()))])
    })
    .expect("override base");
    let before = ws.read_profile_patch();
    let base_snap2 = state.lock().unwrap().row("base");
    assert_eq!(
        svc.remove(&base_snap2).unwrap_err().code,
        ConfigEditorErrorCode::NotInsertedByProfile
    );
    assert_eq!(ws.read_profile_patch(), before);

    // Home-inserted row: remove rejects with NotInsertedByProfile.
    let home_snap = state.lock().unwrap().row("home-added");
    assert_eq!(
        svc.remove(&home_snap).unwrap_err().code,
        ConfigEditorErrorCode::NotInsertedByProfile
    );

    // Entry replaced (new instance_id) during reload -> EntryChangedDuringReload.
    let kept_snap = state.lock().unwrap().row("kept");
    state.lock().unwrap().replace_instance_ids.insert("kept".to_owned());
    assert_eq!(
        svc.remove(&kept_snap).unwrap_err().code,
        ConfigEditorErrorCode::EntryChangedDuringReload
    );

    // Entry removed externally -> EntryChangedDuringReload first, then EntryUnavailable.
    state.lock().unwrap().replace_instance_ids.clear();
    let kept_snap2 = state.lock().unwrap().row("kept");
    fs::write(&ws.patch_path, "[]\n").expect("external delete");
    assert_eq!(
        svc.remove(&kept_snap2).unwrap_err().code,
        ConfigEditorErrorCode::EntryChangedDuringReload
    );
    assert_eq!(
        svc.remove(&kept_snap2).unwrap_err().code,
        ConfigEditorErrorCode::EntryUnavailable
    );
}

#[test]
fn higher_layer_overrides_and_home_target_layer_writes_work_per_upstream() {
    let ws = TempWorkspace::new("home-and-overlay");
    let bundle = vec![insert_root(vec![
        entry_row(
            Some("shared"),
            "cordis:probe",
            Some(ConfigValue::Map(map_of([(
                "from",
                ConfigValue::String("bundle".to_owned()),
            )]))),
        ),
        entry_row(
            Some("profile-only"),
            "cordis:probe",
            Some(ConfigValue::Map(map_of([(
                "from",
                ConfigValue::String("bundle".to_owned()),
            )]))),
        ),
    ])];

    fs::write(&ws.patch_path, "[]\n").expect("init profile patch");
    fs::write(
        &ws.home_patch_path,
        "- id: shared\n  name: cordis:probe\n  config:\n    from: home-v1\n- id: added-blocked\n  config:\n    label: home-lock\n- id: added-disabled\n  disabled: true\n- insert:\n    - id: home-declared\n      name: cordis:probe\n      config:\n        v: 1\n",
    )
    .expect("init home patch");

    let (svc, state) = build_service(&ws, vec![bundle.clone()], vec![]);
    // Synchronize mock loader state with initial patches.
    svc.insert(InsertRow::new("added-disabled", "cordis:probe", BTreeMap::new()))
        .expect("insert disabled by home still succeeds");
    assert_eq!(state.lock().unwrap().row("added-disabled").fiber_state, None);

    // Home overrides `added-blocked`'s config -> insert rejected with Overridden!
    let before_profile = ws.read_profile_patch();
    let err = svc
        .insert(InsertRow::new(
            "added-blocked",
            "cordis:probe",
            map_of([("label", ConfigValue::String("profile".to_owned()))]),
        ))
        .unwrap_err();
    assert_eq!(err.code, ConfigEditorErrorCode::Overridden);
    assert_eq!(ws.read_profile_patch(), before_profile);

    // Entry declared in home patch itself -> edit rejected with Overridden!
    let home_declared = state.lock().unwrap().row("home-declared");
    assert_eq!(
        svc.edit(&home_declared, |_, _| map_of([("v", ConfigValue::Int(2))]))
            .unwrap_err()
            .code,
        ConfigEditorErrorCode::Overridden
    );

    // Entry declared in bundle & overridden in home -> edit writes HOME patch (`0o600`), profile untouched!
    let shared_snap = state.lock().unwrap().row("shared");
    let before_profile2 = ws.read_profile_patch();
    svc.edit(&shared_snap, |cur, inh| {
        assert_eq!(
            cur.get("from"),
            Some(&ConfigValue::String("home-v1".to_owned()))
        );
        assert_eq!(
            inh.get("from"),
            Some(&ConfigValue::String("bundle".to_owned()))
        );
        map_of([("from", ConfigValue::String("home-v2".to_owned()))])
    })
    .expect("edit home-targeted entry");
    assert_eq!(ws.read_profile_patch(), before_profile2);
    assert!(ws.read_home_patch().contains("from: home-v2"));
    #[cfg(unix)]
    {
        let mode = fs::metadata(&ws.home_patch_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    // Entry NOT overridden in home -> edit writes PROFILE patch, home untouched!
    let before_home = ws.read_home_patch();
    let profile_only = state.lock().unwrap().row("profile-only");
    svc.edit(&profile_only, |_, _| {
        map_of([("from", ConfigValue::String("profile-v1".to_owned()))])
    })
    .expect("edit profile-targeted entry");
    assert_eq!(ws.read_home_patch(), before_home);
    assert!(ws.read_profile_patch().contains("from: profile-v1"));

    // CLI overlay overrides `shared` AND `profile-only` -> both edits rejected with Overridden!
    let overlay_path = ws.root.join("cli-overlay.yml");
    fs::write(
        &overlay_path,
        "- id: shared\n  config:\n    from: overlay\n- id: profile-only\n  config:\n    from: overlay\n",
    )
    .expect("write overlay");
    let (svc_overlay, state_overlay) = build_service(&ws, vec![bundle], vec![overlay_path]);
    // Prime state_overlay via entries synced by edit call.
    {
        let mut st = state_overlay.lock().unwrap();
        let all = st.bundle_layers[0].clone();
        st.apply_patches_to_entries(&all);
    }
    let before_home2 = ws.read_home_patch();
    let before_profile3 = ws.read_profile_patch();
    let shared_ov = state_overlay.lock().unwrap().row("shared");
    assert_eq!(
        svc_overlay
            .edit(&shared_ov, |_, _| {
                map_of([("from", ConfigValue::String("blocked".to_owned()))])
            })
            .unwrap_err()
            .code,
        ConfigEditorErrorCode::Overridden
    );
    let profile_ov = state_overlay.lock().unwrap().row("profile-only");
    assert_eq!(
        svc_overlay
            .edit(&profile_ov, |_, _| {
                map_of([("from", ConfigValue::String("blocked".to_owned()))])
            })
            .unwrap_err()
            .code,
        ConfigEditorErrorCode::Overridden
    );
    assert_eq!(ws.read_home_patch(), before_home2);
    assert_eq!(ws.read_profile_patch(), before_profile3);
}

#[test]
fn reconcile_failure_rolls_back_prior_content_re_reconciles_and_warns_if_restore_fails() {
    let ws = TempWorkspace::new("rollback");
    let bundle = vec![insert_root(vec![
        entry_row(
            Some("base"),
            "cordis:probe",
            Some(ConfigValue::Map(map_of([(
                "label",
                ConfigValue::String("ok".to_owned()),
            )]))),
        ),
        entry_row(
            Some("broken"),
            "cordis:probe",
            Some(ConfigValue::Map(map_of([(
                "fail",
                ConfigValue::String("initial".to_owned()),
            )]))),
        ),
    ])];
    let initial_patch = "- id: base\n  name: cordis:probe\n  config:\n    label: saved\n";
    fs::write(&ws.patch_path, initial_patch).expect("write initial patch");

    let (svc, state) = build_service(&ws, vec![bundle], vec![]);

    // 1. Inserting a failing row fails reconcile -> file restored to exact `initial_patch`, restore reconcile succeeds.
    let err = svc
        .insert(InsertRow::new(
            "bad",
            "cordis:probe",
            map_of([("fail", ConfigValue::String("boom".to_owned()))]),
        ))
        .unwrap_err();
    assert_eq!(err.code, ConfigEditorErrorCode::ReconcileFailed);
    assert_eq!(ws.read_profile_patch(), initial_patch);
    assert!(state.lock().unwrap().restore_warnings.is_empty());
    // Reconcile called 3 times: initial sync, commit (failed), restore (succeeded).
    assert_eq!(state.lock().unwrap().reconcile_calls.len(), 3);
    assert!(state.lock().unwrap().reconcile_calls[2].1.is_empty());

    // 2. When restore reconcile ALSO fails (e.g. broken row fails again), caller gets original error & warning is recorded.
    let call_count = Arc::new(AtomicU64::new(0));
    let call_count_hook = Arc::clone(&call_count);
    state.lock().unwrap().reconcile_hook = Some(Box::new(move |_patches, req_ids, _entries| {
        let n = call_count_hook.fetch_add(1, Ordering::SeqCst);
        if n == 0 {
            // synchronize
            return None;
        }
        if !req_ids.is_empty() {
            return Some(Err(ConfigEditorError::new(
                ConfigEditorErrorCode::ReconcileFailed,
                "row starts",
                "original write rejection",
                "test::commit",
            )));
        }
        // restore reconcile also fails
        Some(Err(ConfigEditorError::new(
            ConfigEditorErrorCode::ReconcileFailed,
            "restore reconciles",
            "restore rejection",
            "test::restore",
        )))
    }));

    let broken = state.lock().unwrap().row("broken");
    let err2 = svc
        .edit_row(&broken, |_, _| {
            map_of([("fail", ConfigValue::String("second".to_owned()))])
        })
        .unwrap_err();
    assert_eq!(err2.code, ConfigEditorErrorCode::ReconcileFailed);
    assert_eq!(err2.found, "original write rejection");
    assert_eq!(ws.read_profile_patch(), initial_patch);
    let warnings = state.lock().unwrap().restore_warnings.clone();
    assert_eq!(warnings.len(), 1);
    assert_eq!(
        warnings[0].0,
        "Prior profile patches did not reconcile after a rejected write"
    );
    assert_eq!(warnings[0].1, ConfigEditorErrorCode::ReconcileFailed);
}

#[test]
fn rollback_refuses_to_overwrite_externally_modified_profile_or_home_patch() {
    // Profile patch external modification during failed commit reconcile.
    {
        let ws = TempWorkspace::new("ext-mod-profile");
        let bundle = vec![insert_root(vec![entry_row(
            Some("base"),
            "cordis:probe",
            Some(ConfigValue::Map(BTreeMap::new())),
        )])];
        fs::write(&ws.patch_path, "[]\n").expect("init profile patch");
        let (svc, state) = build_service(&ws, vec![bundle], vec![]);

        let patch_path_clone = ws.patch_path.clone();
        let external_content = "# external writer\n- id: base\n  disabled: true\n";
        let ext_owned = external_content.to_owned();
        state.lock().unwrap().reconcile_hook = Some(Box::new(move |_patches, req_ids, _entries| {
            if !req_ids.is_empty() {
                fs::write(&patch_path_clone, &ext_owned).expect("external tamper");
                return Some(Err(ConfigEditorError::new(
                    ConfigEditorErrorCode::ReconcileFailed,
                    "reconcile ok",
                    "rejected",
                    "test::tamper",
                )));
            }
            None
        }));

        let base = state.lock().unwrap().row("base");
        let err = svc
            .edit(&base, |_, _| {
                map_of([("label", ConfigValue::String("mine".to_owned()))])
            })
            .unwrap_err();
        assert_eq!(err.code, ConfigEditorErrorCode::ExternalModification);
        assert_eq!(ws.read_profile_patch(), external_content);
    }

    // Home patch external modification during failed commit reconcile.
    {
        let ws = TempWorkspace::new("ext-mod-home");
        let bundle = vec![insert_root(vec![entry_row(
            Some("shared"),
            "cordis:probe",
            Some(ConfigValue::Map(map_of([("v", ConfigValue::Int(1))]))),
        )])];
        fs::write(&ws.patch_path, "[]\n").expect("init profile patch");
        fs::write(
            &ws.home_patch_path,
            "- id: shared\n  name: cordis:probe\n  config:\n    v: 2\n",
        )
        .expect("init home patch");
        let (svc, state) = build_service(&ws, vec![bundle], vec![]);

        let home_path_clone = ws.home_patch_path.clone();
        let external_home = "- id: shared\n  name: cordis:probe\n  config:\n    v: 999\n";
        let ext_owned = external_home.to_owned();
        state.lock().unwrap().reconcile_hook = Some(Box::new(move |_patches, req_ids, _entries| {
            if !req_ids.is_empty() {
                fs::write(&home_path_clone, &ext_owned).expect("external home tamper");
                return Some(Err(ConfigEditorError::new(
                    ConfigEditorErrorCode::ReconcileFailed,
                    "reconcile ok",
                    "rejected",
                    "test::home_tamper",
                )));
            }
            None
        }));

        let shared = state.lock().unwrap().row("shared");
        let err = svc
            .edit(&shared, |_, _| map_of([("v", ConfigValue::Int(3))]))
            .unwrap_err();
        assert_eq!(err.code, ConfigEditorErrorCode::ExternalModification);
        assert!(err.found.contains("home patch"));
        assert_eq!(ws.read_home_patch(), external_home);
    }
}

#[test]
fn malformed_patch_js_tag_and_symlink_fail_closed_without_writing_disk() {
    let ws = TempWorkspace::new("malformed");
    let (svc, _state) = build_service(&ws, vec![], vec![]);

    // 1. Non-sequence YAML fails closed without overwriting.
    let non_seq = "id: not-a-list\n";
    fs::write(&ws.patch_path, non_seq).expect("write non-seq");
    assert_eq!(
        svc.insert(InsertRow::new("a", "cordis:probe", BTreeMap::new()))
            .unwrap_err()
            .code,
        ConfigEditorErrorCode::InvalidPatch
    );
    assert_eq!(ws.read_profile_patch(), non_seq);

    // 2. Malformed syntax fails closed.
    let bad_yaml = "- [unclosed\n";
    fs::write(&ws.patch_path, bad_yaml).expect("write bad yaml");
    assert_eq!(
        svc.configuration().unwrap_err().code,
        ConfigEditorErrorCode::InvalidPatch
    );
    assert_eq!(ws.read_profile_patch(), bad_yaml);

    // 3. `!!js` tag rejected fail-closed by harness-config.
    let js_yaml = "- insert:\n    - id: x\n      name: cordis:probe\n      config:\n        val: !!js 1 + 1\n";
    fs::write(&ws.patch_path, js_yaml).expect("write js yaml");
    assert_eq!(
        svc.insert(InsertRow::new("a", "cordis:probe", BTreeMap::new()))
            .unwrap_err()
            .code,
        ConfigEditorErrorCode::InvalidPatch
    );
    assert_eq!(ws.read_profile_patch(), js_yaml);

    // 4. Symlinked patch file rejected fail-closed on Unix.
    #[cfg(unix)]
    {
        let real_target = ws.root.join("outside.yml");
        fs::write(&real_target, "[]\n").expect("write outside target");
        fs::remove_file(&ws.patch_path).expect("remove old patch");
        symlink(&real_target, &ws.patch_path).expect("create symlink patch");
        assert_eq!(
            svc.insert(InsertRow::new("a", "cordis:probe", BTreeMap::new()))
                .unwrap_err()
                .code,
            ConfigEditorErrorCode::SymlinkRejected
        );
        assert_eq!(fs::read_to_string(&real_target).unwrap(), "[]\n");
    }
}

#[test]
fn exclusive_double_lock_times_out_on_profile_or_home_lock_and_serializes_concurrent_writers() {
    let ws = TempWorkspace::new("locks");
    let state = HarnessState::new(vec![]);
    let mock = Arc::new(MockLoader {
        state: Arc::clone(&state),
    });
    let mut opts = ConfigEditorOptions::default();
    opts.lock_options = FileLockOptions::with_wait_ms(40);
    let svc = ConfigEditorService::new_with_options(
        ws.profile_context(vec![]),
        Arc::clone(&mock) as Arc<dyn LoaderSnapshotProvider>,
        mock as Arc<dyn ProfileReconciler>,
        opts,
    )
    .expect("construct service with short lock timeout");

    // Holding profile lock (`<profile.dir>/package.json.lock`) blocks writes with LockTimeout.
    {
        let guard = acquire_file_lock(
            &ws.profile_dir.join("package.json"),
            FileLockOptions::with_wait_ms(100),
            "test::hold_profile_lock",
        )
        .expect("acquire profile lock");
        let err = svc
            .insert(InsertRow::new("a", "cordis:probe", BTreeMap::new()))
            .unwrap_err();
        assert_eq!(err.code, ConfigEditorErrorCode::LockTimeout);
        guard.release();
    }

    // Holding home patch lock (`<home>/cordis.patch.yml.lock`) also blocks writes with LockTimeout.
    {
        let guard = acquire_file_lock(
            &ws.home_patch_path,
            FileLockOptions::with_wait_ms(100),
            "test::hold_home_lock",
        )
        .expect("acquire home lock");
        let err = svc
            .insert(InsertRow::new("a", "cordis:probe", BTreeMap::new()))
            .unwrap_err();
        assert_eq!(err.code, ConfigEditorErrorCode::LockTimeout);
        guard.release();
    }

    // Concurrent inserts across two threads sharing two ConfigEditorService instances serialize without deadlock or lost writes.
    let mut opts_long = ConfigEditorOptions::default();
    opts_long.lock_options = FileLockOptions::with_wait_ms(5_000);
    let state2 = HarnessState::new(vec![]);
    let mock1 = Arc::new(MockLoader {
        state: Arc::clone(&state2),
    });
    let mock2 = Arc::new(MockLoader {
        state: Arc::clone(&state2),
    });
    let svc1 = Arc::new(
        ConfigEditorService::new_with_options(
            ws.profile_context(vec![]),
            Arc::clone(&mock1) as Arc<dyn LoaderSnapshotProvider>,
            mock1 as Arc<dyn ProfileReconciler>,
            opts_long.clone(),
        )
        .unwrap(),
    );
    let svc2 = Arc::new(
        ConfigEditorService::new_with_options(
            ws.profile_context(vec![]),
            Arc::clone(&mock2) as Arc<dyn LoaderSnapshotProvider>,
            mock2 as Arc<dyn ProfileReconciler>,
            opts_long,
        )
        .unwrap(),
    );

    let t1 = thread::spawn(move || {
        for i in 0..4 {
            svc1.insert(InsertRow::new(
                format!("t1-{i}"),
                "cordis:probe",
                BTreeMap::new(),
            ))
            .expect("t1 insert");
        }
    });
    let t2 = thread::spawn(move || {
        for i in 0..4 {
            svc2.insert(InsertRow::new(
                format!("t2-{i}"),
                "cordis:probe",
                BTreeMap::new(),
            ))
            .expect("t2 insert");
        }
    });
    t1.join().expect("t1 join");
    t2.join().expect("t2 join");

    let ops = parse_patches_yaml("profile", &ws.read_profile_patch(), YamlLimits::default()).unwrap();
    let ids = inserted_ids(&ops).unwrap();
    assert_eq!(ids.len(), 8);
}

#[test]
fn reconcile_and_callback_panics_are_contained_without_poisoning_locks() {
    let ws = TempWorkspace::new("panics");
    let bundle = vec![insert_root(vec![entry_row(
        Some("base"),
        "cordis:probe",
        Some(ConfigValue::Map(map_of([(
            "label",
            ConfigValue::String("init".to_owned()),
        )]))),
    )])];
    fs::write(&ws.patch_path, "[]\n").expect("init profile patch");
    let (svc, state) = build_service(&ws, vec![bundle], vec![]);

    // 1. Panicking `reconcile` on commit triggers rollback, redacts panic payload, does NOT poison lock.
    let panic_once = Arc::new(AtomicU64::new(0));
    let panic_once_hook = Arc::clone(&panic_once);
    state.lock().unwrap().reconcile_hook = Some(Box::new(move |_patches, req_ids, _entries| {
        if !req_ids.is_empty() && panic_once_hook.fetch_add(1, Ordering::SeqCst) == 0 {
            panic!("PANIC_SECRET_SENTINEL_112233");
        }
        None
    }));

    let base = state.lock().unwrap().row("base");
    let err = svc
        .edit(&base, |_, _| {
            map_of([("label", ConfigValue::String("next".to_owned()))])
        })
        .unwrap_err();
    assert_eq!(err.code, ConfigEditorErrorCode::ReconcileFailed);
    let err_text = format!("{err:?} {err}");
    assert!(!err_text.contains("PANIC_SECRET_SENTINEL_112233"));
    // Rollback restored `[]\n`.
    assert_eq!(ws.read_profile_patch(), "[]\n");

    // 2. Panicking `change` closure is contained and does not poison `op_lock`.
    let base2 = state.lock().unwrap().row("base");
    let change_err = svc
        .edit(&base2, |_, _| -> BTreeMap<String, ConfigValue> {
            panic!("CHANGE_PANIC_SENTINEL_445566");
        })
        .unwrap_err();
    assert_eq!(change_err.code, ConfigEditorErrorCode::ValidationFailed);
    assert!(!format!("{change_err:?} {change_err}").contains("CHANGE_PANIC_SENTINEL_445566"));

    // 3. Subsequent normal edit succeeds cleanly -> locks were never poisoned!
    let base3 = state.lock().unwrap().row("base");
    svc.edit(&base3, |_, _| {
        map_of([("label", ConfigValue::String("after-panics".to_owned()))])
    })
    .expect("service remains healthy after contained panics");
    assert!(ws.read_profile_patch().contains("label: after-panics"));

    // 4. Panicking `warn_restore_reconcile_failed` is also contained.
    {
        let mut st = state.lock().unwrap();
        st.panic_on_restore_warn = true;
        st.reconcile_hook = Some(Box::new(|_patches, req_ids, _entries| {
            if !req_ids.is_empty() {
                Some(Err(ConfigEditorError::new(
                    ConfigEditorErrorCode::ReconcileFailed,
                    "ok",
                    "commit failed",
                    "test::panic_warn",
                )))
            } else {
                Some(Err(ConfigEditorError::new(
                    ConfigEditorErrorCode::ReconcileFailed,
                    "ok",
                    "restore failed",
                    "test::panic_warn",
                )))
            }
        }));
    }
    let err_warn = svc
        .insert(InsertRow::new("w", "cordis:probe", BTreeMap::new()))
        .unwrap_err();
    assert_eq!(err_warn.code, ConfigEditorErrorCode::ReconcileFailed);
}

#[test]
fn cordis_plugin_enforces_inject_caps_provide_duplicate_safety_and_dispose_rejection() {
    let ws = TempWorkspace::new("cordis");
    let (svc_raw, _state) = build_service(&ws, vec![], vec![]);
    let svc = Arc::new(svc_raw);

    // Check FnPlugin metadata.
    let plugin_meta = ConfigEditorService::plugin(Arc::clone(&svc));
    assert_eq!(plugin_meta.name(), CONFIG_EDITOR_SERVICE_NAME);
    assert_eq!(plugin_meta.provide(), vec![CONFIG_EDITOR_SERVICE_NAME.to_owned()]);
    assert_eq!(plugin_meta.declared_caps(), vec![Cap::Fs]);
    let inject_spec = plugin_meta.inject();
    let inject_names: Vec<&str> = inject_spec.names().collect();
    assert_eq!(inject_names, vec!["loader", "profileContext"]);

    let make_root = || {
        let sim = Arc::new(SimHost::new(1_000));
        let root_gate = CapabilityGate::from_grants("root", [Grant::direct([Cap::Fs])]);
        Context::root_with_host(sim as Arc<dyn HostCaps>, root_gate)
    };

    // 1. Mounting without `Cap::Fs` grant fails with CapabilityDenied (Invariant #2).
    let ctx_no_cap = make_root();
    let _ = ctx_no_cap.provide_arc("loader", Arc::new(())).unwrap();
    let _ = ctx_no_cap
        .provide_arc("profileContext", Arc::new(ws.profile_context(vec![])))
        .unwrap();
    let no_cap_err = ctx_no_cap
        .plugin(ConfigEditorService::plugin(Arc::clone(&svc)))
        .unwrap_err();
    assert_eq!(no_cap_err.code, ErrorCode::CapabilityDenied);
    assert!(!svc.is_closed());

    // 2. Mounting with `Cap::Fs` grant but missing `loader` or `profileContext` fails with NotFound.
    let ctx_missing_dep = make_root();
    let _ = ctx_missing_dep
        .provide_arc("loader", Arc::new(()))
        .unwrap();
    let missing_err = ctx_missing_dep
        .plugin_with_grants(
            ConfigEditorService::plugin(Arc::clone(&svc)),
            [Grant::direct([Cap::Fs])],
        )
        .unwrap_err();
    assert_eq!(missing_err.code, ErrorCode::NotFound);
    assert!(!svc.is_closed());

    // 3. Mounting with both injected services + `Cap::Fs` grant succeeds and provides `configEditor`.
    let ctx = make_root();
    let _ = ctx.provide_arc("loader", Arc::new(())).unwrap();
    let _ = ctx
        .provide_arc("profileContext", Arc::new(ws.profile_context(vec![])))
        .unwrap();
    let fiber = ctx
        .plugin_with_grants(
            ConfigEditorService::plugin(Arc::clone(&svc)),
            [Grant::direct([Cap::Fs])],
        )
        .expect("mount configEditor plugin");

    let located = ctx
        .locate::<ConfigEditorService>(CONFIG_EDITOR_SERVICE_NAME)
        .expect("locate configEditor service");
    assert!(Arc::ptr_eq(&located, &svc));
    assert_eq!(located.name(), "configEditor");
    assert!(located.check());
    located
        .insert(InsertRow::new("via-cordis", "cordis:probe", BTreeMap::new()))
        .expect("insert through located service");

    // 4. Duplicate mount in same scope fails without shutting down either service.
    let (svc_dup_raw, _) = build_service(&ws, vec![], vec![]);
    let svc_dup = Arc::new(svc_dup_raw);
    let dup_err = ctx
        .plugin_with_grants(
            ConfigEditorService::plugin(Arc::clone(&svc_dup)),
            [Grant::direct([Cap::Fs])],
        )
        .unwrap_err();
    assert_eq!(dup_err.code, ErrorCode::InvalidInput);
    assert!(!svc.is_closed());
    assert!(!svc_dup.is_closed());

    // 5. Disposing the fiber shuts down the service; all operations return Closed.
    fiber.dispose().expect("dispose configEditor fiber");
    assert!(svc.is_closed());
    assert!(!svc.check());
    let dummy_snap = LoaderEntrySnapshot::new(
        1,
        Some("via-cordis"),
        "cordis:probe",
        true,
        BTreeMap::new(),
        Some(FiberState::Active),
    );
    assert_eq!(svc.entries().unwrap_err().code, ConfigEditorErrorCode::Closed);
    assert_eq!(
        svc.configuration().unwrap_err().code,
        ConfigEditorErrorCode::Closed
    );
    assert_eq!(
        svc.edit(&dummy_snap, |_, _| BTreeMap::new())
            .unwrap_err()
            .code,
        ConfigEditorErrorCode::Closed
    );
    assert_eq!(
        svc.edit_row(&dummy_snap, |_, _| BTreeMap::new())
            .unwrap_err()
            .code,
        ConfigEditorErrorCode::Closed
    );
    assert_eq!(
        svc.insert(InsertRow::new("after-close", "cordis:probe", BTreeMap::new()))
            .unwrap_err()
            .code,
        ConfigEditorErrorCode::Closed
    );
    assert_eq!(
        svc.remove(&dummy_snap).unwrap_err().code,
        ConfigEditorErrorCode::Closed
    );

    // 6. Mounting an already-closed service fails cleanly.
    let remount_err = ctx
        .plugin_with_grants(
            ConfigEditorService::plugin(Arc::clone(&svc)),
            [Grant::direct([Cap::Fs])],
        )
        .unwrap_err();
    assert_eq!(remount_err.code, ErrorCode::InvalidState);

    // 7. Explicit consuming `close(self)` works (Invariant #4).
    let (svc_close, _) = build_service(&ws, vec![], vec![]);
    assert!(!svc_close.is_closed());
    svc_close.close();
}

#[test]
fn sentinel_zero_echo_and_yaml_render_roundtrip_edge_cases() {
    const SENTINEL: &str = "CFG_SENTINEL_TOP_SECRET_991827";
    let ws = TempWorkspace::new("sentinel");
    let (svc, _state) = build_service(&ws, vec![], vec![]);

    let secret_cfg = map_of([
        ("apiKey", ConfigValue::String(SENTINEL.to_owned())),
        ("nested", ConfigValue::Map(map_of([("tok", ConfigValue::String(SENTINEL.to_owned()))]))),
    ]);
    let snap = LoaderEntrySnapshot::new(
        7,
        Some("secret-row"),
        "cordis:probe",
        true,
        secret_cfg.clone(),
        Some(FiberState::Active),
    );
    let insert_row = InsertRow::new("secret-row", "cordis:probe", secret_cfg);

    // Debug representations never echo sentinel.
    assert!(!format!("{svc:?}").contains(SENTINEL));
    assert!(!format!("{snap:?}").contains(SENTINEL));
    assert!(format!("{snap:?}").contains("config_keys: 2"));
    assert!(!format!("{insert_row:?}").contains(SENTINEL));
    assert!(format!("{insert_row:?}").contains("config_keys: 2"));

    // Malformed YAML containing sentinel fails closed without echoing sentinel.
    fs::write(
        &ws.patch_path,
        format!("- id: bad\n  config:\n    key: !!js {SENTINEL}\n"),
    )
    .expect("write malformed sentinel yaml");
    let parse_err = svc.configuration().unwrap_err();
    assert_eq!(parse_err.code, ConfigEditorErrorCode::InvalidPatch);
    assert!(!format!("{parse_err:?} {parse_err}").contains(SENTINEL));

    // YAML renderer round-trips tricky scalars, keywords, scoped plugin names, control chars, nested seq/map.
    let complex_items = vec![
        ConfigValue::Map(map_of([(
            "insert",
            ConfigValue::Seq(vec![ConfigValue::Map(map_of([
                ("id", ConfigValue::String("tricky".to_owned())),
                ("name", ConfigValue::String("@deepseek-ai/dsh-base".to_owned())),
                (
                    "config",
                    ConfigValue::Map(map_of([
                        ("empty_str", ConfigValue::String(String::new())),
                        ("kw_true", ConfigValue::String("true".to_owned())),
                        ("kw_null", ConfigValue::String("null".to_owned())),
                        ("kw_tilde", ConfigValue::String("~".to_owned())),
                        ("num_str", ConfigValue::String("12345".to_owned())),
                        ("float_str", ConfigValue::String("3.14".to_owned())),
                        ("colon_tail", ConfigValue::String("abc:".to_owned())),
                        ("multiline", ConfigValue::String("line1\nline2\t\"q\"\\b\0end".to_owned())),
                        ("null_val", ConfigValue::Null),
                        ("bool_val", ConfigValue::Bool(false)),
                        ("int_val", ConfigValue::Int(-42)),
                        ("real_val", ConfigValue::Real("2.5".to_owned())),
                        ("empty_seq", ConfigValue::Seq(vec![])),
                        ("empty_map", ConfigValue::Map(BTreeMap::new())),
                        (
                            "nested_seq",
                            ConfigValue::Seq(vec![
                                ConfigValue::Seq(vec![
                                    ConfigValue::String("a".to_owned()),
                                    ConfigValue::Int(1),
                                ]),
                                ConfigValue::Map(map_of([("k", ConfigValue::Bool(true))])),
                            ]),
                        ),
                    ])),
                ),
            ]))]),
        )])),
    ];

    let rendered = render_patch_sequence_yaml(&complex_items, YamlLimits::default())
        .expect("render complex items");
    let reparsed = parse_yaml_bounded("roundtrip", &rendered, YamlLimits::default())
        .expect("reparse rendered yaml");
    assert_eq!(reparsed, ConfigValue::Seq(complex_items));
    let reparsed_ops =
        parse_patches_yaml("roundtrip", &rendered, YamlLimits::default()).expect("parse patches");
    assert_eq!(reparsed_ops.len(), 1);
}

#[test]
fn home_concurrent_change_missing_overlay_options_and_yaml_render_bounds() {
    let ws = TempWorkspace::new("bounds");
    let bundle = vec![insert_root(vec![entry_row(
        Some("shared"),
        "cordis:probe",
        Some(ConfigValue::Map(map_of([("v", ConfigValue::Int(1))]))),
    )])];
    fs::write(&ws.patch_path, "[]\n").expect("init profile patch");
    fs::write(
        &ws.home_patch_path,
        "- id: shared\n  name: cordis:probe\n  config:\n    v: 2\n",
    )
    .expect("init home patch");

    // 1. Concurrent edit to home patch during `change` callback -> ConfigChangedDuringEdit.
    let (svc, state) = build_service(&ws, vec![bundle.clone()], vec![]);
    let home_path_clone = ws.home_patch_path.clone();
    let shared = state.lock().unwrap().row("shared");
    let err = svc
        .edit(&shared, |_, _| {
            fs::write(
                &home_path_clone,
                "- id: shared\n  name: cordis:probe\n  config:\n    v: 77\n",
            )
            .expect("concurrent home edit");
            map_of([("v", ConfigValue::Int(3))])
        })
        .unwrap_err();
    assert_eq!(err.code, ConfigEditorErrorCode::ConfigChangedDuringEdit);
    assert!(ws.read_home_patch().contains("v: 77"));

    // 2. Missing required CLI overlay file fails closed without modifying profile patch.
    let missing_overlay = ws.root.join("does-not-exist-overlay.yml");
    let (svc_missing_ov, _) = build_service(&ws, vec![bundle], vec![missing_overlay]);
    let before_profile = ws.read_profile_patch();
    assert_eq!(
        svc_missing_ov
            .insert(InsertRow::new("x", "cordis:probe", BTreeMap::new()))
            .unwrap_err()
            .code,
        ConfigEditorErrorCode::IoError
    );
    assert_eq!(ws.read_profile_patch(), before_profile);

    // 3. Invalid ConfigEditorOptions rejected at construction.
    let mock = Arc::new(MockLoader {
        state: Arc::clone(&state),
    });
    let mut bad_wait = ConfigEditorOptions::default();
    bad_wait.lock_options = FileLockOptions::with_wait_ms(harness_host_fs::MAX_LOCK_WAIT_MS + 1);
    assert_eq!(
        ConfigEditorService::new_with_options(
            ws.profile_context(vec![]),
            Arc::clone(&mock) as Arc<dyn LoaderSnapshotProvider>,
            Arc::clone(&mock) as Arc<dyn ProfileReconciler>,
            bad_wait,
        )
        .unwrap_err()
        .code,
        ConfigEditorErrorCode::LimitExceeded
    );
    let mut empty_bin = ConfigEditorOptions::default();
    empty_bin.bin_name = "   ".to_owned();
    assert_eq!(
        ConfigEditorService::new_with_options(
            ws.profile_context(vec![]),
            Arc::clone(&mock) as Arc<dyn LoaderSnapshotProvider>,
            mock as Arc<dyn ProfileReconciler>,
            empty_bin,
        )
        .unwrap_err()
        .code,
        ConfigEditorErrorCode::EmptyField
    );

    // 4. YAML renderer enforces Bar v2 depth/byte caps, rejects malformed Real, and round-trips special keys.
    let bad_real = vec![ConfigValue::Real("not a float\n- id: injected".to_owned())];
    assert_eq!(
        render_patch_sequence_yaml(&bad_real, YamlLimits::default())
            .unwrap_err()
            .code,
        ConfigEditorErrorCode::InvalidPatch
    );

    let tiny_bytes = YamlLimits {
        max_bytes: 8,
        ..YamlLimits::default()
    };
    let big_item = vec![ConfigValue::Map(map_of([(
        "id",
        ConfigValue::String("longer-than-eight-bytes".to_owned()),
    )]))];
    assert_eq!(
        render_patch_sequence_yaml(&big_item, tiny_bytes)
            .unwrap_err()
            .code,
        ConfigEditorErrorCode::LimitExceeded
    );

    let tiny_depth = YamlLimits {
        max_depth: 2,
        ..YamlLimits::default()
    };
    let deep_item = vec![ConfigValue::Map(map_of([(
        "nested",
        ConfigValue::Map(map_of([("a", ConfigValue::Int(1))])),
    )]))];
    assert_eq!(
        render_patch_sequence_yaml(&deep_item, tiny_depth)
            .unwrap_err()
            .code,
        ConfigEditorErrorCode::LimitExceeded
    );

    let special_keys = vec![ConfigValue::Map(map_of([
        ("id", ConfigValue::String("special-keys".to_owned())),
        (
            "config",
            ConfigValue::Map(map_of([
                ("true", ConfigValue::Int(1)),
                ("null", ConfigValue::Int(2)),
                ("a:b", ConfigValue::Int(3)),
                ("", ConfigValue::Int(4)),
                ("line\nkey", ConfigValue::Int(5)),
            ])),
        ),
    ]))];
    let rendered = render_patch_sequence_yaml(&special_keys, YamlLimits::default()).unwrap();
    let reparsed = parse_yaml_bounded("special", &rendered, YamlLimits::default()).unwrap();
    assert_eq!(reparsed, ConfigValue::Seq(special_keys));
}
