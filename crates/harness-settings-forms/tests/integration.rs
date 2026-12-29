//! Tempdir integration tests for `harness-settings-forms` (`M2-batch40` / M2-091).

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use harness_caps::{Cap, CapabilityGate, Grant, HostCaps, SimHost};
use harness_cordis::{Context, Plugin, Service};
use harness_settings_forms::{
    declared_caps, DocumentUpdatedEvent, FormSchemaNode, FormValue, LegacyPlatform,
    SettingsDocumentStore, SettingsEntrySnapshot, SettingsForms, SettingsFormsErrorCode,
    SettingsPathOpView, SettingsSecretView, MAX_KEY_BYTES, MAX_NAMESPACES, SETTINGS_APPLIES_LIVE,
    SETTINGS_CONFLICT_CODE, SETTINGS_FORMS_INJECT, SETTINGS_SERVICE_NAME,
};
use harness_types::{ErrorCode, JsonValue};

static TEST_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(label: &str) -> Self {
        let pid = std::process::id();
        let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let path = std::env::temp_dir().join(format!(
            "harness-settings-forms-it-{label}-{pid}-{nanos:x}-{seq:x}"
        ));
        fs::create_dir_all(&path).expect("create tempdir");
        Self { path }
    }

    fn join(&self, rel: &str) -> PathBuf {
        self.path.join(rel)
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn plugin_schema() -> FormSchemaNode {
    FormSchemaNode::object([
        ("staticHost", FormSchemaNode::string()),
        (
            "liveText",
            FormSchemaNode::string()
                .volatile()
                .with_default(FormValue::String("default-text".to_owned())),
        ),
        (
            "apiKey",
            FormSchemaNode::string()
                .volatile()
                .secret()
                .with_default(FormValue::String("sk-schema-default-secret".to_owned()))
                .with_required(true),
        ),
        (
            "optionalSecret",
            FormSchemaNode::string().volatile().secret(),
        ),
        (
            "nested",
            FormSchemaNode::object([
                ("fixed", FormSchemaNode::boolean()),
                (
                    "items",
                    FormSchemaNode::array(FormSchemaNode::string()).volatile(),
                ),
            ]),
        ),
    ])
}

#[test]
fn describe_filters_inactive_no_schema_no_volatile_and_redacts_secrets() {
    let dir = TempDirGuard::new("describe-filter-redact");
    let store = SettingsDocumentStore::new(dir.join("settings.json")).unwrap();

    let active_valid = SettingsEntrySnapshot::new("e-active", "llm-deepseek", "fiber-1")
        .with_schema(plugin_schema())
        .with_effective(FormValue::volatile(FormValue::object([
            ("staticHost", FormValue::String("internal.local".to_owned())),
            (
                "liveText",
                FormValue::volatile(FormValue::String("effective-val".to_owned())),
            ),
            (
                "apiKey",
                FormValue::volatile(FormValue::String("sk-live-effective-999".to_owned())),
            ),
            (
                "nested",
                FormValue::object([
                    ("fixed", FormValue::Bool(true)),
                    (
                        "items",
                        FormValue::Array(vec![FormValue::String("a".to_owned())]),
                    ),
                ]),
            ),
        ])))
        .with_inherited(FormValue::object([
            ("staticHost", FormValue::String("base.local".to_owned())),
            (
                "liveText",
                FormValue::volatile(FormValue::String("base-val".to_owned())),
            ),
            ("apiKey", FormValue::String("sk-base-secret-888".to_owned())),
        ]))
        .with_override(FormValue::object([
            ("staticHost", FormValue::String("override.local".to_owned())),
            ("liveText", FormValue::String("user-val".to_owned())),
            ("apiKey", FormValue::String("sk-user-secret-777".to_owned())),
        ]))
        .with_config(FormValue::object([
            ("liveText", FormValue::String("user-val".to_owned())),
            ("apiKey", FormValue::String("sk-user-secret-777".to_owned())),
        ]));

    let inactive_entry = SettingsEntrySnapshot::new("e-inactive", "ns-inactive", "fiber-2")
        .with_active(false)
        .with_schema(plugin_schema());

    let no_schema_entry = SettingsEntrySnapshot::new("e-noschema", "ns-noschema", "fiber-3");

    let no_volatile_entry = SettingsEntrySnapshot::new("e-novol", "ns-novol", "fiber-4")
        .with_schema(FormSchemaNode::object([(
            "staticOnly",
            FormSchemaNode::string(),
        )]));

    // Debug on snapshot must never leak secret payloads.
    let snap_debug = format!("{active_valid:?}");
    assert!(!snap_debug.contains("sk-live-effective-999"));
    assert!(!snap_debug.contains("sk-base-secret-888"));
    assert!(!snap_debug.contains("sk-user-secret-777"));
    assert!(!snap_debug.contains("sk-schema-default-secret"));

    let forms = SettingsForms::new(
        store,
        vec![
            active_valid,
            inactive_entry,
            no_schema_entry,
            no_volatile_entry,
        ],
    )
    .unwrap();

    // Redacted describe
    let redacted = forms.describe(true).unwrap();
    assert_eq!(redacted.descriptors.len(), 1);
    assert_eq!(
        redacted.events,
        vec![DocumentUpdatedEvent {
            ns: "llm-deepseek".to_owned(),
            revision: 0,
        }]
    );

    let d = &redacted.descriptors[0];
    assert_eq!(d.ns, "llm-deepseek");
    assert!(d.auto_generate);
    assert_eq!(d.revision, 0);
    assert_eq!(d.applies, SETTINGS_APPLIES_LIVE);

    // Projected schema omits staticHost and nested.fixed, strips volatile and secret defaults
    let JsonValue::Object(schema_obj) = &d.schema else {
        panic!("schema must project to JSON object");
    };
    let JsonValue::Object(dict_obj) = schema_obj.get("dict").unwrap() else {
        panic!("schema must have dict");
    };
    assert!(!dict_obj.contains_key("staticHost"));
    assert!(dict_obj.contains_key("liveText"));
    assert!(dict_obj.contains_key("apiKey"));

    // value, base, user all omit non-volatile fields AND redact apiKey
    assert_eq!(
        d.value,
        Some(FormValue::object([
            ("liveText", FormValue::String("effective-val".to_owned())),
            (
                "nested",
                FormValue::object([(
                    "items",
                    FormValue::Array(vec![FormValue::String("a".to_owned())])
                )])
            ),
        ]))
    );
    assert_eq!(
        d.base,
        Some(FormValue::object([(
            "liveText",
            FormValue::String("base-val".to_owned())
        )]))
    );
    assert_eq!(
        d.user,
        Some(FormValue::object([(
            "liveText",
            FormValue::String("user-val".to_owned())
        )]))
    );

    // secrets come from `value` redaction: apiKey is set=true, optionalSecret is set=false
    assert_eq!(
        d.secrets,
        vec![
            SettingsSecretView {
                path: vec!["apiKey".to_owned()],
                set: true,
            },
            SettingsSecretView {
                path: vec!["optionalSecret".to_owned()],
                set: false,
            },
        ]
    );

    // Non-redacted describe returns secrets intact and empty `secrets` sidecar
    let unredacted = forms.describe(false).unwrap();
    assert!(unredacted.events.is_empty());
    let u = &unredacted.descriptors[0];
    assert!(u.secrets.is_empty());
    assert_eq!(
        u.value.as_ref().and_then(|v| v.as_object()).and_then(|m| m.get("apiKey")),
        Some(&FormValue::String("sk-live-effective-999".to_owned()))
    );
    assert_eq!(
        u.base.as_ref().and_then(|v| v.as_object()).and_then(|m| m.get("apiKey")),
        Some(&FormValue::String("sk-base-secret-888".to_owned()))
    );
    assert_eq!(
        u.user.as_ref().and_then(|v| v.as_object()).and_then(|m| m.get("apiKey")),
        Some(&FormValue::String("sk-user-secret-777".to_owned()))
    );

    // Debug on unredacted descriptor and service must still never leak secret values
    let desc_debug = format!("{u:?}");
    assert!(!desc_debug.contains("sk-live-effective-999"));
    assert!(!desc_debug.contains("sk-user-secret-777"));
    let forms_debug = format!("{forms:?}");
    assert!(!forms_debug.contains("sk-live-effective-999"));

    forms.close();
}

#[test]
fn revision_transitions_and_disappearance_events_match_upstream() {
    let dir = TempDirGuard::new("revision-events");
    let store = SettingsDocumentStore::new(dir.join("settings.json")).unwrap();
    let schema = FormSchemaNode::object([("mode", FormSchemaNode::string().volatile())]);

    let entry_v1 = SettingsEntrySnapshot::new("e1", "ns-mode", "f1")
        .with_schema(schema.clone())
        .with_config(FormValue::object([("mode", FormValue::String("a".to_owned()))]));

    let forms = SettingsForms::new(store, vec![entry_v1.clone()]).unwrap();

    // 1. Initial describe -> revision 0, emits once
    let d1 = forms.describe(true).unwrap();
    assert_eq!(d1.descriptors[0].revision, 0);
    assert_eq!(
        d1.events,
        vec![DocumentUpdatedEvent {
            ns: "ns-mode".to_owned(),
            revision: 0,
        }]
    );

    // 2. Same state -> revision 0, no event
    let d2 = forms.describe(true).unwrap();
    assert_eq!(d2.descriptors[0].revision, 0);
    assert!(d2.events.is_empty());

    // 3. Config change -> revision 1, emits once
    let entry_v2 = entry_v1
        .clone()
        .with_config(FormValue::object([("mode", FormValue::String("b".to_owned()))]));
    forms.with_entries(vec![entry_v2.clone()]).unwrap();
    let d3 = forms.describe(true).unwrap();
    assert_eq!(d3.descriptors[0].revision, 1);
    assert_eq!(
        d3.events,
        vec![DocumentUpdatedEvent {
            ns: "ns-mode".to_owned(),
            revision: 1,
        }]
    );

    // 4. Entry becomes inactive -> disappears, revision bumps to 2, emits once
    forms
        .with_entries(vec![entry_v2.clone().with_active(false)])
        .unwrap();
    let d4 = forms.describe(true).unwrap();
    assert!(d4.descriptors.is_empty());
    assert_eq!(
        d4.events,
        vec![DocumentUpdatedEvent {
            ns: "ns-mode".to_owned(),
            revision: 2,
        }]
    );

    // 5. Still absent on next describe -> no second event
    let d5 = forms.describe(true).unwrap();
    assert!(d5.descriptors.is_empty());
    assert!(d5.events.is_empty());

    // 6. Entry reappears -> revision bumps to 3, emits once
    forms.with_entries(vec![entry_v2]).unwrap();
    let d6 = forms.describe(true).unwrap();
    assert_eq!(d6.descriptors.len(), 1);
    assert_eq!(d6.descriptors[0].revision, 3);
    assert_eq!(
        d6.events,
        vec![DocumentUpdatedEvent {
            ns: "ns-mode".to_owned(),
            revision: 3,
        }]
    );

    forms.close();
}

#[test]
fn configure_duplicate_rejected_dispose_restores_default_and_invalidates() {
    let dir = TempDirGuard::new("configure-dispose");
    let store = SettingsDocumentStore::new(dir.join("settings.json")).unwrap();
    let schema = FormSchemaNode::object([("flag", FormSchemaNode::boolean().volatile())]);
    let entry = SettingsEntrySnapshot::new("e1", "ns-ui", "fiber-ui").with_schema(schema);

    let forms = SettingsForms::new(store, vec![entry]).unwrap();
    assert!(!forms.has_pending_invalidation());
    assert!(!forms.take_pending_invalidation());

    // Initial describe has auto_generate == true
    let d0 = forms.describe(true).unwrap();
    assert!(d0.descriptors[0].auto_generate);
    assert_eq!(d0.descriptors[0].revision, 0);

    // Configure auto = Some(false) marks invalidation and updates auto_generate
    let guard = forms.configure("fiber-ui", Some(false)).unwrap();
    assert!(forms.has_pending_invalidation());
    assert!(forms.take_pending_invalidation());
    assert!(!forms.take_pending_invalidation());

    // Duplicate configure for the same owner is rejected
    let dup = forms.configure("fiber-ui", Some(true)).unwrap_err();
    assert_eq!(dup.code, SettingsFormsErrorCode::PresentationAlreadyConfigured);
    assert!(!forms.has_pending_invalidation());

    // Describe sees auto_generate == false, same revision 0, emits document-updated event
    let d1 = forms.describe(true).unwrap();
    assert!(!d1.descriptors[0].auto_generate);
    assert_eq!(d1.descriptors[0].revision, 0);
    assert_eq!(
        d1.events,
        vec![DocumentUpdatedEvent {
            ns: "ns-ui".to_owned(),
            revision: 0,
        }]
    );

    // Dispose removes policy, triggers invalidation, and restores auto_generate to true
    guard.dispose().unwrap();
    assert!(forms.take_pending_invalidation());

    let d2 = forms.describe(true).unwrap();
    assert!(d2.descriptors[0].auto_generate);
    assert_eq!(d2.descriptors[0].revision, 0);
    assert_eq!(d2.events.len(), 1);

    // Re-configuring with auto = None defaults to true and succeeds after previous dispose
    let guard2 = forms.configure("fiber-ui", None).unwrap();
    assert!(forms.take_pending_invalidation());
    let d3 = forms.describe(true).unwrap();
    assert!(d3.descriptors[0].auto_generate);
    assert!(d3.events.is_empty());

    // on_config_reload is equivalent to invalidate
    forms.on_config_reload().unwrap();
    assert!(forms.take_pending_invalidation());
    assert!(!forms.take_pending_invalidation());

    guard2.dispose().unwrap();
    forms.close();
}

#[test]
fn update_replace_mutate_persist_preserve_non_volatile_and_reject_conflicts_or_unknown() {
    let dir = TempDirGuard::new("writes-and-conflicts");
    let path = dir.join("settings.json");

    // Seed pre-existing file with non-volatile fields and another namespace.
    let initial_disk = r#"{"other":{"k":"keep"},"my-plugin":{"staticHost":"keep-host","liveText":"initial","apiKey":"sk-keep-me","nested":{"fixed":true,"items":["x","y"]}}}"#;
    fs::write(&path, initial_disk).unwrap();

    let store = SettingsDocumentStore::new(&path).unwrap();
    let entry = SettingsEntrySnapshot::new("e-plugin", "my-plugin", "f-plugin")
        .with_schema(plugin_schema())
        .with_inherited(FormValue::object([
            ("staticHost", FormValue::String("base-host".to_owned())),
            ("liveText", FormValue::String("inherited-text".to_owned())),
        ]))
        .with_effective(FormValue::object([
            ("staticHost", FormValue::String("keep-host".to_owned())),
            ("liveText", FormValue::String("initial".to_owned())),
            ("apiKey", FormValue::String("sk-keep-me".to_owned())),
        ]))
        .with_override(FormValue::object([
            ("staticHost", FormValue::String("keep-host".to_owned())),
            ("liveText", FormValue::String("initial".to_owned())),
            ("apiKey", FormValue::String("sk-keep-me".to_owned())),
        ]))
        .with_config(FormValue::object([
            ("staticHost", FormValue::String("keep-host".to_owned())),
            ("liveText", FormValue::String("initial".to_owned())),
            ("apiKey", FormValue::String("sk-keep-me".to_owned())),
        ]));

    let forms = SettingsForms::new(store, vec![entry]).unwrap();
    assert!(forms.writable());
    assert_eq!(forms.document_path(), path.as_path());
    assert_eq!(forms.prepare_document().unwrap(), path.as_path());

    // Initial describe establishes revision 0
    let d0 = forms.describe(true).unwrap();
    assert_eq!(d0.descriptors[0].revision, 0);

    // 1. Update merges patch, preserves non-volatile staticHost/nested.fixed and apiKey secret
    let w1 = forms
        .update(
            "my-plugin",
            FormValue::object([("liveText", FormValue::String("patched".to_owned()))]),
            Some(0),
        )
        .unwrap();
    assert_eq!(w1.revision, 1);
    assert_eq!(
        w1.events,
        vec![DocumentUpdatedEvent {
            ns: "my-plugin".to_owned(),
            revision: 1,
        }]
    );

    let disk_after_update = fs::read_to_string(&path).unwrap();
    assert!(disk_after_update.contains("\"staticHost\":\"keep-host\""));
    assert!(disk_after_update.contains("\"liveText\":\"patched\""));
    assert!(disk_after_update.contains("\"apiKey\":\"sk-keep-me\""));
    assert!(disk_after_update.contains("\"fixed\":true"));
    assert!(disk_after_update.contains("\"other\":{\"k\":\"keep\"}"));

    // 2. Stale expected revision -> SETTINGS_CONFLICT, disk/entries untouched, no events
    let conflict_err = forms
        .update(
            "my-plugin",
            FormValue::object([("liveText", FormValue::String("stale-write".to_owned()))]),
            Some(0),
        )
        .unwrap_err();
    assert_eq!(conflict_err.code, SettingsFormsErrorCode::SettingsConflict);
    let conflict = conflict_err.conflict.as_ref().expect("conflict detail");
    assert_eq!(conflict.code, SETTINGS_CONFLICT_CODE);
    assert_eq!(conflict.ns, "my-plugin");
    assert_eq!(conflict.expected, 0);
    assert_eq!(conflict.actual, 1);
    assert_eq!(fs::read_to_string(&path).unwrap(), disk_after_update);
    assert!(forms.describe(true).unwrap().events.is_empty());

    // 3. Mutate: splice array index 0, unset liveText (restores inherited), preserve apiKey
    let w2 = forms
        .mutate(
            "my-plugin",
            vec![
                SettingsPathOpView::unset(["nested", "items", "0"]),
                SettingsPathOpView::unset(["liveText"]),
            ],
            Some(1),
        )
        .unwrap();
    assert_eq!(w2.revision, 2);
    assert_eq!(
        w2.events,
        vec![DocumentUpdatedEvent {
            ns: "my-plugin".to_owned(),
            revision: 2,
        }]
    );
    let disk_after_mutate = fs::read_to_string(&path).unwrap();
    assert!(disk_after_mutate.contains("\"items\":[\"y\"]"));
    assert!(disk_after_mutate.contains("\"liveText\":\"inherited-text\""));
    assert!(disk_after_mutate.contains("\"apiKey\":\"sk-keep-me\""));
    assert!(disk_after_mutate.contains("\"staticHost\":\"keep-host\""));

    // 4. Replace resets volatile fields to inherited + section, preserving non-volatile fields
    let w3 = forms
        .replace(
            "my-plugin",
            FormValue::object([("apiKey", FormValue::String("sk-replaced".to_owned()))]),
            Some(2),
        )
        .unwrap();
    assert_eq!(w3.revision, 3);
    assert_eq!(
        w3.events,
        vec![DocumentUpdatedEvent {
            ns: "my-plugin".to_owned(),
            revision: 3,
        }]
    );
    let disk_after_replace = fs::read_to_string(&path).unwrap();
    assert!(disk_after_replace.contains("\"staticHost\":\"keep-host\""));
    assert!(disk_after_replace.contains("\"fixed\":true"));
    assert!(disk_after_replace.contains("\"liveText\":\"inherited-text\""));
    assert!(disk_after_replace.contains("\"apiKey\":\"sk-replaced\""));
    assert!(!disk_after_replace.contains("\"items\""));

    // 5. Reject non-volatile path without mutating disk or entries
    let non_vol = forms
        .mutate(
            "my-plugin",
            vec![SettingsPathOpView::set(
                ["nested", "fixed"],
                FormValue::Bool(false),
            )],
            Some(3),
        )
        .unwrap_err();
    assert_eq!(non_vol.code, SettingsFormsErrorCode::NonVolatilePath);
    assert_eq!(fs::read_to_string(&path).unwrap(), disk_after_replace);

    // 6. Reject unknown namespace, no-schema entry, no-volatile entry, and inactive entry
    let unknown_err = forms
        .update("does-not-exist", FormValue::empty_object(), None)
        .unwrap_err();
    assert_eq!(unknown_err.code, SettingsFormsErrorCode::EntryNotConfigurable);

    forms
        .with_entries(vec![
            SettingsEntrySnapshot::new("e-noschema", "ns-noschema", "f1"),
            SettingsEntrySnapshot::new("e-novol", "ns-novol", "f2").with_schema(
                FormSchemaNode::object([("fixed", FormSchemaNode::string())]),
            ),
            SettingsEntrySnapshot::new("e-inactive", "ns-inactive", "f3")
                .with_active(false)
                .with_schema(plugin_schema()),
        ])
        .unwrap();
    assert_eq!(
        forms
            .update("ns-noschema", FormValue::empty_object(), None)
            .unwrap_err()
            .code,
        SettingsFormsErrorCode::EntryNotConfigurable
    );
    assert_eq!(
        forms
            .replace("ns-novol", FormValue::empty_object(), None)
            .unwrap_err()
            .code,
        SettingsFormsErrorCode::NoVolatileFields
    );
    assert_eq!(
        forms
            .mutate("ns-inactive", vec![], None)
            .unwrap_err()
            .code,
        SettingsFormsErrorCode::EntryNoLongerConfigurable
    );
    assert_eq!(fs::read_to_string(&path).unwrap(), disk_after_replace);

    forms.close();
}

#[test]
fn import_legacy_injects_snapshot_schemas_and_emits_describe_events() {
    let dir = TempDirGuard::new("import-legacy");
    let store_path = dir.join("settings.json");
    let legacy_path = dir.join("legacy-settings.json");

    fs::write(
        &legacy_path,
        r#"{"shell":{"timeout":45},"ui-developer-tools":{"debug":true},"unknown-ns":{"x":1}}"#,
    )
    .unwrap();

    let shell_schema = FormSchemaNode::object([("timeout", FormSchemaNode::number().volatile())]);
    let ui_schema = FormSchemaNode::object([("debug", FormSchemaNode::boolean().volatile())]);

    let store = SettingsDocumentStore::new(&store_path).unwrap();
    let forms = SettingsForms::new(
        store,
        vec![
            SettingsEntrySnapshot::new("e-shell", "bash-sandbox", "f-shell")
                .with_schema(shell_schema),
            SettingsEntrySnapshot::new("e-ui", "ui-settings", "f-ui").with_schema(ui_schema),
        ],
    )
    .unwrap();

    // Establish baseline revision 0
    let _ = forms.describe(true).unwrap();

    let outcome = forms
        .import_legacy(&legacy_path, LegacyPlatform::NonWin32)
        .unwrap();
    assert_eq!(outcome.report.imported.len(), 2);
    assert_eq!(outcome.report.skipped.len(), 1);
    assert!(dir.join("legacy-settings.json.imported").exists());
    assert!(!legacy_path.exists());

    // Both imported namespaces bumped to revision 1 and produced document-updated events
    assert_eq!(
        outcome.events,
        vec![
            DocumentUpdatedEvent {
                ns: "bash-sandbox".to_owned(),
                revision: 1,
            },
            DocumentUpdatedEvent {
                ns: "ui-settings".to_owned(),
                revision: 1,
            },
        ]
    );

    let desc = forms.describe(true).unwrap();
    assert!(desc.events.is_empty());
    assert_eq!(desc.descriptors[0].ns, "bash-sandbox");
    assert_eq!(
        desc.descriptors[0].value,
        Some(FormValue::object([("timeout", FormValue::Int(45))]))
    );
    assert_eq!(desc.descriptors[1].ns, "ui-settings");
    assert_eq!(
        desc.descriptors[1].value,
        Some(FormValue::object([("debug", FormValue::Bool(true))]))
    );

    forms.close();
}

#[test]
fn shutdown_rejects_all_operations_and_is_idempotent() {
    let dir = TempDirGuard::new("shutdown");
    let store = SettingsDocumentStore::new(dir.join("settings.json")).unwrap();
    let entry = SettingsEntrySnapshot::new("e1", "ns1", "f1").with_schema(plugin_schema());

    let mut forms = SettingsForms::new(store, vec![entry.clone()]).unwrap();
    assert!(forms.check());
    assert!(!forms.is_closed());

    let guard = forms.configure("f1", Some(false)).unwrap();
    assert!(forms.has_pending_invalidation());

    // Shutdown is idempotent and clears pending invalidation
    forms.shutdown();
    forms.shutdown();
    assert!(forms.is_closed());
    assert!(!forms.check());
    assert!(!forms.take_pending_invalidation());

    // All operations fail closed with Closed
    assert_eq!(
        forms.describe(true).unwrap_err().code,
        SettingsFormsErrorCode::Closed
    );
    assert_eq!(
        forms
            .update("ns1", FormValue::empty_object(), None)
            .unwrap_err()
            .code,
        SettingsFormsErrorCode::Closed
    );
    assert_eq!(
        forms
            .replace("ns1", FormValue::empty_object(), None)
            .unwrap_err()
            .code,
        SettingsFormsErrorCode::Closed
    );
    assert_eq!(
        forms.mutate("ns1", vec![], None).unwrap_err().code,
        SettingsFormsErrorCode::Closed
    );
    assert_eq!(
        forms.configure("f2", Some(false)).unwrap_err().code,
        SettingsFormsErrorCode::Closed
    );
    assert_eq!(
        forms.invalidate().unwrap_err().code,
        SettingsFormsErrorCode::Closed
    );
    assert!(!forms.take_pending_invalidation());
    assert_eq!(
        forms.on_config_reload().unwrap_err().code,
        SettingsFormsErrorCode::Closed
    );
    assert_eq!(
        forms.with_entries(vec![entry]).unwrap_err().code,
        SettingsFormsErrorCode::Closed
    );
    assert_eq!(
        forms.prepare_document().unwrap_err().code,
        SettingsFormsErrorCode::Closed
    );
    assert_eq!(
        forms
            .import_legacy(dir.join("legacy.json"), LegacyPlatform::NonWin32)
            .unwrap_err()
            .code,
        SettingsFormsErrorCode::Closed
    );

    // Disposing guard after shutdown succeeds and does not re-mark pending invalidation
    guard.dispose().unwrap();
    assert!(!forms.take_pending_invalidation());

    forms.close();
}

#[test]
fn cordis_plugin_assembly_enforces_inject_and_caps_and_locates_service() {
    let dir = TempDirGuard::new("cordis-assembly");
    let store = SettingsDocumentStore::new(dir.join("settings.json")).unwrap();
    let entry = SettingsEntrySnapshot::new("e1", "llm-deepseek", "f1").with_schema(plugin_schema());
    let svc = Arc::new(SettingsForms::new(store, vec![entry]).unwrap());

    assert_eq!(svc.name(), SETTINGS_SERVICE_NAME);
    assert_eq!(declared_caps(), vec![Cap::Fs]);

    let plugin = SettingsForms::plugin(Arc::clone(&svc));
    assert_eq!(plugin.name(), SETTINGS_SERVICE_NAME);
    assert_eq!(plugin.provide(), vec![SETTINGS_SERVICE_NAME.to_owned()]);
    assert_eq!(plugin.declared_caps(), vec![Cap::Fs]);
    let inject = plugin.inject();
    let inject_names: Vec<&str> = inject.names().collect();
    assert_eq!(inject_names, SETTINGS_FORMS_INJECT.to_vec());

    // Build root context with HostCaps and Cap::Fs authority
    let sim = Arc::new(SimHost::new(1_000));
    let root_gate = CapabilityGate::from_grants("root", [Grant::direct([Cap::Fs])]);
    let root = Context::root_with_host(sim as Arc<dyn HostCaps>, root_gate);

    // 1. Missing both dependencies -> mount rejected with NotFound
    let err_missing_both = root
        .plugin_with_grants(
            SettingsForms::plugin(Arc::clone(&svc)),
            [Grant::direct([Cap::Fs])],
        )
        .unwrap_err();
    assert_eq!(err_missing_both.code, ErrorCode::NotFound);
    assert!(!root.has(SETTINGS_SERVICE_NAME).unwrap());

    // 2. Only configEditor provided -> still missing profileContext -> NotFound
    let _ce = root.provide("configEditor", ()).unwrap();
    let err_missing_profile = root
        .plugin_with_grants(
            SettingsForms::plugin(Arc::clone(&svc)),
            [Grant::direct([Cap::Fs])],
        )
        .unwrap_err();
    assert_eq!(err_missing_profile.code, ErrorCode::NotFound);

    // 3. Both dependencies provided, but no Cap::Fs Grant -> CapabilityDenied (Invariant #2)
    let _pc = root.provide("profileContext", ()).unwrap();
    let err_denied = root
        .plugin(SettingsForms::plugin(Arc::clone(&svc)))
        .unwrap_err();
    assert_eq!(err_denied.code, ErrorCode::CapabilityDenied);

    // 4. Both dependencies + Grant([Cap::Fs]) -> mount succeeds and locate::<SettingsForms>("settings") works
    let fiber = root
        .plugin_with_grants(
            SettingsForms::plugin(Arc::clone(&svc)),
            [Grant::direct([Cap::Fs])],
        )
        .unwrap();
    let located = root.locate::<SettingsForms>(SETTINGS_SERVICE_NAME).unwrap();
    let out = located.describe(true).unwrap();
    assert_eq!(out.descriptors.len(), 1);
    assert_eq!(out.descriptors[0].ns, "llm-deepseek");

    // 5. Disposing the plugin fiber unregisters "settings" AND shuts down the service
    fiber.dispose().unwrap();
    assert!(!root.has(SETTINGS_SERVICE_NAME).unwrap());
    assert!(located.is_closed());
    assert_eq!(
        located.describe(true).unwrap_err().code,
        SettingsFormsErrorCode::Closed
    );
}

#[test]
fn bounds_and_duplicate_snapshot_identifiers_are_rejected_fail_closed() {
    let dir = TempDirGuard::new("bounds-and-dups");
    let path = dir.join("settings.json");

    // Empty entry_id
    let err = SettingsForms::new(
        SettingsDocumentStore::new(&path).unwrap(),
        vec![SettingsEntrySnapshot::new("", "ns1", "f1")],
    )
    .unwrap_err();
    assert_eq!(err.code, SettingsFormsErrorCode::InvalidSnapshot);

    // Empty ns
    let err = SettingsForms::new(
        SettingsDocumentStore::new(&path).unwrap(),
        vec![SettingsEntrySnapshot::new("e1", "", "f1")],
    )
    .unwrap_err();
    assert_eq!(err.code, SettingsFormsErrorCode::InvalidSnapshot);

    // Active entry with empty fiber_uid
    let err = SettingsForms::new(
        SettingsDocumentStore::new(&path).unwrap(),
        vec![SettingsEntrySnapshot::new("e1", "ns1", "")],
    )
    .unwrap_err();
    assert_eq!(err.code, SettingsFormsErrorCode::InvalidSnapshot);

    // Oversized entry_id / ns / fiber_uid
    let huge = "a".repeat(MAX_KEY_BYTES + 1);
    let err = SettingsForms::new(
        SettingsDocumentStore::new(&path).unwrap(),
        vec![SettingsEntrySnapshot::new(huge.clone(), "ns1", "f1")],
    )
    .unwrap_err();
    assert_eq!(err.code, SettingsFormsErrorCode::LimitExceeded);

    let err = SettingsForms::new(
        SettingsDocumentStore::new(&path).unwrap(),
        vec![SettingsEntrySnapshot::new("e1", huge.clone(), "f1")],
    )
    .unwrap_err();
    assert_eq!(err.code, SettingsFormsErrorCode::LimitExceeded);

    let err = SettingsForms::new(
        SettingsDocumentStore::new(&path).unwrap(),
        vec![SettingsEntrySnapshot::new("e1", "ns1", huge.clone())],
    )
    .unwrap_err();
    assert_eq!(err.code, SettingsFormsErrorCode::LimitExceeded);

    // Duplicate entry_id
    let err = SettingsForms::new(
        SettingsDocumentStore::new(&path).unwrap(),
        vec![
            SettingsEntrySnapshot::new("dup-id", "ns1", "f1"),
            SettingsEntrySnapshot::new("dup-id", "ns2", "f2"),
        ],
    )
    .unwrap_err();
    assert_eq!(err.code, SettingsFormsErrorCode::DuplicateEntryId);

    // Duplicate ns
    let err = SettingsForms::new(
        SettingsDocumentStore::new(&path).unwrap(),
        vec![
            SettingsEntrySnapshot::new("e1", "dup-ns", "f1"),
            SettingsEntrySnapshot::new("e2", "dup-ns", "f2"),
        ],
    )
    .unwrap_err();
    assert_eq!(err.code, SettingsFormsErrorCode::DuplicateNamespace);

    // Exceeding MAX_NAMESPACES
    let too_many: Vec<SettingsEntrySnapshot> = (0..=MAX_NAMESPACES)
        .map(|i| SettingsEntrySnapshot::new(format!("e-{i}"), format!("ns-{i}"), format!("f-{i}")))
        .collect();
    let err = SettingsForms::new(SettingsDocumentStore::new(&path).unwrap(), too_many).unwrap_err();
    assert_eq!(err.code, SettingsFormsErrorCode::LimitExceeded);

    // Valid service: failed with_entries leaves existing entries untouched; owner_key bounds checked
    let valid_entry = SettingsEntrySnapshot::new("e-ok", "ns-ok", "f-ok")
        .with_schema(FormSchemaNode::object([("k", FormSchemaNode::string().volatile())]));
    let forms = SettingsForms::new(
        SettingsDocumentStore::new(&path).unwrap(),
        vec![valid_entry],
    )
    .unwrap();

    assert_eq!(
        forms
            .with_entries(vec![
                SettingsEntrySnapshot::new("e1", "same", "f1"),
                SettingsEntrySnapshot::new("e2", "same", "f2"),
            ])
            .unwrap_err()
            .code,
        SettingsFormsErrorCode::DuplicateNamespace
    );
    // Prior entry is still intact
    let out = forms.describe(true).unwrap();
    assert_eq!(out.descriptors.len(), 1);
    assert_eq!(out.descriptors[0].ns, "ns-ok");

    // Empty / oversized owner_key rejected
    assert_eq!(
        forms.configure("", Some(false)).unwrap_err().code,
        SettingsFormsErrorCode::InvalidOwnerKey
    );
    assert_eq!(
        forms.configure(huge.clone(), Some(false)).unwrap_err().code,
        SettingsFormsErrorCode::LimitExceeded
    );

    // Empty / oversized ns in write rejected
    assert_eq!(
        forms
            .update("", FormValue::empty_object(), None)
            .unwrap_err()
            .code,
        SettingsFormsErrorCode::InvalidWriteInput
    );
    assert_eq!(
        forms
            .update(&huge, FormValue::empty_object(), None)
            .unwrap_err()
            .code,
        SettingsFormsErrorCode::LimitExceeded
    );

    forms.close();
}
