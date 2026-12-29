use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

use harness_caps::Cap;
use harness_settings_form::{member, SettingsFormErrorCode};
use harness_settings_host::{
    declared_caps, FormSchemaNode, FormValue, LegacyImportReport, LegacyPlatform,
    LegacySkipReason, SettingsDocumentStore, SettingsDocumentView, SettingsHostErrorCode,
    SettingsPathOpView, FILE_LOCK_TIMEOUT_CODE, LEGACY_IMPORTED_SUFFIX, MAX_DOCUMENT_BYTES,
    MAX_KEY_BYTES, MAX_LOCK_WAIT_MS, MAX_NAMESPACES, MAX_PATH_BYTES, SETTINGS_CONFLICT_CODE,
};
use harness_types::{ErrorCode, JsonLimits};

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
            "harness-settings-host-test-{label}-{pid}-{nanos:x}-{seq:x}"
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

fn sample_schema() -> FormSchemaNode {
    FormSchemaNode::object([
        ("staticHost", FormSchemaNode::string()),
        ("liveText", FormSchemaNode::string().volatile()),
        ("apiKey", FormSchemaNode::string().volatile().secret()),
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

fn count_tmp_files(dir: &Path) -> usize {
    fs::read_dir(dir)
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| {
            e.file_name()
                .to_str()
                .is_some_and(|n| n.ends_with(".tmp"))
        })
        .count()
}

#[test]
fn declared_caps_error_codes_and_missing_or_empty_file_load_empty() {
    assert_eq!(declared_caps(), vec![Cap::Fs]);
    assert_eq!(
        SettingsHostErrorCode::SettingsConflict.as_str(),
        SETTINGS_CONFLICT_CODE
    );
    for code in SettingsHostErrorCode::ALL {
        assert_eq!(SettingsHostErrorCode::parse(code.as_str()), Some(code));
        assert_eq!(code.to_string(), code.as_str());
    }
    assert_eq!(SettingsHostErrorCode::parse("UNKNOWN"), None);

    let tmp = TempDir::new("missing-empty");
    let nested = tmp.path().join("missing_dir");
    let path = nested.join("settings.json");
    let mut store = SettingsDocumentStore::new(&path).unwrap();
    assert_eq!(store.path(), path.as_path());
    assert_eq!(store.revision("ns"), None);

    // Missing file returns empty view without creating parent directory.
    assert_eq!(store.load().unwrap(), SettingsDocumentView::empty());
    assert!(!nested.exists());

    // Empty and whitespace-only files also load empty.
    fs::create_dir_all(&nested).unwrap();
    fs::write(&path, b"").unwrap();
    assert_eq!(store.load().unwrap(), SettingsDocumentView::empty());

    fs::write(&path, b"   \n\t\r\n  ").unwrap();
    assert_eq!(store.load().unwrap(), SettingsDocumentView::empty());

    store.close();
}

#[test]
fn update_roundtrip_reopen_permissions_revision_monotonicity_and_other_section_preservation() {
    let tmp = TempDir::new("roundtrip");
    let dir = tmp.path().join("nested").join("profile");
    let path = dir.join("settings.json");

    // Seed an existing document with a non-volatile field in `plugin-a` and an untouched `plugin-b`.
    fs::create_dir_all(&dir).unwrap();
    fs::write(
        &path,
        r#"{"plugin-a":{"staticHost":"keep.internal","liveText":"initial"},"plugin-b":{"other":"untouched","count":7}}"#,
    )
    .unwrap();

    let schema = sample_schema();
    let empty = FormValue::empty_object();
    let secret_val = "FAKE_DUMMY_SECRET_TOKEN_11223344";

    let mut store = SettingsDocumentStore::new(&path).unwrap();
    let loaded = store.load().unwrap();
    assert_eq!(loaded.len(), 2);
    assert_eq!(loaded.revision("plugin-a"), Some(0));
    assert_eq!(loaded.revision("plugin-b"), Some(0));

    // No-op update (same content) keeps revision flat at 0.
    let rev_noop = store
        .update(
            "plugin-a",
            Some(&schema),
            FormValue::object([("liveText", FormValue::String("initial".to_owned()))]),
            &empty,
            Some(0),
        )
        .unwrap();
    assert_eq!(rev_noop, 0);

    // Real update changes content -> revision increments to 1.
    let rev1 = store
        .update(
            "plugin-a",
            Some(&schema),
            FormValue::object([
                ("liveText", FormValue::String("updated".to_owned())),
                ("apiKey", FormValue::String(secret_val.to_owned())),
            ]),
            &empty,
            Some(0),
        )
        .unwrap();
    assert_eq!(rev1, 1);
    assert_eq!(store.revision("plugin-a"), Some(1));
    assert_eq!(count_tmp_files(&dir), 0);

    // Redacted Debug on store and view never prints secret values or path text.
    let view = store.load().unwrap();
    assert_eq!(view.revision("plugin-a"), Some(1));
    assert_eq!(view.revision("plugin-b"), Some(0));
    let dbg_all = format!("{store:?} {view:?}");
    assert!(!dbg_all.contains(secret_val));
    assert!(!dbg_all.contains("keep.internal"));
    assert!(!dbg_all.contains(&path.to_string_lossy().to_string()));
    assert!(!dbg_all.contains("settings.json"));

    store.close();

    // Fresh directory created by store on first write gets 0o700 dir + 0o600 file on Unix.
    let fresh_dir = tmp.path().join("fresh_private");
    let fresh_path = fresh_dir.join("settings.json");
    let mut fresh_store = SettingsDocumentStore::new(&fresh_path).unwrap();
    let rev_fresh = fresh_store
        .update(
            "plugin-a",
            Some(&schema),
            FormValue::object([("liveText", FormValue::String("created".to_owned()))]),
            &empty,
            None,
        )
        .unwrap();
    assert_eq!(rev_fresh, 1);
    assert_eq!(count_tmp_files(&fresh_dir), 0);

    #[cfg(unix)]
    {
        let dir_mode = fs::metadata(&fresh_dir).unwrap().permissions().mode() & 0o777;
        let file_mode = fs::metadata(&fresh_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(dir_mode, 0o700);
        assert_eq!(file_mode, 0o600);
    }
    fresh_store.close();

    // Reopen original store and verify persisted values + preserved `plugin-b` & non-volatile `staticHost`.
    let mut reopened = SettingsDocumentStore::new(&path).unwrap();
    let reopened_view = reopened.load().unwrap();
    let sec_a = reopened_view.section("plugin-a").expect("plugin-a present");
    assert_eq!(
        member(Some(sec_a), "staticHost"),
        Some(&FormValue::String("keep.internal".to_owned()))
    );
    assert_eq!(
        member(Some(sec_a), "liveText"),
        Some(&FormValue::String("updated".to_owned()))
    );
    assert_eq!(
        member(Some(sec_a), "apiKey"),
        Some(&FormValue::String(secret_val.to_owned()))
    );
    let sec_b = reopened_view.section("plugin-b").expect("plugin-b preserved");
    assert_eq!(
        member(Some(sec_b), "other"),
        Some(&FormValue::String("untouched".to_owned()))
    );
    assert_eq!(member(Some(sec_b), "count"), Some(&FormValue::Int(7)));
    reopened.close();
}

#[test]
fn replace_and_mutate_persist_with_inherited_fallback_and_non_volatile_preservation() {
    let tmp = TempDir::new("replace-mutate");
    let path = tmp.path().join("settings.json");
    fs::write(
        &path,
        r#"{"ns":{"staticHost":"keep","liveText":"user","apiKey":"sk-old","nested":{"fixed":true,"items":["a","b"]}},"other":{"x":1}}"#,
    )
    .unwrap();

    let schema = sample_schema();
    let inherited = FormValue::object([
        ("staticHost", FormValue::String("base-host".to_owned())),
        ("liveText", FormValue::String("base-live".to_owned())),
    ]);

    let mut store = SettingsDocumentStore::new(&path).unwrap();
    let doc0 = store.load().unwrap();
    assert_eq!(doc0.revision("ns"), Some(0));

    // Replace resets volatile fields to inherited + section, preserving staticHost & nested.fixed & other.
    let rev1 = store
        .replace(
            "ns",
            Some(&schema),
            FormValue::object([
                ("apiKey", FormValue::String("sk-new".to_owned())),
                (
                    "nested",
                    FormValue::object([(
                        "items",
                        FormValue::Array(vec![
                            FormValue::String("x".to_owned()),
                            FormValue::String("y".to_owned()),
                        ]),
                    )]),
                ),
            ]),
            &inherited,
            Some(0),
        )
        .unwrap();
    assert_eq!(rev1, 1);

    let doc1 = store.load().unwrap();
    let sec1 = doc1.section("ns").unwrap();
    assert_eq!(
        member(Some(sec1), "staticHost"),
        Some(&FormValue::String("keep".to_owned()))
    );
    assert_eq!(
        member(Some(sec1), "liveText"),
        Some(&FormValue::String("base-live".to_owned()))
    );
    assert_eq!(
        member(Some(sec1), "apiKey"),
        Some(&FormValue::String("sk-new".to_owned()))
    );
    assert_eq!(
        member(member(Some(sec1), "nested"), "fixed"),
        Some(&FormValue::Bool(true))
    );
    assert_eq!(
        doc1.section("other"),
        Some(&FormValue::object([("x", FormValue::Int(1))]))
    );

    // Mutate: set liveText, unset array index 0 (splice), unset apiKey (delete, no inherited),
    // then unset liveText (restores inherited "base-live").
    let rev2 = store
        .mutate(
            "ns",
            Some(&schema),
            vec![
                SettingsPathOpView::set(["liveText"], FormValue::String("temp".to_owned())),
                SettingsPathOpView::unset(["nested", "items", "0"]),
                SettingsPathOpView::unset(["apiKey"]),
                SettingsPathOpView::unset(["liveText"]),
            ],
            &inherited,
            Some(1),
        )
        .unwrap();
    assert_eq!(rev2, 2);

    let doc2 = store.load().unwrap();
    let sec2 = doc2.section("ns").unwrap();
    assert_eq!(
        member(Some(sec2), "staticHost"),
        Some(&FormValue::String("keep".to_owned()))
    );
    assert_eq!(
        member(Some(sec2), "liveText"),
        Some(&FormValue::String("base-live".to_owned()))
    );
    assert_eq!(member(Some(sec2), "apiKey"), None);
    assert_eq!(
        member(member(Some(sec2), "nested"), "items"),
        Some(&FormValue::Array(vec![FormValue::String("y".to_owned())]))
    );
    assert_eq!(
        member(member(Some(sec2), "nested"), "fixed"),
        Some(&FormValue::Bool(true))
    );
    assert_eq!(
        doc2.section("other"),
        Some(&FormValue::object([("x", FormValue::Int(1))]))
    );
    store.close();
}

#[test]
fn conflict_no_schema_no_volatile_and_non_volatile_reject_without_modifying_file() {
    let tmp = TempDir::new("rejected-writes");
    let path = tmp.path().join("settings.json");
    let initial_bytes = b"{\"ns\":{\"staticHost\":\"fixed\",\"liveText\":\"v0\"}}\n";
    fs::write(&path, initial_bytes).unwrap();

    let schema = sample_schema();
    let empty = FormValue::empty_object();
    let mut store = SettingsDocumentStore::new(&path).unwrap();
    let _ = store.load().unwrap();

    // 1. Stale expected_revision -> SETTINGS_CONFLICT with expected/actual, file untouched.
    let rev1 = store
        .update(
            "ns",
            Some(&schema),
            FormValue::object([("liveText", FormValue::String("v1".to_owned()))]),
            &empty,
            Some(0),
        )
        .unwrap();
    assert_eq!(rev1, 1);
    let bytes_after_rev1 = fs::read(&path).unwrap();

    let conflict_err = store
        .update(
            "ns",
            Some(&schema),
            FormValue::object([("liveText", FormValue::String("stale-secret-value".to_owned()))]),
            &empty,
            Some(0),
        )
        .unwrap_err();
    assert_eq!(conflict_err.code, SettingsHostErrorCode::SettingsConflict);
    let conflict = conflict_err.conflict.as_ref().expect("conflict details");
    assert_eq!(conflict.code, SETTINGS_CONFLICT_CODE);
    assert_eq!(conflict.expected, 0);
    assert_eq!(conflict.actual, 1);
    assert_eq!(
        conflict_err.clone().into_harness_error().code,
        ErrorCode::InvalidState
    );
    assert!(!conflict_err.to_string().contains("stale-secret-value"));
    assert!(!format!("{conflict_err:?}").contains("stale-secret-value"));
    assert_eq!(fs::read(&path).unwrap(), bytes_after_rev1);

    // 2. Missing schema -> EntryNotConfigurable, file untouched.
    let no_schema_err = store
        .update(
            "ns",
            None,
            FormValue::object([("liveText", FormValue::String("x".to_owned()))]),
            &empty,
            Some(1),
        )
        .unwrap_err();
    assert_eq!(
        no_schema_err.code,
        SettingsHostErrorCode::EntryNotConfigurable
    );
    assert_eq!(fs::read(&path).unwrap(), bytes_after_rev1);

    // 3. Schema with no volatile fields -> NoVolatileFields, file untouched.
    let static_only_schema = FormSchemaNode::object([("staticHost", FormSchemaNode::string())]);
    let no_vol_err = store
        .replace(
            "ns",
            Some(&static_only_schema),
            FormValue::empty_object(),
            &empty,
            Some(1),
        )
        .unwrap_err();
    assert_eq!(no_vol_err.code, SettingsHostErrorCode::NoVolatileFields);
    assert_eq!(fs::read(&path).unwrap(), bytes_after_rev1);

    // 4. Non-volatile path in update and mutate -> NonVolatilePath, file untouched.
    let bad_update_err = store
        .update(
            "ns",
            Some(&schema),
            FormValue::object([("staticHost", FormValue::String("hack".to_owned()))]),
            &empty,
            Some(1),
        )
        .unwrap_err();
    assert_eq!(bad_update_err.code, SettingsHostErrorCode::NonVolatilePath);
    assert_eq!(fs::read(&path).unwrap(), bytes_after_rev1);

    let bad_mutate_err = store
        .mutate(
            "ns",
            Some(&schema),
            vec![SettingsPathOpView::set(
                ["nested", "fixed"],
                FormValue::Bool(false),
            )],
            &empty,
            Some(1),
        )
        .unwrap_err();
    assert_eq!(bad_mutate_err.code, SettingsHostErrorCode::NonVolatilePath);
    assert_eq!(fs::read(&path).unwrap(), bytes_after_rev1);

    // 5. External disk edit detected as SETTINGS_CONFLICT when using previous revision.
    let external_bytes = b"{\"ns\":{\"staticHost\":\"fixed\",\"liveText\":\"external\"}}\n";
    fs::write(&path, external_bytes).unwrap();
    let ext_conflict = store
        .update(
            "ns",
            Some(&schema),
            FormValue::object([("liveText", FormValue::String("mine".to_owned()))]),
            &empty,
            Some(1),
        )
        .unwrap_err();
    assert_eq!(ext_conflict.code, SettingsHostErrorCode::SettingsConflict);
    assert_eq!(ext_conflict.conflict.as_ref().unwrap().expected, 1);
    assert_eq!(ext_conflict.conflict.as_ref().unwrap().actual, 2);
    assert_eq!(fs::read(&path).unwrap(), external_bytes);

    store.close();
}

#[cfg(unix)]
#[test]
fn unix_file_and_parent_symlinks_rejected_on_load_write_and_import() {
    use std::os::unix::fs::symlink;

    let tmp = TempDir::new("symlinks");
    let real_dir = tmp.path().join("real");
    fs::create_dir_all(&real_dir).unwrap();
    let victim = real_dir.join("victim.json");
    let victim_content = "{\"ns\":{\"liveText\":\"keep\"}}\n";
    fs::write(&victim, victim_content).unwrap();

    let schema = sample_schema();
    let empty = FormValue::empty_object();
    let mut schemas = BTreeMap::new();
    schemas.insert("ns".to_owned(), schema.clone());

    // 1. Target file is a symlink -> load & update reject, victim untouched.
    let link_file = tmp.path().join("settings_link.json");
    symlink(&victim, &link_file).unwrap();
    let mut link_store = SettingsDocumentStore::new(&link_file).unwrap();
    let load_err = link_store.load().unwrap_err();
    assert_eq!(load_err.code, SettingsHostErrorCode::SymlinkRejected);
    assert!(!load_err.to_string().contains(&link_file.to_string_lossy().to_string()));
    assert_eq!(
        link_store
            .update(
                "ns",
                Some(&schema),
                FormValue::object([("liveText", FormValue::String("pwn".to_owned()))]),
                &empty,
                None,
            )
            .unwrap_err()
            .code,
        SettingsHostErrorCode::SymlinkRejected
    );
    assert!(fs::symlink_metadata(&link_file)
        .unwrap()
        .file_type()
        .is_symlink());
    assert_eq!(fs::read_to_string(&victim).unwrap(), victim_content);
    link_store.close();

    // 2. Immediate parent directory is a symlink -> load & update reject, victim dir untouched.
    let linked_dir = tmp.path().join("linked_dir");
    symlink(&real_dir, &linked_dir).unwrap();
    let mut parent_link_store =
        SettingsDocumentStore::new(linked_dir.join("victim.json")).unwrap();
    assert_eq!(
        parent_link_store.load().unwrap_err().code,
        SettingsHostErrorCode::SymlinkRejected
    );
    assert_eq!(
        parent_link_store
            .update(
                "ns",
                Some(&schema),
                FormValue::object([("liveText", FormValue::String("pwn".to_owned()))]),
                &empty,
                None,
            )
            .unwrap_err()
            .code,
        SettingsHostErrorCode::SymlinkRejected
    );
    assert_eq!(fs::read_to_string(&victim).unwrap(), victim_content);
    assert_eq!(count_tmp_files(&real_dir), 0);
    parent_link_store.close();

    // 3. Dangling parent symlink rejected without creating target dir.
    let dangling_target = tmp.path().join("does_not_exist");
    let dangling_dir = tmp.path().join("dangling_dir");
    symlink(&dangling_target, &dangling_dir).unwrap();
    let mut dangling_store = SettingsDocumentStore::new(dangling_dir.join("settings.json")).unwrap();
    assert_eq!(
        dangling_store.load().unwrap_err().code,
        SettingsHostErrorCode::SymlinkRejected
    );
    assert_eq!(
        dangling_store
            .update(
                "ns",
                Some(&schema),
                FormValue::object([("liveText", FormValue::String("x".to_owned()))]),
                &empty,
                None,
            )
            .unwrap_err()
            .code,
        SettingsHostErrorCode::SymlinkRejected
    );
    assert!(!dangling_target.exists());
    dangling_store.close();

    // 4. Legacy import rejects symlink file AND symlink parent without renaming.
    let good_store_path = tmp.path().join("good_store.json");
    let mut good_store = SettingsDocumentStore::new(&good_store_path).unwrap();
    assert_eq!(
        good_store
            .import_legacy(&link_file, LegacyPlatform::NonWin32, &schemas)
            .unwrap_err()
            .code,
        SettingsHostErrorCode::SymlinkRejected
    );
    assert_eq!(
        good_store
            .import_legacy(linked_dir.join("victim.json"), LegacyPlatform::NonWin32, &schemas)
            .unwrap_err()
            .code,
        SettingsHostErrorCode::SymlinkRejected
    );
    assert!(!tmp.path().join("settings_link.json.imported").exists());
    assert!(!real_dir.join("victim.json.imported").exists());
    assert_eq!(fs::read_to_string(&victim).unwrap(), victim_content);
    good_store.close();
}

#[test]
fn malformed_oversize_non_utf8_non_object_and_duplicate_keys_fail_closed() {
    let tmp = TempDir::new("malformed");
    let secret = "FAKE_MALFORMED_SECRET_998877";
    let schema = sample_schema();
    let empty = FormValue::empty_object();

    // 1. Non-JSON YAML / malformed JSON fails closed & never leaks secret or path.
    let yaml_path = tmp.path().join("yaml.json");
    let yaml_text = format!("ns:\n  apiKey: {secret}\n");
    fs::write(&yaml_path, &yaml_text).unwrap();
    let mut store = SettingsDocumentStore::new(&yaml_path).unwrap();
    let err = store.load().unwrap_err();
    assert_eq!(err.code, SettingsHostErrorCode::DocumentInvalid);
    assert!(!err.to_string().contains(secret));
    assert!(!format!("{err:?}").contains(secret));
    assert!(!err.to_string().contains(&yaml_path.to_string_lossy().to_string()));
    // Rejected write preserves malformed file untouched.
    assert_eq!(
        store
            .update("ns", Some(&schema), FormValue::empty_object(), &empty, None)
            .unwrap_err()
            .code,
        SettingsHostErrorCode::DocumentInvalid
    );
    assert_eq!(fs::read_to_string(&yaml_path).unwrap(), yaml_text);
    store.close();

    // 2. Non-UTF-8 bytes fail closed.
    let bin_path = tmp.path().join("bin.json");
    fs::write(&bin_path, [0xff, 0xfe, 0x80, 0x00]).unwrap();
    let mut bin_store = SettingsDocumentStore::new(&bin_path).unwrap();
    assert_eq!(
        bin_store.load().unwrap_err().code,
        SettingsHostErrorCode::DocumentInvalid
    );
    bin_store.close();

    // 3. Non-object root and non-object section fail closed.
    for (name, body) in [
        ("root_arr.json", "[1, 2, 3]"),
        ("root_num.json", "42"),
        ("root_null.json", "null"),
        ("sec_arr.json", "{\"ns\": [1, 2]}"),
        ("sec_str.json", "{\"ns\": \"bad\"}"),
        ("sec_null.json", "{\"ns\": null}"),
        ("empty_ns.json", "{\"\": {}}"),
    ] {
        let p = tmp.path().join(name);
        fs::write(&p, body).unwrap();
        let mut s = SettingsDocumentStore::new(&p).unwrap();
        assert_eq!(
            s.load().unwrap_err().code,
            SettingsHostErrorCode::DocumentInvalid,
            "expected DocumentInvalid for {name}"
        );
        s.close();
    }

    // 4. Duplicate keys at root, section, nested object, array-object, and Unicode escape.
    for (name, body) in [
        ("dup_root.json", "{\"a\":{},\"a\":{}}"),
        ("dup_sec.json", "{\"ns\":{\"k\":1,\"k\":2}}"),
        (
            "dup_deep.json",
            "{\"ns\":{\"outer\":{\"arr\":[{\"SECRET_DUP_KEY\":1,\"SECRET_DUP_KEY\":2}]}}}",
        ),
        ("dup_escape.json", "{\"ns\":{\"a\":1,\"\\u0061\":2}}"),
    ] {
        let p = tmp.path().join(name);
        fs::write(&p, body).unwrap();
        let mut s = SettingsDocumentStore::new(&p).unwrap();
        let dup_err = s.load().unwrap_err();
        assert_eq!(
            dup_err.code,
            SettingsHostErrorCode::DuplicateKey,
            "expected DuplicateKey for {name}"
        );
        assert!(!dup_err.to_string().contains("SECRET_DUP_KEY"));
        assert!(!format!("{dup_err:?}").contains("SECRET_DUP_KEY"));
        s.close();
    }

    // 5. Oversize file (> MAX_DOCUMENT_BYTES and tight custom limit) fails closed.
    let big_path = tmp.path().join("big.json");
    fs::write(&big_path, vec![b' '; MAX_DOCUMENT_BYTES + 1]).unwrap();
    let mut big_store = SettingsDocumentStore::new(&big_path).unwrap();
    assert_eq!(
        big_store.load().unwrap_err().code,
        SettingsHostErrorCode::LimitExceeded
    );
    big_store.close();

    let tiny_path = tmp.path().join("tiny.json");
    fs::write(&tiny_path, "{\"ns\":{\"liveText\":\"hello\"}}\n").unwrap();
    let mut tiny_store = SettingsDocumentStore::new(&tiny_path)
        .unwrap()
        .with_limits(8, JsonLimits::default())
        .unwrap();
    assert_eq!(
        tiny_store.load().unwrap_err().code,
        SettingsHostErrorCode::LimitExceeded
    );
    tiny_store.close();
}

#[test]
fn legacy_import_maps_renames_skips_invalid_or_unschemed_and_rejects_existing_imported() {
    let tmp = TempDir::new("legacy-import");
    let store_path = tmp.path().join("settings.json");
    let legacy_path = tmp.path().join("settings.yaml");

    let mut schemas = BTreeMap::new();
    schemas.insert(
        "ui-settings".to_owned(),
        FormSchemaNode::object([
            ("devMode", FormSchemaNode::boolean().volatile()),
            ("apiToken", FormSchemaNode::string().volatile().secret()),
        ]),
    );
    schemas.insert(
        "ui-settings-general".to_owned(),
        FormSchemaNode::object([("done", FormSchemaNode::boolean().volatile())]),
    );
    schemas.insert(
        "bash-sandbox".to_owned(),
        FormSchemaNode::object([("timeout", FormSchemaNode::number().volatile())]),
    );
    schemas.insert(
        "pwsh-sandbox".to_owned(),
        FormSchemaNode::object([("timeout", FormSchemaNode::number().volatile())]),
    );
    schemas.insert(
        "locked-plugin".to_owned(),
        FormSchemaNode::object([("staticOnly", FormSchemaNode::string())]),
    );

    let mut store = SettingsDocumentStore::new(&store_path).unwrap();

    // 1. Missing legacy file -> empty report, nothing written.
    let missing_report = store
        .import_legacy(&legacy_path, LegacyPlatform::NonWin32, &schemas)
        .unwrap();
    assert_eq!(missing_report, LegacyImportReport::empty());
    assert!(missing_report.is_empty());
    assert!(!store_path.exists());

    // 2. Full legacy import on NonWin32: maps ui-developer-tools, ui-onboarding, shell -> bash-sandbox;
    //    skips missing-schema, invalid non-object section, and non-volatile section without aborting.
    let secret_tok = "FAKE_LEGACY_SECRET_TOKEN_XYZ";
    let legacy_json = format!(
        r#"{{
            "ui-developer-tools": {{"devMode": true, "apiToken": "{secret_tok}"}},
            "ui-onboarding": {{"done": true}},
            "shell": {{"timeout": 30}},
            "no-schema-plugin": {{"foo": "bar"}},
            "bad-section": [1, 2, 3],
            "locked-plugin": {{"staticOnly": "nope"}}
        }}"#
    );
    fs::write(&legacy_path, &legacy_json).unwrap();

    let report = store
        .import_legacy(&legacy_path, LegacyPlatform::NonWin32, &schemas)
        .unwrap();
    let expected_imported = PathBuf::from(format!(
        "{}{LEGACY_IMPORTED_SUFFIX}",
        legacy_path.display()
    ));
    assert_eq!(report.imported_path.as_ref(), Some(&expected_imported));
    assert!(!legacy_path.exists());
    assert_eq!(fs::read_to_string(&expected_imported).unwrap(), legacy_json);

    assert_eq!(report.imported.len(), 3);
    let imported_targets: Vec<(&str, &str)> = report
        .imported
        .iter()
        .map(|e| (e.source_section.as_str(), e.target_ns.as_str()))
        .collect();
    assert!(imported_targets.contains(&("ui-developer-tools", "ui-settings")));
    assert!(imported_targets.contains(&("ui-onboarding", "ui-settings-general")));
    assert!(imported_targets.contains(&("shell", "bash-sandbox")));

    assert_eq!(report.skipped.len(), 3);
    assert!(report.skipped.iter().any(|s| {
        s.source_section == "no-schema-plugin" && s.reason == LegacySkipReason::NoSchema
    }));
    assert!(report.skipped.iter().any(|s| {
        s.source_section == "bad-section"
            && s.reason == LegacySkipReason::InvalidSection(SettingsFormErrorCode::InvalidRoot)
    }));
    assert!(report.skipped.iter().any(|s| {
        s.source_section == "locked-plugin"
            && s.reason == LegacySkipReason::UpdateRejected(SettingsHostErrorCode::NoVolatileFields)
    }));

    // Report Debug contains counts only (no secrets, no section names, no path text).
    let dbg_report = format!("{report:?}");
    assert!(dbg_report.contains("imported_count: 3"));
    assert!(dbg_report.contains("skipped_count: 3"));
    assert!(!dbg_report.contains(secret_tok));
    assert!(!dbg_report.contains("ui-developer-tools"));
    assert!(!dbg_report.contains("settings.yaml"));

    // Persisted document contains all 3 mapped sections.
    let doc = store.load().unwrap();
    assert_eq!(
        member(doc.section("ui-settings"), "devMode"),
        Some(&FormValue::Bool(true))
    );
    assert_eq!(
        member(doc.section("ui-settings"), "apiToken"),
        Some(&FormValue::String(secret_tok.to_owned()))
    );
    assert_eq!(
        member(doc.section("ui-settings-general"), "done"),
        Some(&FormValue::Bool(true))
    );
    assert_eq!(
        member(doc.section("bash-sandbox"), "timeout"),
        Some(&FormValue::Int(30))
    );

    // 3. Conflict when <path>.imported already exists: fail closed without overwriting either file.
    let new_legacy = "{\"shell\":{\"timeout\":99}}";
    fs::write(&legacy_path, new_legacy).unwrap();
    let exists_err = store
        .import_legacy(&legacy_path, LegacyPlatform::Win32, &schemas)
        .unwrap_err();
    assert_eq!(exists_err.code, SettingsHostErrorCode::ImportedFileExists);
    assert_eq!(fs::read_to_string(&legacy_path).unwrap(), new_legacy);
    assert_eq!(fs::read_to_string(&expected_imported).unwrap(), legacy_json);

    // 4. Win32 platform maps `shell` -> `pwsh-sandbox`.
    let win_legacy = tmp.path().join("win_settings.yaml");
    fs::write(&win_legacy, "{\"shell\":{\"timeout\":45}}").unwrap();
    let win_report = store
        .import_legacy(&win_legacy, LegacyPlatform::Win32, &schemas)
        .unwrap();
    assert_eq!(win_report.imported.len(), 1);
    assert_eq!(win_report.imported[0].target_ns, "pwsh-sandbox");
    let doc_win = store.load().unwrap();
    assert_eq!(
        member(doc_win.section("pwsh-sandbox"), "timeout"),
        Some(&FormValue::Int(45))
    );

    // 5. Duplicate key in legacy file fails closed after rename without mutating store.
    let dup_legacy = tmp.path().join("dup_legacy.yaml");
    fs::write(&dup_legacy, "{\"shell\":{\"timeout\":1,\"timeout\":2}}").unwrap();
    assert_eq!(
        store
            .import_legacy(&dup_legacy, LegacyPlatform::NonWin32, &schemas)
            .unwrap_err()
            .code,
        SettingsHostErrorCode::DuplicateKey
    );
    assert!(!dup_legacy.exists());
    assert!(tmp.path().join("dup_legacy.yaml.imported").exists());

    store.close();
}

#[test]
fn boundary_paths_limits_caps_and_non_ascii_roundtrip() {
    let tmp = TempDir::new("boundaries");

    // Empty, NUL, overlong (> 4096), bare filename, and root paths rejected without panic.
    let overlong = format!("/{}", "a".repeat(MAX_PATH_BYTES + 1));
    for bad in ["", "a\0b", &overlong, "bare.json", "/"] {
        assert_eq!(
            SettingsDocumentStore::new(bad).unwrap_err().code,
            SettingsHostErrorCode::InvalidPath
        );
    }

    // Zero limits rejected.
    let valid_path = tmp.path().join("settings.json");
    assert_eq!(
        SettingsDocumentStore::new(&valid_path)
            .unwrap()
            .with_limits(0, JsonLimits::default())
            .unwrap_err()
            .code,
        SettingsHostErrorCode::InvalidPath
    );
    assert_eq!(
        SettingsDocumentStore::new(&valid_path)
            .unwrap()
            .with_limits(1024, JsonLimits::new(0, 10, 1024))
            .unwrap_err()
            .code,
        SettingsHostErrorCode::InvalidPath
    );

    // Empty and overlong namespace / key rejected cleanly.
    let mut store = SettingsDocumentStore::new(&valid_path).unwrap();
    let schema = sample_schema();
    let empty = FormValue::empty_object();
    assert_eq!(
        store
            .update("", Some(&schema), FormValue::empty_object(), &empty, None)
            .unwrap_err()
            .code,
        SettingsHostErrorCode::InvalidWriteInput
    );
    let overlong_ns = "n".repeat(MAX_KEY_BYTES + 1);
    assert_eq!(
        store
            .update(
                &overlong_ns,
                Some(&schema),
                FormValue::empty_object(),
                &empty,
                None
            )
            .unwrap_err()
            .code,
        SettingsHostErrorCode::LimitExceeded
    );

    // Non-ASCII UTF-8 namespace, field key, and string value roundtrip cleanly.
    let non_ascii_ns = "插件-设置-🚀";
    let non_ascii_schema = FormSchemaNode::object([(
        "标题-✨",
        FormSchemaNode::string().volatile(),
    )]);
    let rev = store
        .update(
            non_ascii_ns,
            Some(&non_ascii_schema),
            FormValue::object([("标题-✨", FormValue::String("你好世界-🎉".to_owned()))]),
            &empty,
            None,
        )
        .unwrap();
    assert_eq!(rev, 1);
    let loaded = store.load().unwrap();
    assert_eq!(
        member(loaded.section(non_ascii_ns), "标题-✨"),
        Some(&FormValue::String("你好世界-🎉".to_owned()))
    );
    store.close();

    // Namespace count cap (> MAX_NAMESPACES) fails closed on load.
    let mut too_many = String::from("{");
    for i in 0..=MAX_NAMESPACES {
        if i > 0 {
            too_many.push(',');
        }
        too_many.push_str(&format!("\"ns-{i}\":{{}}"));
    }
    too_many.push('}');
    let cap_path = tmp.path().join("cap.json");
    fs::write(&cap_path, &too_many).unwrap();
    let mut cap_store = SettingsDocumentStore::new(&cap_path).unwrap();
    assert_eq!(
        cap_store.load().unwrap_err().code,
        SettingsHostErrorCode::LimitExceeded
    );
    cap_store.close();
}

#[test]
fn settings_concurrent_writers_serialize_without_losing_sections() {
    use std::sync::{Arc, Barrier};
    use std::thread;

    let tmp = TempDir::new("concurrent-writers");
    let path = tmp.path().join("settings.json");
    let worker_count = 6usize;
    let barrier = Arc::new(Barrier::new(worker_count));

    let mut handles = Vec::with_capacity(worker_count);
    for idx in 0..worker_count {
        let path = path.clone();
        let barrier = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            let schema = FormSchemaNode::object([("liveText", FormSchemaNode::string().volatile())]);
            let empty = FormValue::empty_object();
            let mut store = SettingsDocumentStore::new(&path)
                .unwrap()
                .with_lock_wait_ms(2_000)
                .unwrap();
            barrier.wait();
            store
                .update(
                    &format!("ns{idx}"),
                    Some(&schema),
                    FormValue::object([("liveText", FormValue::String(format!("val-{idx}")))]),
                    &empty,
                    None,
                )
                .expect("concurrent update should serialize under writer lock");
            store.close();
        }));
    }

    for h in handles {
        h.join().expect("writer thread should not panic");
    }

    let mut verifier = SettingsDocumentStore::new(&path).unwrap();
    let view = verifier.load().unwrap();
    assert_eq!(view.len(), worker_count);
    for idx in 0..worker_count {
        assert_eq!(
            view.section(&format!("ns{idx}")),
            Some(&FormValue::object([(
                "liveText",
                FormValue::String(format!("val-{idx}"))
            )]))
        );
    }
    verifier.close();
}

#[test]
fn settings_lock_timeout_wait_bounds_and_same_path_legacy_import_no_deadlock() {
    let tmp = TempDir::new("lock-timeout-and-same-path");
    let path = tmp.path().join("settings.json");
    let original = "{\"ns\":{\"liveText\":\"keep\"}}\n";
    fs::write(&path, original).unwrap();

    // Oversized lock_wait_ms rejected.
    let bad_wait = SettingsDocumentStore::new(&path)
        .unwrap()
        .with_lock_wait_ms(MAX_LOCK_WAIT_MS + 1)
        .unwrap_err();
    assert_eq!(bad_wait.code, SettingsHostErrorCode::LimitExceeded);

    let schema = sample_schema();
    let empty = FormValue::empty_object();
    let mut store = SettingsDocumentStore::new(&path)
        .unwrap()
        .with_lock_wait_ms(120)
        .unwrap();

    // External lock causes update to fail closed with LockTimeout (FILE_LOCK_TIMEOUT).
    let ext_lock = harness_host_fs::acquire_file_lock(
        &path,
        harness_host_fs::FileLockOptions::with_wait_ms(100),
        "test::settings_ext_lock",
    )
    .unwrap();
    let err = store
        .update(
            "ns",
            Some(&schema),
            FormValue::object([("liveText", FormValue::String("blocked".to_owned()))]),
            &empty,
            None,
        )
        .unwrap_err();
    assert_eq!(err.code, SettingsHostErrorCode::LockTimeout);
    assert_eq!(err.code.as_str(), FILE_LOCK_TIMEOUT_CODE);
    assert_eq!(err.found, "wait_ms=120");
    assert!(!err
        .to_string()
        .contains(&tmp.path().to_string_lossy().to_string()));
    assert_eq!(err.into_harness_error().code, ErrorCode::IoError);
    assert_eq!(fs::read_to_string(&path).unwrap(), original);
    ext_lock.release();

    // External lock on legacy_path causes import_legacy to time out without renaming.
    let legacy_path = tmp.path().join("legacy.json");
    fs::write(&legacy_path, "{\"ui-onboarding\":{\"liveText\":\"v1\"}}\n").unwrap();
    let mut schemas = BTreeMap::new();
    schemas.insert("ui-settings-general".to_owned(), schema.clone());

    let legacy_ext_lock = harness_host_fs::acquire_file_lock(
        &legacy_path,
        harness_host_fs::FileLockOptions::with_wait_ms(100),
        "test::legacy_ext_lock",
    )
    .unwrap();
    let legacy_err = store
        .import_legacy(&legacy_path, LegacyPlatform::NonWin32, &schemas)
        .unwrap_err();
    assert_eq!(legacy_err.code, SettingsHostErrorCode::LockTimeout);
    assert!(legacy_path.exists());
    assert!(!tmp.path().join("legacy.json.imported").exists());
    legacy_ext_lock.release();

    // import_legacy when legacy_path == store.path() releases legacy lock before update (no self-deadlock).
    let same_path = tmp.path().join("same.json");
    fs::write(&same_path, "{\"ui-onboarding\":{\"liveText\":\"migrated\"}}\n").unwrap();
    let mut same_store = SettingsDocumentStore::new(&same_path)
        .unwrap()
        .with_lock_wait_ms(200)
        .unwrap();
    let report = same_store
        .import_legacy(&same_path, LegacyPlatform::NonWin32, &schemas)
        .unwrap();
    assert_eq!(report.imported.len(), 1);
    assert!(tmp.path().join("same.json.imported").exists());
    let loaded = same_store.load().unwrap();
    assert_eq!(
        loaded.section("ui-settings-general"),
        Some(&FormValue::object([(
            "liveText",
            FormValue::String("migrated".to_owned())
        )]))
    );
    same_store.close();
    store.close();
}
