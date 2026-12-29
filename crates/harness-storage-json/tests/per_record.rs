use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

use harness_storage_domain::{KvUnitDescriptor, UnitLayout, MAX_RECORD_KEY_BYTES};
use harness_storage_json::{
    JsonStorageBackend, StorageJsonErrorCode, BACKUP_STAMP_LEN, DEFAULT_MAX_FILE_BYTES,
};
use harness_types::{ErrorCode, JsonEncodeOptions, JsonLimits, JsonValue};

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
            "harness-storage-json-per-record-test-{label}-{pid}-{nanos:x}-{seq:x}"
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

fn per_record_descriptor(name: &str) -> KvUnitDescriptor {
    KvUnitDescriptor {
        name: name.into(),
        version: 1,
        tables: vec!["items".into(), "meta".into()],
        has_global: true,
        layout: Some(UnitLayout::PerRecord),
        compatible_versions: None,
    }
}

#[test]
fn per_record_lazy_open_put_global_close_reopen_roundtrip() {
    let tmp = TempDir::new("roundtrip");
    let root = tmp.path().join("storage_root");

    let mut backend = JsonStorageBackend::new(&root).expect("backend new");
    let desc = per_record_descriptor("sessions");
    let mut unit = backend.open_per_record(desc.clone()).expect("open per-record");

    // Root created with 0o700; unit dir NOT materialized until first write.
    assert!(root.is_dir());
    let unit_dir = root.join("sessions");
    assert!(!unit_dir.exists());
    assert_eq!(unit.dir(), unit_dir.as_path());
    assert!(!unit.is_unusable());

    #[cfg(unix)]
    {
        let root_mode = fs::metadata(&root).unwrap().permissions().mode() & 0o777;
        assert_eq!(root_mode, 0o700);
    }

    // Empty load_all and no-op deletes do NOT materialize unit dir.
    let snap = unit.load_all().unwrap();
    assert_eq!(snap.global, JsonValue::Null);
    assert!(snap.tables["items"].is_empty());
    assert!(snap.tables["meta"].is_empty());
    unit.delete_record("items", "absent_key").unwrap();
    unit.delete_records("items", &[] as &[&str]).unwrap();
    assert!(!unit_dir.exists());

    // Write records and global.
    unit.put_record(
        "items",
        "rec_1-A",
        JsonValue::object([("title", JsonValue::String("你好世界".into()))]),
    )
    .unwrap();
    unit.put_record("meta", "m1", JsonValue::Int(42)).unwrap();
    unit.set_global(JsonValue::object([("cursor", JsonValue::Int(7))]))
        .unwrap();

    let rec_file = unit_dir.join("items").join("rec_1-A.json");
    let global_file = unit_dir.join("global.json");
    assert!(rec_file.is_file());
    assert!(global_file.is_file());

    #[cfg(unix)]
    {
        let unit_dir_mode = fs::metadata(&unit_dir).unwrap().permissions().mode() & 0o777;
        let table_dir_mode = fs::metadata(unit_dir.join("items"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        let rec_mode = fs::metadata(&rec_file).unwrap().permissions().mode() & 0o777;
        let global_mode = fs::metadata(&global_file).unwrap().permissions().mode() & 0o777;
        assert_eq!(unit_dir_mode, 0o700);
        assert_eq!(table_dir_mode, 0o700);
        assert_eq!(rec_mode, 0o600);
        assert_eq!(global_mode, 0o600);
    }

    // Stateless: load_all immediately reflects external on-disk writes.
    fs::write(
        unit_dir.join("items").join("ext_2.json"),
        "{\"version\":1,\"record\":\"from_disk\"}\n",
    )
    .unwrap();
    let live = unit.load_all().unwrap();
    assert_eq!(
        live.tables["items"].get("ext_2"),
        Some(&JsonValue::String("from_disk".into()))
    );

    // Close consumes handle and releases slot; reopen reads persisted tree.
    assert_eq!(backend.open_unit_count(), 1);
    unit.close();
    assert_eq!(backend.open_unit_count(), 0);

    let reopened = backend.open_per_record(desc).unwrap();
    let snap2 = reopened.load_all().unwrap();
    assert_eq!(snap2.tables["items"].len(), 2);
    assert_eq!(
        snap2.tables["items"].get("rec_1-A"),
        Some(&JsonValue::object([(
            "title",
            JsonValue::String("你好世界".into())
        )]))
    );
    assert_eq!(snap2.tables["meta"].get("m1"), Some(&JsonValue::Int(42)));
    assert_eq!(
        snap2.global,
        JsonValue::object([("cursor", JsonValue::Int(7))])
    );

    reopened.close();
    backend.close();
}

#[test]
fn foreign_malformed_stale_oversized_records_read_absent_and_compat_versions_readable() {
    let tmp = TempDir::new("foreign");
    let mut backend = JsonStorageBackend::new(tmp.path())
        .unwrap()
        .with_limits(512, JsonLimits::default(), JsonEncodeOptions::default())
        .unwrap();

    let desc = KvUnitDescriptor {
        name: "docs".into(),
        version: 2,
        tables: vec!["items".into()],
        has_global: true,
        layout: Some(UnitLayout::PerRecord),
        compatible_versions: Some(vec![1]),
    };

    let unit_dir = tmp.path().join("docs");
    let table_dir = unit_dir.join("items");
    fs::create_dir_all(&table_dir).unwrap();
    fs::create_dir_all(unit_dir.join("undeclared_table")).unwrap();
    fs::write(unit_dir.join("undeclared_table").join("k.json"), "{\"version\":2,\"record\":1}\n").unwrap();
    fs::write(unit_dir.join("stray.txt"), "ignore me").unwrap();

    // Valid current version and compatible version.
    fs::write(table_dir.join("v2_ok.json"), "{\"version\":2,\"record\":\"cur\"}\n").unwrap();
    fs::write(table_dir.join("v1_compat.json"), "{\"version\":1,\"record\":\"old_ok\"}\n").unwrap();

    // Foreign/bad records: all must read as absent without bricking the unit.
    fs::write(table_dir.join("bad_json.json"), "{not json").unwrap();
    fs::write(table_dir.join("stale_v0.json"), "{\"version\":0,\"record\":\"stale\"}\n").unwrap();
    fs::write(table_dir.join("future_v9.json"), "{\"version\":9,\"record\":\"future\"}\n").unwrap();
    fs::write(table_dir.join("non_utf8.json"), [0xffu8, 0xfe, 0xfd]).unwrap();
    fs::write(table_dir.join("oversized.json"), vec![b' '; 600]).unwrap();
    fs::write(table_dir.join("bad key!.json"), "{\"version\":2,\"record\":1}\n").unwrap();
    fs::write(table_dir.join("ignored.json.deleting"), "{\"version\":2,\"record\":1}\n").unwrap();
    fs::write(table_dir.join("ignored.json.bak.202612281200"), "{\"version\":2,\"record\":1}\n").unwrap();

    // Malformed global reads as Null without failing load_all.
    fs::write(unit_dir.join("global.json"), "not valid json").unwrap();

    let unit = backend.open_per_record(desc).unwrap();
    let snap = unit.load_all().unwrap();
    assert_eq!(snap.tables.len(), 1);
    assert_eq!(snap.tables["items"].len(), 2);
    assert_eq!(
        snap.tables["items"].get("v2_ok"),
        Some(&JsonValue::String("cur".into()))
    );
    assert_eq!(
        snap.tables["items"].get("v1_compat"),
        Some(&JsonValue::String("old_ok".into()))
    );
    assert_eq!(snap.global, JsonValue::Null);

    unit.close();
    backend.close();
}

#[test]
fn legacy_bootstrap_migrates_safe_keys_leaves_legacy_untouched_and_respects_suppression() {
    // 1. Fresh upgrade: legacy <root>/<name>.json migrates declared tables with current version.
    let tmp = TempDir::new("legacy-migrate");
    let legacy_file = tmp.path().join("notes.json");
    let legacy_doc = r#"{
  "unit": { "name": "notes", "version": 1 },
  "global": { "theme": "dark" },
  "tables": {
    "items": {
      "safe_1": { "body": "hello" },
      "../escape": { "body": "must-skip" },
      "has space": { "body": "must-skip-too" }
    },
    "undeclared": {
      "u1": 123
    }
  }
}
"#;
    fs::write(&legacy_file, legacy_doc).unwrap();

    let mut backend = JsonStorageBackend::new(tmp.path()).unwrap();
    let desc = KvUnitDescriptor {
        name: "notes".into(),
        version: 2,
        tables: vec!["items".into()],
        has_global: true,
        layout: Some(UnitLayout::PerRecord),
        compatible_versions: Some(vec![1]),
    };

    let unit = backend.open_per_record(desc.clone()).unwrap();
    // Opening itself does NOT trigger legacy bootstrap.
    assert!(!tmp.path().join("notes").exists());

    let snap = unit.load_all().unwrap();
    assert_eq!(snap.tables["items"].len(), 1);
    assert_eq!(
        snap.tables["items"].get("safe_1"),
        Some(&JsonValue::object([("body", JsonValue::String("hello".into()))]))
    );
    // Global is NOT bootstrapped (aligned with upstream).
    assert_eq!(snap.global, JsonValue::Null);
    // Legacy file untouched.
    assert_eq!(fs::read_to_string(&legacy_file).unwrap(), legacy_doc);
    // Migrated per-record file carries CURRENT version (2).
    let migrated_text = fs::read_to_string(tmp.path().join("notes/items/safe_1.json")).unwrap();
    assert!(migrated_text.starts_with("{\"version\":2,"));
    assert!(!tmp.path().join("notes/undeclared").exists());
    unit.close();
    backend.close();

    // 2. Empty declared table directory suppresses legacy bootstrap.
    let tmp2 = TempDir::new("legacy-suppressed-table");
    fs::write(tmp2.path().join("notes.json"), legacy_doc).unwrap();
    fs::create_dir_all(tmp2.path().join("notes/items")).unwrap();

    let mut b2 = JsonStorageBackend::new(tmp2.path()).unwrap();
    let u2 = b2.open_per_record(desc.clone()).unwrap();
    let snap2 = u2.load_all().unwrap();
    assert!(snap2.tables["items"].is_empty());
    assert!(!tmp2.path().join("notes/items/safe_1.json").exists());
    u2.close();
    b2.close();

    // 3. Existing global.json suppresses legacy bootstrap when has_global=true.
    let tmp3 = TempDir::new("legacy-suppressed-global");
    fs::write(tmp3.path().join("notes.json"), legacy_doc).unwrap();
    fs::create_dir_all(tmp3.path().join("notes")).unwrap();
    fs::write(
        tmp3.path().join("notes/global.json"),
        "{\"version\":2,\"record\":\"g\"}\n",
    )
    .unwrap();

    let mut b3 = JsonStorageBackend::new(tmp3.path()).unwrap();
    let u3 = b3.open_per_record(desc.clone()).unwrap();
    let snap3 = u3.load_all().unwrap();
    assert!(snap3.tables["items"].is_empty());
    assert_eq!(snap3.global, JsonValue::String("g".into()));
    u3.close();
    b3.close();

    // 4. Malformed / wrong name / unaccepted version legacy files silently do not migrate.
    for bad_legacy in [
        "not json",
        r#"{"unit":{"name":"other","version":2},"global":null,"tables":{"items":{"a":1}}}"#,
        r#"{"unit":{"name":"notes","version":9},"global":null,"tables":{"items":{"a":1}}}"#,
        r#"{"unit":{"name":"notes","version":2},"global":null,"tables":[]}"#,
    ] {
        let tmp_bad = TempDir::new("legacy-bad");
        fs::write(tmp_bad.path().join("notes.json"), bad_legacy).unwrap();
        let mut bb = JsonStorageBackend::new(tmp_bad.path()).unwrap();
        let ub = bb.open_per_record(desc.clone()).unwrap();
        let sb = ub.load_all().unwrap();
        assert!(sb.tables["items"].is_empty());
        assert!(!tmp_bad.path().join("notes").exists());
        assert_eq!(
            fs::read_to_string(tmp_bad.path().join("notes.json")).unwrap(),
            bad_legacy
        );
        ub.close();
        bb.close();
    }

    // 5. Oversized legacy file fails closed before loading into memory.
    let tmp_big = TempDir::new("legacy-oversized");
    fs::write(
        tmp_big.path().join("notes.json"),
        vec![b' '; DEFAULT_MAX_FILE_BYTES + 1],
    )
    .unwrap();
    let mut b_big = JsonStorageBackend::new(tmp_big.path()).unwrap();
    let u_big = b_big.open_per_record(desc).unwrap();
    assert_eq!(
        u_big.load_all().unwrap_err().code,
        StorageJsonErrorCode::LimitExceeded
    );
    u_big.close();
    b_big.close();
}

#[test]
fn delete_batch_dedup_missing_noop_and_staging_restore_on_failure() {
    let tmp = TempDir::new("delete");
    let mut backend = JsonStorageBackend::new(tmp.path()).unwrap();
    let mut unit = backend.open_per_record(per_record_descriptor("del")).unwrap();

    unit.put_record("items", "k1", JsonValue::Int(1)).unwrap();
    unit.put_record("items", "k2", JsonValue::Int(2)).unwrap();
    unit.put_record("items", "k3", JsonValue::Int(3)).unwrap();

    // Unsafe key in batch rejects BEFORE mutating any record.
    let err = unit
        .delete_records("items", &["k1", "../evil"])
        .unwrap_err();
    assert_eq!(err.code, StorageJsonErrorCode::InvalidInput);
    assert_eq!(unit.load_all().unwrap().tables["items"].len(), 3);

    // Block staging on k2 by placing a directory at k2.json.deleting.
    let blocking_dir = tmp.path().join("del/items/k2.json.deleting");
    fs::create_dir(&blocking_dir).unwrap();
    fs::write(blocking_dir.join("pin"), b"x").unwrap();

    let stage_err = unit
        .delete_records("items", &["k1", "k2", "k1"])
        .unwrap_err();
    assert_eq!(stage_err.code, StorageJsonErrorCode::IoError);
    assert!(!unit.is_unusable());
    // k1 MUST be restored and readable; no leftover k1.json.deleting.
    let after_restore = unit.load_all().unwrap();
    assert_eq!(after_restore.tables["items"].get("k1"), Some(&JsonValue::Int(1)));
    assert_eq!(after_restore.tables["items"].get("k2"), Some(&JsonValue::Int(2)));
    assert!(!tmp.path().join("del/items/k1.json.deleting").exists());

    // Remove blocker; batch delete with duplicates and missing keys succeeds and cleans up.
    fs::remove_dir_all(&blocking_dir).unwrap();
    unit.delete_records("items", &["k1", "missing", "k1", "k2"])
        .unwrap();
    let after_del = unit.load_all().unwrap();
    assert_eq!(after_del.tables["items"].len(), 1);
    assert_eq!(after_del.tables["items"].get("k3"), Some(&JsonValue::Int(3)));
    assert!(!tmp.path().join("del/items/k1.json.deleting").exists());
    assert!(!tmp.path().join("del/items/k2.json.deleting").exists());

    // Deleting a single missing record is a no-op.
    unit.delete_record("items", "k1").unwrap();

    unit.close();
    backend.close();
}

#[test]
fn backup_record_validates_stamp_moves_aside_and_allows_rewrite() {
    assert_eq!(BACKUP_STAMP_LEN, 12);

    let tmp = TempDir::new("backup");
    let mut backend = JsonStorageBackend::new(tmp.path()).unwrap();
    let mut unit = backend.open_per_record(per_record_descriptor("bak")).unwrap();

    // Missing record fails.
    assert_eq!(
        unit.backup_record("items", "missing", "202612281530")
            .unwrap_err()
            .code,
        StorageJsonErrorCode::IoError
    );

    unit.put_record("items", "k1", JsonValue::String("v1".into()))
        .unwrap();

    // Invalid stamps fail without moving the file.
    for bad_stamp in ["", "2026", "2026122815309", "20261228153a", "../202612281"] {
        assert_eq!(
            unit.backup_record("items", "k1", bad_stamp)
                .unwrap_err()
                .code,
            StorageJsonErrorCode::InvalidInput
        );
    }

    // Valid backup moves file to <key>.json.bak.<stamp>; record now reads as absent.
    let moved = unit.backup_record("items", "k1", "202612281530").unwrap();
    assert_eq!(
        moved,
        tmp.path().join("bak/items/k1.json.bak.202612281530")
    );
    assert!(moved.is_file());
    assert!(unit.load_all().unwrap().tables["items"].is_empty());

    // Key can be rewritten and backed up again (same stamp overwrites backup).
    unit.put_record("items", "k1", JsonValue::String("v2".into()))
        .unwrap();
    assert_eq!(
        unit.load_all().unwrap().tables["items"].get("k1"),
        Some(&JsonValue::String("v2".into()))
    );
    let moved2 = unit.backup_record("items", "k1", "202612281530").unwrap();
    assert_eq!(moved2, moved);
    assert!(fs::read_to_string(&moved2).unwrap().contains("\"v2\""));

    unit.close();
    backend.close();
}

#[cfg(unix)]
#[test]
fn symlink_hardening_rejects_dir_symlinks_ignores_file_symlinks_and_replaces_without_write_through()
{
    use std::os::unix::fs::symlink;

    // 1. Record / global / legacy symlinks read as absent; put_record replaces link itself.
    let tmp = TempDir::new("symlink-files");
    let victim = tmp.path().join("victim.json");
    let victim_content = "{\"version\":1,\"record\":\"victim-secret\"}\n";
    fs::write(&victim, victim_content).unwrap();

    let legacy_victim = tmp.path().join("legacy_victim.json");
    fs::write(
        &legacy_victim,
        r#"{"unit":{"name":"sym","version":1},"global":null,"tables":{"items":{"from_legacy":1}}}"#,
    )
    .unwrap();
    symlink(&legacy_victim, tmp.path().join("sym.json")).unwrap();

    let mut backend = JsonStorageBackend::new(tmp.path()).unwrap();
    let mut unit = backend.open_per_record(per_record_descriptor("sym")).unwrap();

    // Symlinked legacy file is treated as absent -> empty snapshot, no bootstrap.
    let snap0 = unit.load_all().unwrap();
    assert!(snap0.tables["items"].is_empty());
    assert!(!tmp.path().join("sym").exists());

    // Create real unit/table dirs with symlinked record and global.json.
    fs::create_dir_all(tmp.path().join("sym/items")).unwrap();
    let rec_link = tmp.path().join("sym/items/k1.json");
    let global_link = tmp.path().join("sym/global.json");
    symlink(&victim, &rec_link).unwrap();
    symlink(&victim, &global_link).unwrap();

    let snap1 = unit.load_all().unwrap();
    assert!(snap1.tables["items"].is_empty());
    assert_eq!(snap1.global, JsonValue::Null);

    // backup_record rejects symlinked record file.
    assert_eq!(
        unit.backup_record("items", "k1", "202612281530")
            .unwrap_err()
            .code,
        StorageJsonErrorCode::IoError
    );

    // put_record and set_global replace the symlinks atomically without modifying victim.
    unit.put_record("items", "k1", JsonValue::String("fresh".into()))
        .unwrap();
    unit.set_global(JsonValue::String("fresh_global".into()))
        .unwrap();
    assert!(!fs::symlink_metadata(&rec_link).unwrap().file_type().is_symlink());
    assert!(!fs::symlink_metadata(&global_link).unwrap().file_type().is_symlink());
    assert_eq!(fs::read_to_string(&victim).unwrap(), victim_content);

    unit.close();
    backend.close();

    // 2. Unit directory symlink fails closed on all operations.
    let tmp_udir = TempDir::new("symlink-unit-dir");
    let real_target = tmp_udir.path().join("outside_dir");
    fs::create_dir_all(&real_target).unwrap();
    symlink(&real_target, tmp_udir.path().join("u")).unwrap();

    let mut b_u = JsonStorageBackend::new(tmp_udir.path()).unwrap();
    let mut u_sym = b_u.open_per_record(per_record_descriptor("u")).unwrap();
    assert_eq!(u_sym.load_all().unwrap_err().code, StorageJsonErrorCode::IoError);
    assert_eq!(
        u_sym.put_record("items", "a", JsonValue::Int(1)).unwrap_err().code,
        StorageJsonErrorCode::IoError
    );
    assert_eq!(
        u_sym.delete_record("items", "a").unwrap_err().code,
        StorageJsonErrorCode::IoError
    );
    assert_eq!(
        u_sym.backup_record("items", "a", "202612281530").unwrap_err().code,
        StorageJsonErrorCode::IoError
    );
    assert_eq!(
        u_sym.set_global(JsonValue::Int(1)).unwrap_err().code,
        StorageJsonErrorCode::IoError
    );
    u_sym.close();
    b_u.close();

    // 3. Declared table directory symlink fails closed on load/put/delete/backup.
    let tmp_tdir = TempDir::new("symlink-table-dir");
    let outside_table = tmp_tdir.path().join("outside_table");
    fs::create_dir_all(&outside_table).unwrap();
    fs::create_dir_all(tmp_tdir.path().join("u")).unwrap();
    symlink(&outside_table, tmp_tdir.path().join("u/items")).unwrap();

    let mut b_t = JsonStorageBackend::new(tmp_tdir.path()).unwrap();
    let mut u_t = b_t.open_per_record(per_record_descriptor("u")).unwrap();
    assert_eq!(u_t.load_all().unwrap_err().code, StorageJsonErrorCode::IoError);
    assert_eq!(
        u_t.put_record("items", "a", JsonValue::Int(1)).unwrap_err().code,
        StorageJsonErrorCode::IoError
    );
    assert_eq!(
        u_t.delete_record("items", "a").unwrap_err().code,
        StorageJsonErrorCode::IoError
    );
    assert_eq!(
        u_t.backup_record("items", "a", "202612281530").unwrap_err().code,
        StorageJsonErrorCode::IoError
    );
    u_t.close();
    b_t.close();
}

#[test]
fn layout_dispatch_guards_invalid_keys_redaction_and_backend_close() {
    let tmp = TempDir::new("guards");
    let mut backend = JsonStorageBackend::new(tmp.path()).unwrap();

    // open() rejects PerRecord and hints open_per_record.
    let pr_desc = per_record_descriptor("unit_a");
    let open_err = backend.open(pr_desc.clone()).unwrap_err();
    assert_eq!(open_err.code, StorageJsonErrorCode::UnsupportedLayout);
    assert!(open_err.fix_hint.contains("open_per_record"));

    // open_per_record() rejects Single and None and hints open.
    for wrong_layout in [None, Some(UnitLayout::Single)] {
        let wrong_desc = KvUnitDescriptor {
            layout: wrong_layout,
            ..pr_desc.clone()
        };
        let err = backend.open_per_record(wrong_desc).unwrap_err();
        assert_eq!(err.code, StorageJsonErrorCode::UnsupportedLayout);
        assert!(err.fix_hint.contains("open"));
    }

    // Invalid descriptor rejected.
    let mut bad_desc = pr_desc.clone();
    bad_desc.name = "../escape".into();
    assert_eq!(
        backend.open_per_record(bad_desc).unwrap_err().code,
        StorageJsonErrorCode::MalformedMedium
    );

    // Duplicate open rejected (same layout and cross-layout).
    let no_global_desc = KvUnitDescriptor {
        has_global: false,
        ..pr_desc.clone()
    };
    let mut unit = backend.open_per_record(no_global_desc.clone()).unwrap();
    assert_eq!(
        backend.open_per_record(no_global_desc.clone()).unwrap_err().code,
        StorageJsonErrorCode::AlreadyOpen
    );
    let single_same_name = KvUnitDescriptor {
        layout: Some(UnitLayout::Single),
        ..no_global_desc.clone()
    };
    assert_eq!(
        backend.open(single_same_name).unwrap_err().code,
        StorageJsonErrorCode::AlreadyOpen
    );

    // Undeclared table, undeclared global, unsafe keys rejected without echoing key.
    assert_eq!(
        unit.put_record("unknown", "k", JsonValue::Int(1)).unwrap_err().code,
        StorageJsonErrorCode::UndeclaredTable
    );
    assert_eq!(
        unit.set_global(JsonValue::Int(1)).unwrap_err().code,
        StorageJsonErrorCode::GlobalNotDeclared
    );

    let secret_bad_key = "secret/bad key 中文";
    let overlong_key = "a".repeat(MAX_RECORD_KEY_BYTES + 1);
    for bad_key in ["", ".", "..", "../escape", "a/b", secret_bad_key, &overlong_key] {
        let err = unit.put_record("items", bad_key, JsonValue::Null).unwrap_err();
        assert_eq!(err.code, StorageJsonErrorCode::InvalidInput);
        assert!(!format!("{err:?}").contains(secret_bad_key));
        assert!(!err.to_string().contains(secret_bad_key));
    }

    // Debug redacts paths and values.
    let dbg = format!("{unit:?}");
    assert!(dbg.contains("unit_a"));
    assert!(!dbg.contains(&tmp.path().to_string_lossy().to_string()));

    // UnknownState converts cleanly to HarnessError::InvalidState.
    let unknown_err = harness_storage_json::StorageJsonError::new(
        StorageJsonErrorCode::UnknownState,
        "restore",
        "staged=1",
        "test",
        "hint",
    );
    assert_eq!(unknown_err.into_harness_error().code, ErrorCode::InvalidState);

    // Closing backend closes live PerRecordJsonUnit handles.
    backend.close();
    assert_eq!(unit.load_all().unwrap_err().code, StorageJsonErrorCode::Closed);
    assert_eq!(
        unit.put_record("items", "k", JsonValue::Int(1)).unwrap_err().code,
        StorageJsonErrorCode::Closed
    );
    unit.close();
}
