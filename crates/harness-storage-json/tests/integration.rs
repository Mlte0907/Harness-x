use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

use harness_caps::Cap;
use harness_storage_domain::{KvUnitDescriptor, UnitLayout, MAX_RECORD_KEY_BYTES};
use harness_storage_json::{
    declared_caps, fsync_directory, write_atomic, write_atomic_with_limit, JsonStorageBackend,
    StorageJsonErrorCode, DEFAULT_MAX_FILE_BYTES, MAX_PATH_BYTES,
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
            "harness-storage-json-test-{label}-{pid}-{nanos:x}-{seq:x}"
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
            // Ensure read-only subdirs can be removed on teardown.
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

fn count_tmp_files(dir: &Path) -> usize {
    fs::read_dir(dir)
        .expect("read dir")
        .filter_map(|e| e.ok())
        .filter(|e| {
            e.file_name()
                .to_str()
                .is_some_and(|n| n.starts_with('.') && n.ends_with(".tmp"))
        })
        .count()
}

fn shape_descriptor() -> KvUnitDescriptor {
    KvUnitDescriptor {
        name: "shape".into(),
        version: 1,
        tables: vec!["t".into()],
        has_global: true,
        layout: Some(UnitLayout::Single),
        compatible_versions: None,
    }
}

#[test]
fn declared_caps_is_fs_and_error_codes_roundtrip() {
    assert_eq!(declared_caps(), vec![Cap::Fs]);
    for code in StorageJsonErrorCode::ALL {
        assert_eq!(StorageJsonErrorCode::parse(code.as_str()), Some(code));
        assert_eq!(code.to_string(), code.as_str());
    }
    assert_eq!(StorageJsonErrorCode::parse("UNKNOWN"), None);
}

#[test]
fn write_atomic_creates_replaces_enforces_mode_and_cleans_tmp_on_failure() {
    let dir = TempDir::new("atomic");
    let target = dir.path().join("unit.json");

    write_atomic(&target, b"{\"v\":1}\n").expect("first write_atomic");
    assert_eq!(fs::read_to_string(&target).unwrap(), "{\"v\":1}\n");
    assert_eq!(count_tmp_files(dir.path()), 0);

    #[cfg(unix)]
    {
        let mode = fs::metadata(&target).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    // Overwrite atomically.
    write_atomic(&target, b"{\"v\":2}\n").expect("second write_atomic");
    assert_eq!(fs::read_to_string(&target).unwrap(), "{\"v\":2}\n");
    assert_eq!(count_tmp_files(dir.path()), 0);

    // Oversized write fails closed and leaves existing target intact.
    let err = write_atomic_with_limit(&target, b"12345", 4).unwrap_err();
    assert_eq!(err.code, StorageJsonErrorCode::LimitExceeded);
    assert_eq!(fs::read_to_string(&target).unwrap(), "{\"v\":2}\n");
    assert_eq!(count_tmp_files(dir.path()), 0);

    // Missing parent directory fails closed and does NOT auto-create it.
    let missing_parent = dir.path().join("does_not_exist");
    let err = write_atomic(&missing_parent.join("a.json"), b"{}").unwrap_err();
    assert_eq!(err.code, StorageJsonErrorCode::IoError);
    assert!(!missing_parent.exists());

    // Empty data write succeeds cleanly; empty/root/NUL paths fail closed without panic.
    let empty_target = dir.path().join("empty.json");
    write_atomic(&empty_target, b"").expect("empty payload write_atomic");
    assert_eq!(fs::read(&empty_target).unwrap(), b"");
    assert_eq!(
        write_atomic(Path::new(""), b"{}").unwrap_err().code,
        StorageJsonErrorCode::InvalidInput
    );
    assert_eq!(
        write_atomic(Path::new("/"), b"{}").unwrap_err().code,
        StorageJsonErrorCode::InvalidInput
    );
    assert_eq!(
        write_atomic(Path::new("a\0b"), b"{}").unwrap_err().code,
        StorageJsonErrorCode::InvalidInput
    );

    // Bare filename without explicit parent fails closed (no implicit cwd).
    let err = write_atomic(Path::new("bare.json"), b"{}").unwrap_err();
    assert_eq!(err.code, StorageJsonErrorCode::InvalidInput);

    // Rename failure (target is a directory) cleans up sibling tmp file.
    let blocked_target = dir.path().join("blocked.json");
    fs::create_dir(&blocked_target).unwrap();
    let err = write_atomic(&blocked_target, b"{}").unwrap_err();
    assert_eq!(err.code, StorageJsonErrorCode::IoError);
    assert_eq!(count_tmp_files(dir.path()), 0);

    // fsync_directory succeeds on existing directory and fails on missing path.
    fsync_directory(dir.path()).expect("fsync existing dir");
    #[cfg(unix)]
    assert_eq!(
        fsync_directory(&missing_parent).unwrap_err().code,
        StorageJsonErrorCode::IoError
    );
}

#[cfg(unix)]
#[test]
fn write_atomic_replaces_symlink_without_following_target() {
    use std::os::unix::fs::symlink;

    let dir = TempDir::new("symlink");
    let victim = dir.path().join("victim.txt");
    fs::write(&victim, "original-victim-bytes").unwrap();

    let link_target = dir.path().join("shape.json");
    symlink(&victim, &link_target).unwrap();

    write_atomic(&link_target, b"{\"replaced\":true}\n").expect("atomic replace symlink");

    // Link entry is now a regular file, NOT a symlink, and victim is untouched.
    let meta = fs::symlink_metadata(&link_target).unwrap();
    assert!(meta.file_type().is_file());
    assert!(!meta.file_type().is_symlink());
    assert_eq!(
        fs::read_to_string(&link_target).unwrap(),
        "{\"replaced\":true}\n"
    );
    assert_eq!(
        fs::read_to_string(&victim).unwrap(),
        "original-victim-bytes"
    );
    assert_eq!(count_tmp_files(dir.path()), 0);

    // Also verify SingleJsonUnit::put_record replaces a symlink unit file without modifying victim.
    let backend_dir = TempDir::new("unit-symlink");
    let victim_json = backend_dir.path().join("victim.json");
    let initial_doc = "{\"unit\":{\"name\":\"shape\",\"version\":1},\"global\":null,\"tables\":{\"t\":{\"orig\":1}}}\n";
    fs::write(&victim_json, initial_doc).unwrap();
    let unit_link = backend_dir.path().join("shape.json");
    symlink(&victim_json, &unit_link).unwrap();

    let mut backend = JsonStorageBackend::new(backend_dir.path()).unwrap();
    let mut unit = backend.open(shape_descriptor()).unwrap();
    unit.put_record("t", "added", JsonValue::Int(2)).unwrap();
    unit.close();
    backend.close();

    let unit_meta = fs::symlink_metadata(&unit_link).unwrap();
    assert!(unit_meta.file_type().is_file());
    assert!(!unit_meta.file_type().is_symlink());
    assert_eq!(fs::read_to_string(&victim_json).unwrap(), initial_doc);
}

#[test]
fn single_unit_lazy_materialization_put_close_reopen_roundtrip() {
    let tmp = TempDir::new("roundtrip");
    let root = tmp.path().join("nested").join("storage_root");

    let mut backend = JsonStorageBackend::new(&root).expect("backend new");
    let mut unit = backend.open(shape_descriptor()).expect("open fresh unit");

    // Root dir created with 0o700 on Unix; unit file NOT created until first write.
    assert!(root.is_dir());
    #[cfg(unix)]
    {
        let root_mode = fs::metadata(&root).unwrap().permissions().mode() & 0o777;
        assert_eq!(root_mode, 0o700);
    }
    let unit_file = root.join("shape.json");
    assert!(!unit_file.exists());

    // Empty load_all immediately works and no-op delete does NOT materialize file.
    let snap = unit.load_all().unwrap();
    assert_eq!(snap.global, JsonValue::Null);
    assert!(snap.tables["t"].is_empty());
    unit.delete_record("t", "absent").unwrap();
    unit.delete_records("t", &[] as &[&str]).unwrap();
    assert!(!unit_file.exists());

    // First write materializes file with 0o600 permissions and pretty JSON.
    unit.put_record(
        "t",
        "k1",
        JsonValue::object([("hello", JsonValue::String("world".into()))]),
    )
    .unwrap();
    assert!(unit_file.exists());
    #[cfg(unix)]
    {
        let file_mode = fs::metadata(&unit_file).unwrap().permissions().mode() & 0o777;
        assert_eq!(file_mode, 0o600);
    }

    // Non-ASCII keys/values, weird keys with slashes, empty key, overwrite, global.
    unit.put_record("t", "weird key / 中文:1", JsonValue::Int(42))
        .unwrap();
    unit.put_record("t", "", JsonValue::Bool(true)).unwrap();
    unit.put_record("t", "k1", JsonValue::String("updated".into()))
        .unwrap();
    unit.set_global(JsonValue::object([("theme", JsonValue::String("暗色".into()))]))
        .unwrap();

    // Close consumes unit and releases backend slot.
    assert_eq!(backend.open_unit_count(), 1);
    unit.close();
    assert_eq!(backend.open_unit_count(), 0);

    // Reopen on same backend reads persisted state.
    let mut reopened = backend.open(shape_descriptor()).expect("reopen unit");
    let snap2 = reopened.load_all().unwrap();
    assert_eq!(
        snap2.tables["t"].get("k1"),
        Some(&JsonValue::String("updated".into()))
    );
    assert_eq!(
        snap2.tables["t"].get("weird key / 中文:1"),
        Some(&JsonValue::Int(42))
    );
    assert_eq!(snap2.tables["t"].get(""), Some(&JsonValue::Bool(true)));
    assert_eq!(
        snap2.global,
        JsonValue::object([("theme", JsonValue::String("暗色".into()))])
    );

    // Batch delete removes present keys, ignores absent/duplicates, persists.
    reopened
        .delete_records("t", &["k1", "missing", "k1", ""])
        .unwrap();
    reopened.close();
    backend.close();

    // Reopen with a brand-new backend instance verifies durability.
    let mut backend2 = JsonStorageBackend::new(&root).unwrap();
    let unit2 = backend2.open(shape_descriptor()).unwrap();
    let snap3 = unit2.load_all().unwrap();
    assert_eq!(snap3.tables["t"].len(), 1);
    assert_eq!(
        snap3.tables["t"].get("weird key / 中文:1"),
        Some(&JsonValue::Int(42))
    );
    unit2.close();
    backend2.close();
}

#[test]
fn malformed_and_version_mismatch_open_fail_closed_without_modifying_file() {
    let dir = TempDir::new("malformed");
    let mut backend = JsonStorageBackend::new(dir.path()).unwrap();
    let unit_file = dir.path().join("shape.json");

    let malformed_cases: &[&[u8]] = &[
        b"not json at all",
        b"\xff\xfe\xfd",
        br#"{"unit":{"name":"other","version":1},"global":null,"tables":{}}"#,
        br#"{"unit":{"name":"shape","version":1},"global":null,"tables":[]}"#,
        br#"{"unit":{"name":"shape","version":1},"global":null,"tables":{"t":[1,2]}}"#,
    ];

    for raw in malformed_cases {
        fs::write(&unit_file, raw).unwrap();
        let err = backend.open(shape_descriptor()).unwrap_err();
        assert_eq!(err.code, StorageJsonErrorCode::MalformedMedium);
        assert_eq!(fs::read(&unit_file).unwrap(), *raw);
        assert_eq!(backend.open_unit_count(), 0);
    }

    // Version mismatch preserves original bytes.
    let v9 = br#"{"unit":{"name":"shape","version":9},"global":null,"tables":{}}"#;
    fs::write(&unit_file, v9).unwrap();
    let err = backend.open(shape_descriptor()).unwrap_err();
    assert_eq!(err.code, StorageJsonErrorCode::VersionMismatch);
    assert_eq!(fs::read(&unit_file).unwrap(), v9);

    // Directory at unit file path fails with IoError.
    fs::remove_file(&unit_file).unwrap();
    fs::create_dir(&unit_file).unwrap();
    let err = backend.open(shape_descriptor()).unwrap_err();
    assert_eq!(err.code, StorageJsonErrorCode::IoError);

    backend.close();
}

#[test]
fn publish_failure_rolls_back_memory_for_put_delete_and_global() {
    let dir = TempDir::new("rollback");
    let mut backend = JsonStorageBackend::new(dir.path()).unwrap();

    let mut original = backend.open(shape_descriptor()).unwrap();
    original
        .put_record("t", "k", JsonValue::String("committed".into()))
        .unwrap();
    original
        .put_record("t", "kept", JsonValue::String("also-committed".into()))
        .unwrap();
    original
        .set_global(JsonValue::String("g-committed".into()))
        .unwrap();
    original.close();

    // Reopen with v2 accepting v1; on-disk file stays v1 until a successful write.
    let v2_desc = KvUnitDescriptor {
        version: 2,
        compatible_versions: Some(vec![1]),
        ..shape_descriptor()
    };
    let mut unit = backend.open(v2_desc).unwrap();

    // No-op delete does NOT bump on-disk version stamp.
    unit.delete_record("t", "absent").unwrap();
    let path = dir.path().join("shape.json");
    let before_text = fs::read_to_string(&path).unwrap();
    assert!(before_text.contains("\"version\": 1"));

    // Move committed file aside and place a directory at target path so rename fails on every OS.
    let backup = dir.path().join("shape.backup.json");
    fs::rename(&path, &backup).unwrap();
    fs::create_dir(&path).unwrap();

    assert_eq!(
        unit.put_record("t", "k", JsonValue::String("rejected-overwrite".into()))
            .unwrap_err()
            .code,
        StorageJsonErrorCode::IoError
    );
    assert_eq!(
        unit.put_record("t", "k2", JsonValue::String("rejected-new".into()))
            .unwrap_err()
            .code,
        StorageJsonErrorCode::IoError
    );
    assert_eq!(
        unit.delete_record("t", "k").unwrap_err().code,
        StorageJsonErrorCode::IoError
    );
    assert_eq!(
        unit.delete_records("t", &["k", "kept", "missing", "k"])
            .unwrap_err()
            .code,
        StorageJsonErrorCode::IoError
    );
    assert_eq!(
        unit.set_global(JsonValue::String("rejected-global".into()))
            .unwrap_err()
            .code,
        StorageJsonErrorCode::IoError
    );
    assert_eq!(count_tmp_files(dir.path()), 0);

    // Serialization failure (NaN float) also rolls back cleanly.
    fs::remove_dir(&path).unwrap();
    fs::rename(&backup, &path).unwrap();
    assert_eq!(
        unit.put_record("t", "nan_key", JsonValue::Float(f64::NAN))
            .unwrap_err()
            .code,
        StorageJsonErrorCode::MalformedMedium
    );

    // Memory matches exact committed state and disk is still v1.
    let snap = unit.load_all().unwrap();
    assert_eq!(snap.tables["t"].len(), 2);
    assert_eq!(
        snap.tables["t"].get("k"),
        Some(&JsonValue::String("committed".into()))
    );
    assert_eq!(
        snap.tables["t"].get("kept"),
        Some(&JsonValue::String("also-committed".into()))
    );
    assert_eq!(snap.global, JsonValue::String("g-committed".into()));
    assert!(fs::read_to_string(&path).unwrap().contains("\"version\": 1"));

    // Next valid write succeeds, stamps v2, and contains NONE of the rejected values.
    unit.put_record("t", "k3", JsonValue::String("later".into()))
        .unwrap();
    let after_text = fs::read_to_string(&path).unwrap();
    assert!(!after_text.contains("rejected"));
    assert!(!after_text.contains("nan_key"));
    assert!(after_text.contains("\"version\": 2"));
    assert!(after_text.contains("\"later\""));

    unit.close();
    backend.close();
}

#[test]
fn rejects_double_open_per_record_undeclared_slots_and_post_backend_close() {
    let dir = TempDir::new("guards");
    let mut backend = JsonStorageBackend::new(dir.path()).unwrap();

    // per-record layout is explicitly rejected (deferred).
    let per_record_desc = KvUnitDescriptor {
        layout: Some(UnitLayout::PerRecord),
        ..shape_descriptor()
    };
    let err = backend.open(per_record_desc).unwrap_err();
    assert_eq!(err.code, StorageJsonErrorCode::UnsupportedLayout);

    // Double-open of same unit name is rejected.
    let no_global_desc = KvUnitDescriptor {
        has_global: false,
        ..shape_descriptor()
    };
    let mut unit = backend.open(no_global_desc.clone()).unwrap();
    let err = backend.open(no_global_desc.clone()).unwrap_err();
    assert_eq!(err.code, StorageJsonErrorCode::AlreadyOpen);

    // Undeclared table and undeclared global slot are rejected.
    assert_eq!(
        unit.put_record("undeclared", "k", JsonValue::Int(1))
            .unwrap_err()
            .code,
        StorageJsonErrorCode::UndeclaredTable
    );
    assert_eq!(
        unit.delete_record("undeclared", "k").unwrap_err().code,
        StorageJsonErrorCode::UndeclaredTable
    );
    assert_eq!(
        unit.set_global(JsonValue::Int(1)).unwrap_err().code,
        StorageJsonErrorCode::GlobalNotDeclared
    );

    // Closing backend marks orphan unit handle closed as well.
    backend.close();
    assert_eq!(unit.load_all().unwrap_err().code, StorageJsonErrorCode::Closed);
    assert_eq!(
        unit.put_record("t", "k", JsonValue::Int(1))
            .unwrap_err()
            .code,
        StorageJsonErrorCode::Closed
    );
    unit.close();
}

#[test]
fn oversized_file_rejected_before_full_load_and_bar_v2_boundaries_and_redaction() {
    let dir = TempDir::new("limits");

    // Exceeding DEFAULT_MAX_FILE_BYTES (256 KiB) fails closed at stat check.
    let unit_file = dir.path().join("shape.json");
    let huge = vec![b' '; DEFAULT_MAX_FILE_BYTES + 1];
    fs::write(&unit_file, &huge).unwrap();

    let mut backend = JsonStorageBackend::new(dir.path()).unwrap();
    let err = backend.open(shape_descriptor()).unwrap_err();
    assert_eq!(err.code, StorageJsonErrorCode::LimitExceeded);
    assert_eq!(err.into_harness_error().code, ErrorCode::InvalidInput);

    // Custom tight file limit also rejects cleanly.
    fs::write(
        &unit_file,
        br#"{"unit":{"name":"shape","version":1},"global":null,"tables":{"t":{}}}"#,
    )
    .unwrap();
    backend.close();

    let mut tiny_backend = JsonStorageBackend::new(dir.path())
        .unwrap()
        .with_limits(16, JsonLimits::default(), JsonEncodeOptions::default())
        .unwrap();
    assert_eq!(
        tiny_backend.open(shape_descriptor()).unwrap_err().code,
        StorageJsonErrorCode::LimitExceeded
    );
    tiny_backend.close();

    // Boundary invalid inputs never panic.
    assert_eq!(
        JsonStorageBackend::new("").unwrap_err().code,
        StorageJsonErrorCode::InvalidInput
    );
    assert_eq!(
        JsonStorageBackend::new("a\0b").unwrap_err().code,
        StorageJsonErrorCode::InvalidInput
    );
    assert_eq!(
        JsonStorageBackend::new("a".repeat(MAX_PATH_BYTES + 1))
            .unwrap_err()
            .code,
        StorageJsonErrorCode::LimitExceeded
    );
    assert_eq!(
        JsonStorageBackend::new(dir.path())
            .unwrap()
            .with_limits(0, JsonLimits::default(), JsonEncodeOptions::default())
            .unwrap_err()
            .code,
        StorageJsonErrorCode::InvalidInput
    );

    // Invalid unit names (path traversal, uppercase, non-ASCII, empty) rejected.
    fs::remove_file(&unit_file).unwrap();
    let mut b2 = JsonStorageBackend::new(dir.path()).unwrap();
    for bad_name in ["", "../escape", "a/b", "BadName", "中文"] {
        let mut desc = shape_descriptor();
        desc.name = bad_name.into();
        assert_eq!(
            b2.open(desc).unwrap_err().code,
            StorageJsonErrorCode::MalformedMedium
        );
    }

    // Key byte limit & Debug/Error redaction.
    let mut u = b2.open(shape_descriptor()).unwrap();
    let secret_key = "secret_record_key_999";
    let secret_val = "TOP_SECRET_VALUE_XYZ";
    let secret_global = "TOP_SECRET_GLOBAL_ABC";
    u.put_record("t", secret_key, JsonValue::String(secret_val.into()))
        .unwrap();
    u.set_global(JsonValue::String(secret_global.into()))
        .unwrap();

    let snap = u.load_all().unwrap();
    let dbg_backend = format!("{b2:?}");
    let dbg_unit = format!("{u:?}");
    let dbg_snap = format!("{snap:?}");
    for rendered in [&dbg_backend, &dbg_unit, &dbg_snap] {
        assert!(!rendered.contains(secret_key));
        assert!(!rendered.contains(secret_val));
        assert!(!rendered.contains(secret_global));
    }

    let oversized_key = "k".repeat(MAX_RECORD_KEY_BYTES + 1);
    let key_err = u
        .put_record("t", &oversized_key, JsonValue::Null)
        .unwrap_err();
    assert_eq!(key_err.code, StorageJsonErrorCode::LimitExceeded);
    assert!(!format!("{key_err:?}").contains(&oversized_key));
    assert!(!key_err.to_string().contains(&oversized_key));

    u.close();
    b2.close();
}
