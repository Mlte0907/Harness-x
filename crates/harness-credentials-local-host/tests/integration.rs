use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

use harness_caps::{Cap, CapabilityGate, Grant, HostCaps, SimHost};
use harness_config::{parse_yaml_bounded, ConfigValue, YamlLimits};
use harness_cordis::{Context, Event, Plugin, Service};
use harness_credentials::{
    credential_key, credential_ref, parse_credential_key, CredentialKey, CredentialRecordEntry,
    CredentialRecordInfo, CredentialRecordKind, CredentialRecordShape, CredentialRef,
};
use harness_credentials_local::{
    CredentialsDocumentIssue, DocumentSection, LocalCredentialSource, ValidatedCredentialsDocument,
    CREDENTIALS_FILENAME, MAX_DOCUMENT_BYTES, MAX_RECORDS_ENTRIES, MAX_REFS_ENTRIES,
    MAX_SPEC_PATH_BYTES,
};
use harness_credentials_local_host::{
    declared_caps, CredentialRecord, CredentialsFileStore, CredentialsHostError,
    CredentialsHostErrorCode, CredentialsService, CredentialsShape, ListenerGuard,
    RecordUpdatedEvent, ReferenceUpdatedEvent, ResolvedSecret, SecretValue, ShapeWatchEvent,
    ShapeWatchOptions, CREDENTIALS_SERVICE_NAME, DEFAULT_GRANT_JSON_LIMITS,
    FILE_LOCK_TIMEOUT_CODE, MAX_CREDENTIAL_VALUE_BYTES, MAX_EVENT_LISTENERS, MAX_LOCK_WAIT_MS,
    MAX_RECORD_ENV_ENTRIES, MAX_WATCH_DEBOUNCE_MS, MAX_WATCH_POLL_INTERVAL_MS,
    MIN_WATCH_POLL_INTERVAL_MS, RECORD_UPDATED_EVENT, REFERENCE_UPDATED_EVENT,
};
use harness_types::{ErrorCode, HarnessError, JsonLimits, JsonValue};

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
            "harness-cred-host-test-{label}-{pid}-{nanos:x}-{seq:x}"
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

fn write_owner_only_file(path: &Path, bytes: &[u8]) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(path, bytes).unwrap();
    #[cfg(unix)]
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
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
    for code in CredentialsHostErrorCode::ALL {
        assert_eq!(CredentialsHostErrorCode::parse(code.as_str()), Some(code));
        assert_eq!(code.to_string(), code.as_str());
    }
    assert_eq!(CredentialsHostErrorCode::parse("UNKNOWN"), None);

    let tmp = TempDir::new("missing-empty");
    let home = tmp.path().join("home");
    let store = CredentialsFileStore::in_home(&home).unwrap();
    assert_eq!(store.path(), home.join(CREDENTIALS_FILENAME).as_path());

    // Missing file -> empty store without creating home directory.
    assert_eq!(
        store.load_shape().unwrap(),
        ValidatedCredentialsDocument::empty()
    );
    assert!(!home.exists());

    // Empty and whitespace-only files -> empty store.
    write_owner_only_file(store.path(), b"");
    assert_eq!(
        store.load_shape().unwrap(),
        ValidatedCredentialsDocument::empty()
    );
    write_owner_only_file(store.path(), b"   \n\t\r\n  ");
    assert_eq!(
        store.load_shape().unwrap(),
        ValidatedCredentialsDocument::empty()
    );

    store.close();
}

#[test]
fn write_shape_load_shape_roundtrip_permissions_and_overwrite_of_ambient_shape() {
    let tmp = TempDir::new("roundtrip");
    let home = tmp.path().join("nested").join("dsh_home");
    let store = CredentialsFileStore::in_home(&home).unwrap();

    let k1 = credential_key("llm-pi-ai", "ambient-one").unwrap();
    let k2 = credential_key("llm-pi-ai", "ambient-two").unwrap();
    let shape = CredentialsShape::from_ambient_keys([k2.clone(), k1.clone()]).unwrap();
    assert_eq!(shape.len(), 2);
    assert!(!shape.is_empty());

    store.write_shape(&shape).unwrap();
    assert!(store.path().is_file());
    assert_eq!(count_tmp_files(&home), 0);

    // Exact canonical JSON + trailing newline, deterministic key order.
    let raw = fs::read_to_string(store.path()).unwrap();
    assert_eq!(
        raw,
        "{\"version\":1,\"refs\":{},\"records\":{\"llm-pi-ai/ambient-one\":{\"kind\":\"api-key\"},\"llm-pi-ai/ambient-two\":{\"kind\":\"api-key\"}}}\n"
    );

    #[cfg(unix)]
    {
        let dir_mode = fs::metadata(&home).unwrap().permissions().mode() & 0o777;
        let file_mode = fs::metadata(store.path()).unwrap().permissions().mode() & 0o777;
        assert_eq!(dir_mode, 0o700);
        assert_eq!(file_mode, 0o600);
    }

    let loaded = store.load_shape().unwrap();
    assert!(loaded.refs.is_empty());
    assert!(loaded.ignored_keys.is_empty());
    assert_eq!(loaded.records.len(), 2);
    for key in [&k1, &k2] {
        match loaded.records.get(key) {
            Some(CredentialRecordShape::ApiKey(api)) => assert!(api.is_ambient_confirmed()),
            other => panic!("expected ambient api-key shape, got {other:?}"),
        }
    }

    // Shape-only file CAN be updated with a new shape.
    let mut updated = shape;
    assert!(updated.remove_ambient_key(&k1));
    store.write_shape(&updated).unwrap();
    let loaded2 = store.load_shape().unwrap();
    assert_eq!(loaded2.records.len(), 1);
    assert!(loaded2.records.contains_key(&k2));

    // Empty shape is also valid and overwrites cleanly.
    store.write_shape(&CredentialsShape::new()).unwrap();
    let loaded3 = store.load_shape().unwrap();
    assert_eq!(loaded3, ValidatedCredentialsDocument::empty());

    store.close();
}

#[test]
fn secret_bearing_and_foreign_documents_load_shape_only_and_refuse_write_overwrite() {
    let tmp = TempDir::new("overwrite-protect");
    let fake_ref_val = "FAKE_DUMMY_NOT_REAL_TOKEN_9876543210";
    let fake_api_key = "FAKE_DUMMY_APIKEY_VALUE_0011223344";
    let fake_grant_tok = "FAKE_DUMMY_GRANT_PAYLOAD_AABBCCDD";
    let fake_foreign_val = "FAKE_FOREIGN_TOOL_ENTRY";

    // 1. Document with `refs` entry: load_shape projects only length/masked; write_shape refuses.
    let p_refs = tmp.path().join("refs_doc.yaml");
    let refs_json = format!(
        "{{\"version\":1,\"refs\":{{\"TEST_PLACEHOLDER_REF\":\"{fake_ref_val}\"}},\"records\":{{}}}}\n"
    );
    write_owner_only_file(&p_refs, refs_json.as_bytes());
    let store_refs = CredentialsFileStore::new(&p_refs).unwrap();

    let loaded = store_refs.load_shape().unwrap();
    let r = credential_ref("TEST_PLACEHOLDER_REF").unwrap();
    assert_eq!(loaded.refs[&r].value_len, fake_ref_val.len());
    assert!(!loaded.refs[&r].masked.contains(fake_ref_val));
    assert!(!format!("{loaded:?}").contains(fake_ref_val));

    let err = store_refs.write_shape(&CredentialsShape::new()).unwrap_err();
    assert_eq!(err.code, CredentialsHostErrorCode::OverwriteProtected);
    assert_eq!(err.clone().into_harness_error().code, ErrorCode::InvalidState);
    assert!(!format!("{err:?}").contains(fake_ref_val));
    assert!(!err.to_string().contains(fake_ref_val));
    assert!(!err.to_string().contains(&p_refs.to_string_lossy().to_string()));
    assert_eq!(fs::read_to_string(&p_refs).unwrap(), refs_json);
    store_refs.close();

    // 2. Document with non-ambient api-key record (contains key): write_shape refuses.
    let p_key = tmp.path().join("key_doc.yaml");
    let key_json = format!(
        "{{\"version\":1,\"refs\":{{}},\"records\":{{\"llm-pi-ai/provider\":{{\"kind\":\"api-key\",\"key\":\"{fake_api_key}\"}}}}}}\n"
    );
    write_owner_only_file(&p_key, key_json.as_bytes());
    let store_key = CredentialsFileStore::new(&p_key).unwrap();
    let loaded_key = store_key.load_shape().unwrap();
    assert!(!format!("{loaded_key:?}").contains(fake_api_key));
    assert_eq!(
        store_key
            .write_shape(&CredentialsShape::new())
            .unwrap_err()
            .code,
        CredentialsHostErrorCode::OverwriteProtected
    );
    assert_eq!(fs::read_to_string(&p_key).unwrap(), key_json);
    store_key.close();

    // 3. Document with grant record: load_shape projects shape only; write_shape refuses.
    let p_grant = tmp.path().join("grant_doc.yaml");
    let grant_json = format!(
        "{{\"version\":1,\"refs\":{{}},\"records\":{{\"llm-pi-ai/oauth\":{{\"kind\":\"grant\",\"payload\":{{\"token\":\"{fake_grant_tok}\"}}}}}}}}\n"
    );
    write_owner_only_file(&p_grant, grant_json.as_bytes());
    let store_grant = CredentialsFileStore::new(&p_grant).unwrap();
    let loaded_grant = store_grant.load_shape().unwrap();
    assert_eq!(
        loaded_grant.records[&credential_key("llm-pi-ai", "oauth").unwrap()].kind(),
        CredentialRecordKind::Grant
    );
    assert!(!format!("{loaded_grant:?}").contains(fake_grant_tok));
    assert_eq!(
        store_grant
            .write_shape(&CredentialsShape::new())
            .unwrap_err()
            .code,
        CredentialsHostErrorCode::OverwriteProtected
    );
    assert_eq!(fs::read_to_string(&p_grant).unwrap(), grant_json);
    store_grant.close();

    // 4. Document with unknown top-level key (`ignored_keys`): write_shape refuses.
    let p_foreign = tmp.path().join("foreign_doc.yaml");
    let foreign_json = format!(
        "{{\"version\":1,\"refs\":{{}},\"records\":{{}},\"otherTool\":\"{fake_foreign_val}\"}}\n"
    );
    write_owner_only_file(&p_foreign, foreign_json.as_bytes());
    let store_foreign = CredentialsFileStore::new(&p_foreign).unwrap();
    let loaded_foreign = store_foreign.load_shape().unwrap();
    assert_eq!(loaded_foreign.ignored_keys, vec!["otherTool".to_string()]);
    assert_eq!(
        store_foreign
            .write_shape(&CredentialsShape::new())
            .unwrap_err()
            .code,
        CredentialsHostErrorCode::OverwriteProtected
    );
    assert_eq!(fs::read_to_string(&p_foreign).unwrap(), foreign_json);
    store_foreign.close();
}

#[cfg(unix)]
#[test]
fn unix_permissions_0644_and_symlinks_rejected_without_path_leak_or_write_through() {
    use std::os::unix::fs::symlink;

    let tmp = TempDir::new("perms-symlink");
    let perm_path = tmp.path().join("loose.yaml");
    let valid_doc = "{\"version\":1,\"refs\":{},\"records\":{}}\n";
    fs::write(&perm_path, valid_doc).unwrap();
    fs::set_permissions(&perm_path, fs::Permissions::from_mode(0o644)).unwrap();

    let store_perm = CredentialsFileStore::new(&perm_path).unwrap();
    let load_err = store_perm.load_shape().unwrap_err();
    assert_eq!(load_err.code, CredentialsHostErrorCode::InsecureFilePermissions);
    assert!(load_err.found.contains("644"));
    assert!(!load_err.to_string().contains(&perm_path.to_string_lossy().to_string()));
    assert!(!format!("{load_err:?}").contains(&perm_path.to_string_lossy().to_string()));
    assert_eq!(
        load_err.into_harness_error().code,
        ErrorCode::CapabilityDenied
    );

    // write_shape also refuses loose permissions and leaves file untouched.
    let write_err = store_perm.write_shape(&CredentialsShape::new()).unwrap_err();
    assert_eq!(
        write_err.code,
        CredentialsHostErrorCode::InsecureFilePermissions
    );
    assert_eq!(fs::read_to_string(&perm_path).unwrap(), valid_doc);
    store_perm.close();

    // Symlink target rejected on load_shape, write_shape, and reset_aside; victim untouched.
    let victim = tmp.path().join("victim.yaml");
    write_owner_only_file(&victim, valid_doc.as_bytes());
    let link = tmp.path().join("link.yaml");
    symlink(&victim, &link).unwrap();

    let store_link = CredentialsFileStore::new(&link).unwrap();
    assert_eq!(
        store_link.load_shape().unwrap_err().code,
        CredentialsHostErrorCode::SymlinkRejected
    );
    assert_eq!(
        store_link
            .write_shape(&CredentialsShape::new())
            .unwrap_err()
            .code,
        CredentialsHostErrorCode::SymlinkRejected
    );
    assert_eq!(
        store_link.reset_aside(1_700_000_000_000).unwrap_err().code,
        CredentialsHostErrorCode::SymlinkRejected
    );
    assert!(fs::symlink_metadata(&link).unwrap().file_type().is_symlink());
    assert_eq!(fs::read_to_string(&victim).unwrap(), valid_doc);
    store_link.close();
}

#[cfg(unix)]
#[test]
fn unix_parent_directory_symlink_rejected_without_write_through() {
    use std::os::unix::fs::symlink;

    let tmp = TempDir::new("parent-symlink");
    let real_dir = tmp.path().join("real_dir");
    fs::create_dir_all(&real_dir).unwrap();
    let victim = real_dir.join(CREDENTIALS_FILENAME);
    let victim_doc = "{\"version\":1,\"refs\":{},\"records\":{\"llm-pi-ai/orig\":{\"kind\":\"api-key\"}}}\n";
    write_owner_only_file(&victim, victim_doc.as_bytes());

    // 1. Immediate parent symlink pointing to an existing directory with a victim file.
    let linked_dir = tmp.path().join("linked_dir");
    symlink(&real_dir, &linked_dir).unwrap();
    let store = CredentialsFileStore::in_home(&linked_dir).unwrap();

    let load_err = store.load_shape().unwrap_err();
    assert_eq!(load_err.code, CredentialsHostErrorCode::SymlinkRejected);
    assert!(!load_err.to_string().contains(&linked_dir.to_string_lossy().to_string()));
    assert!(!format!("{load_err:?}").contains(&linked_dir.to_string_lossy().to_string()));

    let write_err = store.write_shape(&CredentialsShape::new()).unwrap_err();
    assert_eq!(write_err.code, CredentialsHostErrorCode::SymlinkRejected);

    let reset_err = store.reset_aside(1_700_000_000_000).unwrap_err();
    assert_eq!(reset_err.code, CredentialsHostErrorCode::SymlinkRejected);

    // Victim file and directory must remain completely untouched (no overwrite, no tmp, no bak).
    assert_eq!(fs::read_to_string(&victim).unwrap(), victim_doc);
    assert_eq!(count_tmp_files(&real_dir), 0);
    assert_eq!(fs::read_dir(&real_dir).unwrap().count(), 1);
    store.close();

    // 2. Immediate parent symlink pointing to a missing target (dangling symlink).
    let dangling_target = tmp.path().join("nonexistent_dir");
    let dangling_link = tmp.path().join("dangling_dir");
    symlink(&dangling_target, &dangling_link).unwrap();
    let dangling_store = CredentialsFileStore::in_home(&dangling_link).unwrap();

    assert_eq!(
        dangling_store.load_shape().unwrap_err().code,
        CredentialsHostErrorCode::SymlinkRejected
    );
    assert_eq!(
        dangling_store
            .write_shape(&CredentialsShape::new())
            .unwrap_err()
            .code,
        CredentialsHostErrorCode::SymlinkRejected
    );
    assert_eq!(
        dangling_store
            .reset_aside(1_700_000_000_000)
            .unwrap_err()
            .code,
        CredentialsHostErrorCode::SymlinkRejected
    );
    assert!(!dangling_target.exists());
    dangling_store.close();
}

#[test]
fn malformed_yaml_non_utf8_and_oversized_files_fail_closed_with_redaction() {
    let tmp = TempDir::new("malformed");
    let fake_secret = "fake-dummy-malformed-secret-778899";

    // 1. Malformed YAML document -> DocumentInvalid(Syntax) without leaking content; write refused.
    let yaml_path = tmp.path().join("malformed_yaml.yaml");
    let yaml_text = format!("version: [unterminated\nrefs:\n  MY_REF: {fake_secret}\n");
    write_owner_only_file(&yaml_path, yaml_text.as_bytes());
    let store_yaml = CredentialsFileStore::new(&yaml_path).unwrap();
    let err = store_yaml.load_shape().unwrap_err();
    assert_eq!(err.code, CredentialsHostErrorCode::DocumentInvalid);
    assert_eq!(
        err.issue,
        Some(CredentialsDocumentIssue::Syntax {
            line: None,
            column: None,
        })
    );
    assert!(!err.to_string().contains(fake_secret));
    assert!(!format!("{err:?}").contains(fake_secret));
    assert!(!err.to_string().contains(&yaml_path.to_string_lossy().to_string()));
    assert_eq!(
        store_yaml
            .write_shape(&CredentialsShape::new())
            .unwrap_err()
            .code,
        CredentialsHostErrorCode::DocumentInvalid
    );
    assert_eq!(fs::read_to_string(&yaml_path).unwrap(), yaml_text);
    store_yaml.close();

    // 2. Non-UTF-8 bytes -> DocumentInvalid(Syntax).
    let bin_path = tmp.path().join("non_utf8.yaml");
    write_owner_only_file(&bin_path, &[0xff, 0xfe, 0x00, 0xfd]);
    let store_bin = CredentialsFileStore::new(&bin_path).unwrap();
    let bin_err = store_bin.load_shape().unwrap_err();
    assert_eq!(bin_err.code, CredentialsHostErrorCode::DocumentInvalid);
    assert_eq!(
        bin_err.issue,
        Some(CredentialsDocumentIssue::Syntax {
            line: None,
            column: None,
        })
    );
    store_bin.close();

    // 3. Invalid schema (version mismatch and invalid ref name) -> DocumentInvalid with issue.
    let v9_path = tmp.path().join("v9.yaml");
    write_owner_only_file(&v9_path, b"{\"version\":9}\n");
    let store_v9 = CredentialsFileStore::new(&v9_path).unwrap();
    let v9_err = store_v9.load_shape().unwrap_err();
    assert_eq!(v9_err.code, CredentialsHostErrorCode::DocumentInvalid);
    assert_eq!(v9_err.issue, Some(CredentialsDocumentIssue::Version));
    store_v9.close();

    let bad_ref_path = tmp.path().join("bad_ref.yaml");
    let bad_ref_json = format!(
        "{{\"version\":1,\"refs\":{{\"{fake_secret}\":\"x\"}}}}\n"
    );
    write_owner_only_file(&bad_ref_path, bad_ref_json.as_bytes());
    let store_bad_ref = CredentialsFileStore::new(&bad_ref_path).unwrap();
    let bad_ref_err = store_bad_ref.load_shape().unwrap_err();
    assert_eq!(bad_ref_err.code, CredentialsHostErrorCode::DocumentInvalid);
    assert_eq!(
        bad_ref_err.issue,
        Some(CredentialsDocumentIssue::Entry {
            section: DocumentSection::Refs,
            key: None,
            line: None,
            column: None,
        })
    );
    assert!(!bad_ref_err.to_string().contains(fake_secret));
    assert!(!format!("{bad_ref_err:?}").contains(fake_secret));
    store_bad_ref.close();

    // 4. Oversized file rejected at stat BEFORE full read.
    let big_path = tmp.path().join("oversized.yaml");
    write_owner_only_file(&big_path, &vec![b' '; MAX_DOCUMENT_BYTES + 1]);
    let store_big = CredentialsFileStore::new(&big_path).unwrap();
    assert_eq!(
        store_big.load_shape().unwrap_err().code,
        CredentialsHostErrorCode::LimitExceeded
    );
    store_big.close();

    // Tight custom limit rejects smaller file too.
    let tiny_path = tmp.path().join("tiny.yaml");
    write_owner_only_file(&tiny_path, b"{\"version\":1,\"refs\":{},\"records\":{}}\n");
    let store_tiny = CredentialsFileStore::new(&tiny_path)
        .unwrap()
        .with_limits(8, JsonLimits::default())
        .unwrap();
    assert_eq!(
        store_tiny.load_shape().unwrap_err().code,
        CredentialsHostErrorCode::LimitExceeded
    );
    store_tiny.close();
}

#[test]
fn reset_aside_handles_missing_rename_permissions_and_ordinal_collisions() {
    let tmp = TempDir::new("reset");
    let store = CredentialsFileStore::in_home(tmp.path()).unwrap();

    // Missing file -> Ok(None).
    assert_eq!(store.reset_aside(1_700_000_000_000).unwrap(), None);

    // Existing file (even malformed / 0o644) is moved aside with content & mode preserved.
    let bad_content = b"corrupt-yaml-bytes";
    fs::write(store.path(), bad_content).unwrap();
    #[cfg(unix)]
    fs::set_permissions(store.path(), fs::Permissions::from_mode(0o640)).unwrap();

    let stamp = 1_700_000_123_456u64;
    let backup0 = store.reset_aside(stamp).unwrap().expect("backup path");
    assert_eq!(
        backup0,
        tmp.path().join(format!("{CREDENTIALS_FILENAME}.bak-{stamp}"))
    );
    assert!(!store.path().exists());
    assert_eq!(fs::read(&backup0).unwrap(), bad_content);
    #[cfg(unix)]
    {
        let mode = fs::metadata(&backup0).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o640);
    }

    // Collisions with same stamp advance to -1, then -2.
    write_owner_only_file(store.path(), b"second");
    let backup1 = store.reset_aside(stamp).unwrap().expect("backup -1");
    assert_eq!(
        backup1,
        tmp.path()
            .join(format!("{CREDENTIALS_FILENAME}.bak-{stamp}-1"))
    );
    assert_eq!(fs::read(&backup1).unwrap(), b"second");

    write_owner_only_file(store.path(), b"third");
    let backup2 = store.reset_aside(stamp).unwrap().expect("backup -2");
    assert_eq!(
        backup2,
        tmp.path()
            .join(format!("{CREDENTIALS_FILENAME}.bak-{stamp}-2"))
    );
    assert_eq!(fs::read(&backup2).unwrap(), b"third");

    store.close();
}

#[test]
fn boundary_paths_limits_non_ascii_keys_and_debug_redaction() {
    let tmp = TempDir::new("boundaries");

    // Empty, NUL, overlong, bare filename, and root paths rejected without panic.
    let overlong = format!("/{}", "a".repeat(MAX_SPEC_PATH_BYTES + 1));
    for bad in ["", "a\0b", &overlong, "bare.yaml", "/"] {
        assert_eq!(
            CredentialsFileStore::new(bad).unwrap_err().code,
            CredentialsHostErrorCode::InvalidPath
        );
    }
    for bad_home in ["", "h\0x", &overlong] {
        assert_eq!(
            CredentialsFileStore::in_home(bad_home).unwrap_err().code,
            CredentialsHostErrorCode::InvalidPath
        );
    }

    // Zero limits rejected.
    let valid_path = tmp.path().join(".credentials.yaml");
    assert_eq!(
        CredentialsFileStore::new(&valid_path)
            .unwrap()
            .with_limits(0, JsonLimits::default())
            .unwrap_err()
            .code,
        CredentialsHostErrorCode::InvalidPath
    );

    // Non-ASCII keys cannot even construct a CredentialKey, so CredentialsShape stays valid.
    assert!(parse_credential_key("scope/中文").is_err());
    assert!(parse_credential_key("中文/id").is_err());

    // Record count cap enforced on CredentialsShape.
    let mut shape = CredentialsShape::new();
    for i in 0..MAX_RECORDS_ENTRIES {
        let k = credential_key("scope", &format!("k-{i}")).unwrap();
        assert!(shape.insert_ambient_key(k).unwrap());
    }
    let extra = credential_key("scope", "k-overflow").unwrap();
    assert_eq!(
        shape.insert_ambient_key(extra).unwrap_err().code,
        CredentialsHostErrorCode::LimitExceeded
    );

    // Debug of CredentialsFileStore and CredentialsShape redacts path text and keys.
    let store = CredentialsFileStore::new(&valid_path).unwrap();
    let dbg_store = format!("{store:?}");
    let dbg_shape = format!("{shape:?}");
    assert!(dbg_store.contains("path_bytes"));
    assert!(!dbg_store.contains(&tmp.path().to_string_lossy().to_string()));
    assert!(!dbg_store.contains(".credentials.yaml"));
    assert!(dbg_shape.contains("ambient_api_keys_count"));
    assert!(!dbg_shape.contains("scope/k-0"));

    store.close();
}

#[test]
fn yaml_block_document_with_comments_quotes_and_overwrite_protection() {
    let tmp = TempDir::new("yaml-block-shape");
    let plain_secret = "FAKE_YAML_PLAIN_SECRET_1122334455";
    let single_secret = "FAKE_YAML_SINGLE_SECRET_6677889900";
    let double_secret = "FAKE_YAML_DOUBLE_SECRET_AABBCCDDEE";
    let foreign_secret = "FAKE_YAML_FOREIGN_TOOL_SECRET_ZZYY";

    let yaml_path = tmp.path().join(CREDENTIALS_FILENAME);
    let yaml_doc = format!(
        "# Local credentials managed file\n\
         version: 1 # current schema\n\
         refs:\n\
         \x20 # plain, single-quoted, and double-quoted scalars\n\
         \x20 PLAIN_KEY: {plain_secret}\n\
         \x20 SINGLE_KEY: '{single_secret}'\n\
         \x20 DOUBLE_KEY: \"{double_secret}\"\n\
         records:\n\
         \x20 llm-pi-ai/ambient-yaml:\n\
         \x20   kind: api-key\n\
         other_tool: \"{foreign_secret}\"\n"
    );
    write_owner_only_file(&yaml_path, yaml_doc.as_bytes());

    let store = CredentialsFileStore::new(&yaml_path).unwrap();
    let loaded = store.load_shape().unwrap();

    let r_plain = credential_ref("PLAIN_KEY").unwrap();
    let r_single = credential_ref("SINGLE_KEY").unwrap();
    let r_double = credential_ref("DOUBLE_KEY").unwrap();
    assert_eq!(loaded.refs.len(), 3);
    assert_eq!(loaded.refs[&r_plain].value_len, plain_secret.len());
    assert_eq!(loaded.refs[&r_single].value_len, single_secret.len());
    assert_eq!(loaded.refs[&r_double].value_len, double_secret.len());

    let k_ambient = credential_key("llm-pi-ai", "ambient-yaml").unwrap();
    assert_eq!(loaded.records.len(), 1);
    match loaded.records.get(&k_ambient) {
        Some(CredentialRecordShape::ApiKey(api)) => assert!(api.is_ambient_confirmed()),
        other => panic!("expected ambient api-key shape, got {other:?}"),
    }
    assert_eq!(loaded.ignored_keys, vec!["other_tool".to_string()]);

    let dbg_loaded = format!("{loaded:?}");
    for secret in [plain_secret, single_secret, double_secret, foreign_secret] {
        assert!(!dbg_loaded.contains(secret), "secret leaked in load Debug");
    }

    // write_shape MUST refuse to overwrite YAML docs containing refs / unknown keys.
    let err = store.write_shape(&CredentialsShape::new()).unwrap_err();
    assert_eq!(err.code, CredentialsHostErrorCode::OverwriteProtected);
    let err_rendered = format!("{err:?} {err}");
    for secret in [plain_secret, single_secret, double_secret, foreign_secret] {
        assert!(
            !err_rendered.contains(secret),
            "secret leaked in OverwriteProtected error"
        );
    }
    assert_eq!(fs::read_to_string(&yaml_path).unwrap(), yaml_doc);
    store.close();

    // Comment-only YAML document loads as empty store.
    let comment_path = tmp.path().join("comment_only.yaml");
    write_owner_only_file(
        &comment_path,
        b"# comment line 1\n  # indented comment line 2\n\n",
    );
    let comment_store = CredentialsFileStore::new(&comment_path).unwrap();
    assert_eq!(
        comment_store.load_shape().unwrap(),
        ValidatedCredentialsDocument::empty()
    );
    comment_store.close();
}

#[test]
fn yaml_missing_version_wrong_version_and_non_integer_version_redact_sentinels() {
    let tmp = TempDir::new("yaml-version");
    let version_sentinel = "FAKE_SECRET_VERSION_SENTINEL_774411";

    // Missing version in non-empty YAML mapping -> DocumentInvalid(Content).
    let flat_path = tmp.path().join("flat.yaml");
    write_owner_only_file(
        &flat_path,
        format!("MY_REF: {version_sentinel}\n").as_bytes(),
    );
    let flat_store = CredentialsFileStore::new(&flat_path).unwrap();
    let flat_err = flat_store.load_shape().unwrap_err();
    assert_eq!(flat_err.code, CredentialsHostErrorCode::DocumentInvalid);
    assert_eq!(flat_err.issue, Some(CredentialsDocumentIssue::Content));
    assert!(!format!("{flat_err:?} {flat_err}").contains(version_sentinel));
    flat_store.close();

    // Small integer wrong version (version: 2) -> DocumentInvalid(Version).
    let v2_path = tmp.path().join("v2.yaml");
    write_owner_only_file(&v2_path, b"version: 2\nrefs: {}\n");
    let v2_store = CredentialsFileStore::new(&v2_path).unwrap();
    let v2_err = v2_store.load_shape().unwrap_err();
    assert_eq!(v2_err.code, CredentialsHostErrorCode::DocumentInvalid);
    assert_eq!(v2_err.issue, Some(CredentialsDocumentIssue::Version));
    assert!(v2_err.found.contains("version 2"));
    v2_store.close();

    // String sentinel version -> DocumentInvalid(Version) with zero sentinel echo.
    let sentinel_path = tmp.path().join("v_sentinel.yaml");
    write_owner_only_file(
        &sentinel_path,
        format!("version: \"{version_sentinel}\"\nrefs: {{}}\n").as_bytes(),
    );
    let sentinel_store = CredentialsFileStore::new(&sentinel_path).unwrap();
    let sentinel_err = sentinel_store.load_shape().unwrap_err();
    assert_eq!(sentinel_err.code, CredentialsHostErrorCode::DocumentInvalid);
    assert_eq!(sentinel_err.issue, Some(CredentialsDocumentIssue::Version));
    assert!(!format!("{sentinel_err:?} {sentinel_err}").contains(version_sentinel));
    sentinel_store.close();

    // Non-finite YAML float (.inf) in version -> rejected cleanly without echoing.
    let inf_path = tmp.path().join("v_inf.yaml");
    write_owner_only_file(&inf_path, b"version: .inf\nrefs: {}\n");
    let inf_store = CredentialsFileStore::new(&inf_path).unwrap();
    let inf_err = inf_store.load_shape().unwrap_err();
    assert_eq!(inf_err.code, CredentialsHostErrorCode::DocumentInvalid);
    assert_eq!(inf_err.issue, Some(CredentialsDocumentIssue::Version));
    assert!(!format!("{inf_err:?} {inf_err}").contains(".inf"));
    inf_store.close();

    // Non-finite YAML float as a refs value is a non-string entry, not a secret.
    let inf_ref_path = tmp.path().join("ref_inf.yaml");
    write_owner_only_file(&inf_ref_path, b"version: 1\nrefs:\n  MY_REF: .inf\n");
    let inf_ref_store = CredentialsFileStore::new(&inf_ref_path).unwrap();
    let inf_ref_err = inf_ref_store.load_shape().unwrap_err();
    assert_eq!(inf_ref_err.code, CredentialsHostErrorCode::DocumentInvalid);
    inf_ref_store.close();
}

#[test]
fn yaml_and_json_duplicate_keys_are_rejected_without_echoing_sentinel_keys() {
    let tmp = TempDir::new("dup-keys");
    let dup_key_sentinel = "SECRET_DUP_KEY_SENTINEL_556677";
    let dup_val_sentinel = "SECRET_DUP_VAL_SENTINEL_889900";

    // 1. YAML nested duplicate key rejected; neither key nor value sentinel echoed.
    let yaml_dup_path = tmp.path().join("yaml_dup.yaml");
    let yaml_dup = format!(
        "version: 1\nrefs:\n  {dup_key_sentinel}: \"{dup_val_sentinel}\"\n  {dup_key_sentinel}: \"other\"\n"
    );
    write_owner_only_file(&yaml_dup_path, yaml_dup.as_bytes());
    let yaml_store = CredentialsFileStore::new(&yaml_dup_path).unwrap();
    let yaml_err = yaml_store.load_shape().unwrap_err();
    assert_eq!(yaml_err.code, CredentialsHostErrorCode::DocumentInvalid);
    assert!(matches!(
        yaml_err.issue,
        Some(CredentialsDocumentIssue::Syntax { .. })
    ));
    let yaml_rendered = format!("{yaml_err:?} {yaml_err}");
    assert!(!yaml_rendered.contains(dup_key_sentinel));
    assert!(!yaml_rendered.contains(dup_val_sentinel));
    yaml_store.close();

    // 2. JSON duplicate key rejected (not rescued by YAML fallback); sentinel not echoed.
    let json_dup_path = tmp.path().join("json_dup.yaml");
    let json_dup = format!(
        "{{\"version\":1,\"refs\":{{\"{dup_key_sentinel}\":\"{dup_val_sentinel}\",\"{dup_key_sentinel}\":\"other\"}}}}\n"
    );
    write_owner_only_file(&json_dup_path, json_dup.as_bytes());
    let json_store = CredentialsFileStore::new(&json_dup_path).unwrap();
    let json_err = json_store.load_shape().unwrap_err();
    assert_eq!(json_err.code, CredentialsHostErrorCode::DocumentInvalid);
    assert!(matches!(
        json_err.issue,
        Some(CredentialsDocumentIssue::Syntax {
            line: Some(1),
            column: Some(_),
        })
    ));
    let json_rendered = format!("{json_err:?} {json_err}");
    assert!(!json_rendered.contains(dup_key_sentinel));
    assert!(!json_rendered.contains(dup_val_sentinel));
    json_store.close();

    // 3. JSON unicode-escape duplicate key also rejected.
    let esc_dup_path = tmp.path().join("json_esc_dup.yaml");
    write_owner_only_file(
        &esc_dup_path,
        br#"{"version":1,"refs":{"A":"one","\u0041":"two"}}"#,
    );
    let esc_store = CredentialsFileStore::new(&esc_dup_path).unwrap();
    assert_eq!(
        esc_store.load_shape().unwrap_err().code,
        CredentialsHostErrorCode::DocumentInvalid
    );
    esc_store.close();
}

#[test]
fn yaml_aliases_anchor_valid_unresolved_and_dos_bombs_fail_closed_safely() {
    let tmp = TempDir::new("yaml-aliases-dos");
    let alias_sentinel = "SECRET_UNRESOLVED_ALIAS_NAME_443322";
    let anchor_secret = "FAKE_ANCHORED_SECRET_VALUE_99112233";

    // 1. Unresolved alias fails closed without echoing alias name sentinel.
    let unresolved_path = tmp.path().join("unresolved.yaml");
    write_owner_only_file(
        &unresolved_path,
        format!("version: 1\nrefs:\n  MY_REF: *{alias_sentinel}\n").as_bytes(),
    );
    let unresolved_store = CredentialsFileStore::new(&unresolved_path).unwrap();
    let unresolved_err = unresolved_store.load_shape().unwrap_err();
    assert_eq!(
        unresolved_err.code,
        CredentialsHostErrorCode::DocumentInvalid
    );
    let unresolved_rendered = format!("{unresolved_err:?} {unresolved_err}");
    assert!(!unresolved_rendered.contains(alias_sentinel));
    unresolved_store.close();

    // 2. Valid anchor + alias loads shape; secret sentinel absent from Debug.
    let valid_alias_path = tmp.path().join("valid_alias.yaml");
    write_owner_only_file(
        &valid_alias_path,
        format!(
            "version: 1\nrefs:\n  PRIMARY_REF: &tok \"{anchor_secret}\"\n  SECONDARY_REF: *tok\n"
        )
        .as_bytes(),
    );
    let valid_store = CredentialsFileStore::new(&valid_alias_path).unwrap();
    let loaded = valid_store.load_shape().unwrap();
    let primary = credential_ref("PRIMARY_REF").unwrap();
    let secondary = credential_ref("SECONDARY_REF").unwrap();
    assert_eq!(loaded.refs.len(), 2);
    assert_eq!(loaded.refs[&primary].value_len, anchor_secret.len());
    assert_eq!(loaded.refs[&secondary].value_len, anchor_secret.len());
    assert!(!format!("{loaded:?}").contains(anchor_secret));
    valid_store.close();

    // 3. Deeply nested YAML fails closed without panic.
    let deep_path = tmp.path().join("deep.yaml");
    let mut deep_yaml = String::from("version: 1\nrecords:\n  scope/grant:\n    kind: grant\n    payload:\n");
    for i in 0..80 {
        deep_yaml.push_str(&"  ".repeat(i + 3));
        deep_yaml.push_str("k:\n");
    }
    deep_yaml.push_str(&"  ".repeat(83));
    deep_yaml.push_str("leaf: 1\n");
    write_owner_only_file(&deep_path, deep_yaml.as_bytes());
    let deep_store = CredentialsFileStore::new(&deep_path).unwrap();
    let deep_err = deep_store.load_shape().unwrap_err();
    assert!(matches!(
        deep_err.code,
        CredentialsHostErrorCode::DocumentInvalid | CredentialsHostErrorCode::LimitExceeded
    ));
    deep_store.close();

    // 4. Exponential YAML alias bomb (billion laughs) fails closed without panic or leak.
    let bomb_secret = "FAKE_BOMB_SECRET_SENTINEL_13579";
    let bomb_path = tmp.path().join("bomb.yaml");
    let bomb_yaml = format!(
        "version: 1\n\
         records:\n\
         \x20 scope/bomb:\n\
         \x20   kind: grant\n\
         \x20   payload:\n\
         \x20     a: &a [\"{bomb_secret}\", \"{bomb_secret}\", \"{bomb_secret}\", \"{bomb_secret}\"]\n\
         \x20     b: &b [*a, *a, *a, *a]\n\
         \x20     c: &c [*b, *b, *b, *b]\n\
         \x20     d: &d [*c, *c, *c, *c]\n\
         \x20     e: &e [*d, *d, *d, *d]\n\
         \x20     f: &f [*e, *e, *e, *e]\n\
         \x20     g: &g [*f, *f, *f, *f]\n\
         \x20     h: &h [*g, *g, *g, *g]\n"
    );
    write_owner_only_file(&bomb_path, bomb_yaml.as_bytes());
    let bomb_store = CredentialsFileStore::new(&bomb_path).unwrap();
    let bomb_err = bomb_store.load_shape().unwrap_err();
    assert!(matches!(
        bomb_err.code,
        CredentialsHostErrorCode::DocumentInvalid | CredentialsHostErrorCode::LimitExceeded
    ));
    assert!(!format!("{bomb_err:?} {bomb_err}").contains(bomb_secret));
    bomb_store.close();
}

#[test]
fn credentials_write_and_reset_timeout_when_external_lock_held() {
    let tmp = TempDir::new("cred-lock-timeout");
    let home = tmp.path().join("home");
    fs::create_dir_all(&home).unwrap();
    let cred_path = home.join(CREDENTIALS_FILENAME);
    let initial = "{\"version\":1,\"refs\":{},\"records\":{}}\n";
    write_owner_only_file(&cred_path, initial.as_bytes());

    // wait_ms > MAX_LOCK_WAIT_MS rejected.
    let over = CredentialsFileStore::in_home(&home)
        .unwrap()
        .with_lock_wait_ms(MAX_LOCK_WAIT_MS + 1)
        .unwrap_err();
    assert_eq!(over.code, CredentialsHostErrorCode::LimitExceeded);

    // Missing parent on reset_aside returns Ok(None) without creating parent.
    let missing_home = tmp.path().join("no_such_home");
    let missing_store = CredentialsFileStore::in_home(&missing_home).unwrap();
    assert_eq!(missing_store.reset_aside(1_700_000_000_000).unwrap(), None);
    assert!(!missing_home.exists());
    missing_store.close();

    // Hold external lock on .credentials.yaml -> both write_shape and reset_aside time out.
    let store = CredentialsFileStore::in_home(&home)
        .unwrap()
        .with_lock_wait_ms(120)
        .unwrap();
    let ext_lock = harness_host_fs::acquire_file_lock(
        &cred_path,
        harness_host_fs::FileLockOptions::with_wait_ms(100),
        "test::cred_ext_lock",
    )
    .unwrap();

    let mut shape = CredentialsShape::new();
    shape
        .insert_ambient_key(credential_key("openai", "default").unwrap())
        .unwrap();

    let write_err = store.write_shape(&shape).unwrap_err();
    assert_eq!(write_err.code, CredentialsHostErrorCode::LockTimeout);
    assert_eq!(write_err.code.as_str(), FILE_LOCK_TIMEOUT_CODE);
    assert_eq!(write_err.found, "wait_ms=120");
    assert!(!write_err
        .to_string()
        .contains(&home.to_string_lossy().to_string()));
    assert_eq!(write_err.into_harness_error().code, ErrorCode::IoError);

    let reset_err = store.reset_aside(1_700_000_000_000).unwrap_err();
    assert_eq!(reset_err.code, CredentialsHostErrorCode::LockTimeout);
    assert_eq!(reset_err.found, "wait_ms=120");
    assert_eq!(fs::read_to_string(&cred_path).unwrap(), initial);

    ext_lock.release();

    // After release, write_shape and reset_aside succeed cleanly.
    store.write_shape(&shape).unwrap();
    let loaded = store.load_shape().unwrap();
    assert_eq!(loaded.records.len(), 1);
    let backup = store.reset_aside(1_700_000_000_000).unwrap();
    assert!(backup.is_some());
    assert!(!cred_path.exists());
    store.close();
}

#[test]
fn watcher_option_bounds_and_startup_validation() {
    let tmp = TempDir::new("watch-bounds");
    let store = CredentialsFileStore::in_home(tmp.path()).unwrap();

    // poll_interval_ms below minimum rejected.
    let too_low = store
        .watch_shape(
            ShapeWatchOptions {
                poll_interval_ms: MIN_WATCH_POLL_INTERVAL_MS - 1,
                debounce_ms: 0,
            },
            |_| {},
        )
        .unwrap_err();
    assert_eq!(too_low.code, CredentialsHostErrorCode::InvalidPath);

    // poll_interval_ms above maximum rejected.
    let too_high_poll = store
        .watch_shape(
            ShapeWatchOptions {
                poll_interval_ms: MAX_WATCH_POLL_INTERVAL_MS + 1,
                debounce_ms: 0,
            },
            |_| {},
        )
        .unwrap_err();
    assert_eq!(too_high_poll.code, CredentialsHostErrorCode::LimitExceeded);

    // debounce_ms above maximum rejected.
    let too_high_debounce = store
        .watch_shape(
            ShapeWatchOptions {
                poll_interval_ms: 20,
                debounce_ms: MAX_WATCH_DEBOUNCE_MS + 1,
            },
            |_| {},
        )
        .unwrap_err();
    assert_eq!(
        too_high_debounce.code,
        CredentialsHostErrorCode::LimitExceeded
    );

    // Startup against a broken document fails loud without spawning a watcher.
    write_owner_only_file(store.path(), b"version: 999\n");
    let startup_err = store
        .watch_shape(
            ShapeWatchOptions {
                poll_interval_ms: 20,
                debounce_ms: 20,
            },
            |_| {},
        )
        .unwrap_err();
    assert_eq!(startup_err.code, CredentialsHostErrorCode::DocumentInvalid);

    store.close();
}

#[test]
fn watcher_external_change_unchanged_self_write_error_repair_delete_recreate_close_and_redaction() {
    use std::sync::mpsc;
    use std::time::Duration;

    let tmp = TempDir::new("watch-lifecycle");
    let store = CredentialsFileStore::in_home(tmp.path()).unwrap();
    let initial_doc = "version: 1\nrefs: {}\nrecords:\n  openai/initial:\n    kind: api-key\n";
    write_owner_only_file(store.path(), initial_doc.as_bytes());

    let (tx, rx) = mpsc::channel::<ShapeWatchEvent>();
    let opts = ShapeWatchOptions {
        poll_interval_ms: 15,
        debounce_ms: 30,
    };
    let handle = store
        .watch_shape(opts, move |ev| {
            let _ = tx.send(ev);
        })
        .expect("start shape watcher");

    // Redacted handle Debug exposes only active/poll/debounce.
    let handle_dbg = format!("{handle:?}");
    assert!(handle_dbg.contains("active: true"));
    assert!(handle_dbg.contains("poll_interval_ms: 15"));
    assert!(handle_dbg.contains("debounce_ms: 30"));
    assert!(!handle_dbg.contains(&tmp.path().to_string_lossy().to_string()));

    // 1. Unchanged content emits nothing.
    write_owner_only_file(store.path(), initial_doc.as_bytes());
    assert!(rx.recv_timeout(Duration::from_millis(120)).is_err());

    // 2. Self-write via store.write_shape suppresses notification.
    let mut self_shape = CredentialsShape::new();
    self_shape
        .insert_ambient_key(credential_key("openai", "self-written").unwrap())
        .unwrap();
    store.write_shape(&self_shape).unwrap();
    assert!(rx.recv_timeout(Duration::from_millis(120)).is_err());

    // 3. External edit with sentinel secret emits Changed(shape); sentinel never enters Debug.
    let sentinel = "sk-SENTINEL_WATCH_SECRET_998877665544332211";
    let ext_doc = format!(
        "version: 1\nrefs:\n  OPENAI_API_KEY: \"{sentinel}\"\nrecords:\n  openai/ext:\n    kind: api-key\n"
    );
    write_owner_only_file(store.path(), ext_doc.as_bytes());

    let ev1 = rx
        .recv_timeout(Duration::from_secs(2))
        .expect("external edit should emit Changed");
    let ev1_dbg = format!("{ev1:?}");
    assert!(!ev1_dbg.contains(sentinel));
    assert!(!ev1_dbg.contains(&tmp.path().to_string_lossy().to_string()));
    match ev1 {
        ShapeWatchEvent::Changed(doc) => {
            assert!(doc.refs.contains_key(&credential_ref("OPENAI_API_KEY").unwrap()));
            assert!(doc
                .records
                .contains_key(&credential_key("openai", "ext").unwrap()));
        }
        other => panic!("expected Changed, got {other:?}"),
    }

    // Rewriting identical bytes externally emits nothing.
    write_owner_only_file(store.path(), ext_doc.as_bytes());
    assert!(rx.recv_timeout(Duration::from_millis(120)).is_err());

    // 4. Corrupting the document emits Error(DocumentInvalid) and preserves last-good baseline;
    //    repairing to a new valid document emits Changed.
    let bad_doc = format!("version: 1\nrefs:\n  {sentinel}: invalid\n");
    write_owner_only_file(store.path(), bad_doc.as_bytes());
    let ev_err = rx
        .recv_timeout(Duration::from_secs(2))
        .expect("broken doc should emit Error");
    assert_eq!(
        ev_err,
        ShapeWatchEvent::Error(CredentialsHostErrorCode::DocumentInvalid)
    );
    assert!(!format!("{ev_err:?}").contains(sentinel));
    // Stays broken -> no duplicate Error spam.
    assert!(rx.recv_timeout(Duration::from_millis(120)).is_err());

    let repaired_doc = "version: 1\nrefs: {}\nrecords:\n  anthropic/repaired:\n    kind: api-key\n";
    write_owner_only_file(store.path(), repaired_doc.as_bytes());
    let ev_repaired = rx
        .recv_timeout(Duration::from_secs(2))
        .expect("repaired doc should emit Changed");
    match ev_repaired {
        ShapeWatchEvent::Changed(doc) => {
            assert!(doc
                .records
                .contains_key(&credential_key("anthropic", "repaired").unwrap()));
        }
        other => panic!("expected Changed after repair, got {other:?}"),
    }

    // 4b. Insecure permissions (0o644 on Unix) emits Error(InsecureFilePermissions).
    #[cfg(unix)]
    {
        fs::set_permissions(store.path(), fs::Permissions::from_mode(0o644)).unwrap();
        let ev_perm = rx
            .recv_timeout(Duration::from_secs(2))
            .expect("0o644 should emit InsecureFilePermissions");
        assert_eq!(
            ev_perm,
            ShapeWatchEvent::Error(CredentialsHostErrorCode::InsecureFilePermissions)
        );
        fs::set_permissions(store.path(), fs::Permissions::from_mode(0o600)).unwrap();
        // Restoring permissions without changing bytes stays on last-good baseline (no spurious Changed).
        assert!(rx.recv_timeout(Duration::from_millis(120)).is_err());
    }

    // 5. Deleting the file emits Changed(empty), recreating emits Changed(doc).
    fs::remove_file(store.path()).unwrap();
    let ev_del = rx
        .recv_timeout(Duration::from_secs(2))
        .expect("deletion should emit Changed(empty)");
    assert_eq!(
        ev_del,
        ShapeWatchEvent::Changed(ValidatedCredentialsDocument::empty())
    );

    let recreated_doc = "version: 1\nrefs: {}\nrecords:\n  google/reborn:\n    kind: api-key\n";
    write_owner_only_file(store.path(), recreated_doc.as_bytes());
    let ev_reborn = rx
        .recv_timeout(Duration::from_secs(2))
        .expect("recreation should emit Changed");
    match ev_reborn {
        ShapeWatchEvent::Changed(doc) => {
            assert!(doc
                .records
                .contains_key(&credential_key("google", "reborn").unwrap()));
        }
        other => panic!("expected Changed after recreate, got {other:?}"),
    }

    // 6. close(self) quiesces watcher: subsequent modifications emit zero callbacks.
    handle.close();
    while rx.try_recv().is_ok() {}
    write_owner_only_file(
        store.path(),
        b"version: 1\nrefs: {}\nrecords:\n  post/close:\n    kind: api-key\n",
    );
    assert!(rx.recv_timeout(Duration::from_millis(150)).is_err());

    store.close();
}

#[test]
fn watcher_isolates_callback_panic_and_continues_observing() {
    use std::sync::atomic::AtomicUsize;
    use std::sync::{mpsc, Arc};
    use std::time::Duration;

    let tmp = TempDir::new("watch-panic-isolation");
    let store = CredentialsFileStore::in_home(tmp.path()).unwrap();
    let (tx, rx) = mpsc::channel::<ShapeWatchEvent>();
    let calls = Arc::new(AtomicUsize::new(0));
    let calls_cb = Arc::clone(&calls);

    let handle = store
        .watch_shape(
            ShapeWatchOptions {
                poll_interval_ms: 15,
                debounce_ms: 15,
            },
            move |ev| {
                let n = calls_cb.fetch_add(1, Ordering::SeqCst);
                if n == 0 {
                    panic!("simulated observer panic");
                }
                let _ = tx.send(ev);
            },
        )
        .expect("start watcher");

    // First external edit triggers panicking callback.
    write_owner_only_file(
        store.path(),
        b"version: 1\nrefs: {}\nrecords:\n  openai/first:\n    kind: api-key\n",
    );
    let deadline = std::time::Instant::now() + Duration::from_secs(2);
    while calls.load(Ordering::SeqCst) < 1 && std::time::Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    // Second external edit still arrives cleanly because the watcher thread survived.
    write_owner_only_file(
        store.path(),
        b"version: 1\nrefs: {}\nrecords:\n  openai/second:\n    kind: api-key\n",
    );
    let ev = rx
        .recv_timeout(Duration::from_secs(2))
        .expect("watcher should continue delivering after callback panic");
    match ev {
        ShapeWatchEvent::Changed(doc) => {
            assert!(doc
                .records
                .contains_key(&credential_key("openai", "second").unwrap()));
        }
        other => panic!("expected Changed, got {other:?}"),
    }

    handle.close();
    store.close();
}

// =============================================================================
// M2-batch43 (M2-094): CredentialsService events, reconcile, watcher diff, Cordis
// =============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
enum ObservedEvent {
    Ref(CredentialRef),
    Record(CredentialKey),
}

#[test]
fn service_load_initial_missing_valid_invalid_perms_symlink_and_debug_redaction() {
    let tmp = TempDir::new("svc-load-initial");
    let ref_sentinel = "FAKE_SVC_INIT_REF_SECRET_991122";
    let key_sentinel = "FAKE_SVC_INIT_APIKEY_SECRET_334455";
    let grant_sentinel = "FAKE_SVC_INIT_GRANT_SECRET_667788";
    let env_sentinel = "FAKE_SVC_INIT_ENV_SECRET_009988";

    // 1. Missing file -> Ok empty snapshot; env_fallback resolves via Env layer.
    let missing_path = tmp.path().join("absent").join(CREDENTIALS_FILENAME);
    let mut env_fb = BTreeMap::new();
    env_fb.insert("ENV_ONLY_KEY".to_string(), env_sentinel.to_string());
    let store_missing = CredentialsFileStore::new(&missing_path).unwrap();
    let svc_empty = CredentialsService::new(store_missing, env_fb.clone()).unwrap();
    assert_eq!(svc_empty.path(), missing_path.as_path());
    assert!(!svc_empty.is_closed());
    assert!(svc_empty.check());
    assert_eq!(svc_empty.list_records().unwrap(), vec![]);
    let resolved_env = svc_empty
        .resolve_ref(&credential_ref("ENV_ONLY_KEY").unwrap())
        .unwrap()
        .unwrap();
    assert_eq!(resolved_env.source, LocalCredentialSource::Env);
    assert_eq!(resolved_env.value.expose_secret(), env_sentinel);
    let desc_env = svc_empty
        .describe_ref(&credential_ref("ENV_ONLY_KEY").unwrap())
        .unwrap();
    assert!(desc_env.configured);
    assert_eq!(desc_env.source.as_deref(), Some("env"));
    assert_eq!(desc_env.masked, None);
    let empty_dbg = format!("{svc_empty:?}");
    assert!(!empty_dbg.contains(env_sentinel));
    assert!(!empty_dbg.contains(&missing_path.to_string_lossy().to_string()));
    assert!(empty_dbg.contains("refs_count: 0"));
    assert!(empty_dbg.contains("closed: false"));
    svc_empty.close();

    // 2. Populated valid file -> Ok initial snapshot, provider delegation intact, Debug redacted.
    let valid_path = tmp.path().join("valid.yaml");
    let valid_yaml = format!(
        "version: 1\nrefs:\n  FILE_REF: \"{ref_sentinel}\"\nrecords:\n  llm-pi-ai/main:\n    kind: api-key\n    key: \"{key_sentinel}\"\n  llm-pi-ai/oauth:\n    kind: grant\n    payload:\n      token: \"{grant_sentinel}\"\n      count: 1\n"
    );
    write_owner_only_file(&valid_path, valid_yaml.as_bytes());
    let svc_valid =
        CredentialsService::new(CredentialsFileStore::new(&valid_path).unwrap(), env_fb.clone())
            .unwrap();
    let f_ref = credential_ref("FILE_REF").unwrap();
    let k_main = credential_key("llm-pi-ai", "main").unwrap();
    let k_oauth = credential_key("llm-pi-ai", "oauth").unwrap();
    assert_eq!(
        svc_valid
            .resolve_ref(&f_ref)
            .unwrap()
            .unwrap()
            .value
            .expose_secret(),
        ref_sentinel
    );
    assert!(svc_valid.describe_ref(&f_ref).unwrap().masked.is_some());
    assert_eq!(
        svc_valid.describe_record(&k_main).unwrap(),
        CredentialRecordInfo {
            configured: true,
            kind: Some(CredentialRecordKind::ApiKey),
            writable: true,
        }
    );
    assert_eq!(
        svc_valid.list_records().unwrap(),
        vec![
            CredentialRecordEntry {
                key: k_main.clone(),
                kind: CredentialRecordKind::ApiKey,
            },
            CredentialRecordEntry {
                key: k_oauth.clone(),
                kind: CredentialRecordKind::Grant,
            },
        ]
    );
    assert!(svc_valid.read_record(&k_oauth).unwrap().is_some());
    let valid_dbg = format!("{svc_valid:?}");
    for secret in [ref_sentinel, key_sentinel, grant_sentinel, env_sentinel] {
        assert!(!valid_dbg.contains(secret));
    }
    assert!(!valid_dbg.contains(&valid_path.to_string_lossy().to_string()));
    assert!(valid_dbg.contains("refs_count: 1"));
    assert!(valid_dbg.contains("records_count: 2"));
    svc_valid.close();

    // 3. Invalid YAML fails closed at construction without leaking secret or path.
    let bad_path = tmp.path().join("bad_init.yaml");
    let bad_body = format!("version: 1\nrefs:\n  BAD_REF: \"{ref_sentinel}\"\n  broken: [unterminated\n");
    write_owner_only_file(&bad_path, bad_body.as_bytes());
    let err = CredentialsService::new(CredentialsFileStore::new(&bad_path).unwrap(), BTreeMap::new())
        .unwrap_err();
    assert_eq!(err.code, CredentialsHostErrorCode::DocumentInvalid);
    assert!(!format!("{err:?}").contains(ref_sentinel));
    assert!(!err.to_string().contains(ref_sentinel));
    assert!(!err.to_string().contains("bad_init.yaml"));

    // 4. Unix loose permissions (0644) and symlinks fail closed at construction.
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;

        let loose_path = tmp.path().join("loose_init.yaml");
        fs::write(&loose_path, valid_yaml.as_bytes()).unwrap();
        fs::set_permissions(&loose_path, fs::Permissions::from_mode(0o644)).unwrap();
        let perm_err = CredentialsService::new(
            CredentialsFileStore::new(&loose_path).unwrap(),
            BTreeMap::new(),
        )
        .unwrap_err();
        assert_eq!(perm_err.code, CredentialsHostErrorCode::InsecureFilePermissions);
        assert!(!format!("{perm_err:?}").contains(ref_sentinel));
        assert!(!perm_err.to_string().contains("loose_init.yaml"));

        let link_path = tmp.path().join("link_init.yaml");
        symlink(&valid_path, &link_path).unwrap();
        let link_err = CredentialsService::new(
            CredentialsFileStore::new(&link_path).unwrap(),
            BTreeMap::new(),
        )
        .unwrap_err();
        assert_eq!(link_err.code, CredentialsHostErrorCode::SymlinkRejected);
    }
}

#[test]
fn service_write_fanout_exact_once_same_value_noop_mutate_none_error_panic_and_disjoint_spaces() {
    use std::sync::{Arc, Mutex};

    let tmp = TempDir::new("svc-write-fanout");
    let path = tmp.path().join(CREDENTIALS_FILENAME);
    let store = CredentialsFileStore::new(&path)
        .unwrap()
        .with_lock_wait_ms(40)
        .unwrap();
    let svc = Arc::new(CredentialsService::new(store, BTreeMap::new()).unwrap());

    let events: Arc<Mutex<Vec<ObservedEvent>>> = Arc::new(Mutex::new(Vec::new()));
    let ev_ref = Arc::clone(&events);
    let svc_in_listener = Arc::clone(&svc);
    let observed_fresh_in_listener = Arc::new(Mutex::new(Vec::<String>::new()));
    let obs_fresh = Arc::clone(&observed_fresh_in_listener);

    let g_ref = svc
        .on_reference_updated(move |r| {
            ev_ref.lock().unwrap().push(ObservedEvent::Ref(r.clone()));
            // Snapshot and disk are already updated before fan-out runs.
            let val = svc_in_listener
                .resolve_ref(r)
                .unwrap()
                .map(|s| s.value.expose_secret().to_string())
                .unwrap_or_else(|| "<none>".to_string());
            obs_fresh.lock().unwrap().push(val);
        })
        .unwrap();

    let ev_rec = Arc::clone(&events);
    let g_rec = svc
        .on_record_updated(move |k| {
            ev_rec.lock().unwrap().push(ObservedEvent::Record(k.clone()));
        })
        .unwrap();

    let r1 = credential_ref("API_TOKEN_A").unwrap();
    let r_absent = credential_ref("NEVER_SET_REF").unwrap();
    let k1 = credential_key("llm-pi-ai", "route-a").unwrap();
    let k_absent = credential_key("llm-pi-ai", "never-set").unwrap();
    let sentinel = "FAKE_FANOUT_SENTINEL_SECRET_774411";

    // 1. set_ref emits reference-updated once; listener sees committed value.
    svc.set_ref(&r1, SecretValue::new(sentinel.to_string()).unwrap())
        .unwrap();
    assert_eq!(*events.lock().unwrap(), vec![ObservedEvent::Ref(r1.clone())]);
    assert_eq!(*observed_fresh_in_listener.lock().unwrap(), vec![sentinel]);

    // 2. Same-value set_ref still commits and emits once (no equality suppression).
    events.lock().unwrap().clear();
    svc.set_ref(&r1, SecretValue::new(sentinel.to_string()).unwrap())
        .unwrap();
    assert_eq!(*events.lock().unwrap(), vec![ObservedEvent::Ref(r1.clone())]);

    // 3. unset_ref on absent ref is no-op -> zero events.
    events.lock().unwrap().clear();
    svc.unset_ref(&r_absent).unwrap();
    assert!(events.lock().unwrap().is_empty());

    // 4. unset_ref on present ref emits once; repeating is absent no-op -> zero events.
    svc.unset_ref(&r1).unwrap();
    assert_eq!(*events.lock().unwrap(), vec![ObservedEvent::Ref(r1.clone())]);
    events.lock().unwrap().clear();
    svc.unset_ref(&r1).unwrap();
    assert!(events.lock().unwrap().is_empty());

    // 5. modify_record returning Some emits record-updated once (never reference-updated).
    let rec_val =
        CredentialRecord::api_key(Some(SecretValue::new(sentinel.to_string()).unwrap()), None)
            .unwrap();
    let rec_clone = rec_val.clone();
    svc.modify_record(&k1, move |_| Ok(Some(rec_clone))).unwrap();
    assert_eq!(
        *events.lock().unwrap(),
        vec![ObservedEvent::Record(k1.clone())]
    );

    // 6. Same-value modify_record returning Some still emits once.
    events.lock().unwrap().clear();
    let rec_clone2 = rec_val.clone();
    svc.modify_record(&k1, move |cur| {
        assert_eq!(cur, Some(rec_val));
        Ok(Some(rec_clone2))
    })
    .unwrap();
    assert_eq!(
        *events.lock().unwrap(),
        vec![ObservedEvent::Record(k1.clone())]
    );

    // 7. modify_record mutate -> Ok(None), Err, invalid record, and panic all emit ZERO.
    events.lock().unwrap().clear();
    let kept = svc.modify_record(&k1, |_| Ok(None)).unwrap();
    assert!(kept.is_some());
    assert!(events.lock().unwrap().is_empty());

    let custom_err = svc
        .modify_record(&k1, |_| {
            Err(CredentialsHostError::new(
                CredentialsHostErrorCode::DocumentInvalid,
                "valid",
                "caller_rejected",
                "test",
                "none",
            ))
        })
        .unwrap_err();
    assert_eq!(custom_err.code, CredentialsHostErrorCode::DocumentInvalid);
    assert!(events.lock().unwrap().is_empty());

    let bad_grant_err = svc
        .modify_record(&k1, |_| {
            Ok(Some(CredentialRecord::Grant {
                payload: JsonValue::Float(f64::NAN),
            }))
        })
        .unwrap_err();
    assert_eq!(bad_grant_err.code, CredentialsHostErrorCode::DocumentInvalid);
    assert!(events.lock().unwrap().is_empty());

    let panic_err = svc
        .modify_record(&k1, |_| -> Result<Option<CredentialRecord>, CredentialsHostError> {
            panic!("mutator boom with {sentinel}");
        })
        .unwrap_err();
    assert_eq!(panic_err.code, CredentialsHostErrorCode::MutatorPanicked);
    assert!(!format!("{panic_err:?}").contains(sentinel));
    assert!(!panic_err.to_string().contains(sentinel));
    assert!(events.lock().unwrap().is_empty());

    // 8. Lock contention failure emits ZERO events.
    let held_lock = harness_host_fs::acquire_file_lock(
        &path,
        harness_host_fs::FileLockOptions::with_wait_ms(1_000),
        "test-svc-lock",
    )
    .unwrap();
    assert_eq!(
        svc.set_ref(&r1, SecretValue::new(sentinel.to_string()).unwrap())
            .unwrap_err()
            .code,
        CredentialsHostErrorCode::LockTimeout
    );
    assert_eq!(
        svc.delete_record(&k1).unwrap_err().code,
        CredentialsHostErrorCode::LockTimeout
    );
    assert!(events.lock().unwrap().is_empty());
    held_lock.release();

    // 9. delete_record absent no-op emits ZERO; present emits ONCE; repeat emits ZERO.
    svc.delete_record(&k_absent).unwrap();
    assert!(events.lock().unwrap().is_empty());
    svc.delete_record(&k1).unwrap();
    assert_eq!(
        *events.lock().unwrap(),
        vec![ObservedEvent::Record(k1.clone())]
    );
    events.lock().unwrap().clear();
    svc.delete_record(&k1).unwrap();
    assert!(events.lock().unwrap().is_empty());

    // Sentinel secret never leaked in event payloads or service/guard Debug.
    let guard_dbg = format!("{g_ref:?} {g_rec:?} {svc:?}");
    assert!(!guard_dbg.contains(sentinel));
    assert!(!format!("{r1:?} {k1:?}").contains(sentinel));

    g_ref.dispose();
    g_rec.dispose();
    svc.shutdown();
}

#[test]
fn service_listener_guards_dos_limit_panic_isolation_and_cordis_contained_emit() {
    use std::sync::{Arc, Mutex};

    let tmp = TempDir::new("svc-listener-isolation");
    let svc = CredentialsService::new(
        CredentialsFileStore::in_home(tmp.path()).unwrap(),
        BTreeMap::new(),
    )
    .unwrap();

    let ctx = Context::root();
    svc.bind_context(ctx.clone()).unwrap();

    let log: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let panic_sentinel = "FAKE_LISTENER_PANIC_SENTINEL_123321";

    // Service ref listener #1 panics; listener #2 must still run.
    let _g_ref_panic = svc
        .on_reference_updated(move |_| {
            panic!("ref listener panic {panic_sentinel}");
        })
        .unwrap();
    let log_r2 = Arc::clone(&log);
    let g_ref_ok = svc
        .on_reference_updated(move |r| {
            log_r2.lock().unwrap().push(format!("svc-ref:{}", r.as_str()));
        })
        .unwrap();

    // Service record listener #1 panics; listener #2 must still run.
    let _g_rec_panic = svc
        .on_record_updated(move |_| {
            panic!("rec listener panic {panic_sentinel}");
        })
        .unwrap();
    let log_k2 = Arc::clone(&log);
    let g_rec_ok = svc
        .on_record_updated(move |k| {
            log_k2.lock().unwrap().push(format!("svc-rec:{}", k.as_str()));
        })
        .unwrap();

    // Cordis ctx.on_emit: listener #1 returns Err (contained), listener #2 still runs!
    let _c_ref_err = ctx
        .on_emit::<ReferenceUpdatedEvent>(|_| {
            Err(HarnessError::new(
                ErrorCode::EffectFailed,
                "ok",
                "cordis_ref_listener_err",
                "test",
                "ignore",
            ))
        })
        .unwrap();
    let log_cr2 = Arc::clone(&log);
    let _c_ref_ok = ctx
        .on_emit::<ReferenceUpdatedEvent>(move |r| {
            log_cr2
                .lock()
                .unwrap()
                .push(format!("cordis-ref:{}", r.as_str()));
            Ok(())
        })
        .unwrap();

    let _c_rec_err = ctx
        .on_emit::<RecordUpdatedEvent>(|_| {
            Err(HarnessError::new(
                ErrorCode::EffectFailed,
                "ok",
                "cordis_rec_listener_err",
                "test",
                "ignore",
            ))
        })
        .unwrap();
    let log_ck2 = Arc::clone(&log);
    let _c_rec_ok = ctx
        .on_emit::<RecordUpdatedEvent>(move |k| {
            log_ck2
                .lock()
                .unwrap()
                .push(format!("cordis-rec:{}", k.as_str()));
            Ok(())
        })
        .unwrap();

    let r = credential_ref("ISOLATED_REF").unwrap();
    let k = credential_key("llm-pi-ai", "isolated").unwrap();
    let secret = "FAKE_ISOLATION_SECRET_554433";

    // Both writes MUST succeed despite panics and Cordis listener Errs.
    svc.set_ref(&r, SecretValue::new(secret.to_string()).unwrap())
        .unwrap();
    svc.modify_record(&k, |_| Ok(Some(CredentialRecord::api_key(None, None).unwrap())))
        .unwrap();

    assert_eq!(
        *log.lock().unwrap(),
        vec![
            "svc-ref:ISOLATED_REF".to_string(),
            "cordis-ref:ISOLATED_REF".to_string(),
            "svc-rec:llm-pi-ai/isolated".to_string(),
            "cordis-rec:llm-pi-ai/isolated".to_string(),
        ]
    );

    // Panicking Cordis listener is also contained without breaking write Ok.
    let _c_ref_panic = ctx
        .on_emit::<ReferenceUpdatedEvent>(move |_| {
            panic!("cordis panic {panic_sentinel}");
        })
        .unwrap();
    svc.set_ref(&r, SecretValue::new("FAKE_ROTATED_SECRET_999".to_string()).unwrap())
        .unwrap();

    // Disposing guards stops further delivery to those listeners.
    log.lock().unwrap().clear();
    g_ref_ok.dispose();
    drop(g_rec_ok);
    svc.unbind_context();
    svc.set_ref(&r, SecretValue::new("FAKE_AFTER_DISPOSE_888".to_string()).unwrap())
        .unwrap();
    svc.delete_record(&k).unwrap();
    assert!(log.lock().unwrap().is_empty());

    // Enforce MAX_EVENT_LISTENERS cap per channel.
    let mut ref_guards: Vec<ListenerGuard> = Vec::new();
    // 1 ref listener (_g_ref_panic) is already registered.
    for _ in 1..MAX_EVENT_LISTENERS {
        ref_guards.push(svc.on_reference_updated(|_| {}).unwrap());
    }
    let cap_err = svc.on_reference_updated(|_| {}).unwrap_err();
    assert_eq!(cap_err.code, CredentialsHostErrorCode::LimitExceeded);
    // Disposing one guard frees a slot.
    ref_guards.pop().unwrap().dispose();
    ref_guards.push(svc.on_reference_updated(|_| {}).unwrap());

    let mut rec_guards: Vec<ListenerGuard> = Vec::new();
    // 1 rec listener (_g_rec_panic) is already registered.
    for _ in 1..MAX_EVENT_LISTENERS {
        rec_guards.push(svc.on_record_updated(|_| {}).unwrap());
    }
    assert_eq!(
        svc.on_record_updated(|_| {}).unwrap_err().code,
        CredentialsHostErrorCode::LimitExceeded
    );

    drop(ref_guards);
    drop(rec_guards);
    svc.close();
}

#[test]
fn service_pre_write_reconcile_emits_external_diff_before_write_and_fails_loud_on_invalid_disk() {
    use std::sync::{Arc, Mutex};

    let tmp = TempDir::new("svc-pre-write-reconcile");
    let path = tmp.path().join(CREDENTIALS_FILENAME);
    let svc = CredentialsService::new(CredentialsFileStore::new(&path).unwrap(), BTreeMap::new())
        .unwrap();

    let events: Arc<Mutex<Vec<ObservedEvent>>> = Arc::new(Mutex::new(Vec::new()));
    let ev1 = Arc::clone(&events);
    let _g1 = svc
        .on_reference_updated(move |r| {
            ev1.lock().unwrap().push(ObservedEvent::Ref(r.clone()));
        })
        .unwrap();
    let ev2 = Arc::clone(&events);
    let _g2 = svc
        .on_record_updated(move |k| {
            ev2.lock().unwrap().push(ObservedEvent::Record(k.clone()));
        })
        .unwrap();

    // Another process edits the file externally BEFORE we call set_ref.
    let ext_doc = "version: 1\nrefs:\n  EXT_Z: \"FAKE_EXT_Z\"\n  EXT_A: \"FAKE_EXT_A\"\nrecords:\n  llm-pi-ai/ext-b:\n    kind: api-key\n  llm-pi-ai/ext-a:\n    kind: api-key\n";
    write_owner_only_file(&path, ext_doc.as_bytes());

    let own_ref = credential_ref("OWN_NEW_REF").unwrap();
    svc.set_ref(&own_ref, SecretValue::new("FAKE_OWN_VAL".to_string()).unwrap())
        .unwrap();

    // External refs (BTree sorted) -> external records (BTree sorted) -> our own write event!
    assert_eq!(
        *events.lock().unwrap(),
        vec![
            ObservedEvent::Ref(credential_ref("EXT_A").unwrap()),
            ObservedEvent::Ref(credential_ref("EXT_Z").unwrap()),
            ObservedEvent::Record(credential_key("llm-pi-ai", "ext-a").unwrap()),
            ObservedEvent::Record(credential_key("llm-pi-ai", "ext-b").unwrap()),
            ObservedEvent::Ref(own_ref.clone()),
        ]
    );

    // Now external editor corrupts the file -> pre-write reconcile fails loud on ALL writes,
    // emits ZERO events, and preserves the corrupt file untouched.
    events.lock().unwrap().clear();
    let corrupt = "version: 99\nrefs:\n  BROKEN: \"FAKE_CORRUPT_SECRET_4455\"\n";
    write_owner_only_file(&path, corrupt.as_bytes());

    let k_new = credential_key("llm-pi-ai", "new-rec").unwrap();
    for err in [
        svc.set_ref(&own_ref, SecretValue::new("FAKE_FAIL_1".to_string()).unwrap())
            .unwrap_err(),
        svc.unset_ref(&own_ref).unwrap_err(),
        svc.modify_record(&k_new, |_| Ok(Some(CredentialRecord::api_key(None, None).unwrap())))
            .unwrap_err(),
        svc.delete_record(&credential_key("llm-pi-ai", "ext-a").unwrap())
            .unwrap_err(),
    ] {
        assert_eq!(err.code, CredentialsHostErrorCode::DocumentInvalid);
        assert!(!format!("{err:?}").contains("FAKE_CORRUPT_SECRET_4455"));
    }
    assert!(events.lock().unwrap().is_empty());
    assert_eq!(fs::read_to_string(&path).unwrap(), corrupt);

    svc.close();
}

#[test]
fn service_watcher_external_diff_same_json_value_invalid_last_good_delete_recreate_and_quiesce() {
    use std::sync::mpsc;
    use std::time::Duration;

    let tmp = TempDir::new("svc-watcher-diff");
    let path = tmp.path().join(CREDENTIALS_FILENAME);
    let svc = CredentialsService::new(CredentialsFileStore::new(&path).unwrap(), BTreeMap::new())
        .unwrap();

    let (tx, rx) = mpsc::channel::<ObservedEvent>();
    let tx_ref = tx.clone();
    let _g_ref = svc
        .on_reference_updated(move |r| {
            let _ = tx_ref.send(ObservedEvent::Ref(r.clone()));
        })
        .unwrap();
    let tx_rec = tx.clone();
    let _g_rec = svc
        .on_record_updated(move |k| {
            let _ = tx_rec.send(ObservedEvent::Record(k.clone()));
        })
        .unwrap();

    let opts = ShapeWatchOptions {
        poll_interval_ms: 15,
        debounce_ms: 20,
    };
    svc.start_watch(opts).unwrap();
    assert!(svc.is_watching());

    // Duplicate start_watch fails closed with WatchAlreadyActive.
    assert_eq!(
        svc.start_watch(opts).unwrap_err().code,
        CredentialsHostErrorCode::WatchAlreadyActive
    );

    // stop_watch then start_watch restarts cleanly.
    svc.stop_watch();
    assert!(!svc.is_watching());
    svc.start_watch(opts).unwrap();
    assert!(svc.is_watching());

    // 1. Self-writes emit exactly once (no watcher echo).
    let r_self = credential_ref("SELF_REF").unwrap();
    svc.set_ref(&r_self, SecretValue::new("FAKE_SELF_VAL_1".to_string()).unwrap())
        .unwrap();
    assert_eq!(
        rx.recv_timeout(Duration::from_secs(1)).unwrap(),
        ObservedEvent::Ref(r_self.clone())
    );
    assert!(
        rx.recv_timeout(Duration::from_millis(120)).is_err(),
        "self-write must not echo via watcher"
    );

    // 2. External edit: changes SELF_REF, adds Z_REF & A_REF, adds 2 records ->
    //    ALL refs (sorted: A_REF, SELF_REF, Z_REF) strictly BEFORE ALL records (sorted).
    let ext1 = r#"version: 1
refs:
  Z_REF: "FAKE_Z_1"
  SELF_REF: "FAKE_SELF_VAL_2"
  A_REF: "FAKE_A_1"
records:
  llm-pi-ai/z-grant:
    kind: grant
    payload:
      alpha: 1
      zero: 0
      nested:
        b: "two"
        a: "one"
  llm-pi-ai/a-key:
    kind: api-key
    key: "FAKE_API_KEY_1"
    env:
      ENV_B: "FAKE_EB"
      ENV_A: "FAKE_EA"
"#;
    write_owner_only_file(&path, ext1.as_bytes());
    let mut batch1 = Vec::new();
    for _ in 0..5 {
        batch1.push(rx.recv_timeout(Duration::from_secs(2)).unwrap());
    }
    assert_eq!(
        batch1,
        vec![
            ObservedEvent::Ref(credential_ref("A_REF").unwrap()),
            ObservedEvent::Ref(credential_ref("SELF_REF").unwrap()),
            ObservedEvent::Ref(credential_ref("Z_REF").unwrap()),
            ObservedEvent::Record(credential_key("llm-pi-ai", "a-key").unwrap()),
            ObservedEvent::Record(credential_key("llm-pi-ai", "z-grant").unwrap()),
        ]
    );
    assert!(rx.recv_timeout(Duration::from_millis(100)).is_err());

    // 3. Reordering fields + numeric equivalence (1 -> 1.0, 0 -> -0.0) + comments + ignored key -> ZERO events!
    let ext_equiv = r#"# reordered fields and equivalent numbers
version: 1
foreign_ignored: "hello"
records:
  llm-pi-ai/a-key:
    env:
      ENV_A: "FAKE_EA"
      ENV_B: "FAKE_EB"
    key: "FAKE_API_KEY_1"
    kind: api-key
  llm-pi-ai/z-grant:
    payload:
      nested:
        a: "one"
        b: "two"
      zero: -0.0
      alpha: 1.0
    kind: grant
refs:
  A_REF: "FAKE_A_1"
  Z_REF: "FAKE_Z_1"
  SELF_REF: "FAKE_SELF_VAL_2"
"#;
    write_owner_only_file(&path, ext_equiv.as_bytes());
    assert!(
        rx.recv_timeout(Duration::from_millis(160)).is_err(),
        "field reordering and numeric equivalence (1==1.0, -0==0) must emit zero events"
    );

    // 4. Invalid document preserves last-good snapshot and emits ZERO events.
    write_owner_only_file(&path, b"version: 1\nrefs: [broken\n");
    assert!(
        rx.recv_timeout(Duration::from_millis(160)).is_err(),
        "broken document must preserve last-good and emit zero credentials events"
    );

    // 5. Repairing document with one ref changed and one record removed diffs against last-good.
    let ext_repaired = r#"version: 1
refs:
  A_REF: "FAKE_A_1"
  SELF_REF: "FAKE_SELF_VAL_2"
  Z_REF: "FAKE_Z_ROTATED"
records:
  llm-pi-ai/z-grant:
    kind: grant
    payload:
      alpha: 1
      zero: 0
      nested:
        a: "one"
        b: "two"
"#;
    write_owner_only_file(&path, ext_repaired.as_bytes());
    let mut batch_repair = Vec::new();
    for _ in 0..2 {
        batch_repair.push(rx.recv_timeout(Duration::from_secs(2)).unwrap());
    }
    assert_eq!(
        batch_repair,
        vec![
            ObservedEvent::Ref(credential_ref("Z_REF").unwrap()),
            ObservedEvent::Record(credential_key("llm-pi-ai", "a-key").unwrap()),
        ]
    );
    assert!(rx.recv_timeout(Duration::from_millis(100)).is_err());

    // 6. Deleting file -> empty store -> emits removals for all remaining refs then records.
    fs::remove_file(&path).unwrap();
    let mut batch_del = Vec::new();
    for _ in 0..4 {
        batch_del.push(rx.recv_timeout(Duration::from_secs(2)).unwrap());
    }
    assert_eq!(
        batch_del,
        vec![
            ObservedEvent::Ref(credential_ref("A_REF").unwrap()),
            ObservedEvent::Ref(credential_ref("SELF_REF").unwrap()),
            ObservedEvent::Ref(credential_ref("Z_REF").unwrap()),
            ObservedEvent::Record(credential_key("llm-pi-ai", "z-grant").unwrap()),
        ]
    );

    // 7. Recreating file -> emits additions for all recreated entries.
    let ext_recreate = "version: 1\nrefs:\n  REBORN_REF: \"FAKE_REBORN\"\nrecords:\n  llm-pi-ai/reborn:\n    kind: api-key\n";
    write_owner_only_file(&path, ext_recreate.as_bytes());
    let mut batch_recreate = Vec::new();
    for _ in 0..2 {
        batch_recreate.push(rx.recv_timeout(Duration::from_secs(2)).unwrap());
    }
    assert_eq!(
        batch_recreate,
        vec![
            ObservedEvent::Ref(credential_ref("REBORN_REF").unwrap()),
            ObservedEvent::Record(credential_key("llm-pi-ai", "reborn").unwrap()),
        ]
    );

    // 8. Close quiesces watcher -> zero late events after close.
    svc.close();
    write_owner_only_file(
        &path,
        b"version: 1\nrefs:\n  AFTER_CLOSE: \"FAKE_LATE\"\nrecords: {}\n",
    );
    assert!(
        rx.recv_timeout(Duration::from_millis(160)).is_err(),
        "zero late events may fire after close(self)"
    );
}

#[test]
fn service_cordis_plugin_assembly_grant_gate_locate_events_and_disposal_lifecycle() {
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    let tmp = TempDir::new("svc-cordis-plugin");
    let path = tmp.path().join(CREDENTIALS_FILENAME);
    let svc = Arc::new(
        CredentialsService::new(CredentialsFileStore::new(&path).unwrap(), BTreeMap::new())
            .unwrap(),
    );

    assert_eq!(CREDENTIALS_SERVICE_NAME, "credentials");
    assert_eq!(REFERENCE_UPDATED_EVENT, "credentials/reference-updated");
    assert_eq!(RECORD_UPDATED_EVENT, "credentials/record-updated");
    assert_eq!(ReferenceUpdatedEvent::NAME, REFERENCE_UPDATED_EVENT);
    assert_eq!(RecordUpdatedEvent::NAME, RECORD_UPDATED_EVENT);
    assert_eq!(svc.name(), CREDENTIALS_SERVICE_NAME);
    assert!(svc.check());

    let plugin = CredentialsService::plugin(Arc::clone(&svc));
    assert_eq!(plugin.name(), CREDENTIALS_SERVICE_NAME);
    assert_eq!(plugin.provide(), vec![CREDENTIALS_SERVICE_NAME.to_string()]);
    assert!(plugin.inject().is_empty());
    assert_eq!(plugin.declared_caps(), vec![Cap::Fs]);

    // Build root Context with HostCaps + Cap::Fs authority.
    let sim = Arc::new(SimHost::new(1_000));
    let root_gate = CapabilityGate::from_grants("root", [Grant::direct([Cap::Fs])]);
    let root = Context::root_with_host(sim as Arc<dyn HostCaps>, root_gate);

    // 1. Without Cap::Fs Grant -> denied (Invariant #2).
    let denied = root
        .plugin(CredentialsService::plugin(Arc::clone(&svc)))
        .unwrap_err();
    assert_eq!(denied.code, ErrorCode::CapabilityDenied);
    assert!(!root.has(CREDENTIALS_SERVICE_NAME).unwrap());

    // 2. With Grant([Cap::Fs]) -> mounted and locatable via ctx.locate::<CredentialsService>("credentials").
    let fiber = root
        .plugin_with_grants(
            CredentialsService::plugin(Arc::clone(&svc)),
            [Grant::direct([Cap::Fs])],
        )
        .unwrap();
    let located = root
        .locate::<CredentialsService>(CREDENTIALS_SERVICE_NAME)
        .unwrap();

    // 3. Cordis ctx.on_emit receives both events from located service (with sentinel redaction).
    let received: Arc<Mutex<Vec<ObservedEvent>>> = Arc::new(Mutex::new(Vec::new()));
    let r_ref = Arc::clone(&received);
    let _sub_ref = root
        .on_emit::<ReferenceUpdatedEvent>(move |r| {
            r_ref.lock().unwrap().push(ObservedEvent::Ref(r.clone()));
            Ok(())
        })
        .unwrap();
    let r_rec = Arc::clone(&received);
    let _sub_rec = root
        .on_emit::<RecordUpdatedEvent>(move |k| {
            r_rec.lock().unwrap().push(ObservedEvent::Record(k.clone()));
            Ok(())
        })
        .unwrap();

    let ref_name = credential_ref("CORDIS_REF").unwrap();
    let rec_key = credential_key("llm-pi-ai", "cordis-route").unwrap();
    let sentinel = "FAKE_CORDIS_SENTINEL_SECRET_882299";

    located
        .set_ref(&ref_name, SecretValue::new(sentinel.to_string()).unwrap())
        .unwrap();
    located
        .modify_record(&rec_key, |_| {
            Ok(Some(
                CredentialRecord::api_key(
                    Some(SecretValue::new(sentinel.to_string()).unwrap()),
                    None,
                )
                .unwrap(),
            ))
        })
        .unwrap();

    let got = received.lock().unwrap().clone();
    assert_eq!(
        got,
        vec![
            ObservedEvent::Ref(ref_name.clone()),
            ObservedEvent::Record(rec_key.clone()),
        ]
    );
    assert!(!format!("{got:?}").contains(sentinel));
    assert!(!format!("{located:?}").contains(sentinel));

    // Start watcher while mounted so fiber disposal proves quiesce too.
    located
        .start_watch(ShapeWatchOptions {
            poll_interval_ms: 15,
            debounce_ms: 20,
        })
        .unwrap();
    assert!(located.is_watching());

    // 4. Fiber dispose unregisters "credentials", shuts down service, stops watcher, rejects all ops.
    fiber.dispose().unwrap();
    assert!(!root.has(CREDENTIALS_SERVICE_NAME).unwrap());
    assert!(located.is_closed());
    assert!(!located.check());
    assert!(!located.is_watching());

    // Idempotent shutdown.
    located.shutdown();
    located.shutdown();

    // All write/read/watch/listener/bind ops fail closed with ServiceClosed.
    assert_eq!(
        located
            .set_ref(&ref_name, SecretValue::new("FAKE_CLOSED".to_string()).unwrap())
            .unwrap_err()
            .code,
        CredentialsHostErrorCode::ServiceClosed
    );
    assert_eq!(
        located.unset_ref(&ref_name).unwrap_err().code,
        CredentialsHostErrorCode::ServiceClosed
    );
    assert_eq!(
        located
            .modify_record(&rec_key, |_| Ok(None))
            .unwrap_err()
            .code,
        CredentialsHostErrorCode::ServiceClosed
    );
    assert_eq!(
        located.delete_record(&rec_key).unwrap_err().code,
        CredentialsHostErrorCode::ServiceClosed
    );
    assert_eq!(
        located.resolve_ref(&ref_name).unwrap_err().code,
        CredentialsHostErrorCode::ServiceClosed
    );
    assert_eq!(
        located.describe_ref(&ref_name).unwrap_err().code,
        CredentialsHostErrorCode::ServiceClosed
    );
    assert_eq!(
        located.read_record(&rec_key).unwrap_err().code,
        CredentialsHostErrorCode::ServiceClosed
    );
    assert_eq!(
        located.describe_record(&rec_key).unwrap_err().code,
        CredentialsHostErrorCode::ServiceClosed
    );
    assert_eq!(
        located.list_records().unwrap_err().code,
        CredentialsHostErrorCode::ServiceClosed
    );
    assert_eq!(
        located.start_watch(ShapeWatchOptions::default()).unwrap_err().code,
        CredentialsHostErrorCode::ServiceClosed
    );
    assert_eq!(
        located.on_reference_updated(|_| {}).unwrap_err().code,
        CredentialsHostErrorCode::ServiceClosed
    );
    assert_eq!(
        located.on_record_updated(|_| {}).unwrap_err().code,
        CredentialsHostErrorCode::ServiceClosed
    );
    assert_eq!(
        located.bind_context(root.clone()).unwrap_err().code,
        CredentialsHostErrorCode::ServiceClosed
    );

    // Zero late events after disposal even if file changes on disk.
    received.lock().unwrap().clear();
    write_owner_only_file(
        &path,
        b"version: 1\nrefs:\n  POST_DISPOSE: \"FAKE_POST\"\nrecords: {}\n",
    );
    std::thread::sleep(Duration::from_millis(120));
    assert!(received.lock().unwrap().is_empty());

    // Mounting an already-closed service fails cleanly and rolls back service registration.
    let closed_mount = root
        .plugin_with_grants(
            CredentialsService::plugin(Arc::clone(&svc)),
            [Grant::direct([Cap::Fs])],
        )
        .unwrap_err();
    assert_eq!(closed_mount.code, ErrorCode::InvalidState);
    assert!(!root.has(CREDENTIALS_SERVICE_NAME).unwrap());
}

#[test]
fn refs_set_resolve_describe_env_fallback_and_unset_lifecycle() {
    let tmp = TempDir::new("refs-lifecycle");
    let home = tmp.path().join("nested").join("cred_home");
    let store = CredentialsFileStore::in_home(&home).unwrap();
    let api_ref = credential_ref("TEST_PROVIDER_API_KEY").unwrap();
    let other_ref = credential_ref("OTHER_PROVIDER_KEY").unwrap();

    let fake_env_secret = "FAKE_ENV_FALLBACK_TOKEN_0123456789";
    let fake_file_secret = "FAKE_FILE_STORED_TOKEN_ABCDEFGHIJKLMN";
    let fake_updated_secret = "FAKE_FILE_UPDATED_TOKEN_ZYXWVUTSRQPON";

    let mut env_fallback = BTreeMap::new();
    env_fallback.insert(api_ref.as_str().to_string(), fake_env_secret.to_string());
    env_fallback.insert(other_ref.as_str().to_string(), String::new());
    let empty_env = BTreeMap::new();

    // 1. Missing file: unset_ref is a no-op without creating parent directory or file.
    store.unset_ref(&api_ref).unwrap();
    assert!(!home.exists());
    assert!(!store.path().exists());

    // 2. Missing file: resolve_ref falls back to non-empty env; empty env is absent.
    let env_resolved = store
        .resolve_ref(&api_ref, &env_fallback)
        .unwrap()
        .expect("env fallback should resolve");
    assert_eq!(env_resolved.source, LocalCredentialSource::Env);
    assert_eq!(env_resolved.value.expose_secret(), fake_env_secret);
    assert!(!format!("{env_resolved:?}").contains(fake_env_secret));
    assert!(!format!("{:?}", env_resolved.value).contains(fake_env_secret));
    assert_eq!(store.resolve_ref(&other_ref, &env_fallback).unwrap(), None);
    assert_eq!(store.resolve_ref(&api_ref, &empty_env).unwrap(), None);

    // 3. Missing file: describe_ref reports env without masked, and unconfigured for empty/absent.
    let env_info = store.describe_ref(&api_ref, &env_fallback).unwrap();
    assert!(env_info.configured);
    assert_eq!(env_info.source.as_deref(), Some("env"));
    assert!(env_info.writable);
    assert_eq!(env_info.masked, None);
    assert!(!format!("{env_info:?}").contains(fake_env_secret));

    let empty_env_info = store.describe_ref(&other_ref, &env_fallback).unwrap();
    assert!(!empty_env_info.configured);
    assert_eq!(empty_env_info.source, None);
    assert!(empty_env_info.writable);
    assert_eq!(empty_env_info.masked, None);

    // 4. set_ref writes 0o700 dir + 0o600 file, outranks env_fallback, and masks in describe_ref.
    store
        .set_ref(&api_ref, SecretValue::new(fake_file_secret.to_string()).unwrap())
        .unwrap();
    assert!(store.path().is_file());
    assert_eq!(count_tmp_files(&home), 0);
    #[cfg(unix)]
    {
        let dir_mode = fs::metadata(&home).unwrap().permissions().mode() & 0o777;
        let file_mode = fs::metadata(store.path()).unwrap().permissions().mode() & 0o777;
        assert_eq!(dir_mode, 0o700);
        assert_eq!(file_mode, 0o600);
    }

    let file_resolved = store
        .resolve_ref(&api_ref, &env_fallback)
        .unwrap()
        .expect("file secret should outrank env");
    assert_eq!(file_resolved.source, LocalCredentialSource::File);
    assert_eq!(file_resolved.value.expose_secret(), fake_file_secret);
    assert!(!format!("{file_resolved:?}").contains(fake_file_secret));

    let file_info = store.describe_ref(&api_ref, &env_fallback).unwrap();
    assert!(file_info.configured);
    assert_eq!(file_info.source.as_deref(), Some("file"));
    assert!(file_info.writable);
    let masked = file_info.masked.as_deref().expect("file ref should carry masked preview");
    assert!(masked.contains('•'));
    assert!(!masked.contains(fake_file_secret));
    assert!(!format!("{file_info:?}").contains(fake_file_secret));

    // 5. load_shape stays redacted and write_shape overwrite protection holds while refs exist.
    let shape = store.load_shape().unwrap();
    assert_eq!(shape.refs[&api_ref].value_len, fake_file_secret.len());
    assert!(!shape.refs[&api_ref].masked.contains(fake_file_secret));
    assert!(!format!("{shape:?}").contains(fake_file_secret));
    let overwrite_err = store.write_shape(&CredentialsShape::new()).unwrap_err();
    assert_eq!(overwrite_err.code, CredentialsHostErrorCode::OverwriteProtected);
    assert!(!format!("{overwrite_err:?}").contains(fake_file_secret));

    // 6. Updating existing ref replaces value.
    store
        .set_ref(
            &api_ref,
            SecretValue::new(fake_updated_secret.to_string()).unwrap(),
        )
        .unwrap();
    let updated_resolved = store
        .resolve_ref(&api_ref, &env_fallback)
        .unwrap()
        .unwrap();
    assert_eq!(updated_resolved.value.expose_secret(), fake_updated_secret);

    // 7. unset_ref on an absent key is a no-op (file bytes untouched).
    let before_noop = fs::read(store.path()).unwrap();
    store.unset_ref(&other_ref).unwrap();
    assert_eq!(fs::read(store.path()).unwrap(), before_noop);

    // 8. unset_ref on stored key removes it, restores env fallback, and unlocks write_shape.
    store.unset_ref(&api_ref).unwrap();
    let after_unset = store
        .resolve_ref(&api_ref, &env_fallback)
        .unwrap()
        .expect("should fall back to env after unset");
    assert_eq!(after_unset.source, LocalCredentialSource::Env);
    assert_eq!(after_unset.value.expose_secret(), fake_env_secret);
    assert_eq!(store.resolve_ref(&api_ref, &empty_env).unwrap(), None);

    let info_after_unset = store.describe_ref(&api_ref, &empty_env).unwrap();
    assert!(!info_after_unset.configured);
    assert_eq!(info_after_unset.source, None);
    assert!(info_after_unset.writable);
    assert_eq!(info_after_unset.masked, None);

    // Removing the last ref leaves empty refs (`refs: {}`), so shape-only write succeeds again.
    store.write_shape(&CredentialsShape::new()).unwrap();
    store.close();
}

#[test]
fn refs_preserve_records_and_ignored_keys_across_set_and_unset() {
    let tmp = TempDir::new("refs-preserve");
    let doc_path = tmp.path().join(CREDENTIALS_FILENAME);
    let fake_keep = "FAKE_KEEP_REF_TOKEN_112233445566";
    let fake_record_key = "FAKE_RECORD_API_KEY_778899001122";
    let fake_grant_tok = "FAKE_GRANT_REFRESH_334455667788";
    let fake_added = "FAKE_ADDED_REF_TOKEN_AABBCCDDEEFF";

    let initial_yaml = format!(
        concat!(
            "version: 1\n",
            "refs:\n",
            "  KEEP_REF: \"{fake_keep}\"\n",
            "records:\n",
            "  llm-pi-ai/ambient:\n",
            "    kind: api-key\n",
            "  llm-pi-ai/provider:\n",
            "    kind: api-key\n",
            "    key: \"{fake_record_key}\"\n",
            "    env:\n",
            "      AWS_PROFILE: \"dev-profile\"\n",
            "  llm-pi-ai/oauth:\n",
            "    kind: grant\n",
            "    payload:\n",
            "      token: \"{fake_grant_tok}\"\n",
            "      expires: 1786000000000\n",
            "      active: true\n",
            "      ratio: 0.75\n",
            "      note: null\n",
            "      scopes:\n",
            "        - \"read\"\n",
            "        - \"write\"\n",
            "foreign_tool:\n",
            "  enabled: true\n",
            "  count: 42\n",
            "  empty_list: []\n",
            "  empty_obj: {{}}\n",
            "\"foreign:spaced key\": \"keep-me\"\n"
        ),
        fake_keep = fake_keep,
        fake_record_key = fake_record_key,
        fake_grant_tok = fake_grant_tok,
    );
    write_owner_only_file(&doc_path, initial_yaml.as_bytes());
    let initial_tree =
        parse_yaml_bounded("initial", &initial_yaml, YamlLimits::default()).unwrap();
    let ConfigValue::Map(initial_map) = initial_tree else {
        panic!("expected root map");
    };

    let store = CredentialsFileStore::new(&doc_path).unwrap();
    let keep_ref = credential_ref("KEEP_REF").unwrap();
    let added_ref = credential_ref("ADDED_REF").unwrap();
    let empty_env = BTreeMap::new();

    // Add a new ref and verify existing ref, records, and ignored sections survive verbatim.
    store
        .set_ref(&added_ref, SecretValue::new(fake_added.to_string()).unwrap())
        .unwrap();
    assert_eq!(
        store
            .resolve_ref(&keep_ref, &empty_env)
            .unwrap()
            .unwrap()
            .value
            .expose_secret(),
        fake_keep
    );
    assert_eq!(
        store
            .resolve_ref(&added_ref, &empty_env)
            .unwrap()
            .unwrap()
            .value
            .expose_secret(),
        fake_added
    );

    let after_set_text = fs::read_to_string(&doc_path).unwrap();
    let after_set_tree =
        parse_yaml_bounded("after-set", &after_set_text, YamlLimits::default()).unwrap();
    let ConfigValue::Map(after_set_map) = after_set_tree else {
        panic!("expected root map");
    };
    assert_eq!(after_set_map.get("version"), Some(&ConfigValue::Int(1)));
    assert_eq!(after_set_map.get("records"), initial_map.get("records"));
    assert_eq!(
        after_set_map.get("foreign_tool"),
        initial_map.get("foreign_tool")
    );
    assert_eq!(
        after_set_map.get("foreign:spaced key"),
        initial_map.get("foreign:spaced key")
    );

    // Unset the newly added ref and verify records, KEEP_REF, and ignored keys remain intact.
    store.unset_ref(&added_ref).unwrap();
    assert_eq!(store.resolve_ref(&added_ref, &empty_env).unwrap(), None);
    assert_eq!(
        store
            .resolve_ref(&keep_ref, &empty_env)
            .unwrap()
            .unwrap()
            .value
            .expose_secret(),
        fake_keep
    );
    let shape = store.load_shape().unwrap();
    assert_eq!(shape.refs.len(), 1);
    assert_eq!(shape.records.len(), 3);
    assert_eq!(shape.ignored_keys.len(), 2);

    let after_unset_text = fs::read_to_string(&doc_path).unwrap();
    let after_unset_tree =
        parse_yaml_bounded("after-unset", &after_unset_text, YamlLimits::default()).unwrap();
    assert_eq!(after_unset_tree, ConfigValue::Map(initial_map));

    // Also verify upgrading a JSON shape-only file (created by write_shape) preserves ambient records.
    let json_path = tmp.path().join("from_shape.yaml");
    let shape_store = CredentialsFileStore::new(&json_path).unwrap();
    let amb = credential_key("llm-pi-ai", "ambient-kept").unwrap();
    shape_store
        .write_shape(&CredentialsShape::from_ambient_keys([amb.clone()]).unwrap())
        .unwrap();
    shape_store
        .set_ref(&added_ref, SecretValue::new(fake_added.to_string()).unwrap())
        .unwrap();
    let loaded = shape_store.load_shape().unwrap();
    assert!(loaded.records.contains_key(&amb));
    assert!(loaded.refs.contains_key(&added_ref));

    shape_store.close();
    store.close();
}

#[test]
fn refs_special_characters_unicode_and_keyword_keys_roundtrip() {
    let tmp = TempDir::new("refs-special");
    let store = CredentialsFileStore::in_home(tmp.path()).unwrap();
    let empty_env = BTreeMap::new();

    let max_len_secret = "M".repeat(MAX_CREDENTIAL_VALUE_BYTES);
    let cases: Vec<(&str, &str)> = vec![
        ("QUOTES_AND_SLASH", "FAKE_\"double\"_'single'_\\back\\\\slash"),
        ("NEWLINES_TABS", "FAKE_line1\nline2\r\n\tindented\rline4"),
        (
            "CONTROL_CHARS",
            "FAKE_ctrl_\0_\x01_\x07_\x08_\x0b_\x0c_\x1b_\x1f_\x7f_\u{0085}_\u{2028}_\u{2029}_end",
        ),
        ("UNICODE_EMOJI", "FAKE_你好世界_🔑_café_naïve"),
        ("YAML_BOOL_TRAP", "true"),
        ("YAML_NULL_TRAP", "null"),
        ("YAML_INT_TRAP", "123456"),
        ("YAML_ALIAS_TRAP", "*not_an_alias &not_an_anchor --- ... : #"),
        ("SPACES_EDGES", "  FAKE_leading_and_trailing_spaces  "),
        ("null", "FAKE_KEYWORD_KEY_NULL_SECRET"),
        ("True", "FAKE_KEYWORD_KEY_TRUE_SECRET"),
        ("MAX_LEN_KEY", &max_len_secret),
    ];

    for &(name, secret) in &cases {
        let r = credential_ref(name).unwrap();
        store
            .set_ref(&r, SecretValue::new(secret.to_string()).unwrap())
            .unwrap();
    }

    for &(name, expected) in &cases {
        let r = credential_ref(name).unwrap();
        let resolved: ResolvedSecret = store
            .resolve_ref(&r, &empty_env)
            .unwrap()
            .expect("stored special ref should resolve");
        assert_eq!(resolved.source, LocalCredentialSource::File);
        assert_eq!(resolved.value.expose_secret(), expected);
        assert!(!format!("{resolved:?}").contains(expected));

        let info = store.describe_ref(&r, &empty_env).unwrap();
        assert!(info.configured);
        assert_eq!(info.source.as_deref(), Some("file"));
        assert!(info.writable);
        let masked = info.masked.as_deref().unwrap();
        assert!(!masked.contains(expected));
    }

    // Verify rendered file double-quotes secret scalars (no bare `true` for YAML_BOOL_TRAP).
    let raw_disk = fs::read_to_string(store.path()).unwrap();
    assert!(raw_disk.contains("YAML_BOOL_TRAP: \"true\"\n"));
    assert!(raw_disk.contains("YAML_NULL_TRAP: \"null\"\n"));
    assert!(raw_disk.contains("\"null\": \"FAKE_KEYWORD_KEY_NULL_SECRET\"\n"));
    assert!(raw_disk.contains("\"True\": \"FAKE_KEYWORD_KEY_TRUE_SECRET\"\n"));

    store.close();
}

#[test]
fn refs_reject_empty_oversize_limits_invalid_docs_permissions_symlinks_and_lock() {
    let tmp = TempDir::new("refs-failures");
    let empty_env = BTreeMap::new();
    let r = credential_ref("TEST_SECRET_REF").unwrap();

    // 1. Empty SecretValue rejected at construction.
    let empty_err = SecretValue::new(String::new()).unwrap_err();
    assert_eq!(empty_err.code, CredentialsHostErrorCode::EmptyCredentialValue);
    assert_eq!(empty_err.into_harness_error().code, ErrorCode::InvalidInput);

    // 2. Oversize SecretValue and oversize env_fallback rejected without echoing secret.
    let overlong = format!("FAKE_OVERLONG_PREFIX_{}", "A".repeat(MAX_CREDENTIAL_VALUE_BYTES));
    let over_err = SecretValue::new(overlong.clone()).unwrap_err();
    assert_eq!(over_err.code, CredentialsHostErrorCode::LimitExceeded);
    assert!(!format!("{over_err:?}").contains("FAKE_OVERLONG_PREFIX_"));
    assert!(!over_err.to_string().contains("FAKE_OVERLONG_PREFIX_"));

    let clean_store = CredentialsFileStore::new(tmp.path().join("clean.yaml")).unwrap();
    let mut bad_env = BTreeMap::new();
    bad_env.insert(r.as_str().to_string(), overlong.clone());
    let env_res_err = clean_store.resolve_ref(&r, &bad_env).unwrap_err();
    assert_eq!(env_res_err.code, CredentialsHostErrorCode::LimitExceeded);
    assert!(!format!("{env_res_err:?}").contains("FAKE_OVERLONG_PREFIX_"));
    let env_desc_err = clean_store.describe_ref(&r, &bad_env).unwrap_err();
    assert_eq!(env_desc_err.code, CredentialsHostErrorCode::LimitExceeded);
    assert!(!format!("{env_desc_err:?}").contains("FAKE_OVERLONG_PREFIX_"));
    clean_store.close();

    // 3. Invalid document fails closed on resolve_ref/describe_ref/set_ref/unset_ref without overwrite.
    let invalid_path = tmp.path().join("invalid.yaml");
    let fake_broken_secret = "FAKE_BROKEN_DOC_SECRET_99999";
    let broken_body = format!("version: 2\nrefs:\n  TEST_SECRET_REF: \"{fake_broken_secret}\"\n");
    write_owner_only_file(&invalid_path, broken_body.as_bytes());
    let invalid_store = CredentialsFileStore::new(&invalid_path).unwrap();
    let mut fallback_env = BTreeMap::new();
    fallback_env.insert(
        r.as_str().to_string(),
        "FAKE_ENV_MUST_NOT_MASK_INVALID_FILE".to_string(),
    );

    for err in [
        invalid_store.resolve_ref(&r, &fallback_env).unwrap_err(),
        invalid_store.describe_ref(&r, &fallback_env).unwrap_err(),
        invalid_store
            .set_ref(&r, SecretValue::new("FAKE_NEW_VAL_12345".to_string()).unwrap())
            .unwrap_err(),
        invalid_store.unset_ref(&r).unwrap_err(),
    ] {
        assert_eq!(err.code, CredentialsHostErrorCode::DocumentInvalid);
        assert!(!format!("{err:?}").contains(fake_broken_secret));
        assert!(!err.to_string().contains(fake_broken_secret));
    }
    assert_eq!(fs::read_to_string(&invalid_path).unwrap(), broken_body);
    invalid_store.close();

    // 4. max_document_bytes cap on set_ref fails closed without writing or echoing secret.
    let capped_path = tmp.path().join("capped.yaml");
    let capped_store = CredentialsFileStore::new(&capped_path)
        .unwrap()
        .with_limits(48, JsonLimits::default())
        .unwrap();
    let fake_big = "FAKE_EXCEEDS_CAPPED_DOCUMENT_BYTES_0123456789ABCDEF";
    let cap_err = capped_store
        .set_ref(&r, SecretValue::new(fake_big.to_string()).unwrap())
        .unwrap_err();
    assert_eq!(cap_err.code, CredentialsHostErrorCode::LimitExceeded);
    assert!(!format!("{cap_err:?}").contains(fake_big));
    assert!(!cap_err.to_string().contains(fake_big));
    assert!(!capped_path.exists());
    capped_store.close();

    // 5. MAX_REFS_ENTRIES cap: updating an existing entry at 1024 succeeds, adding 1025th fails.
    let full_path = tmp.path().join("max_refs.yaml");
    let mut full_yaml = String::from("version: 1\nrefs:\n");
    for i in 0..MAX_REFS_ENTRIES {
        full_yaml.push_str(&format!("  REF_{i}: \"v{i}\"\n"));
    }
    write_owner_only_file(&full_path, full_yaml.as_bytes());
    let full_store = CredentialsFileStore::new(&full_path).unwrap();
    let existing_ref = credential_ref("REF_0").unwrap();
    full_store
        .set_ref(
            &existing_ref,
            SecretValue::new("FAKE_UPDATED_AT_CAP".to_string()).unwrap(),
        )
        .unwrap();
    assert_eq!(
        full_store
            .resolve_ref(&existing_ref, &empty_env)
            .unwrap()
            .unwrap()
            .value
            .expose_secret(),
        "FAKE_UPDATED_AT_CAP"
    );
    let overflow_ref = credential_ref("REF_OVERFLOW").unwrap();
    let overflow_err = full_store
        .set_ref(
            &overflow_ref,
            SecretValue::new("FAKE_1025TH_SECRET".to_string()).unwrap(),
        )
        .unwrap_err();
    assert_eq!(overflow_err.code, CredentialsHostErrorCode::LimitExceeded);
    assert!(!format!("{overflow_err:?}").contains("FAKE_1025TH_SECRET"));
    full_store.close();

    // 6. Unix 0644 permissions and symlinks fail closed on all ref operations.
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;

        let loose_path = tmp.path().join("loose_refs.yaml");
        let loose_body = "version: 1\nrefs:\n  TEST_SECRET_REF: \"FAKE_LOOSE_SECRET\"\n";
        fs::write(&loose_path, loose_body).unwrap();
        fs::set_permissions(&loose_path, fs::Permissions::from_mode(0o644)).unwrap();
        let loose_store = CredentialsFileStore::new(&loose_path).unwrap();
        for err in [
            loose_store.resolve_ref(&r, &fallback_env).unwrap_err(),
            loose_store.describe_ref(&r, &fallback_env).unwrap_err(),
            loose_store
                .set_ref(&r, SecretValue::new("FAKE_TRY_WRITE".to_string()).unwrap())
                .unwrap_err(),
            loose_store.unset_ref(&r).unwrap_err(),
        ] {
            assert_eq!(err.code, CredentialsHostErrorCode::InsecureFilePermissions);
            assert!(!format!("{err:?}").contains("FAKE_LOOSE_SECRET"));
            assert!(!err.to_string().contains("loose_refs.yaml"));
        }
        assert_eq!(fs::read_to_string(&loose_path).unwrap(), loose_body);
        loose_store.close();

        let real_target = tmp.path().join("real_target_refs.yaml");
        write_owner_only_file(&real_target, b"version: 1\nrefs: {}\n");
        let link_file = tmp.path().join("link_refs.yaml");
        symlink(&real_target, &link_file).unwrap();
        let link_store = CredentialsFileStore::new(&link_file).unwrap();
        for err in [
            link_store.resolve_ref(&r, &empty_env).unwrap_err(),
            link_store.describe_ref(&r, &empty_env).unwrap_err(),
            link_store
                .set_ref(&r, SecretValue::new("FAKE_LINK_WRITE".to_string()).unwrap())
                .unwrap_err(),
            link_store.unset_ref(&r).unwrap_err(),
        ] {
            assert_eq!(err.code, CredentialsHostErrorCode::SymlinkRejected);
        }
        link_store.close();

        let real_dir = tmp.path().join("real_dir_refs");
        fs::create_dir_all(&real_dir).unwrap();
        let link_dir = tmp.path().join("link_dir_refs");
        symlink(&real_dir, &link_dir).unwrap();
        let parent_link_store = CredentialsFileStore::in_home(&link_dir).unwrap();
        for err in [
            parent_link_store.resolve_ref(&r, &empty_env).unwrap_err(),
            parent_link_store.describe_ref(&r, &empty_env).unwrap_err(),
            parent_link_store
                .set_ref(&r, SecretValue::new("FAKE_PARENT_LINK".to_string()).unwrap())
                .unwrap_err(),
            parent_link_store.unset_ref(&r).unwrap_err(),
        ] {
            assert_eq!(err.code, CredentialsHostErrorCode::SymlinkRejected);
        }
        parent_link_store.close();
    }

    // 7. Writer lock contention times out cleanly for set_ref and unset_ref.
    let locked_path = tmp.path().join("locked_refs.yaml");
    write_owner_only_file(
        &locked_path,
        b"version: 1\nrefs:\n  TEST_SECRET_REF: \"FAKE_LOCKED_VAL\"\n",
    );
    let held_lock = harness_host_fs::acquire_file_lock(
        &locked_path,
        harness_host_fs::FileLockOptions::with_wait_ms(1_000),
        "test-hold-lock",
    )
    .expect("acquire external lock");
    let locked_store = CredentialsFileStore::new(&locked_path)
        .unwrap()
        .with_lock_wait_ms(30)
        .unwrap();
    assert_eq!(
        locked_store
            .set_ref(&r, SecretValue::new("FAKE_BLOCKED_VAL".to_string()).unwrap())
            .unwrap_err()
            .code,
        CredentialsHostErrorCode::LockTimeout
    );
    assert_eq!(
        locked_store.unset_ref(&r).unwrap_err().code,
        CredentialsHostErrorCode::LockTimeout
    );
    held_lock.release();
    locked_store.close();
}

#[test]
fn refs_set_and_unset_suppress_watcher_self_writes() {
    use std::sync::mpsc;
    use std::time::Duration;

    let tmp = TempDir::new("refs-watch-self");
    let store = CredentialsFileStore::in_home(tmp.path()).unwrap();
    let r = credential_ref("WATCHED_REF_KEY").unwrap();
    let (tx, rx) = mpsc::channel::<ShapeWatchEvent>();

    let handle = store
        .watch_shape(
            ShapeWatchOptions {
                poll_interval_ms: 15,
                debounce_ms: 20,
            },
            move |ev| {
                let _ = tx.send(ev);
            },
        )
        .expect("start watcher");

    // Self-writes via set_ref and unset_ref must be suppressed.
    store
        .set_ref(
            &r,
            SecretValue::new("FAKE_SELF_WRITE_SECRET_1234567890".to_string()).unwrap(),
        )
        .unwrap();
    assert!(
        rx.recv_timeout(Duration::from_millis(120)).is_err(),
        "set_ref self-write must not trigger watcher Changed event"
    );

    store.unset_ref(&r).unwrap();
    assert!(
        rx.recv_timeout(Duration::from_millis(120)).is_err(),
        "unset_ref self-write must not trigger watcher Changed event"
    );

    // External write with a secret ref still triggers Changed with redacted shape.
    let ext_secret = "FAKE_EXTERNAL_WATCH_SECRET_ABCDEF123456";
    let ext_doc = format!("version: 1\nrefs:\n  WATCHED_REF_KEY: \"{ext_secret}\"\n");
    write_owner_only_file(store.path(), ext_doc.as_bytes());
    let ev = rx
        .recv_timeout(Duration::from_secs(2))
        .expect("external edit should notify watcher");
    assert!(!format!("{ev:?}").contains(ext_secret));
    match ev {
        ShapeWatchEvent::Changed(doc) => {
            assert_eq!(doc.refs[&r].value_len, ext_secret.len());
            assert!(!doc.refs[&r].masked.contains(ext_secret));
        }
        other => panic!("expected Changed event, got {other:?}"),
    }

    handle.close();
    store.close();
}

#[test]
fn records_api_key_and_ambient_lifecycle_read_describe_list_and_permissions() {
    let tmp = TempDir::new("records-api-key");
    let home = tmp.path().join("home");
    let store = CredentialsFileStore::in_home(&home).unwrap();

    let k_api = credential_key("llm-pi-ai", "anthropic").unwrap();
    let k_ambient = credential_key("llm-pi-ai", "ambient-route").unwrap();
    let k_empty_env = credential_key("alpha-plugin", "empty-env").unwrap();

    // Missing file: read=None, describe=unconfigured/writable, list=empty, home not created.
    assert_eq!(store.read_record(&k_api).unwrap(), None);
    assert_eq!(
        store.describe_record(&k_api).unwrap(),
        CredentialRecordInfo {
            configured: false,
            kind: None,
            writable: true,
        }
    );
    assert!(store.list_records().unwrap().is_empty());
    assert!(!home.exists());

    // Store an api-key record with key + env.
    let key_sentinel = "FAKE_RECORD_API_KEY_SENTINEL_1234567890";
    let env_val_1 = "FAKE_AWS_PROFILE_SENTINEL_ABCDEF";
    let env_val_2 = "FAKE_AWS_REGION_SENTINEL_US_WEST_2";
    let mut env = BTreeMap::new();
    env.insert(
        credential_ref("AWS_PROFILE").unwrap(),
        SecretValue::new(env_val_1.to_string()).unwrap(),
    );
    env.insert(
        credential_ref("AWS_REGION").unwrap(),
        SecretValue::new(env_val_2.to_string()).unwrap(),
    );
    let expected_api = CredentialRecord::api_key(
        Some(SecretValue::new(key_sentinel.to_string()).unwrap()),
        Some(env),
    )
    .unwrap();

    let written = store
        .modify_record(&k_api, |cur| {
            assert!(cur.is_none());
            Ok(Some(expected_api.clone()))
        })
        .unwrap()
        .expect("modify_record should return written record");
    assert_eq!(written, expected_api);

    // Verify 0700 dir / 0600 file permissions and zero leftover .tmp files.
    #[cfg(unix)]
    {
        let dir_mode = fs::metadata(&home).unwrap().permissions().mode() & 0o777;
        let file_mode = fs::metadata(store.path()).unwrap().permissions().mode() & 0o777;
        assert_eq!(dir_mode, 0o700);
        assert_eq!(file_mode, 0o600);
    }
    assert_eq!(count_tmp_files(&home), 0);

    // Read back exact secret values and check Debug redaction.
    let read_back = store
        .read_record(&k_api)
        .unwrap()
        .expect("stored api-key record should read back");
    assert_eq!(read_back, expected_api);
    match &read_back {
        CredentialRecord::ApiKey { key, env } => {
            assert_eq!(key.as_ref().unwrap().expose_secret(), key_sentinel);
            let env_map = env.as_ref().unwrap();
            assert_eq!(
                env_map[&credential_ref("AWS_PROFILE").unwrap()].expose_secret(),
                env_val_1
            );
            assert_eq!(
                env_map[&credential_ref("AWS_REGION").unwrap()].expose_secret(),
                env_val_2
            );
        }
        other => panic!("expected ApiKey record, got {other:?}"),
    }
    let rec_dbg = format!("{read_back:?}");
    assert!(!rec_dbg.contains(key_sentinel));
    assert!(!rec_dbg.contains("AWS_PROFILE"));
    assert!(!rec_dbg.contains(env_val_1));
    assert!(!rec_dbg.contains(env_val_2));

    assert_eq!(
        store.describe_record(&k_api).unwrap(),
        CredentialRecordInfo {
            configured: true,
            kind: Some(CredentialRecordKind::ApiKey),
            writable: true,
        }
    );

    // Store an ambient api-key record (neither key nor env): presence alone = configured=true.
    let ambient = CredentialRecord::api_key(None, None).unwrap();
    store
        .modify_record(&k_ambient, |cur| {
            assert!(cur.is_none());
            Ok(Some(ambient.clone()))
        })
        .unwrap();
    assert_eq!(store.read_record(&k_ambient).unwrap(), Some(ambient));
    assert_eq!(
        store.describe_record(&k_ambient).unwrap(),
        CredentialRecordInfo {
            configured: true,
            kind: Some(CredentialRecordKind::ApiKey),
            writable: true,
        }
    );

    // Store an api-key record with an explicit empty env map (`env: {}`).
    let empty_env_rec = CredentialRecord::api_key(None, Some(BTreeMap::new())).unwrap();
    store
        .modify_record(&k_empty_env, |_| Ok(Some(empty_env_rec.clone())))
        .unwrap();
    assert_eq!(
        store.read_record(&k_empty_env).unwrap(),
        Some(empty_env_rec)
    );

    // list_records returns deterministic BTreeMap ordering without values.
    let listed = store.list_records().unwrap();
    assert_eq!(
        listed,
        vec![
            CredentialRecordEntry {
                key: k_empty_env,
                kind: CredentialRecordKind::ApiKey,
            },
            CredentialRecordEntry {
                key: k_ambient,
                kind: CredentialRecordKind::ApiKey,
            },
            CredentialRecordEntry {
                key: k_api,
                kind: CredentialRecordKind::ApiKey,
            },
        ]
    );
    let list_dbg = format!("{listed:?}");
    assert!(!list_dbg.contains(key_sentinel));
    assert!(!list_dbg.contains(env_val_1));

    store.close();
}

#[test]
fn records_grant_nested_roundtrip_floats_ints_unicode_and_sentinel_redaction() {
    let tmp = TempDir::new("records-grant");
    let store = CredentialsFileStore::in_home(tmp.path()).unwrap();
    let k_nested = credential_key("llm-pi-ai", "openai-codex").unwrap();
    let k_null = credential_key("llm-pi-ai", "grant-null").unwrap();
    let k_scalar = credential_key("llm-pi-ai", "grant-scalar").unwrap();

    let token_sentinel = "FAKE_OAUTH_ACCESS_TOKEN_SENTINEL_99887766";
    let refresh_sentinel = "FAKE_OAUTH_REFRESH_TOKEN_SENTINEL_11223344";
    let key_sentinel = "FAKE_SECRET_OBJECT_KEY_SENTINEL";

    let mut inner = BTreeMap::new();
    inner.insert(
        "refresh".to_string(),
        JsonValue::String(refresh_sentinel.to_string()),
    );
    inner.insert(
        "unicode".to_string(),
        JsonValue::String("FAKE_你好世界_🔑_café\nline2\t\"quoted\"\\slash".to_string()),
    );
    inner.insert("yaml_bool_str".to_string(), JsonValue::String("true".to_string()));
    inner.insert("yaml_null_str".to_string(), JsonValue::String("null".to_string()));
    inner.insert(
        "yaml_alias_str".to_string(),
        JsonValue::String("*anchor &def --- ... : #".to_string()),
    );
    inner.insert("".to_string(), JsonValue::String("empty-key-val".to_string()));
    inner.insert("true".to_string(), JsonValue::Bool(false));
    inner.insert("0".to_string(), JsonValue::Int(0));
    inner.insert("key: with spaces".to_string(), JsonValue::Null);

    let mut payload_map = BTreeMap::new();
    payload_map.insert(
        "access_token".to_string(),
        JsonValue::String(token_sentinel.to_string()),
    );
    payload_map.insert(
        key_sentinel.to_string(),
        JsonValue::String("FAKE_HIDDEN_VALUE_5566".to_string()),
    );
    payload_map.insert("int_max".to_string(), JsonValue::Int(i64::MAX));
    payload_map.insert("int_min".to_string(), JsonValue::Int(i64::MIN));
    payload_map.insert("int_neg".to_string(), JsonValue::Int(-42));
    payload_map.insert("float_zero".to_string(), JsonValue::Float(0.0));
    payload_map.insert("float_frac".to_string(), JsonValue::Float(-42.25));
    payload_map.insert("float_small".to_string(), JsonValue::Float(1e-10));
    payload_map.insert("float_large".to_string(), JsonValue::Float(1e20));
    payload_map.insert("flag_true".to_string(), JsonValue::Bool(true));
    payload_map.insert("flag_false".to_string(), JsonValue::Bool(false));
    payload_map.insert("nothing".to_string(), JsonValue::Null);
    payload_map.insert("empty_arr".to_string(), JsonValue::Array(vec![]));
    payload_map.insert("empty_obj".to_string(), JsonValue::Object(BTreeMap::new()));
    payload_map.insert(
        "nested".to_string(),
        JsonValue::Array(vec![
            JsonValue::Object(inner),
            JsonValue::Array(vec![
                JsonValue::Int(1),
                JsonValue::Float(2.5),
                JsonValue::String("leaf".to_string()),
            ]),
            JsonValue::Object(BTreeMap::new()),
            JsonValue::Array(vec![]),
        ]),
    );
    let grant = CredentialRecord::grant(JsonValue::Object(payload_map)).unwrap();

    store
        .modify_record(&k_nested, |_| Ok(Some(grant.clone())))
        .unwrap();
    let loaded = store
        .read_record(&k_nested)
        .unwrap()
        .expect("grant record should read back");
    assert_eq!(loaded, grant);
    assert_eq!(
        store.describe_record(&k_nested).unwrap(),
        CredentialRecordInfo {
            configured: true,
            kind: Some(CredentialRecordKind::Grant),
            writable: true,
        }
    );

    // Scalar & null grant payloads also round-trip cleanly.
    let grant_null = CredentialRecord::grant(JsonValue::Null).unwrap();
    let grant_scalar = CredentialRecord::grant(JsonValue::String(
        "FAKE_SCALAR_GRANT_SENTINEL_777".to_string(),
    ))
    .unwrap();
    store
        .modify_record(&k_null, |_| Ok(Some(grant_null.clone())))
        .unwrap();
    store
        .modify_record(&k_scalar, |_| Ok(Some(grant_scalar.clone())))
        .unwrap();
    assert_eq!(store.read_record(&k_null).unwrap(), Some(grant_null));
    assert_eq!(store.read_record(&k_scalar).unwrap(), Some(grant_scalar));

    // Sentinel zero-echo across Debug of CredentialRecord and load_shape.
    let grant_dbg = format!("{loaded:?}");
    let shape = store.load_shape().unwrap();
    let shape_dbg = format!("{shape:?}");
    for sentinel in [
        token_sentinel,
        refresh_sentinel,
        key_sentinel,
        "FAKE_HIDDEN_VALUE_5566",
        "FAKE_SCALAR_GRANT_SENTINEL_777",
    ] {
        assert!(!grant_dbg.contains(sentinel));
        assert!(!shape_dbg.contains(sentinel));
    }

    store.close();
}

#[test]
fn records_modify_sees_current_none_noop_error_passthrough_and_panic_isolation() {
    let tmp = TempDir::new("records-modify-semantics");
    let store = CredentialsFileStore::in_home(tmp.path()).unwrap();
    let key = credential_key("llm-pi-ai", "oauth-rotate").unwrap();

    // 1. mutate returning Ok(None) on missing file returns Ok(None) and does NOT create file.
    let absent_res = store
        .modify_record(&key, |cur| {
            assert!(cur.is_none());
            Ok(None)
        })
        .unwrap();
    assert!(absent_res.is_none());
    assert!(!store.path().exists());

    // 2. First write v1; second write sees v1 and rotates to v2.
    let v1 = CredentialRecord::grant(JsonValue::object([
        ("token", JsonValue::String("FAKE_TOKEN_V1".to_string())),
        ("gen", JsonValue::Int(1)),
    ]))
    .unwrap();
    let v2 = CredentialRecord::grant(JsonValue::object([
        ("token", JsonValue::String("FAKE_TOKEN_V2".to_string())),
        ("gen", JsonValue::Int(2)),
    ]))
    .unwrap();

    let out1 = store
        .modify_record(&key, |cur| {
            assert!(cur.is_none());
            Ok(Some(v1.clone()))
        })
        .unwrap();
    assert_eq!(out1, Some(v1.clone()));

    let out2 = store
        .modify_record(&key, |cur| {
            assert_eq!(cur, Some(v1.clone()));
            Ok(Some(v2.clone()))
        })
        .unwrap();
    assert_eq!(out2, Some(v2.clone()));

    let disk_before_noop = fs::read(store.path()).unwrap();

    // 3. mutate returning Ok(None) on existing record returns current without writing file.
    let out_noop = store
        .modify_record(&key, |cur| {
            assert_eq!(cur, Some(v2.clone()));
            Ok(None)
        })
        .unwrap();
    assert_eq!(out_noop, Some(v2.clone()));
    assert_eq!(fs::read(store.path()).unwrap(), disk_before_noop);

    // 4. mutate returning Err(...) propagates error verbatim and does not touch disk.
    let caller_err = CredentialsHostError::new(
        CredentialsHostErrorCode::OverwriteProtected,
        "fresh oauth token",
        "token_exchange_aborted",
        "test::caller_mutate",
        "retry authorization",
    );
    let err = store
        .modify_record(&key, |cur| {
            assert_eq!(cur, Some(v2.clone()));
            Err(caller_err.clone())
        })
        .unwrap_err();
    assert_eq!(err, caller_err);
    assert_eq!(fs::read(store.path()).unwrap(), disk_before_noop);

    // 5. mutate panicking is caught, returns MutatorPanicked without echoing panic payload,
    //    leaves disk intact, and releases the writer lock so the next modify_record succeeds.
    let panic_secret = "FAKE_PANIC_PAYLOAD_SECRET_DO_NOT_LEAK";
    let panic_err = store
        .modify_record(&key, |_cur| -> Result<Option<CredentialRecord>, CredentialsHostError> {
            panic!("mutator boom: {panic_secret}");
        })
        .unwrap_err();
    assert_eq!(panic_err.code, CredentialsHostErrorCode::MutatorPanicked);
    assert_eq!(panic_err.into_harness_error().code, ErrorCode::EffectFailed);
    let panic_err2 = store
        .modify_record(&key, |_cur| -> Result<Option<CredentialRecord>, CredentialsHostError> {
            panic!("{panic_secret}");
        })
        .unwrap_err();
    assert!(!format!("{panic_err2:?}").contains(panic_secret));
    assert!(!panic_err2.to_string().contains(panic_secret));
    assert_eq!(fs::read(store.path()).unwrap(), disk_before_noop);

    // Lock was cleanly released after panic -> immediate follow-up write succeeds.
    let v3 = CredentialRecord::grant(JsonValue::object([
        ("token", JsonValue::String("FAKE_TOKEN_V3".to_string())),
        ("gen", JsonValue::Int(3)),
    ]))
    .unwrap();
    let out3 = store
        .modify_record(&key, |cur| {
            assert_eq!(cur, Some(v2.clone()));
            Ok(Some(v3.clone()))
        })
        .unwrap();
    assert_eq!(out3, Some(v3.clone()));
    assert_eq!(store.read_record(&key).unwrap(), Some(v3));

    store.close();
}

#[test]
fn records_delete_noop_preserves_refs_ignored_and_overwrite_protection() {
    let tmp = TempDir::new("records-delete-preserve");
    let absent_home = tmp.path().join("never_created_home");
    let absent_store = CredentialsFileStore::in_home(&absent_home).unwrap();
    let k1 = credential_key("llm-pi-ai", "route-one").unwrap();
    let k2 = credential_key("llm-pi-ai", "route-two").unwrap();
    let k_missing = credential_key("llm-pi-ai", "not-present").unwrap();

    // Delete when parent dir does not exist -> Ok(()), does not create dir or file.
    absent_store.delete_record(&k1).unwrap();
    assert!(!absent_home.exists());
    absent_store.close();

    // Delete when parent exists but file does not -> Ok(()), does not create file.
    let store = CredentialsFileStore::in_home(tmp.path()).unwrap();
    store.delete_record(&k1).unwrap();
    assert!(!store.path().exists());

    // Seed file containing version, refs, records, and unknown top-level keys.
    let keep_ref = credential_ref("KEEP_REF_KEY").unwrap();
    let keep_ref_val = "FAKE_KEPT_REF_SECRET_12345";
    let k1_secret = "FAKE_K1_API_KEY_SECRET_67890";
    let k2_secret = "FAKE_K2_GRANT_SECRET_ABCDE";
    let initial = format!(
        concat!(
            "version: 1\n",
            "refs:\n",
            "  KEEP_REF_KEY: \"{keep_ref_val}\"\n",
            "records:\n",
            "  llm-pi-ai/route-one:\n",
            "    kind: api-key\n",
            "    key: \"{k1_secret}\"\n",
            "foreign_tool:\n",
            "  enabled: true\n",
            "  tags:\n",
            "    - alpha\n",
            "    - beta\n",
            "\"foreign:spaced key\": \"keep-me\"\n",
        ),
        keep_ref_val = keep_ref_val,
        k1_secret = k1_secret,
    );
    write_owner_only_file(store.path(), initial.as_bytes());
    let empty_env = BTreeMap::new();

    // Add k2 via modify_record; verify refs, k1, and ignored keys survive.
    let rec2 = CredentialRecord::grant(JsonValue::object([(
        "token",
        JsonValue::String(k2_secret.to_string()),
    )]))
    .unwrap();
    store
        .modify_record(&k2, |cur| {
            assert!(cur.is_none());
            Ok(Some(rec2.clone()))
        })
        .unwrap();

    // write_shape must still refuse to overwrite secret-bearing records.
    let ow_err = store
        .write_shape(&CredentialsShape::new())
        .unwrap_err();
    assert_eq!(ow_err.code, CredentialsHostErrorCode::OverwriteProtected);

    // set_ref / unset_ref must preserve both secret records verbatim.
    let temp_ref = credential_ref("TEMP_REF_KEY").unwrap();
    store
        .set_ref(
            &temp_ref,
            SecretValue::new("FAKE_TEMP_REF_VAL".to_string()).unwrap(),
        )
        .unwrap();
    store.unset_ref(&temp_ref).unwrap();
    assert_eq!(store.read_record(&k2).unwrap(), Some(rec2.clone()));
    match store.read_record(&k1).unwrap().unwrap() {
        CredentialRecord::ApiKey { key, .. } => {
            assert_eq!(key.unwrap().expose_secret(), k1_secret);
        }
        other => panic!("expected ApiKey, got {other:?}"),
    }

    // load_shape reports shapes only, zero secrets.
    let shape = store.load_shape().unwrap();
    assert_eq!(shape.refs.len(), 1);
    assert_eq!(shape.records.len(), 2);
    assert_eq!(shape.ignored_keys.len(), 2);
    let shape_dbg = format!("{shape:?}");
    assert!(!shape_dbg.contains(k1_secret));
    assert!(!shape_dbg.contains(k2_secret));
    assert!(!shape_dbg.contains(keep_ref_val));

    // Deleting an absent key in an existing file is a no-op (disk untouched).
    let before_noop_del = fs::read(store.path()).unwrap();
    store.delete_record(&k_missing).unwrap();
    assert_eq!(fs::read(store.path()).unwrap(), before_noop_del);

    // Delete k1 -> k1 absent, k2/refs/ignored intact.
    store.delete_record(&k1).unwrap();
    assert_eq!(store.read_record(&k1).unwrap(), None);
    assert_eq!(
        store.describe_record(&k1).unwrap(),
        CredentialRecordInfo {
            configured: false,
            kind: None,
            writable: true,
        }
    );
    assert_eq!(store.read_record(&k2).unwrap(), Some(rec2));
    assert_eq!(
        store
            .resolve_ref(&keep_ref, &empty_env)
            .unwrap()
            .unwrap()
            .value
            .expose_secret(),
        keep_ref_val
    );

    // Delete k2 (last record) -> records: {} retained matching upstream deleteIn,
    // refs and ignored keys remain intact.
    store.delete_record(&k2).unwrap();
    assert_eq!(store.read_record(&k2).unwrap(), None);
    assert!(store.list_records().unwrap().is_empty());
    let disk_after_empty = fs::read_to_string(store.path()).unwrap();
    assert!(disk_after_empty.contains("records: {}\n"));
    let parsed = parse_yaml_bounded("after-del", &disk_after_empty, YamlLimits::default()).unwrap();
    let ConfigValue::Map(root_map) = parsed else {
        panic!("expected root mapping");
    };
    assert_eq!(root_map.get("version"), Some(&ConfigValue::Int(1)));
    assert!(root_map.contains_key("foreign_tool"));
    assert!(root_map.contains_key("foreign:spaced key"));
    assert_eq!(
        store
            .resolve_ref(&keep_ref, &empty_env)
            .unwrap()
            .unwrap()
            .value
            .expose_secret(),
        keep_ref_val
    );

    // Upgrading a JSON shape-only file via modify_record preserves ambient records.
    let json_path = tmp.path().join("from_shape.yaml");
    let shape_store = CredentialsFileStore::new(&json_path).unwrap();
    let amb = credential_key("llm-pi-ai", "ambient-kept").unwrap();
    shape_store
        .write_shape(&CredentialsShape::from_ambient_keys([amb.clone()]).unwrap())
        .unwrap();
    shape_store
        .modify_record(&k1, |_| {
            Ok(Some(
                CredentialRecord::api_key(
                    Some(SecretValue::new("FAKE_ADDED_AFTER_SHAPE".to_string()).unwrap()),
                    None,
                )
                .unwrap(),
            ))
        })
        .unwrap();
    assert_eq!(
        shape_store.read_record(&amb).unwrap(),
        Some(CredentialRecord::ApiKey {
            key: None,
            env: None,
        })
    );
    assert!(shape_store.read_record(&k1).unwrap().is_some());

    shape_store.close();
    store.close();
}

#[test]
fn records_reject_invalid_docs_record_fields_limits_permissions_symlinks_and_lock() {
    let tmp = TempDir::new("records-failures");
    let key = credential_key("llm-pi-ai", "broken").unwrap();
    let sentinel = "FAKE_INVALID_RECORD_SENTINEL_XYZ987";

    // 1. All malformed record shapes on disk must fail closed on all 5 methods without overwriting or leaking.
    let malformed_cases: [(&str, String); 12] = [
        (
            "unknown_kind",
            format!("version: 1\nrecords:\n  llm-pi-ai/broken:\n    kind: token\n    key: \"{sentinel}\"\n"),
        ),
        (
            "missing_kind",
            format!("version: 1\nrecords:\n  llm-pi-ai/broken:\n    key: \"{sentinel}\"\n"),
        ),
        (
            "unknown_api_field",
            format!("version: 1\nrecords:\n  llm-pi-ai/broken:\n    kind: api-key\n    extra_secret: \"{sentinel}\"\n"),
        ),
        (
            "unknown_grant_field",
            format!("version: 1\nrecords:\n  llm-pi-ai/broken:\n    kind: grant\n    payload: \"{sentinel}\"\n    extra: true\n"),
        ),
        (
            "empty_api_key",
            "version: 1\nrecords:\n  llm-pi-ai/broken:\n    kind: api-key\n    key: \"\"\n".to_string(),
        ),
        (
            "non_string_api_key",
            "version: 1\nrecords:\n  llm-pi-ai/broken:\n    kind: api-key\n    key: 12345\n".to_string(),
        ),
        (
            "non_mapping_env_str",
            format!("version: 1\nrecords:\n  llm-pi-ai/broken:\n    kind: api-key\n    env: \"{sentinel}\"\n"),
        ),
        (
            "non_mapping_env_null",
            "version: 1\nrecords:\n  llm-pi-ai/broken:\n    kind: api-key\n    env: null\n".to_string(),
        ),
        (
            "invalid_env_name",
            format!("version: 1\nrecords:\n  llm-pi-ai/broken:\n    kind: api-key\n    env:\n      bad-env-name: \"{sentinel}\"\n"),
        ),
        (
            "empty_env_value",
            "version: 1\nrecords:\n  llm-pi-ai/broken:\n    kind: api-key\n    env:\n      VALID_ENV: \"\"\n".to_string(),
        ),
        (
            "missing_grant_payload",
            "version: 1\nrecords:\n  llm-pi-ai/broken:\n    kind: grant\n".to_string(),
        ),
        (
            "non_finite_grant_payload",
            format!("version: 1\nrecords:\n  llm-pi-ai/broken:\n    kind: grant\n    payload:\n      bad: .inf\n      secret: \"{sentinel}\"\n"),
        ),
    ];

    for (label, body) in malformed_cases {
        let path = tmp.path().join(format!("bad_{label}.yaml"));
        write_owner_only_file(&path, body.as_bytes());
        let store = CredentialsFileStore::new(&path).unwrap();

        let read_err = store.read_record(&key).unwrap_err();
        let desc_err = store.describe_record(&key).unwrap_err();
        let list_err = store.list_records().unwrap_err();
        let mod_err = store
            .modify_record(&key, |_| {
                panic!("mutate must not be invoked when existing document is invalid ({label})");
            })
            .unwrap_err();
        let del_err = store.delete_record(&key).unwrap_err();

        for err in [read_err, desc_err, list_err, mod_err, del_err] {
            assert_eq!(
                err.code,
                CredentialsHostErrorCode::DocumentInvalid,
                "case {label} must fail with DocumentInvalid"
            );
            assert!(!format!("{err:?}").contains(sentinel));
            assert!(!err.to_string().contains(sentinel));
        }
        assert_eq!(fs::read_to_string(&path).unwrap(), body);
        store.close();
    }

    // 2. modify_record validates returned record BEFORE writing to disk.
    let clean_path = tmp.path().join("validate_next.yaml");
    let clean_store = CredentialsFileStore::new(&clean_path).unwrap();

    // Non-finite floats in Grant payload rejected with DocumentInvalid.
    for bad_float in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
        let err = clean_store
            .modify_record(&key, |_| {
                Ok(Some(CredentialRecord::Grant {
                    payload: JsonValue::object([
                        ("n", JsonValue::Float(bad_float)),
                        ("s", JsonValue::String(sentinel.to_string())),
                    ]),
                }))
            })
            .unwrap_err();
        assert_eq!(err.code, CredentialsHostErrorCode::DocumentInvalid);
        assert!(!format!("{err:?}").contains(sentinel));
        assert!(!err.to_string().contains(sentinel));
        assert!(!clean_path.exists());
    }

    // Grant exceeding DEFAULT_GRANT_JSON_LIMITS rejected with LimitExceeded.
    let mut too_deep = JsonValue::Int(1);
    for _ in 0..=DEFAULT_GRANT_JSON_LIMITS.max_depth {
        too_deep = JsonValue::Array(vec![too_deep]);
    }
    let deep_err = clean_store
        .modify_record(&key, |_| Ok(Some(CredentialRecord::Grant { payload: too_deep })))
        .unwrap_err();
    assert_eq!(deep_err.code, CredentialsHostErrorCode::LimitExceeded);
    assert!(!clean_path.exists());

    // ApiKey exceeding MAX_RECORD_ENV_ENTRIES rejected with LimitExceeded.
    let mut too_many_env = BTreeMap::new();
    for i in 0..=MAX_RECORD_ENV_ENTRIES {
        too_many_env.insert(
            credential_ref(&format!("ENV_{i}")).unwrap(),
            SecretValue::new("v".to_string()).unwrap(),
        );
    }
    let env_cap_err = clean_store
        .modify_record(&key, |_| {
            Ok(Some(CredentialRecord::ApiKey {
                key: None,
                env: Some(too_many_env),
            }))
        })
        .unwrap_err();
    assert_eq!(env_cap_err.code, CredentialsHostErrorCode::LimitExceeded);
    assert!(!clean_path.exists());
    clean_store.close();

    // 3. max_document_bytes cap on modify_record fails closed without echoing secret.
    let capped_path = tmp.path().join("capped_rec.yaml");
    let capped_store = CredentialsFileStore::new(&capped_path)
        .unwrap()
        .with_limits(48, JsonLimits::default())
        .unwrap();
    let big_secret = "FAKE_RECORD_EXCEEDS_CAPPED_BYTES_0123456789ABCDEF";
    let cap_err = capped_store
        .modify_record(&key, |_| {
            Ok(Some(
                CredentialRecord::api_key(
                    Some(SecretValue::new(big_secret.to_string()).unwrap()),
                    None,
                )
                .unwrap(),
            ))
        })
        .unwrap_err();
    assert_eq!(cap_err.code, CredentialsHostErrorCode::LimitExceeded);
    assert!(!format!("{cap_err:?}").contains(big_secret));
    assert!(!cap_err.to_string().contains(big_secret));
    assert!(!capped_path.exists());
    capped_store.close();

    // 4. MAX_RECORDS_ENTRIES cap: updating an existing record at 1024 succeeds, adding 1025th fails.
    let full_path = tmp.path().join("max_records.yaml");
    let mut full_yaml = String::from("version: 1\nrecords:\n");
    for i in 0..MAX_RECORDS_ENTRIES {
        full_yaml.push_str(&format!("  p/r-{i}:\n    kind: api-key\n"));
    }
    write_owner_only_file(&full_path, full_yaml.as_bytes());
    let full_store = CredentialsFileStore::new(&full_path).unwrap();
    let existing_key = credential_key("p", "r-0").unwrap();
    full_store
        .modify_record(&existing_key, |cur| {
            assert_eq!(
                cur,
                Some(CredentialRecord::ApiKey {
                    key: None,
                    env: None
                })
            );
            Ok(Some(
                CredentialRecord::api_key(
                    Some(SecretValue::new("FAKE_UPDATED_RECORD_AT_CAP".to_string()).unwrap()),
                    None,
                )
                .unwrap(),
            ))
        })
        .unwrap();
    let overflow_key = credential_key("p", "r-overflow").unwrap();
    let overflow_err = full_store
        .modify_record(&overflow_key, |_| {
            Ok(Some(
                CredentialRecord::api_key(
                    Some(SecretValue::new("FAKE_1025TH_RECORD_SECRET".to_string()).unwrap()),
                    None,
                )
                .unwrap(),
            ))
        })
        .unwrap_err();
    assert_eq!(overflow_err.code, CredentialsHostErrorCode::LimitExceeded);
    assert!(!format!("{overflow_err:?}").contains("FAKE_1025TH_RECORD_SECRET"));
    full_store.close();

    // 5. Unix 0644 permissions and symlinks fail closed on all 5 record operations.
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;

        let loose_path = tmp.path().join("loose_records.yaml");
        let loose_body = format!(
            "version: 1\nrecords:\n  llm-pi-ai/broken:\n    kind: api-key\n    key: \"{sentinel}\"\n"
        );
        fs::write(&loose_path, &loose_body).unwrap();
        fs::set_permissions(&loose_path, fs::Permissions::from_mode(0o644)).unwrap();
        let loose_store = CredentialsFileStore::new(&loose_path).unwrap();
        for err in [
            loose_store.read_record(&key).unwrap_err(),
            loose_store.describe_record(&key).unwrap_err(),
            loose_store.list_records().unwrap_err(),
            loose_store
                .modify_record(&key, |_| Ok(Some(CredentialRecord::api_key(None, None).unwrap())))
                .unwrap_err(),
            loose_store.delete_record(&key).unwrap_err(),
        ] {
            assert_eq!(err.code, CredentialsHostErrorCode::InsecureFilePermissions);
            assert!(!format!("{err:?}").contains(sentinel));
            assert!(!err.to_string().contains("loose_records.yaml"));
        }
        assert_eq!(fs::read_to_string(&loose_path).unwrap(), loose_body);
        loose_store.close();

        let real_target = tmp.path().join("real_target_records.yaml");
        write_owner_only_file(&real_target, b"version: 1\nrecords: {}\n");
        let link_file = tmp.path().join("link_records.yaml");
        symlink(&real_target, &link_file).unwrap();
        let link_store = CredentialsFileStore::new(&link_file).unwrap();
        for err in [
            link_store.read_record(&key).unwrap_err(),
            link_store.describe_record(&key).unwrap_err(),
            link_store.list_records().unwrap_err(),
            link_store
                .modify_record(&key, |_| Ok(Some(CredentialRecord::api_key(None, None).unwrap())))
                .unwrap_err(),
            link_store.delete_record(&key).unwrap_err(),
        ] {
            assert_eq!(err.code, CredentialsHostErrorCode::SymlinkRejected);
        }
        link_store.close();

        let real_dir = tmp.path().join("real_dir_records");
        fs::create_dir_all(&real_dir).unwrap();
        let link_dir = tmp.path().join("link_dir_records");
        symlink(&real_dir, &link_dir).unwrap();
        let parent_link_store = CredentialsFileStore::in_home(&link_dir).unwrap();
        for err in [
            parent_link_store.read_record(&key).unwrap_err(),
            parent_link_store.describe_record(&key).unwrap_err(),
            parent_link_store.list_records().unwrap_err(),
            parent_link_store
                .modify_record(&key, |_| Ok(Some(CredentialRecord::api_key(None, None).unwrap())))
                .unwrap_err(),
            parent_link_store.delete_record(&key).unwrap_err(),
        ] {
            assert_eq!(err.code, CredentialsHostErrorCode::SymlinkRejected);
        }
        parent_link_store.close();
    }

    // 6. Writer lock contention times out cleanly for modify_record and delete_record.
    let locked_path = tmp.path().join("locked_records.yaml");
    write_owner_only_file(
        &locked_path,
        b"version: 1\nrecords:\n  llm-pi-ai/broken:\n    kind: api-key\n",
    );
    let held_lock = harness_host_fs::acquire_file_lock(
        &locked_path,
        harness_host_fs::FileLockOptions::with_wait_ms(1_000),
        "test-hold-record-lock",
    )
    .expect("acquire external lock");
    let locked_store = CredentialsFileStore::new(&locked_path)
        .unwrap()
        .with_lock_wait_ms(30)
        .unwrap();
    assert_eq!(
        locked_store
            .modify_record(&key, |_| Ok(Some(CredentialRecord::api_key(None, None).unwrap())))
            .unwrap_err()
            .code,
        CredentialsHostErrorCode::LockTimeout
    );
    assert_eq!(
        locked_store.delete_record(&key).unwrap_err().code,
        CredentialsHostErrorCode::LockTimeout
    );
    held_lock.release();
    locked_store.close();
}

#[test]
fn records_modify_and_delete_suppress_watcher_self_writes() {
    use std::sync::mpsc;
    use std::time::Duration;

    let tmp = TempDir::new("records-watch-self");
    let store = CredentialsFileStore::in_home(tmp.path()).unwrap();
    let key = credential_key("llm-pi-ai", "watched-route").unwrap();
    let (tx, rx) = mpsc::channel::<ShapeWatchEvent>();

    let handle = store
        .watch_shape(
            ShapeWatchOptions {
                poll_interval_ms: 15,
                debounce_ms: 20,
            },
            move |ev| {
                let _ = tx.send(ev);
            },
        )
        .expect("start watcher");

    // Self-writes via modify_record and delete_record must be suppressed.
    store
        .modify_record(&key, |_| {
            Ok(Some(
                CredentialRecord::api_key(
                    Some(SecretValue::new("FAKE_SELF_RECORD_SECRET_12345".to_string()).unwrap()),
                    None,
                )
                .unwrap(),
            ))
        })
        .unwrap();
    assert!(
        rx.recv_timeout(Duration::from_millis(120)).is_err(),
        "modify_record self-write must not trigger watcher Changed event"
    );

    store.delete_record(&key).unwrap();
    assert!(
        rx.recv_timeout(Duration::from_millis(120)).is_err(),
        "delete_record self-write must not trigger watcher Changed event"
    );

    // External write with a grant secret notifies watcher with redacted shape.
    let ext_secret = "FAKE_EXTERNAL_GRANT_SECRET_999888";
    let ext_doc = format!(
        "version: 1\nrecords:\n  llm-pi-ai/watched-route:\n    kind: grant\n    payload:\n      token: \"{ext_secret}\"\n"
    );
    write_owner_only_file(store.path(), ext_doc.as_bytes());
    let ev = rx
        .recv_timeout(Duration::from_secs(2))
        .expect("external record edit should notify watcher");
    assert!(!format!("{ev:?}").contains(ext_secret));
    match ev {
        ShapeWatchEvent::Changed(doc) => {
            assert_eq!(
                doc.records.get(&key).map(CredentialRecordShape::kind),
                Some(CredentialRecordKind::Grant)
            );
        }
        other => panic!("expected Changed event, got {other:?}"),
    }

    handle.close();
    store.close();
}
