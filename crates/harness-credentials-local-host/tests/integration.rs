use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

use harness_caps::Cap;
use harness_credentials::{
    credential_key, credential_ref, parse_credential_key, CredentialRecordKind,
    CredentialRecordShape,
};
use harness_credentials_local::{
    CredentialsDocumentIssue, DocumentSection, ValidatedCredentialsDocument, CREDENTIALS_FILENAME,
    MAX_DOCUMENT_BYTES, MAX_RECORDS_ENTRIES, MAX_SPEC_PATH_BYTES,
};
use harness_credentials_local_host::{
    declared_caps, CredentialsFileStore, CredentialsHostErrorCode, CredentialsShape,
    ShapeWatchEvent, ShapeWatchOptions, FILE_LOCK_TIMEOUT_CODE, MAX_LOCK_WAIT_MS,
    MAX_WATCH_DEBOUNCE_MS, MAX_WATCH_POLL_INTERVAL_MS, MIN_WATCH_POLL_INTERVAL_MS,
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
