use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

#[cfg(unix)]
use std::os::unix::fs::{symlink, PermissionsExt};

use harness_credentials::{credential_ref, CredentialRef};
use harness_credentials_local_host::{
    render_flat_layout_migration, CredentialsDocumentIssue, CredentialsFileStore,
    CredentialsHostErrorCode, CredentialsService, LaunchEnvironmentSnapshot,
    LaunchEnvironmentSource, LocalCredentialSource, ShapeWatchEvent, ShapeWatchOptions,
    CREDENTIALS_FILENAME, MAX_DOCUMENT_BYTES,
};
use harness_host_fs::{acquire_file_lock, FileLockOptions};
use harness_launch_environment::{
    create_launch_environment_snapshot, LaunchEnvironmentLayerInput, LaunchPlatform,
};
use harness_types::JsonLimits;

static NEXT_ID: AtomicU64 = AtomicU64::new(1);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(label: &str) -> Self {
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let path = std::env::temp_dir().join(format!("harness-cred-flat-mig-{label}-{pid}-{id}"));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn write_owner_only(path: &Path, content: &[u8]) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(path, content).unwrap();
    #[cfg(unix)]
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
}

/// Exact upstream fixture (`upstream/dsh/packages/credentials/credentials-local/tests/migration.spec.ts:44-54`).
const UPSTREAM_FLAT: &str = "\
# keys stored before the versioned layout
DSH_CRED_TEST: stored

# annotates the quoted entry
DSH_CRED_OTHER: 'quoted value'
DSH_CRED_BLOCK: |
  first line
  second line
records: tricky
";

/// Exact upstream expected output (`migration.spec.ts:56-66`).
const UPSTREAM_MIGRATED: &str = "\
version: 1
refs:
  # keys stored before the versioned layout
  DSH_CRED_TEST: stored

  # annotates the quoted entry
  DSH_CRED_OTHER: 'quoted value'
  DSH_CRED_BLOCK: |
    first line
    second line
  records: tricky
";

#[test]
fn render_flat_layout_migration_positive_cases_and_debug_redaction() {
    // 1. Upstream verbatim fixture (comments, blank line, plain, single-quoted, block scalar, `records` key).
    let migrated = render_flat_layout_migration(UPSTREAM_FLAT).expect("recognized flat fixture");
    assert_eq!(migrated.as_str(), UPSTREAM_MIGRATED);

    // 2. Missing trailing newline gets one appended (`migration.spec.ts:138`).
    let bare = render_flat_layout_migration("DSH_CRED_TEST: bare").expect("recognized bare line");
    assert_eq!(bare.as_str(), "version: 1\nrefs:\n  DSH_CRED_TEST: bare\n");

    // 3. Double-quoted value, `refs` key name, `true_key` prefix, and quoted `"true"` / `'false'` string keys.
    let sentinel = "FAKE_FLAT_MIG_SENTINEL_XYZ_918273";
    let quoted_flat = format!(
        "# leading comment\nrefs: \"{sentinel}\"\ntrue_key: prefix_ok\n\"true\": 'yes-value'\n'false': ok_value\n"
    );
    let quoted_migrated =
        render_flat_layout_migration(&quoted_flat).expect("recognized quoted flat layout");
    assert_eq!(
        quoted_migrated.as_str(),
        format!(
            "version: 1\nrefs:\n  # leading comment\n  refs: \"{sentinel}\"\n  true_key: prefix_ok\n  \"true\": 'yes-value'\n  'false': ok_value\n"
        )
    );
    // Secret safety: MigratedDocument Debug must never echo secret contents.
    let dbg = format!("{quoted_migrated:?}");
    assert!(!dbg.contains(sentinel));
    assert!(dbg.contains(&quoted_migrated.len().to_string()));

    // 4. Flow mapping / JSON flat document.
    let flow = render_flat_layout_migration("{\"DSH_CRED_TEST\":\"flow_val\"}")
        .expect("recognized flow mapping");
    assert_eq!(
        flow.as_str(),
        "version: 1\nrefs:\n  {\"DSH_CRED_TEST\":\"flow_val\"}\n"
    );
}

#[test]
fn render_flat_layout_migration_rejects_all_unrecognized_shapes() {
    let cases: &[(&str, &str)] = &[
        ("empty", ""),
        ("whitespace only", "   \n\n\t\n"),
        ("comment only", "# nothing stored yet\n"),
        ("empty flow mapping", "{}\n"),
        ("null scalar", "null\n"),
        ("tilde null", "~\n"),
        ("string root", "just a string\n"),
        ("sequence root", "- DSH_CRED_TEST\n"),
        ("already versioned v1", "version: 1\nrefs:\n  DSH_CRED_TEST: a\n"),
        ("version key with string value", "version: \"1\"\nDSH_CRED_TEST: a\n"),
        ("future version", "version: 2\nDSH_CRED_TEST: a\n"),
        ("illegal ref hyphen", "not-a-ref: value\n"),
        ("illegal ref slash", "scope/id: value\n"),
        ("illegal ref leading digit", "1ABC: value\n"),
        ("non-string int key", "1: a\n"),
        ("unquoted bool key true", "true: secret\n"),
        ("unquoted bool key True", "True: secret\n"),
        ("unquoted bool key FALSE", "FALSE: secret\n"),
        ("unquoted bool key flow", "{ true: secret }\n"),
        ("unquoted bool explicit key", "? false\n: secret\n"),
        ("empty double-quoted value", "DSH_CRED_TEST: \"\"\n"),
        ("empty single-quoted value", "DSH_CRED_TEST: ''\n"),
        ("null value", "DSH_CRED_TEST: null\n"),
        ("missing value", "DSH_CRED_TEST:\n"),
        ("int value", "DSH_CRED_TEST: 123\n"),
        ("float value", "DSH_CRED_TEST: 1.5\n"),
        ("inf value", "DSH_CRED_TEST: .inf\n"),
        ("bool value", "DSH_CRED_TEST: true\n"),
        ("sequence value", "DSH_CRED_TEST: [nope]\n"),
        ("mixed valid and sequence value", "DSH_CRED_TEST: a\nDSH_CRED_OTHER: [b]\n"),
        ("nested mapping value", "DSH_CRED_TEST:\n  nested: val\n"),
        ("records mapping without version", "records:\n  a/b:\n    kind: api-key\n"),
        ("duplicate key yaml", "DSH_CRED_TEST: first\nDSH_CRED_TEST: second\n"),
        ("duplicate key json escape", "{\"A\":\"one\",\"\\u0041\":\"two\"}\n"),
        ("malformed yaml", "DSH_CRED_TEST: [unterminated\n"),
        ("resolved yaml alias", "A: &tok secret\nB: *tok\n"),
        ("unresolved yaml alias", "A: *missing\n"),
        ("yaml directive and marker", "%YAML 1.2\n---\nDSH_CRED_TEST: a\n"),
        ("document start marker", "---\nDSH_CRED_TEST: a\n"),
        ("document end marker", "DSH_CRED_TEST: a\n...\n"),
        ("multi-document stream", "DSH_CRED_TEST: a\n---\nDSH_CRED_OTHER: b\n"),
        ("custom tag", "DSH_CRED_TEST: !custom secret\n"),
        ("js tag", "DSH_CRED_TEST: !!js \"1+1\"\n"),
    ];

    for (label, input) in cases {
        assert!(
            render_flat_layout_migration(input).is_none(),
            "expected None for case `{label}`"
        );
    }

    // Oversize flat input (> MAX_DOCUMENT_BYTES) returns None without panicking.
    let mut oversize = String::from("DSH_CRED_TEST: ");
    oversize.push_str(&"a".repeat(MAX_DOCUMENT_BYTES));
    oversize.push('\n');
    assert!(render_flat_layout_migration(&oversize).is_none());
}

#[test]
fn boot_migrates_flat_document_in_place_verbatim_0600_idempotent_and_serves_keys() {
    let tmp = TempDir::new("boot-migrate");
    let path = tmp.path().join(CREDENTIALS_FILENAME);
    write_owner_only(&path, UPSTREAM_FLAT.as_bytes());

    // First boot migrates in place and serves all keys via resolve_ref & describe_ref.
    let store = CredentialsFileStore::new(&path).unwrap();
    let svc = CredentialsService::new(store, BTreeMap::new()).unwrap();

    assert_eq!(fs::read_to_string(&path).unwrap(), UPSTREAM_MIGRATED);
    #[cfg(unix)]
    assert_eq!(fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);

    let r_test = credential_ref("DSH_CRED_TEST").unwrap();
    let r_other = credential_ref("DSH_CRED_OTHER").unwrap();
    let r_block = credential_ref("DSH_CRED_BLOCK").unwrap();
    let r_records = credential_ref("records").unwrap();

    let resolved_test = svc.resolve_ref(&r_test).unwrap().unwrap();
    assert_eq!(resolved_test.source, LocalCredentialSource::File);
    assert_eq!(resolved_test.value.expose_secret(), "stored");

    let resolved_other = svc.resolve_ref(&r_other).unwrap().unwrap();
    assert_eq!(resolved_other.source, LocalCredentialSource::File);
    assert_eq!(resolved_other.value.expose_secret(), "quoted value");

    let resolved_block = svc.resolve_ref(&r_block).unwrap().unwrap();
    assert_eq!(resolved_block.source, LocalCredentialSource::File);
    assert_eq!(
        resolved_block.value.expose_secret(),
        "first line\nsecond line\n"
    );

    let resolved_records = svc.resolve_ref(&r_records).unwrap().unwrap();
    assert_eq!(resolved_records.source, LocalCredentialSource::File);
    assert_eq!(resolved_records.value.expose_secret(), "tricky");

    let info_test = svc.describe_ref(&r_test).unwrap();
    assert!(info_test.configured);
    assert_eq!(info_test.source.as_deref(), Some("file"));
    assert!(info_test.writable);
    assert!(info_test.masked.is_some());

    svc.close();

    // Second boot reads the migrated version-1 document cleanly and idempotently.
    let store2 = CredentialsFileStore::new(&path).unwrap();
    let svc2 = CredentialsService::new(store2, BTreeMap::new()).unwrap();
    assert_eq!(fs::read_to_string(&path).unwrap(), UPSTREAM_MIGRATED);
    let r2 = svc2.resolve_ref(&r_test).unwrap().unwrap();
    assert_eq!(r2.source, LocalCredentialSource::File);
    assert_eq!(r2.value.expose_secret(), "stored");
    svc2.close();

    // Boot via `new_with_launch_environment` also migrates flat docs and preserves fallback layering.
    let path_env = tmp.path().join("with-env.yaml");
    write_owner_only(&path_env, b"DSH_CRED_FILE: from_flat_file");
    let snapshot: Arc<LaunchEnvironmentSnapshot> = Arc::new(
        create_launch_environment_snapshot(
            &[LaunchEnvironmentLayerInput::new(
                LaunchEnvironmentSource::ProjectEnv,
                Some("/proj/.env".to_string()),
                [
                    ("DSH_CRED_FILE", "lower_project_val"),
                    ("DSH_CRED_PROJ", "only_in_project"),
                ],
            )],
            LaunchPlatform::Posix,
        )
        .unwrap(),
    );
    let svc3 = CredentialsService::new_with_launch_environment(
        CredentialsFileStore::new(&path_env).unwrap(),
        snapshot,
    )
    .unwrap();
    assert_eq!(
        fs::read_to_string(&path_env).unwrap(),
        "version: 1\nrefs:\n  DSH_CRED_FILE: from_flat_file\n"
    );
    let f_hit = svc3
        .resolve_ref(&credential_ref("DSH_CRED_FILE").unwrap())
        .unwrap()
        .unwrap();
    assert_eq!(f_hit.source, LocalCredentialSource::File);
    assert_eq!(f_hit.value.expose_secret(), "from_flat_file");
    let p_hit = svc3
        .resolve_ref(&credential_ref("DSH_CRED_PROJ").unwrap())
        .unwrap()
        .unwrap();
    assert_eq!(p_hit.source, LocalCredentialSource::ProjectEnv);
    assert_eq!(p_hit.value.expose_secret(), "only_in_project");
    svc3.close();
}

#[test]
fn boot_leaves_empty_flow_mapping_and_comment_only_documents_alone() {
    let tmp = TempDir::new("empty-and-comment");

    // 1. Empty flow mapping (`migration.spec.ts:118-125`).
    let flow_path = tmp.path().join("flow.yaml");
    write_owner_only(&flow_path, b"{}\n");
    let svc_flow =
        CredentialsService::new(CredentialsFileStore::new(&flow_path).unwrap(), BTreeMap::new())
            .unwrap();
    assert_eq!(fs::read_to_string(&flow_path).unwrap(), "{}\n");
    assert!(svc_flow
        .resolve_ref(&credential_ref("DSH_CRED_TEST").unwrap())
        .unwrap()
        .is_none());
    svc_flow.close();

    // 2. Comment-only document (`migration.spec.ts:127-135`).
    let comment_path = tmp.path().join("comment.yaml");
    write_owner_only(&comment_path, b"# nothing stored yet\n");
    let svc_comment = CredentialsService::new(
        CredentialsFileStore::new(&comment_path).unwrap(),
        BTreeMap::new(),
    )
    .unwrap();
    assert_eq!(
        fs::read_to_string(&comment_path).unwrap(),
        "# nothing stored yet\n"
    );
    assert!(svc_comment
        .resolve_ref(&credential_ref("DSH_CRED_TEST").unwrap())
        .unwrap()
        .is_none());
    svc_comment.close();
}

#[test]
fn boot_yields_to_concurrent_migrator_under_writer_lock_and_respects_lock_timeout() {
    let tmp = TempDir::new("concurrent-race");
    let path = tmp.path().join(CREDENTIALS_FILENAME);
    write_owner_only(&path, UPSTREAM_FLAT.as_bytes());
    let winner = "version: 1\nrefs:\n  DSH_CRED_TEST: winner\n";

    // Hold the writer lock before starting the second boot.
    let lock = acquire_file_lock(&path, FileLockOptions::with_wait_ms(2_000), "test").unwrap();

    let boot_path = path.clone();
    let boot_thread = thread::spawn(move || {
        let store = CredentialsFileStore::new(&boot_path)
            .unwrap()
            .with_lock_wait_ms(5_000)
            .unwrap();
        CredentialsService::new(store, BTreeMap::new())
    });

    // Give the booting thread time to finish its unlocked read (seeing UPSTREAM_FLAT)
    // and block waiting on the sibling writer lock.
    thread::sleep(Duration::from_millis(80));
    write_owner_only(&path, winner.as_bytes());
    lock.release();

    let svc = boot_thread.join().unwrap().unwrap();
    assert_eq!(fs::read_to_string(&path).unwrap(), winner);
    let resolved = svc
        .resolve_ref(&credential_ref("DSH_CRED_TEST").unwrap())
        .unwrap()
        .unwrap();
    assert_eq!(resolved.source, LocalCredentialSource::File);
    assert_eq!(resolved.value.expose_secret(), "winner");
    svc.close();

    // Lock timeout while flat file is present fails closed without touching disk.
    let timeout_path = tmp.path().join("timeout.yaml");
    write_owner_only(&timeout_path, UPSTREAM_FLAT.as_bytes());
    let held =
        acquire_file_lock(&timeout_path, FileLockOptions::with_wait_ms(2_000), "test").unwrap();
    let store_short = CredentialsFileStore::new(&timeout_path)
        .unwrap()
        .with_lock_wait_ms(50)
        .unwrap();
    let err = CredentialsService::new(store_short, BTreeMap::new()).unwrap_err();
    held.release();
    assert_eq!(err.code, CredentialsHostErrorCode::LockTimeout);
    assert_eq!(fs::read_to_string(&timeout_path).unwrap(), UPSTREAM_FLAT);

    // Concurrent deletion before lock acquisition boots as an empty store without recreating disk.
    let del_path = tmp.path().join("deleted-mid-boot.yaml");
    write_owner_only(&del_path, UPSTREAM_FLAT.as_bytes());
    let del_lock =
        acquire_file_lock(&del_path, FileLockOptions::with_wait_ms(2_000), "test").unwrap();
    let del_boot_path = del_path.clone();
    let del_thread = thread::spawn(move || {
        let store = CredentialsFileStore::new(&del_boot_path)
            .unwrap()
            .with_lock_wait_ms(5_000)
            .unwrap();
        CredentialsService::new(store, BTreeMap::new())
    });
    thread::sleep(Duration::from_millis(80));
    fs::remove_file(&del_path).unwrap();
    del_lock.release();

    let svc_empty = del_thread.join().unwrap().unwrap();
    assert!(!del_path.exists());
    assert!(svc_empty
        .resolve_ref(&credential_ref("DSH_CRED_TEST").unwrap())
        .unwrap()
        .is_none());
    svc_empty.close();
}

#[test]
fn boot_refuses_unrecognized_flat_and_hardened_violations_without_rewriting_or_echoing_secrets() {
    let tmp = TempDir::new("reject-and-redact");
    let sentinel = "FAKE_SECRET_FLAT_REJECT_SENTINEL_556677";

    let invalid_cases: Vec<(&str, String, CredentialsDocumentIssue)> = vec![
        (
            "non_string_seq",
            "DSH_CRED_TEST: [nope]\n".to_string(),
            CredentialsDocumentIssue::Content,
        ),
        (
            "multi_entry_non_string",
            format!("DSH_CRED_TEST: {sentinel}\nDSH_CRED_OTHER: [b]\n"),
            CredentialsDocumentIssue::Content,
        ),
        (
            "empty_value",
            "DSH_CRED_TEST: \"\"\n".to_string(),
            CredentialsDocumentIssue::Content,
        ),
        (
            "unaddressable_key",
            format!("not-a-ref: {sentinel}\n"),
            CredentialsDocumentIssue::Content,
        ),
        (
            "non_string_key",
            format!("1: {sentinel}\n"),
            CredentialsDocumentIssue::Content,
        ),
        (
            "directive_flat",
            format!("%YAML 1.2\n---\nDSH_CRED_TEST: {sentinel}\n"),
            CredentialsDocumentIssue::Content,
        ),
        (
            "alias_flat",
            format!("DSH_CRED_A: &tok {sentinel}\nDSH_CRED_B: *tok\n"),
            CredentialsDocumentIssue::Content,
        ),
        (
            "duplicate_key_flat",
            format!("DSH_CRED_A: {sentinel}\nDSH_CRED_A: other\n"),
            CredentialsDocumentIssue::Syntax {
                line: None,
                column: None,
            },
        ),
    ];

    for (name, body, expected_issue) in invalid_cases {
        let p = tmp.path().join(format!("{name}.yaml"));
        write_owner_only(&p, body.as_bytes());
        let err = CredentialsService::new(CredentialsFileStore::new(&p).unwrap(), BTreeMap::new())
            .unwrap_err();
        assert_eq!(
            err.code,
            CredentialsHostErrorCode::DocumentInvalid,
            "case {name}"
        );
        assert_eq!(err.issue, Some(expected_issue), "case {name}");
        // Unrecognized document MUST NOT be rewritten on disk.
        assert_eq!(fs::read_to_string(&p).unwrap(), body, "case {name}");
        // Secret sentinel MUST NOT appear in Debug or Display.
        let rendered_err = format!("{err:?} {err}");
        assert!(!rendered_err.contains(sentinel), "sentinel leaked in {name}");
        if name == "non_string_seq" {
            assert!(err.found.contains("1 entries"));
            assert!(err.expected.contains("version: 1"));
        } else if name == "multi_entry_non_string" {
            assert!(err.found.contains("2 entries"));
        }
    }

    // Security hardening 1: insecure Unix permissions (0o644) on valid flat file -> fail closed, untouched.
    #[cfg(unix)]
    {
        let perm_path = tmp.path().join("insecure.yaml");
        let flat_with_sentinel = format!("DSH_CRED_TEST: {sentinel}\n");
        fs::write(&perm_path, flat_with_sentinel.as_bytes()).unwrap();
        fs::set_permissions(&perm_path, fs::Permissions::from_mode(0o644)).unwrap();
        let err = CredentialsService::new(
            CredentialsFileStore::new(&perm_path).unwrap(),
            BTreeMap::new(),
        )
        .unwrap_err();
        assert_eq!(err.code, CredentialsHostErrorCode::InsecureFilePermissions);
        assert!(!format!("{err:?} {err}").contains(sentinel));
        assert_eq!(fs::read_to_string(&perm_path).unwrap(), flat_with_sentinel);
    }

    // Security hardening 2: symlink to a valid flat file -> SymlinkRejected, target untouched.
    #[cfg(unix)]
    {
        let target_path = tmp.path().join("real-flat.yaml");
        let link_path = tmp.path().join("link-flat.yaml");
        let flat_with_sentinel = format!("DSH_CRED_TEST: {sentinel}\n");
        write_owner_only(&target_path, flat_with_sentinel.as_bytes());
        symlink(&target_path, &link_path).unwrap();
        let err = CredentialsService::new(
            CredentialsFileStore::new(&link_path).unwrap(),
            BTreeMap::new(),
        )
        .unwrap_err();
        assert_eq!(err.code, CredentialsHostErrorCode::SymlinkRejected);
        assert!(!format!("{err:?} {err}").contains(sentinel));
        assert_eq!(fs::read_to_string(&target_path).unwrap(), flat_with_sentinel);
    }

    // Security hardening 3: migrated text exceeding configured max_document_bytes -> refused, untouched.
    let tight_path = tmp.path().join("tight.yaml");
    let flat_tight = format!("DSH_CRED_TEST: {sentinel}\n");
    write_owner_only(&tight_path, flat_tight.as_bytes());
    let tight_store = CredentialsFileStore::new(&tight_path)
        .unwrap()
        .with_limits(flat_tight.len(), JsonLimits::default())
        .unwrap();
    let err = CredentialsService::new(tight_store, BTreeMap::new()).unwrap_err();
    assert_eq!(err.code, CredentialsHostErrorCode::DocumentInvalid);
    assert!(!format!("{err:?} {err}").contains(sentinel));
    assert_eq!(fs::read_to_string(&tight_path).unwrap(), flat_tight);
}

#[test]
fn watcher_and_live_reconcile_never_migrate_flat_document() {
    let tmp = TempDir::new("watcher-no-migrate");
    let path = tmp.path().join(CREDENTIALS_FILENAME);
    write_owner_only(&path, b"version: 1\nrefs:\n  DSH_CRED_PIPE: initial\n");

    let svc = CredentialsService::new(CredentialsFileStore::new(&path).unwrap(), BTreeMap::new())
        .unwrap();
    let seen_refs: Arc<Mutex<Vec<CredentialRef>>> = Arc::new(Mutex::new(Vec::new()));
    let seen_clone = Arc::clone(&seen_refs);
    let _guard = svc
        .on_reference_updated(move |r| {
            seen_clone.lock().unwrap().push(r.clone());
        })
        .unwrap();

    svc.start_watch(ShapeWatchOptions {
        poll_interval_ms: 15,
        debounce_ms: 15,
    })
    .unwrap();

    // Restore a flat document mid-run: watcher must NOT migrate it and must keep last-good snapshot.
    let flat_mid_run = "DSH_CRED_PIPE: flat_mid_run\n";
    write_owner_only(&path, flat_mid_run.as_bytes());
    thread::sleep(Duration::from_millis(120));

    assert_eq!(fs::read_to_string(&path).unwrap(), flat_mid_run);
    assert!(seen_refs.lock().unwrap().is_empty());

    // Repairing the document to version 1 resumes change publishing.
    write_owner_only(&path, b"version: 1\nrefs:\n  DSH_CRED_PIPE: repaired\n");
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline {
        if !seen_refs.lock().unwrap().is_empty() {
            break;
        }
        thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(
        *seen_refs.lock().unwrap(),
        vec![credential_ref("DSH_CRED_PIPE").unwrap()]
    );
    svc.close();

    // Also verify `watch_shape` directly emits Error(DocumentInvalid) on mid-run flat write without migrating.
    let shape_path = tmp.path().join("shape-watch.yaml");
    write_owner_only(&shape_path, b"version: 1\nrefs: {}\nrecords: {}\n");
    let shape_store = CredentialsFileStore::new(&shape_path).unwrap();
    let events: Arc<Mutex<Vec<ShapeWatchEvent>>> = Arc::new(Mutex::new(Vec::new()));
    let events_clone = Arc::clone(&events);
    let handle = shape_store
        .watch_shape(
            ShapeWatchOptions {
                poll_interval_ms: 15,
                debounce_ms: 15,
            },
            move |ev| {
                events_clone.lock().unwrap().push(ev);
            },
        )
        .unwrap();

    write_owner_only(&shape_path, flat_mid_run.as_bytes());
    let deadline2 = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline2 {
        if !events.lock().unwrap().is_empty() {
            break;
        }
        thread::sleep(Duration::from_millis(20));
    }
    handle.close();
    shape_store.close();

    assert_eq!(fs::read_to_string(&shape_path).unwrap(), flat_mid_run);
    assert!(events
        .lock()
        .unwrap()
        .contains(&ShapeWatchEvent::Error(CredentialsHostErrorCode::DocumentInvalid)));
}
