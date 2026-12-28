use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

use harness_caps::Cap;
use harness_identity_local::{
    declared_caps, get_or_create, get_or_create_detailed, AnonymousUserIdCache,
    IdentityLocalErrorCode, IdentitySource, ANONYMOUS_USER_ID_FILE_NAME, MAX_HOME_PATH_BYTES,
    MAX_MEMO_ENTRIES, MAX_PERSISTED_INPUT_BYTES,
};
use harness_types::ErrorCode;

const UUID_A: &str = "01234567-89ab-4cde-8f01-23456789abcd";
const UUID_B: &str = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee";
const UUID_UPPER: &str = "01234567-89AB-4CDE-8F01-23456789ABCD";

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
            "harness-identity-local-test-{label}-{pid}-{nanos:x}-{seq:x}"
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

#[test]
fn declared_caps_is_fs_and_error_codes_roundtrip() {
    assert_eq!(declared_caps(), vec![Cap::Fs]);
    for code in IdentityLocalErrorCode::ALL {
        assert_eq!(IdentityLocalErrorCode::parse(code.as_str()), Some(code));
        assert_eq!(code.to_string(), code.as_str());
    }
    assert_eq!(IdentityLocalErrorCode::parse("UNKNOWN"), None);
}

#[test]
fn first_create_persists_bare_uuid_line_and_second_call_adopts_without_generating() {
    let tmp = TempDir::new("create");
    let home = tmp.path().join("nested").join("dsh-home");

    let first = get_or_create_detailed(&home, || UUID_A.to_string()).expect("first create");
    assert_eq!(first.id.as_str(), UUID_A);
    assert_eq!(first.source, IdentitySource::Generated);
    assert!(first.persisted);

    let id_file = home.join(ANONYMOUS_USER_ID_FILE_NAME);
    assert_eq!(fs::read_to_string(&id_file).unwrap(), format!("{UUID_A}\n"));

    #[cfg(unix)]
    {
        let mode = fs::metadata(&id_file).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    // Second uncached call reads persisted id and never invokes generator.
    let mut called = false;
    let second = get_or_create_detailed(&home, || {
        called = true;
        UUID_B.to_string()
    })
    .expect("second adopt");
    assert!(!called);
    assert_eq!(second.id.as_str(), UUID_A);
    assert_eq!(second.source, IdentitySource::Persisted);
    assert!(second.persisted);
}

#[test]
fn adopts_preexisting_valid_id_with_surrounding_whitespace() {
    let tmp = TempDir::new("preexisting");
    let id_file = tmp.path().join(ANONYMOUS_USER_ID_FILE_NAME);
    fs::write(&id_file, format!("  \t{UUID_UPPER}\r\n\n")).unwrap();

    let mut called = false;
    let id = get_or_create(tmp.path(), || {
        called = true;
        UUID_A.to_string()
    })
    .expect("adopt preexisting");
    assert!(!called);
    assert_eq!(id.as_str(), UUID_UPPER);
}

#[test]
fn rebuilds_corrupt_non_utf8_and_oversized_files() {
    let tmp = TempDir::new("corrupt");
    let id_file = tmp.path().join(ANONYMOUS_USER_ID_FILE_NAME);

    // Corrupt text.
    fs::write(&id_file, "not-a-uuid\n").unwrap();
    let rebuilt = get_or_create_detailed(tmp.path(), || UUID_A.to_string()).unwrap();
    assert_eq!(rebuilt.id.as_str(), UUID_A);
    assert_eq!(rebuilt.source, IdentitySource::Generated);
    assert!(rebuilt.persisted);
    assert_eq!(fs::read_to_string(&id_file).unwrap(), format!("{UUID_A}\n"));

    // Oversized file (> MAX_PERSISTED_INPUT_BYTES) treated as corrupt without full load.
    let huge = format!("{}{UUID_B}\n", " ".repeat(MAX_PERSISTED_INPUT_BYTES + 128));
    fs::write(&id_file, huge).unwrap();
    let rebuilt_huge = get_or_create_detailed(tmp.path(), || UUID_A.to_string()).unwrap();
    assert_eq!(rebuilt_huge.id.as_str(), UUID_A);
    assert_eq!(rebuilt_huge.source, IdentitySource::Generated);
    assert!(rebuilt_huge.persisted);
    assert_eq!(fs::read_to_string(&id_file).unwrap(), format!("{UUID_A}\n"));

    // Invalid UTF-8 bytes treated as corrupt and replaced.
    fs::write(&id_file, [0xffu8, 0xfe, 0xfd]).unwrap();
    let rebuilt_bin = get_or_create(tmp.path(), || UUID_B.to_string()).unwrap();
    assert_eq!(rebuilt_bin.as_str(), UUID_B);
    assert_eq!(fs::read_to_string(&id_file).unwrap(), format!("{UUID_B}\n"));
}

#[cfg(unix)]
#[test]
fn corrupt_symlink_is_replaced_without_following_target() {
    use std::os::unix::fs::symlink;

    let tmp = TempDir::new("symlink");
    let victim = tmp.path().join("victim.txt");
    fs::write(&victim, "corrupt-victim-data").unwrap();

    let id_file = tmp.path().join(ANONYMOUS_USER_ID_FILE_NAME);
    symlink(&victim, &id_file).unwrap();

    let out = get_or_create_detailed(tmp.path(), || UUID_A.to_string()).unwrap();
    assert_eq!(out.id.as_str(), UUID_A);
    assert!(out.persisted);

    let meta = fs::symlink_metadata(&id_file).unwrap();
    assert!(meta.file_type().is_file());
    assert!(!meta.file_type().is_symlink());
    assert_eq!(fs::read_to_string(&id_file).unwrap(), format!("{UUID_A}\n"));
    assert_eq!(fs::read_to_string(&victim).unwrap(), "corrupt-victim-data");
}

#[test]
fn adopts_concurrent_winner_when_wx_conflicts() {
    let tmp = TempDir::new("race");
    let id_file = tmp.path().join(ANONYMOUS_USER_ID_FILE_NAME);

    // Plant winner between initial read (absent) and wx write.
    let outcome = get_or_create_detailed(tmp.path(), || {
        fs::write(&id_file, format!("{UUID_B}\n")).unwrap();
        UUID_A.to_string()
    })
    .expect("concurrent winner");
    assert_eq!(outcome.id.as_str(), UUID_B);
    assert_eq!(outcome.source, IdentitySource::ConcurrentWinner);
    assert!(outcome.persisted);
    assert_eq!(fs::read_to_string(&id_file).unwrap(), format!("{UUID_B}\n"));
}

#[test]
fn best_effort_returns_memory_id_when_home_unwritable_or_blocked() {
    let tmp = TempDir::new("unwritable");

    // 1. Blocked home (regular file occupying home path) works even under root.
    let blocked = tmp.path().join("blocked");
    fs::write(&blocked, "occupied\n").unwrap();
    let blocked_out = get_or_create_detailed(&blocked, || UUID_A.to_string())
        .expect("best-effort on blocked home");
    assert_eq!(blocked_out.id.as_str(), UUID_A);
    assert_eq!(blocked_out.source, IdentitySource::Generated);
    assert!(!blocked_out.persisted);

    // 2. Read-only directory on Unix (skipped cleanly when running as root/CAP_DAC_OVERRIDE).
    #[cfg(unix)]
    {
        let ro_home = tmp.path().join("readonly-home");
        fs::create_dir(&ro_home).unwrap();
        fs::set_permissions(&ro_home, fs::Permissions::from_mode(0o500)).unwrap();

        let probe = ro_home.join(".perm-probe");
        let is_privileged = fs::write(&probe, b"x").is_ok();
        if is_privileged {
            let _ = fs::remove_file(&probe);
            eprintln!("skipping chmod 0o500 read-only home assertion under privileged/root user");
        } else {
            let ro_out = get_or_create_detailed(&ro_home, || UUID_B.to_string())
                .expect("best-effort on read-only home");
            assert_eq!(ro_out.id.as_str(), UUID_B);
            assert_eq!(ro_out.source, IdentitySource::Generated);
            assert!(!ro_out.persisted);
            assert!(!ro_home.join(ANONYMOUS_USER_ID_FILE_NAME).exists());
        }
        let _ = fs::set_permissions(&ro_home, fs::Permissions::from_mode(0o700));
    }
}

#[test]
fn rejects_invalid_or_oversized_generated_uuid_without_persisting() {
    let tmp = TempDir::new("badgen");
    let home = tmp.path().join("untouched-home");

    let bad = "not-a-valid-secret-uuid-value";
    let err = get_or_create(&home, || bad.to_string()).unwrap_err();
    assert_eq!(err.code, IdentityLocalErrorCode::InvalidGeneratedUuid);
    assert_eq!(err.clone().into_harness_error().code, ErrorCode::InvalidId);
    assert!(!home.exists());
    assert!(!format!("{err:?}").contains(bad));
    assert!(!err.to_string().contains(bad));

    let huge = "a".repeat(MAX_PERSISTED_INPUT_BYTES + 16);
    let huge_err = get_or_create(&home, || huge.clone()).unwrap_err();
    assert_eq!(huge_err.code, IdentityLocalErrorCode::InputTooLarge);
    assert!(!home.exists());
}

#[test]
fn explicit_memo_cache_survives_file_deletion_and_isolates_homes() {
    let tmp = TempDir::new("memo");
    let home_a = tmp.path().join("home-a");
    let home_b = tmp.path().join("home-b");

    let mut cache = AnonymousUserIdCache::new();
    assert!(cache.is_empty());

    let first = cache
        .get_or_create_detailed(&home_a, || UUID_A.to_string())
        .unwrap();
    assert_eq!(first.id.as_str(), UUID_A);
    assert_eq!(first.source, IdentitySource::Generated);
    assert_eq!(cache.len(), 1);
    assert_eq!(cache.get(&home_a).map(|u| u.as_str()), Some(UUID_A));

    // Delete file on disk: cache hit returns memoized id without reading or regenerating.
    fs::remove_file(home_a.join(ANONYMOUS_USER_ID_FILE_NAME)).unwrap();
    let mut called = false;
    let second = cache
        .get_or_create_detailed(&home_a, || {
            called = true;
            UUID_B.to_string()
        })
        .unwrap();
    assert!(!called);
    assert_eq!(second.id.as_str(), UUID_A);
    assert_eq!(second.source, IdentitySource::Memo);
    assert!(!home_a.join(ANONYMOUS_USER_ID_FILE_NAME).exists());

    // Distinct home gets its own id.
    let other = cache.get_or_create(&home_b, || UUID_B.to_string()).unwrap();
    assert_eq!(other.as_str(), UUID_B);
    assert_eq!(cache.len(), 2);

    // Clear resets cache so next call generates anew.
    cache.clear();
    assert!(cache.is_empty());

    // Bounded capacity check.
    assert_eq!(
        AnonymousUserIdCache::with_max_entries(0).unwrap_err().code,
        IdentityLocalErrorCode::InvalidConfig
    );
    assert_eq!(
        AnonymousUserIdCache::with_max_entries(MAX_MEMO_ENTRIES + 1)
            .unwrap_err()
            .code,
        IdentityLocalErrorCode::InvalidConfig
    );
    let mut tiny = AnonymousUserIdCache::with_max_entries(1).unwrap();
    tiny.get_or_create(&home_a, || UUID_A.to_string()).unwrap();
    tiny.get_or_create(&home_b, || UUID_B.to_string()).unwrap();
    assert_eq!(tiny.len(), 1);
}

#[test]
fn bar_v2_boundaries_non_ascii_home_and_debug_redaction() {
    // Empty, NUL, oversized home paths rejected cleanly without panic.
    assert_eq!(
        get_or_create(Path::new(""), || UUID_A.to_string())
            .unwrap_err()
            .code,
        IdentityLocalErrorCode::InvalidHome
    );
    assert_eq!(
        get_or_create(Path::new("home\0bad"), || UUID_A.to_string())
            .unwrap_err()
            .code,
        IdentityLocalErrorCode::InvalidHome
    );
    let long_home = "a".repeat(MAX_HOME_PATH_BYTES + 1);
    let long_err = get_or_create(Path::new(&long_home), || UUID_A.to_string()).unwrap_err();
    assert_eq!(long_err.code, IdentityLocalErrorCode::InvalidHome);
    assert_eq!(long_err.into_harness_error().code, ErrorCode::InvalidPath);

    // Non-ASCII home path succeeds and Debug never echoes full UUID.
    let tmp = TempDir::new("nonascii");
    let unicode_home = tmp.path().join("用户目录_日本語");
    let mut cache = AnonymousUserIdCache::new();
    let outcome = cache
        .get_or_create_detailed(&unicode_home, || UUID_A.to_string())
        .expect("non-ascii home");
    assert_eq!(outcome.id.as_str(), UUID_A);

    let dbg_outcome = format!("{outcome:?}");
    let dbg_cache = format!("{cache:?}");
    for rendered in [&dbg_outcome, &dbg_cache] {
        assert!(!rendered.contains(UUID_A));
        assert!(!rendered.contains("01234567"));
    }
    assert!(dbg_outcome.contains("len: 36"));
    assert!(dbg_cache.contains("entries_len: 1"));
}
