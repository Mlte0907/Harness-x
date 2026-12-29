use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

use harness_caps::Cap;
use harness_host_fs::{
    acquire_file_lock, declared_caps, ensure_owner_only_dir, fsync_directory,
    open_readonly_nofollow, read_bounded_file, reject_symlink_file, reject_symlink_parent,
    with_file_lock, write_owner_only_atomic, FileLockOptions, HostFsError, HostFsErrorCode,
    DEFAULT_LOCK_WAIT_MS, FILE_LOCK_TIMEOUT_CODE, LOCK_RETRY_INITIAL_MS, LOCK_RETRY_MAX_MS,
    MAX_LOCK_WAIT_MS, MAX_TMP_CREATE_ATTEMPTS,
};
use harness_types::{ErrorCode, HarnessError};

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
            "harness-host-fs-test-{label}-{pid}-{nanos:x}-{seq:x}"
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
fn declared_caps_and_error_codes_roundtrip_and_redact_debug() {
    assert_eq!(declared_caps(), vec![Cap::Fs]);
    assert_eq!(MAX_TMP_CREATE_ATTEMPTS, 16);

    for code in HostFsErrorCode::ALL {
        assert_eq!(HostFsErrorCode::parse(code.as_str()), Some(code));
        assert_eq!(code.to_string(), code.as_str());
    }
    assert_eq!(HostFsErrorCode::parse("UNKNOWN"), None);

    let err = HostFsError::new(
        HostFsErrorCode::SymlinkRejected,
        "EXPECTED_SENTINEL_SECRET",
        "is_symlink=true",
        "test::loc",
        "fix it",
    );
    let dbg = format!("{err:?}");
    assert!(dbg.contains("expected_len"));
    assert!(!dbg.contains("EXPECTED_SENTINEL_SECRET"));
    assert!(dbg.contains("is_symlink=true"));

    let harness_err: HarnessError = err.into();
    assert_eq!(harness_err.code, ErrorCode::CapabilityDenied);

    let limit_err: HarnessError = HostFsError::new(
        HostFsErrorCode::LimitExceeded,
        "<= 10 bytes",
        "file_bytes=11",
        "test::loc",
        "shrink",
    )
    .into();
    assert_eq!(limit_err.code, ErrorCode::InvalidInput);

    let io_err = HostFsError::from_io(
        "open test",
        &std::io::Error::new(std::io::ErrorKind::PermissionDenied, "/secret/path/leak"),
        "test::loc",
        "check perms",
    );
    assert!(!io_err.to_string().contains("/secret/path/leak"));
    assert!(!format!("{io_err:?}").contains("/secret/path/leak"));
    assert_eq!(io_err.found, "io_error_kind=PermissionDenied");
    assert_eq!(io_err.into_harness_error().code, ErrorCode::IoError);
}

#[test]
fn atomic_write_creates_owner_only_dir_and_file_and_overwrites_cleanly() {
    let tmp = TempDir::new("atomic-write");
    let parent = tmp.path().join("nested").join("private");
    let target = parent.join("data.json");

    write_owner_only_atomic(&target, &parent, b"first payload\n", "test::write1").unwrap();
    assert_eq!(fs::read(&target).unwrap(), b"first payload\n");
    assert_eq!(count_tmp_files(&parent), 0);

    #[cfg(unix)]
    {
        let dir_mode = fs::metadata(&parent).unwrap().permissions().mode() & 0o777;
        let file_mode = fs::metadata(&target).unwrap().permissions().mode() & 0o777;
        assert_eq!(dir_mode, 0o700);
        assert_eq!(file_mode, 0o600);
    }

    // Overwrite replaces cleanly and leaves zero tmp files.
    write_owner_only_atomic(&target, &parent, b"second payload\n", "test::write2").unwrap();
    assert_eq!(fs::read(&target).unwrap(), b"second payload\n");
    assert_eq!(count_tmp_files(&parent), 0);

    // Direct fsync_directory succeeds on real directory.
    fsync_directory(&parent, "test::fsync").unwrap();

    // Direct ensure_owner_only_dir creates 0o700 directory.
    let extra_dir = tmp.path().join("ensure_dir");
    ensure_owner_only_dir(&extra_dir, "test::ensure").unwrap();
    #[cfg(unix)]
    {
        let mode = fs::metadata(&extra_dir).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o700);
    }
}

#[test]
fn atomic_write_cleans_up_tmp_file_when_rename_fails_on_directory_target() {
    let tmp = TempDir::new("rename-fail");
    let target_dir = tmp.path().join("target_is_a_dir");
    fs::create_dir_all(&target_dir).unwrap();

    let err = write_owner_only_atomic(&target_dir, tmp.path(), b"payload", "test::rename_fail")
        .unwrap_err();
    assert_eq!(err.code, HostFsErrorCode::IoError);
    assert!(target_dir.is_dir());
    assert_eq!(count_tmp_files(tmp.path()), 0);
}

#[test]
fn read_bounded_file_handles_missing_exact_size_oversize_and_directory() {
    let tmp = TempDir::new("bounded-read");
    let missing = tmp.path().join("does_not_exist.txt");
    assert_eq!(read_bounded_file(&missing, 64, "test::missing").unwrap(), None);

    // Missing parent also yields Ok(None).
    let missing_parent = tmp.path().join("no_such_dir").join("file.txt");
    assert_eq!(
        read_bounded_file(&missing_parent, 64, "test::missing_parent").unwrap(),
        None
    );

    // Exact size allowed; size + 1 rejected with LimitExceeded.
    let file_path = tmp.path().join("bounded.txt");
    let content = b"0123456789";
    fs::write(&file_path, content).unwrap();

    assert_eq!(
        read_bounded_file(&file_path, content.len(), "test::exact").unwrap(),
        Some(content.to_vec())
    );
    let oversize = read_bounded_file(&file_path, content.len() - 1, "test::oversize").unwrap_err();
    assert_eq!(oversize.code, HostFsErrorCode::LimitExceeded);
    assert_eq!(oversize.found, format!("file_bytes={}", content.len()));

    // Non-regular target (directory) returns IoError.
    let sub = tmp.path().join("subdir");
    fs::create_dir_all(&sub).unwrap();
    let dir_err = read_bounded_file(&sub, 64, "test::dir").unwrap_err();
    assert_eq!(dir_err.code, HostFsErrorCode::IoError);
    assert_eq!(dir_err.found, "is_file=false");

    // u64::MAX / usize::MAX fails closed with LimitExceeded (checked_add(1) guard).
    let overflow_err = read_bounded_file(&file_path, usize::MAX, "test::overflow").unwrap_err();
    assert_eq!(overflow_err.code, HostFsErrorCode::LimitExceeded);
}

#[cfg(unix)]
#[test]
fn unix_symlink_parent_and_symlink_file_are_rejected() {
    use std::os::unix::fs::symlink;

    let tmp = TempDir::new("symlinks");
    let real_dir = tmp.path().join("real_dir");
    fs::create_dir_all(&real_dir).unwrap();
    let victim = real_dir.join("victim.txt");
    fs::write(&victim, b"keep-me").unwrap();

    // Missing parent is allowed by reject_symlink_parent.
    reject_symlink_parent(&tmp.path().join("absent_dir"), "test::absent_parent").unwrap();
    // Real directory is allowed.
    reject_symlink_parent(&real_dir, "test::real_parent").unwrap();

    // Symlink parent rejected by reject_symlink_parent, ensure_owner_only_dir,
    // write_owner_only_atomic, and read_bounded_file.
    let linked_dir = tmp.path().join("linked_dir");
    symlink(&real_dir, &linked_dir).unwrap();
    assert_eq!(
        reject_symlink_parent(&linked_dir, "test::link_parent")
            .unwrap_err()
            .code,
        HostFsErrorCode::SymlinkRejected
    );
    assert_eq!(
        ensure_owner_only_dir(&linked_dir, "test::ensure_link")
            .unwrap_err()
            .code,
        HostFsErrorCode::SymlinkRejected
    );
    assert_eq!(
        write_owner_only_atomic(
            &linked_dir.join("victim.txt"),
            &linked_dir,
            b"overwrite",
            "test::write_link_parent",
        )
        .unwrap_err()
        .code,
        HostFsErrorCode::SymlinkRejected
    );
    assert_eq!(
        read_bounded_file(&linked_dir.join("victim.txt"), 64, "test::read_link_parent")
            .unwrap_err()
            .code,
        HostFsErrorCode::SymlinkRejected
    );
    assert_eq!(fs::read(&victim).unwrap(), b"keep-me");
    assert_eq!(count_tmp_files(&real_dir), 0);

    // Target file symlink checks: missing => false, regular => true, symlink => SymlinkRejected.
    assert!(!reject_symlink_file(&tmp.path().join("missing.txt"), "test::missing_file").unwrap());
    assert!(reject_symlink_file(&victim, "test::regular_file").unwrap());

    let link_file = tmp.path().join("link_file.txt");
    symlink(&victim, &link_file).unwrap();
    assert_eq!(
        reject_symlink_file(&link_file, "test::symlink_file")
            .unwrap_err()
            .code,
        HostFsErrorCode::SymlinkRejected
    );
    assert_eq!(
        read_bounded_file(&link_file, 64, "test::read_symlink_file")
            .unwrap_err()
            .code,
        HostFsErrorCode::SymlinkRejected
    );

    // Direct O_NOFOLLOW open on symlink file & symlink dir maps ELOOP -> SymlinkRejected.
    assert_eq!(
        open_readonly_nofollow(&link_file, "test::nofollow_file")
            .unwrap_err()
            .code,
        HostFsErrorCode::SymlinkRejected
    );
    assert_eq!(
        fsync_directory(&linked_dir, "test::nofollow_dir")
            .unwrap_err()
            .code,
        HostFsErrorCode::SymlinkRejected
    );
    assert_eq!(
        acquire_file_lock(
            &linked_dir.join("victim.txt"),
            FileLockOptions::with_wait_ms(50),
            "test::lock_symlink_parent",
        )
        .unwrap_err()
        .code,
        HostFsErrorCode::SymlinkRejected
    );
}

#[test]
fn file_lock_exclusivity_release_permissions_and_bounds() {
    assert_eq!(DEFAULT_LOCK_WAIT_MS, 2_000);
    assert_eq!(MAX_LOCK_WAIT_MS, 30_000);
    assert_eq!(LOCK_RETRY_INITIAL_MS, 20);
    assert_eq!(LOCK_RETRY_MAX_MS, 200);
    assert_eq!(FILE_LOCK_TIMEOUT_CODE, "FILE_LOCK_TIMEOUT");
    assert_eq!(
        HostFsErrorCode::LockTimeout.as_str(),
        FILE_LOCK_TIMEOUT_CODE
    );

    let tmp = TempDir::new("file-lock-basic");
    let target = tmp.path().join("doc.json");
    let lock_path = tmp.path().join("doc.json.lock");

    // 1. wait_ms > MAX_LOCK_WAIT_MS fails closed with LimitExceeded without creating lock.
    let over = acquire_file_lock(
        &target,
        FileLockOptions::with_wait_ms(MAX_LOCK_WAIT_MS + 1),
        "test::wait_over",
    )
    .unwrap_err();
    assert_eq!(over.code, HostFsErrorCode::LimitExceeded);
    assert!(!lock_path.exists());

    // 2. Missing parent directory fails closed with IoError without creating parent.
    let missing_parent = tmp.path().join("absent_parent");
    let missing_err = acquire_file_lock(
        &missing_parent.join("doc.json"),
        FileLockOptions::with_wait_ms(50),
        "test::missing_parent",
    )
    .unwrap_err();
    assert_eq!(missing_err.code, HostFsErrorCode::IoError);
    assert!(!missing_parent.exists());

    // 3. Acquire creates 0o600 sibling lock containing `<pid>\n`.
    let guard = acquire_file_lock(&target, FileLockOptions::with_wait_ms(100), "test::acq1")
        .expect("acquire first lock");
    assert!(guard.is_held());
    assert_eq!(guard.wait_ms(), 100);
    assert_eq!(
        fs::read_to_string(&lock_path).unwrap(),
        format!("{}\n", std::process::id())
    );
    #[cfg(unix)]
    {
        let mode = fs::metadata(&lock_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    // Debug redacts path and PID, printing only wait_ms and held.
    let guard_dbg = format!("{guard:?}");
    assert!(guard_dbg.contains("wait_ms: 100"));
    assert!(guard_dbg.contains("held: true"));
    assert!(!guard_dbg.contains(&tmp.path().to_string_lossy().to_string()));
    assert!(!guard_dbg.contains(&std::process::id().to_string()));

    // 4. Second acquisition in same process contends and times out with FILE_LOCK_TIMEOUT.
    let timeout_err = acquire_file_lock(&target, FileLockOptions::with_wait_ms(120), "test::acq2")
        .unwrap_err();
    assert_eq!(timeout_err.code, HostFsErrorCode::LockTimeout);
    assert_eq!(timeout_err.found, "wait_ms=120");
    assert!(!timeout_err
        .to_string()
        .contains(&tmp.path().to_string_lossy().to_string()));
    assert!(!format!("{timeout_err:?}").contains(&tmp.path().to_string_lossy().to_string()));
    assert_eq!(timeout_err.into_harness_error().code, ErrorCode::IoError);

    // 5. Release removes lock and permits immediate re-acquisition (including wait_ms=0).
    guard.release();
    assert!(!lock_path.exists());

    let val = with_file_lock(
        &target,
        FileLockOptions::with_wait_ms(0),
        "test::with_lock",
        |e| e,
        || {
            assert!(lock_path.exists());
            Ok::<usize, HostFsError>(42)
        },
    )
    .unwrap();
    assert_eq!(val, 42);
    assert!(!lock_path.exists());

    // 6. Release never deletes a successor's lock recording a different PID.
    let guard_stale = acquire_file_lock(&target, FileLockOptions::with_wait_ms(100), "test::stale")
        .expect("acquire stale test lock");
    let other_pid = if std::process::id() == 1 { 2 } else { 1 };
    fs::write(&lock_path, format!("{other_pid}\n")).unwrap();
    guard_stale.release();
    assert_eq!(
        fs::read_to_string(&lock_path).unwrap(),
        format!("{other_pid}\n")
    );
    let _ = fs::remove_file(&lock_path);
}

#[test]
fn file_lock_live_pid_and_incomplete_records_do_not_take_over() {
    let tmp = TempDir::new("file-lock-no-takeover");
    let target = tmp.path().join("doc.json");
    let lock_path = tmp.path().join("doc.json.lock");

    // Incomplete record (missing trailing newline) must be waited for, not taken over.
    fs::write(&lock_path, "999999").unwrap();
    let err_incomplete = acquire_file_lock(
        &target,
        FileLockOptions::with_wait_ms(100),
        "test::incomplete",
    )
    .unwrap_err();
    assert_eq!(err_incomplete.code, HostFsErrorCode::LockTimeout);
    assert_eq!(fs::read_to_string(&lock_path).unwrap(), "999999");

    // Non-digit / PID 0 records must not be taken over.
    for bad_record in ["0\n", "not-a-pid\n", "2147483648\n"] {
        fs::write(&lock_path, bad_record).unwrap();
        let err = acquire_file_lock(
            &target,
            FileLockOptions::with_wait_ms(60),
            "test::bad_record",
        )
        .unwrap_err();
        assert_eq!(err.code, HostFsErrorCode::LockTimeout);
        assert_eq!(fs::read_to_string(&lock_path).unwrap(), bad_record);
    }

    // Live PID (current process) must not be taken over.
    let self_rec = format!("{}\n", std::process::id());
    fs::write(&lock_path, &self_rec).unwrap();
    let err_live = acquire_file_lock(&target, FileLockOptions::with_wait_ms(80), "test::live_pid")
        .unwrap_err();
    assert_eq!(err_live.code, HostFsErrorCode::LockTimeout);
    assert_eq!(fs::read_to_string(&lock_path).unwrap(), self_rec);
    let _ = fs::remove_file(&lock_path);
}

#[cfg(target_os = "linux")]
#[test]
fn linux_dead_pid_lock_is_taken_over_cleanly() {
    use std::process::Command;

    let tmp = TempDir::new("file-lock-dead-pid");
    let target = tmp.path().join("doc.json");
    let lock_path = tmp.path().join("doc.json.lock");

    // Spawn and reap a short-lived child to obtain a guaranteed-exited PID.
    let mut child = Command::new("true").spawn().expect("spawn true child");
    let dead_pid = child.id();
    let status = child.wait().expect("reap true child");
    assert!(status.success());

    fs::write(&lock_path, format!("{dead_pid}\n")).unwrap();

    let guard = acquire_file_lock(
        &target,
        FileLockOptions::with_wait_ms(200),
        "test::takeover",
    )
    .expect("dead holder lock should be taken over");
    assert_eq!(
        fs::read_to_string(&lock_path).unwrap(),
        format!("{}\n", std::process::id())
    );
    guard.release();
    assert!(!lock_path.exists());

    // Claim file must be cleaned up after takeover.
    let claim_files: Vec<_> = fs::read_dir(tmp.path())
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| {
            e.file_name()
                .to_str()
                .is_some_and(|n| n.contains(".takeover-"))
        })
        .collect();
    assert!(claim_files.is_empty());
}

#[test]
fn file_lock_parent_not_a_directory_fails_closed() {
    // batch38 Gemini Advisory A6: lock creation IO failure (parent is a
    // regular file, standing in for readonly/full parent) must fail closed
    // with IoError, never silently proceed unlocked.
    let tmp = TempDir::new("file-lock-parent-file");
    let parent_file = tmp.path().join("not-a-dir");
    fs::write(&parent_file, b"x").unwrap();
    let err = acquire_file_lock(
        &parent_file.join("doc.json"),
        FileLockOptions::with_wait_ms(50),
        "test::parent_not_dir",
    )
    .unwrap_err();
    assert_eq!(err.code, HostFsErrorCode::IoError);
}
