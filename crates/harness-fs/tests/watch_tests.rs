//! Integration & unit tests for M2-013 (`watch` seam + pure-`std` local polling watcher).
//!
//! Uses only local temporary directories; performs zero network I/O. Covers:
//! - Unsupported provider default `FS_IO_ERROR` + abort `FS_ABORTED`
//! - Local single-file change / delete / sibling isolation / no-change non-spuriousness
//! - Local absent-path watch observing creation
//! - Local directory (`depth: 0`) direct-entry change notifications
//! - Error callback forwarding (symlink loop `ELOOP` works even under root)
//! - Consuming `FsWatchHandle::close(self)` joining the thread with zero callbacks afterwards
//! - Bounded polling interval validation and pre-aborted watch initialization

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

#[cfg(unix)]
use std::os::unix::fs::symlink;

use harness_fs::{
    validate_watch_poll_interval_ms, FileSystem, FsByteRange, FsDeleteOutcome, FsDirEntry,
    FsEditOutcome, FsEditRequest, FsError, FsErrorCode, FsInfo, FsMoveOptions, FsMoveOutcome,
    FsPathInfo, FsResolveOptions, FsTarget, FsVersion, FsWatchEvent, FsWriteIntent, FsWriteOutcome,
    LocalFileSystem, LocalFileSystemConfig, PatchHunk, TextChunkStream,
    DEFAULT_WATCH_POLL_INTERVAL_MS, MAX_WATCH_POLL_INTERVAL_MS, MIN_WATCH_POLL_INTERVAL_MS,
};

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(1);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> Self {
        let seq = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "harness-fs-watch-{tag}-{}-{seq}-{nanos:x}",
            std::process::id()
        ));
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

/// Event recorder backed by a `Condvar` for fast, flake-free test synchronization.
struct EventRecorder {
    events: Mutex<Vec<FsWatchEvent>>,
    cv: Condvar,
}

impl EventRecorder {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            events: Mutex::new(Vec::new()),
            cv: Condvar::new(),
        })
    }

    fn callback(self: &Arc<Self>) -> harness_fs::FsWatchCallback {
        let rec = Arc::clone(self);
        Box::new(move |ev| {
            let mut guard = rec.events.lock().unwrap();
            guard.push(ev);
            rec.cv.notify_all();
        })
    }

    fn count(&self) -> usize {
        self.events.lock().unwrap().len()
    }

    fn wait_for_len(&self, target_len: usize, timeout: Duration) -> Vec<FsWatchEvent> {
        let deadline = Instant::now() + timeout;
        let mut guard = self.events.lock().unwrap();
        while guard.len() < target_len {
            let now = Instant::now();
            if now >= deadline {
                break;
            }
            let (g, _) = self
                .cv
                .wait_timeout(guard, deadline.saturating_duration_since(now))
                .unwrap();
            guard = g;
        }
        guard.clone()
    }
}

fn fast_local_fs(dir: &Path) -> LocalFileSystem {
    LocalFileSystem::new(LocalFileSystemConfig::new(dir).with_watch_poll_interval_ms(15))
        .expect("create fast LocalFileSystem")
}

/// Minimal provider delegating to [`LocalFileSystem`] EXCEPT `watch`, exercising the base
/// `FileSystem::watch` default implementation (`dsh fs/src/index.ts:126-131`).
struct WatchUnsupportedProvider {
    inner: LocalFileSystem,
}

impl FileSystem for WatchUnsupportedProvider {
    fn resolve(&self, path: &str, opts: &FsResolveOptions) -> Result<FsTarget, FsError> {
        self.inner.resolve(path, opts)
    }
    fn process_path(&self, target: &FsTarget) -> String {
        self.inner.process_path(target)
    }
    fn file_url(&self, target: &FsTarget) -> String {
        self.inner.file_url(target)
    }
    fn contains(&self, parent: &FsTarget, child: &FsTarget) -> bool {
        self.inner.contains(parent, child)
    }
    fn stat(
        &self,
        target: &FsTarget,
        abort: Option<&AtomicBool>,
    ) -> Result<Option<FsInfo>, FsError> {
        self.inner.stat(target, abort)
    }
    fn lstat(&self, path: &str, opts: &FsResolveOptions) -> Result<Option<FsPathInfo>, FsError> {
        self.inner.lstat(path, opts)
    }
    fn read_text(&self, target: &FsTarget, abort: Option<&AtomicBool>) -> Result<String, FsError> {
        self.inner.read_text(target, abort)
    }
    fn stream_text(
        &self,
        target: &FsTarget,
        abort: Option<&AtomicBool>,
    ) -> Result<TextChunkStream, FsError> {
        self.inner.stream_text(target, abort)
    }
    fn read_bytes(
        &self,
        target: &FsTarget,
        max_bytes: usize,
        abort: Option<&AtomicBool>,
    ) -> Result<Vec<u8>, FsError> {
        self.inner.read_bytes(target, max_bytes, abort)
    }
    fn read_byte_range(
        &self,
        target: &FsTarget,
        range: FsByteRange,
        abort: Option<&AtomicBool>,
    ) -> Result<Vec<u8>, FsError> {
        self.inner.read_byte_range(target, range, abort)
    }
    fn list_dir(
        &self,
        target: &FsTarget,
        abort: Option<&AtomicBool>,
    ) -> Result<Vec<FsDirEntry>, FsError> {
        self.inner.list_dir(target, abort)
    }
    fn write_text(
        &self,
        target: &FsTarget,
        content: &str,
        expected: Option<&FsWriteIntent>,
        abort: Option<&AtomicBool>,
    ) -> Result<FsWriteOutcome, FsError> {
        self.inner.write_text(target, content, expected, abort)
    }
    fn edit_text(
        &self,
        target: &FsTarget,
        edit: &FsEditRequest,
        expected: Option<&FsVersion>,
        abort: Option<&AtomicBool>,
    ) -> Result<FsEditOutcome, FsError> {
        self.inner.edit_text(target, edit, expected, abort)
    }
    fn delete_file(
        &self,
        target: &FsTarget,
        expected: Option<&FsVersion>,
        abort: Option<&AtomicBool>,
    ) -> Result<FsDeleteOutcome, FsError> {
        self.inner.delete_file(target, expected, abort)
    }
    fn move_file(
        &self,
        source: &FsTarget,
        destination: &FsTarget,
        options: &FsMoveOptions,
        abort: Option<&AtomicBool>,
    ) -> Result<FsMoveOutcome, FsError> {
        self.inner.move_file(source, destination, options, abort)
    }
    fn patch_text(
        &self,
        target: &FsTarget,
        hunks: &[PatchHunk],
        expected: Option<&FsVersion>,
        abort: Option<&AtomicBool>,
    ) -> Result<FsEditOutcome, FsError> {
        self.inner.patch_text(target, hunks, expected, abort)
    }
}

#[test]
fn unsupported_provider_returns_fs_io_error_and_respects_abort() {
    let tmp = TempDir::new("unsupported");
    let provider = WatchUnsupportedProvider {
        inner: fast_local_fs(tmp.path()),
    };
    let target = provider.resolve("a.txt", &FsResolveOptions::default()).unwrap();

    // Default unsupported -> FS_IO_ERROR with DSH message & structured five fields
    let err = provider.watch(&target, Box::new(|_| {}), None).unwrap_err();
    assert_eq!(err.code, FsErrorCode::IoError);
    assert_eq!(
        err.message,
        "Filesystem watching is not supported by this provider."
    );
    assert!(!err.expected.is_empty());
    assert!(!err.found.is_empty());
    assert!(err.location.contains("fs/src/index.ts:126-131"));
    assert!(!err.fix_hint.is_empty());

    // Pre-aborted -> FS_ABORTED takes precedence (matches signal.throwIfAborted())
    let abort = AtomicBool::new(true);
    let err = provider
        .watch(&target, Box::new(|_| {}), Some(&abort))
        .unwrap_err();
    assert_eq!(err.code, FsErrorCode::Aborted);
}

#[test]
fn poll_interval_validation_enforces_bounds() {
    assert_eq!(DEFAULT_WATCH_POLL_INTERVAL_MS, 100);
    assert!(validate_watch_poll_interval_ms(MIN_WATCH_POLL_INTERVAL_MS).is_ok());
    assert!(validate_watch_poll_interval_ms(MAX_WATCH_POLL_INTERVAL_MS).is_ok());
    assert!(validate_watch_poll_interval_ms(0).is_err());
    assert!(validate_watch_poll_interval_ms(MIN_WATCH_POLL_INTERVAL_MS - 1).is_err());
    assert!(validate_watch_poll_interval_ms(MAX_WATCH_POLL_INTERVAL_MS + 1).is_err());

    let tmp = TempDir::new("bounds");
    let err = LocalFileSystem::new(LocalFileSystemConfig::new(tmp.path()).with_watch_poll_interval_ms(0))
        .err()
        .expect("0 ms poll interval must fail");
    assert_eq!(err.code, FsErrorCode::IoError);
    assert!(!err.fix_hint.is_empty());
}

#[test]
fn local_watch_file_triggers_on_change_ignores_siblings_and_stops_after_close() {
    let tmp = TempDir::new("file-watch");
    let file_path = tmp.path().join("target.txt");
    let sibling_path = tmp.path().join("sibling.txt");
    fs::write(&file_path, "v1\n").unwrap();

    let fs_local = fast_local_fs(tmp.path());
    let target = fs_local
        .resolve("target.txt", &FsResolveOptions::default())
        .unwrap();

    let rec = EventRecorder::new();
    let handle = fs_local.watch(&target, rec.callback(), None).unwrap();

    // 1. No change + sibling write must NOT emit false-positive callbacks
    fs::write(&sibling_path, "unrelated\n").unwrap();
    thread::sleep(Duration::from_millis(80));
    assert_eq!(
        rec.count(),
        0,
        "unchanged target and sibling edits must not trigger callbacks"
    );

    // 2. Modifying target file triggers Changed
    fs::write(&file_path, "v2-longer-content\n").unwrap();
    let events = rec.wait_for_len(1, Duration::from_secs(2));
    assert_eq!(events, vec![FsWatchEvent::Changed]);

    // 3. Deleting target file triggers another Changed
    fs::remove_file(&file_path).unwrap();
    let events = rec.wait_for_len(2, Duration::from_secs(2));
    assert_eq!(events, vec![FsWatchEvent::Changed, FsWatchEvent::Changed]);

    // 4. Explicit consuming close(self) joins thread; later mutations produce ZERO callbacks
    handle.close();
    let count_at_close = rec.count();
    fs::write(&file_path, "v3-after-close\n").unwrap();
    thread::sleep(Duration::from_millis(80));
    assert_eq!(
        rec.count(),
        count_at_close,
        "no callbacks may fire after FsWatchHandle::close(self)"
    );
}

#[test]
fn local_watch_absent_target_fires_when_created() {
    let tmp = TempDir::new("absent-watch");
    let fs_local = fast_local_fs(tmp.path());
    let target = fs_local
        .resolve("future.txt", &FsResolveOptions::default())
        .unwrap();

    let rec = EventRecorder::new();
    let handle = fs_local.watch(&target, rec.callback(), None).unwrap();

    // Still absent -> zero events
    thread::sleep(Duration::from_millis(60));
    assert_eq!(rec.count(), 0);

    // Creating the file triggers Changed
    fs::write(tmp.path().join("future.txt"), "created\n").unwrap();
    let events = rec.wait_for_len(1, Duration::from_secs(2));
    assert_eq!(events, vec![FsWatchEvent::Changed]);

    handle.close();
}

#[test]
fn local_watch_directory_observes_direct_entries_without_false_positives() {
    let tmp = TempDir::new("dir-watch");
    let dir = tmp.path().join("watched");
    fs::create_dir(&dir).unwrap();
    fs::write(dir.join("initial.txt"), "seed\n").unwrap();

    let fs_local = fast_local_fs(tmp.path());
    let target = fs_local
        .resolve("watched", &FsResolveOptions::default())
        .unwrap();

    let rec = EventRecorder::new();
    let handle = fs_local.watch(&target, rec.callback(), None).unwrap();

    // No changes -> zero callbacks
    thread::sleep(Duration::from_millis(70));
    assert_eq!(rec.count(), 0);

    // Add direct child -> Changed
    fs::write(dir.join("added.txt"), "hello\n").unwrap();
    let events = rec.wait_for_len(1, Duration::from_secs(2));
    assert_eq!(events, vec![FsWatchEvent::Changed]);

    // Modify direct child -> Changed
    fs::write(dir.join("added.txt"), "hello-updated-payload\n").unwrap();
    let events = rec.wait_for_len(2, Duration::from_secs(2));
    assert_eq!(events.len(), 2);
    assert!(events.iter().all(|e| *e == FsWatchEvent::Changed));

    // Close stops all further callbacks
    handle.close();
    let count_at_close = rec.count();
    fs::remove_file(dir.join("added.txt")).unwrap();
    thread::sleep(Duration::from_millis(80));
    assert_eq!(rec.count(), count_at_close);
}

#[cfg(unix)]
#[test]
fn local_watch_forwards_runtime_error_via_callback() {
    let tmp = TempDir::new("watch-error");
    let file_path = tmp.path().join("loop_target");
    let other_path = tmp.path().join("loop_other");
    fs::write(&file_path, "ok\n").unwrap();

    let fs_local = fast_local_fs(tmp.path());
    let target = fs_local
        .resolve("loop_target", &FsResolveOptions::default())
        .unwrap();

    let rec = EventRecorder::new();
    let handle = fs_local.watch(&target, rec.callback(), None).unwrap();

    // Replace the watched path with a symlink cycle (ELOOP fails even under root)
    fs::remove_file(&file_path).unwrap();
    symlink(&file_path, &other_path).unwrap();
    symlink(&other_path, &file_path).unwrap();

    let events = rec.wait_for_len(1, Duration::from_secs(2));
    assert!(
        events
            .iter()
            .any(|ev| matches!(ev, FsWatchEvent::Error(e) if e.code == FsErrorCode::IoError)),
        "expected FsWatchEvent::Error(FS_IO_ERROR) on ELOOP, got {events:?}"
    );

    handle.close();
}

#[test]
fn pre_aborted_local_watch_does_not_invoke_callback_or_spawn() {
    let tmp = TempDir::new("pre-abort");
    let fs_local = fast_local_fs(tmp.path());
    let target = fs_local
        .resolve("x.txt", &FsResolveOptions::default())
        .unwrap();

    let calls = Arc::new(AtomicUsize::new(0));
    let calls_cb = Arc::clone(&calls);
    let abort = AtomicBool::new(true);

    let err = fs_local
        .watch(
            &target,
            Box::new(move |_| {
                calls_cb.fetch_add(1, Ordering::SeqCst);
            }),
            Some(&abort),
        )
        .unwrap_err();
    assert_eq!(err.code, FsErrorCode::Aborted);
    assert_eq!(calls.load(Ordering::SeqCst), 0);
}
