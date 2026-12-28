//! Filesystem watching seam types (`FsWatchEvent`, `FsWatchCallback`, `FsWatchCloser`,
//! consuming `FsWatchHandle`) and pure-`std` polling implementation for [`crate::LocalFileSystem`].
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/fs/fs/src/index.ts:116-132` (`FileSystem::watch` seam:
//!     observing one file, absent path, or directory's direct entries; invalidation/error
//!     callback; abort check `FS_ABORTED`; default unsupported `FS_IO_ERROR`)
//!   - `upstream/dsh/packages/fs/fs-local/src/index.ts:59-77` (`LocalFileSystem::watch`:
//!     directory `depth: 0` direct-entry watch vs single-target watch ignoring siblings,
//!     error forwarding, synchronous-before-ready initialization, explicit close)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/ownership.txt:39-48` (`#[must_use]` linear-style
//!     [`FsWatchHandle`] with consuming `close(self)` joining the polling thread, Invariant #4)
//!   - `upstream/blood-guide/effects.txt:5-23` (all host `std::fs` polling isolated in
//!     `harness-fs`, never in `harness-core`, Invariant #3)
//!   - `upstream/blood-guide/style.txt:36-46` (closed [`FsWatchEvent`] enum)
//!   - `docs/blood-design.md` §2, §4, §7 & `AGENTS.md` §6 (structured five-field [`FsError`])
//! - **Own design (`own-design`)**:
//!   - Pure-`std` bounded-interval polling (`mtime`/`size`/Unix `ino`/`ctime` snapshot diff)
//!     on a joinable background thread with `Condvar` instant wakeup replaces `chokidar`
//!     so `harness-fs` keeps zero third-party dependencies (registered in `known_differences`).

use std::collections::BTreeMap;
use std::fs::{self, Metadata};
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};
#[cfg(not(unix))]
use std::time::UNIX_EPOCH;

#[cfg(unix)]
use std::os::unix::fs::MetadataExt;

use crate::types::{
    check_aborted, fs_error_from_io, is_absent_io_error, FsError, FsErrorCode,
};

/// Minimum allowed pure-`std` watch polling interval (10 ms).
pub const MIN_WATCH_POLL_INTERVAL_MS: u64 = 10;

/// Default pure-`std` watch polling interval (100 ms).
pub const DEFAULT_WATCH_POLL_INTERVAL_MS: u64 = 100;

/// Maximum allowed pure-`std` watch polling interval (60,000 ms).
pub const MAX_WATCH_POLL_INTERVAL_MS: u64 = 60_000;

/// Notification delivered to a [`crate::FileSystem::watch`] observer
/// (`upstream/dsh/packages/fs/fs/src/index.ts:126`, `fs-local/src/index.ts:67-70`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FsWatchEvent {
    /// The watched file (including creation/deletion) or a direct entry of the watched
    /// directory changed.
    Changed,
    /// A host filesystem error occurred during initialization or observation.
    Error(FsError),
}

/// Callback invoked on target invalidation or watcher errors
/// (`upstream/dsh/packages/fs/fs/src/index.ts:126`).
pub type FsWatchCallback = Box<dyn Fn(FsWatchEvent) + Send + Sync>;

/// Provider-implemented teardown hook backing [`FsWatchHandle`].
pub trait FsWatchCloser: Send {
    /// Stop watching and join any background resources before returning.
    fn close_watch(self: Box<Self>);
}

/// Explicit consuming handle for an active filesystem watcher
/// (`upstream/dsh/packages/fs/fs/src/index.ts:124-132`, Blood Invariant #4).
///
/// Call [`FsWatchHandle::close`] to terminate observation, join the polling thread, and
/// guarantee zero subsequent callback invocations. Dropping without calling `close` performs
/// defensive teardown so background threads never leak.
#[must_use = "FsWatchHandle must be explicitly closed via close(self) to stop watching and join the watcher thread"]
pub struct FsWatchHandle {
    closer: Option<Box<dyn FsWatchCloser>>,
}

impl std::fmt::Debug for FsWatchHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FsWatchHandle")
            .field("active", &self.closer.is_some())
            .finish()
    }
}

impl FsWatchHandle {
    /// Wrap a provider closer in a consuming [`FsWatchHandle`].
    pub fn new(closer: Box<dyn FsWatchCloser>) -> Self {
        Self {
            closer: Some(closer),
        }
    }

    /// Consume this handle, stop watching, and join the watcher thread (Blood Invariant #4).
    ///
    /// Once `close(self)` returns, no further [`FsWatchEvent`] callbacks will be delivered.
    pub fn close(mut self) {
        if let Some(closer) = self.closer.take() {
            closer.close_watch();
        }
    }
}

impl Drop for FsWatchHandle {
    fn drop(&mut self) {
        if let Some(closer) = self.closer.take() {
            closer.close_watch();
        }
    }
}

/// Validate that a watch polling interval lies within
/// `[MIN_WATCH_POLL_INTERVAL_MS, MAX_WATCH_POLL_INTERVAL_MS]`.
pub fn validate_watch_poll_interval_ms(interval_ms: u64) -> Result<(), FsError> {
    if !(MIN_WATCH_POLL_INTERVAL_MS..=MAX_WATCH_POLL_INTERVAL_MS).contains(&interval_ms) {
        return Err(FsError::new(
            FsErrorCode::IoError,
            format!(
                "fs-local: watch_poll_interval_ms must be between {MIN_WATCH_POLL_INTERVAL_MS} and {MAX_WATCH_POLL_INTERVAL_MS} ms"
            ),
            format!("{MIN_WATCH_POLL_INTERVAL_MS}..={MAX_WATCH_POLL_INTERVAL_MS} ms"),
            format!("{interval_ms} ms"),
            "harness-fs::watch::validate_watch_poll_interval_ms (own-design bounded polling interval)",
            format!(
                "set watch_poll_interval_ms within {MIN_WATCH_POLL_INTERVAL_MS}..={MAX_WATCH_POLL_INTERVAL_MS}"
            ),
        ));
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EntryKind {
    File,
    Directory,
    Symlink,
    Other,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct EntryFingerprint {
    kind: EntryKind,
    size: u64,
    mtime_nanos: Option<i128>,
    #[cfg(unix)]
    ctime_nanos: i128,
    #[cfg(unix)]
    dev: u64,
    #[cfg(unix)]
    ino: u64,
}

fn fingerprint_of(meta: &Metadata) -> EntryFingerprint {
    let ft = meta.file_type();
    let kind = if ft.is_symlink() {
        EntryKind::Symlink
    } else if ft.is_file() {
        EntryKind::File
    } else if ft.is_dir() {
        EntryKind::Directory
    } else {
        EntryKind::Other
    };

    #[cfg(unix)]
    let mtime_nanos = Some(
        (meta.mtime() as i128)
            .saturating_mul(1_000_000_000)
            .saturating_add(meta.mtime_nsec() as i128),
    );
    #[cfg(not(unix))]
    let mtime_nanos = meta.modified().ok().and_then(|t| {
        t.duration_since(UNIX_EPOCH)
            .ok()
            .map(|d| d.as_nanos() as i128)
    });

    #[cfg(unix)]
    let ctime_nanos = (meta.ctime() as i128)
        .saturating_mul(1_000_000_000)
        .saturating_add(meta.ctime_nsec() as i128);

    EntryFingerprint {
        kind,
        size: meta.len(),
        mtime_nanos,
        #[cfg(unix)]
        ctime_nanos,
        #[cfg(unix)]
        dev: meta.dev(),
        #[cfg(unix)]
        ino: meta.ino(),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum WatchSnapshot {
    /// Observing a single path (regular file, special file, or absent path waiting for creation).
    Single(Option<EntryFingerprint>),
    /// Observing a directory and its direct entries (`depth: 0`).
    Directory(Option<(EntryFingerprint, BTreeMap<String, EntryFingerprint>)>),
}

fn capture_snapshot(
    path: &Path,
    is_directory: bool,
    display_path: &str,
) -> Result<WatchSnapshot, FsError> {
    if !is_directory {
        return match fs::metadata(path) {
            Ok(meta) => Ok(WatchSnapshot::Single(Some(fingerprint_of(&meta)))),
            Err(err) if is_absent_io_error(&err) => Ok(WatchSnapshot::Single(None)),
            Err(err) => Err(fs_error_from_io("watch", display_path, &err)),
        };
    }

    let dir_meta = match fs::metadata(path) {
        Ok(meta) => meta,
        Err(err) if is_absent_io_error(&err) => return Ok(WatchSnapshot::Directory(None)),
        Err(err) => return Err(fs_error_from_io("watch", display_path, &err)),
    };

    let dir_fp = fingerprint_of(&dir_meta);
    if !dir_meta.is_dir() {
        return Ok(WatchSnapshot::Directory(Some((dir_fp, BTreeMap::new()))));
    }

    let read_dir = match fs::read_dir(path) {
        Ok(rd) => rd,
        Err(err) if is_absent_io_error(&err) => return Ok(WatchSnapshot::Directory(None)),
        Err(err) => return Err(fs_error_from_io("watch", display_path, &err)),
    };

    let mut entries = BTreeMap::new();
    for entry_res in read_dir {
        let entry = entry_res.map_err(|err| fs_error_from_io("watch", display_path, &err))?;
        let name = entry.file_name().to_string_lossy().into_owned();
        match fs::symlink_metadata(entry.path()) {
            Ok(meta) => {
                entries.insert(name, fingerprint_of(&meta));
            }
            Err(err) if is_absent_io_error(&err) => {}
            Err(err) => return Err(fs_error_from_io("watch", display_path, &err)),
        }
    }

    Ok(WatchSnapshot::Directory(Some((dir_fp, entries))))
}

struct StopSignal {
    stopped: Mutex<bool>,
    cv: Condvar,
}

impl StopSignal {
    fn new() -> Self {
        Self {
            stopped: Mutex::new(false),
            cv: Condvar::new(),
        }
    }

    fn request_stop(&self) {
        let mut stopped = self
            .stopped
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *stopped = true;
        self.cv.notify_all();
    }

    fn is_stopped(&self) -> bool {
        *self
            .stopped
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Sleep for `interval`, waking immediately if [`Self::request_stop`] is called.
    /// Returns `true` if stop was requested, `false` if the interval elapsed normally.
    fn wait_interval(&self, interval: Duration) -> bool {
        let deadline = Instant::now() + interval;
        let mut stopped = self
            .stopped
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        while !*stopped {
            let now = Instant::now();
            if now >= deadline {
                return false;
            }
            let remaining = deadline.saturating_duration_since(now);
            let (guard, _) = self
                .cv
                .wait_timeout(stopped, remaining)
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            stopped = guard;
        }
        true
    }
}

struct LocalPollWatcher {
    stop: Arc<StopSignal>,
    thread: Option<JoinHandle<()>>,
}

impl FsWatchCloser for LocalPollWatcher {
    fn close_watch(mut self: Box<Self>) {
        self.stop.request_stop();
        if let Some(handle) = self.thread.take() {
            let _ = handle.join();
        }
    }
}

/// Start a pure-`std` polling watcher for `path` (single target or `depth: 0` directory),
/// taking the baseline snapshot synchronously before returning [`FsWatchHandle`]
/// (`upstream/dsh/packages/fs/fs-local/src/index.ts:59-77`).
pub(crate) fn start_local_poll_watch(
    path: PathBuf,
    display_path: String,
    is_directory: bool,
    poll_interval_ms: u64,
    on_event: FsWatchCallback,
    abort: Option<&AtomicBool>,
) -> Result<FsWatchHandle, FsError> {
    check_aborted(abort, "watch")?;
    validate_watch_poll_interval_ms(poll_interval_ms)?;

    // Capture the baseline snapshot synchronously before returning (matches DSH `ready` event
    // with `ignoreInitial: true`). Initialization errors notify `on_event` before rejecting
    // (`fs-local/tests/watch.spec.ts:120-128`).
    let mut prev_snapshot = match capture_snapshot(&path, is_directory, &display_path) {
        Ok(snap) => snap,
        Err(err) => {
            on_event(FsWatchEvent::Error(err.clone()));
            return Err(err);
        }
    };

    check_aborted(abort, "watch")?;

    let stop = Arc::new(StopSignal::new());
    let thread_stop = Arc::clone(&stop);
    let interval = Duration::from_millis(poll_interval_ms);

    let thread_display = display_path.clone();
    let join_handle = thread::Builder::new()
        .name("harness-fs-watch".to_owned())
        .spawn(move || {
            let mut last_error: Option<(FsErrorCode, String)> = None;
            while !thread_stop.wait_interval(interval) {
                if thread_stop.is_stopped() {
                    break;
                }
                match capture_snapshot(&path, is_directory, &thread_display) {
                    Ok(next_snapshot) => {
                        last_error = None;
                        if next_snapshot != prev_snapshot {
                            prev_snapshot = next_snapshot;
                            if !thread_stop.is_stopped() {
                                on_event(FsWatchEvent::Changed);
                            }
                        }
                    }
                    Err(err) => {
                        let key = (err.code, err.message.clone());
                        if last_error.as_ref() != Some(&key) {
                            last_error = Some(key);
                            if !thread_stop.is_stopped() {
                                on_event(FsWatchEvent::Error(err));
                            }
                        }
                    }
                }
            }
        })
        .map_err(|err| {
            FsError::new(
                FsErrorCode::IoError,
                format!("cannot watch \"{display_path}\": failed to spawn watcher thread: {err}"),
                "spawned local watch polling thread",
                err.to_string(),
                "harness-fs::watch::start_local_poll_watch (dsh fs-local/src/index.ts:59-77)",
                "check system thread limits and retry",
            )
            .with_cause(err.to_string())
        })?;

    Ok(FsWatchHandle::new(Box::new(LocalPollWatcher {
        stop,
        thread: Some(join_handle),
    })))
}
