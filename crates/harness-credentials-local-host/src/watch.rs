//! Pure-`std` polling credentials shape watcher (`watch_shape` / `ShapeWatchHandle`).
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/credentials/credentials-local/src/index.ts:63-70,692-740,950-970`
//!     (`debounceMs = 100`, `awaitWriteFinish.stabilityThreshold`, startup
//!     `loadInitial` + `ready` reconcile pass, unchanged/self-write suppression,
//!     error keeps last-good snapshot, delete -> empty, recreate -> `Changed`,
//!     dispose quiesce guaranteeing zero post-close notifications)
//!   - `upstream/dsh/packages/fs/fs-local/src/index.ts:59-77` &
//!     `crates/harness-fs/src/watch.rs` (pure-`std` bounded polling thread with
//!     `Condvar` instant wakeup on close)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/ownership.txt:39-48` & `AGENTS.md` §4 Invariant #4
//!     (`#[must_use]` consuming [`ShapeWatchHandle::close`] joins the polling
//!     thread before returning; `Drop` performs defensive teardown)
//!   - `upstream/blood-guide/style.txt:36-46` (closed [`ShapeWatchEvent`] enum)
//!   - `upstream/blood-guide/traps.txt:19-28` (Bar v2 bounded poll `10..=60_000ms`
//!     and debounce `0..=60_000ms`, checked arithmetic, zero `unwrap`/`expect`/`panic`,
//!     callback panic isolation via `catch_unwind`, zero secret or path leakage)
//! - **Known differences** (`docs/tasks/M2-batch38.yaml` M2-089):
//!   - Pure-`std` polling replaces `chokidar` (zero third-party dependencies);
//!     event latency is bounded by `poll_interval_ms + debounce_ms`.
//!   - Upstream caches raw document text (`this.text`) for unchanged/self-write
//!     suppression; this watcher projects that cache to a one-way SHA-256
//!     content fingerprint (`[u8; 32]` + byte length) so raw secrets are never
//!     retained in memory.
//!   - Callback panic isolation: panics inside the observer callback are caught
//!     with `std::panic::catch_unwind` so the watcher thread is not poisoned and
//!     continues observing subsequent changes until `close(self)` is called.

use std::fmt;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::PathBuf;
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use harness_credentials_local::ValidatedCredentialsDocument;
use harness_types::JsonLimits;

use crate::error::{CredentialsHostError, CredentialsHostErrorCode};
use crate::{parse_and_validate_bytes, probe_raw_bytes};

/// Minimum allowed watcher poll interval in milliseconds (`M2-batch38` M2-089).
pub const MIN_WATCH_POLL_INTERVAL_MS: u64 = 10;

/// Default watcher poll interval in milliseconds (`M2-batch38` M2-089).
pub const DEFAULT_WATCH_POLL_INTERVAL_MS: u64 = 100;

/// Maximum allowed watcher poll interval in milliseconds (`M2-batch38` M2-089).
pub const MAX_WATCH_POLL_INTERVAL_MS: u64 = 60_000;

/// Default watcher write-settle debounce window in milliseconds (`index.ts:68`).
pub const DEFAULT_WATCH_DEBOUNCE_MS: u64 = 100;

/// Maximum allowed watcher write-settle debounce window in milliseconds (`M2-batch38` M2-089).
pub const MAX_WATCH_DEBOUNCE_MS: u64 = 60_000;

/// Options for [`crate::CredentialsFileStore::watch_shape`]
/// (`index.ts:63-70,697-702`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ShapeWatchOptions {
    /// Polling interval in milliseconds (`10..=60_000`, default `100`).
    pub poll_interval_ms: u64,
    /// Write-settle debounce window in milliseconds (`0..=60_000`, default `100`).
    pub debounce_ms: u64,
}

impl Default for ShapeWatchOptions {
    fn default() -> Self {
        Self {
            poll_interval_ms: DEFAULT_WATCH_POLL_INTERVAL_MS,
            debounce_ms: DEFAULT_WATCH_DEBOUNCE_MS,
        }
    }
}

/// Notification delivered by [`crate::CredentialsFileStore::watch_shape`]
/// (`index.ts:692-740,950-970`).
///
/// Secret hygiene: carries ONLY the non-secret shape projection
/// ([`ValidatedCredentialsDocument`], whose `Debug` prints counts only) or a
/// code-only [`CredentialsHostErrorCode`] — never raw secret values, document
/// text, or full filesystem paths.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ShapeWatchEvent {
    /// Credentials document changed and stabilized (including deletion -> empty
    /// projection, and recreation -> populated projection).
    Changed(ValidatedCredentialsDocument),
    /// Reload failed (e.g. invalid syntax/schema, insecure `0o077` mode,
    /// symlink, oversize, or IO failure); last-good baseline is preserved.
    Error(CredentialsHostErrorCode),
}

/// Boxed observer callback type for [`crate::CredentialsFileStore::watch_shape`].
pub type ShapeWatchCallback = Box<dyn Fn(ShapeWatchEvent) + Send + Sync>;

/// Explicit consuming handle for a live credentials shape watcher
/// (`index.ts:724-740`, Blood `ownership.txt:39-48` Invariant #4).
///
/// Call [`Self::close`] to stop the polling thread, join it, and guarantee
/// strictly zero subsequent callback invocations. Dropping without calling
/// `close` performs defensive stop + join teardown.
///
/// `Debug` exposes only `active`, `poll_interval_ms`, and `debounce_ms`.
#[must_use = "ShapeWatchHandle must be explicitly closed via close(self) to stop watching and join the watcher thread"]
pub struct ShapeWatchHandle {
    stop: Arc<StopSignal>,
    thread: Option<JoinHandle<()>>,
    poll_interval_ms: u64,
    debounce_ms: u64,
}

impl ShapeWatchHandle {
    /// Consume this handle, stop observation, and join the polling thread.
    ///
    /// Once `close(self)` returns, zero further [`ShapeWatchEvent`] callbacks
    /// will be delivered (`index.ts:724-740` quiesce projection).
    pub fn close(mut self) {
        self.stop_and_join();
    }

    fn stop_and_join(&mut self) {
        self.stop.request_stop();
        if let Some(handle) = self.thread.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for ShapeWatchHandle {
    fn drop(&mut self) {
        self.stop_and_join();
    }
}

impl fmt::Debug for ShapeWatchHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ShapeWatchHandle")
            .field("active", &self.thread.is_some())
            .field("poll_interval_ms", &self.poll_interval_ms)
            .field("debounce_ms", &self.debounce_ms)
            .finish()
    }
}

/// Validate [`ShapeWatchOptions`] against Bar v2 poll and debounce bounds.
pub fn validate_watch_options(
    options: ShapeWatchOptions,
    location: &'static str,
) -> Result<(), CredentialsHostError> {
    if options.poll_interval_ms < MIN_WATCH_POLL_INTERVAL_MS {
        return Err(CredentialsHostError::new(
            CredentialsHostErrorCode::InvalidPath,
            format!("poll_interval_ms >= {MIN_WATCH_POLL_INTERVAL_MS}"),
            format!("poll_interval_ms={}", options.poll_interval_ms),
            location,
            "configure poll_interval_ms within 10..=60000 ms",
        ));
    }
    if options.poll_interval_ms > MAX_WATCH_POLL_INTERVAL_MS {
        return Err(CredentialsHostError::new(
            CredentialsHostErrorCode::LimitExceeded,
            format!("poll_interval_ms <= {MAX_WATCH_POLL_INTERVAL_MS}"),
            format!("poll_interval_ms={}", options.poll_interval_ms),
            location,
            "configure poll_interval_ms within 10..=60000 ms",
        ));
    }
    if options.debounce_ms > MAX_WATCH_DEBOUNCE_MS {
        return Err(CredentialsHostError::new(
            CredentialsHostErrorCode::LimitExceeded,
            format!("debounce_ms <= {MAX_WATCH_DEBOUNCE_MS}"),
            format!("debounce_ms={}", options.debounce_ms),
            location,
            "configure debounce_ms within 0..=60000 ms",
        ));
    }
    Ok(())
}

/// One-way SHA-256 + byte-length fingerprint used for unchanged/self-write
/// suppression without retaining raw secret text in memory.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct ContentFingerprint {
    sha256: [u8; 32],
    byte_len: u64,
}

impl ContentFingerprint {
    pub(crate) fn of(bytes: &[u8]) -> Self {
        Self {
            sha256: sha256_digest(bytes),
            byte_len: bytes.len() as u64,
        }
    }
}

/// Shared baseline state between [`crate::CredentialsFileStore`] and one active
/// watcher thread so `store.write_shape` suppresses self-write notifications
/// (`index.ts:648-652,819,883`).
pub(crate) struct WatcherBaseline {
    state: Mutex<BaselineState>,
}

struct BaselineState {
    last_good: Option<ContentFingerprint>,
    pending_self_write: Option<ContentFingerprint>,
}

impl WatcherBaseline {
    pub(crate) fn new(initial: Option<ContentFingerprint>) -> Self {
        Self {
            state: Mutex::new(BaselineState {
                last_good: initial,
                pending_self_write: None,
            }),
        }
    }

    pub(crate) fn begin_self_write(&self, fp: ContentFingerprint) {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.pending_self_write = Some(fp);
    }

    pub(crate) fn commit_self_write(&self, fp: ContentFingerprint) {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.last_good = Some(fp);
        guard.pending_self_write = None;
    }

    pub(crate) fn abort_self_write(&self) {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.pending_self_write = None;
    }

    fn matches_present(&self, fp: ContentFingerprint) -> bool {
        let guard = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.last_good == Some(fp) || guard.pending_self_write == Some(fp)
    }

    fn is_absent(&self) -> bool {
        let guard = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.last_good.is_none()
    }

    fn set_last_good(&self, next: Option<ContentFingerprint>) {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.last_good = next;
    }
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

    /// Sleep for up to `interval`, waking immediately if [`Self::request_stop`] is called.
    /// Returns `true` when stopped, `false` when the interval elapsed.
    fn wait_interval(&self, interval: Duration) -> bool {
        let Some(deadline) = Instant::now().checked_add(interval) else {
            return self.is_stopped();
        };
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

struct ReadyLatch {
    ready: Mutex<bool>,
    cv: Condvar,
}

impl ReadyLatch {
    fn new() -> Self {
        Self {
            ready: Mutex::new(false),
            cv: Condvar::new(),
        }
    }

    fn mark_ready(&self) {
        let mut guard = self
            .ready
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *guard = true;
        self.cv.notify_all();
    }

    fn wait_ready(&self) {
        let mut guard = self
            .ready
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        while !*guard {
            guard = self
                .cv
                .wait(guard)
                .unwrap_or_else(|poisoned| poisoned.into_inner());
        }
    }
}

struct ReadyGuard {
    latch: Arc<ReadyLatch>,
    signaled: bool,
}

impl ReadyGuard {
    fn new(latch: Arc<ReadyLatch>) -> Self {
        Self {
            latch,
            signaled: false,
        }
    }

    fn signal(&mut self) {
        if !self.signaled {
            self.signaled = true;
            self.latch.mark_ready();
        }
    }
}

impl Drop for ReadyGuard {
    fn drop(&mut self) {
        self.signal();
    }
}

#[derive(Clone, PartialEq, Eq)]
enum RawProbeState {
    Absent,
    Present(ContentFingerprint),
    Error(CredentialsHostErrorCode),
}

struct WatcherLoop {
    path: PathBuf,
    max_document_bytes: usize,
    json_limits: JsonLimits,
    poll_interval: Duration,
    debounce: Duration,
    baseline: Arc<WatcherBaseline>,
    stop: Arc<StopSignal>,
    callback: ShapeWatchCallback,
    pending: Option<(RawProbeState, Instant)>,
    last_settled_error_state: Option<RawProbeState>,
    last_emitted_error_code: Option<CredentialsHostErrorCode>,
}

impl WatcherLoop {
    fn step(&mut self) -> Duration {
        if self.stop.is_stopped() {
            return Duration::ZERO;
        }

        let location =
            "harness-credentials-local-host::watch::poll (credentials-local/src/index.ts:692-740,950-970)";
        let probe_res = probe_raw_bytes(&self.path, self.max_document_bytes, location);
        let raw_state = match &probe_res {
            Ok(None) => RawProbeState::Absent,
            Ok(Some((_, fp))) => RawProbeState::Present(*fp),
            Err(err) => RawProbeState::Error(err.code),
        };

        // Check whether current disk state already matches settled last-good baseline.
        match &raw_state {
            RawProbeState::Absent if self.baseline.is_absent() => {
                self.pending = None;
                self.last_settled_error_state = None;
                self.last_emitted_error_code = None;
                return self.poll_interval;
            }
            RawProbeState::Present(fp) if self.baseline.matches_present(*fp) => {
                self.pending = None;
                self.last_settled_error_state = None;
                self.last_emitted_error_code = None;
                return self.poll_interval;
            }
            _ => {}
        }

        // Skip re-parsing/re-emitting when an already-reported broken state is unchanged.
        if self.last_settled_error_state.as_ref() == Some(&raw_state) {
            self.pending = None;
            return self.poll_interval;
        }

        // Apply write-settle debounce (`awaitWriteFinish.stabilityThreshold = debounceMs`).
        if !self.debounce.is_zero() {
            let now = Instant::now();
            match &self.pending {
                Some((prev_state, since)) if prev_state == &raw_state => {
                    let elapsed = now.saturating_duration_since(*since);
                    if elapsed < self.debounce {
                        let remaining = self.debounce.saturating_sub(elapsed);
                        return self
                            .poll_interval
                            .min(remaining.max(Duration::from_millis(1)));
                    }
                    self.pending = None;
                }
                _ => {
                    self.pending = Some((raw_state, now));
                    return self
                        .poll_interval
                        .min(self.debounce.max(Duration::from_millis(1)));
                }
            }
        }

        // Stabilized change -> reconcile and notify.
        if self.stop.is_stopped() {
            return Duration::ZERO;
        }
        self.reconcile(probe_res, location);
        self.poll_interval
    }

    fn reconcile(
        &mut self,
        probe_res: Result<Option<(Vec<u8>, ContentFingerprint)>, CredentialsHostError>,
        location: &'static str,
    ) {
        match probe_res {
            Ok(None) => {
                self.last_settled_error_state = None;
                self.last_emitted_error_code = None;
                if !self.baseline.is_absent() {
                    self.baseline.set_last_good(None);
                    self.deliver(ShapeWatchEvent::Changed(
                        ValidatedCredentialsDocument::empty(),
                    ));
                }
            }
            Ok(Some((bytes, fp))) => {
                if self.baseline.matches_present(fp) {
                    self.last_settled_error_state = None;
                    self.last_emitted_error_code = None;
                    return;
                }
                let parsed = parse_and_validate_bytes(
                    bytes,
                    self.max_document_bytes,
                    self.json_limits,
                    location,
                );
                match parsed {
                    Ok(doc) => {
                        self.last_settled_error_state = None;
                        self.last_emitted_error_code = None;
                        self.baseline.set_last_good(Some(fp));
                        self.deliver(ShapeWatchEvent::Changed(doc));
                    }
                    Err(err) => {
                        // Preserve last-good baseline without updating fingerprint (`index.ts:959-967`).
                        self.last_settled_error_state = Some(RawProbeState::Present(fp));
                        if self.last_emitted_error_code != Some(err.code) {
                            self.last_emitted_error_code = Some(err.code);
                            self.deliver(ShapeWatchEvent::Error(err.code));
                        }
                    }
                }
            }
            Err(err) => {
                // Preserve last-good baseline without updating fingerprint.
                self.last_settled_error_state = Some(RawProbeState::Error(err.code));
                if self.last_emitted_error_code != Some(err.code) {
                    self.last_emitted_error_code = Some(err.code);
                    self.deliver(ShapeWatchEvent::Error(err.code));
                }
            }
        }
    }

    fn deliver(&self, event: ShapeWatchEvent) {
        if self.stop.is_stopped() {
            return;
        }
        // Isolate callback panics so the watcher thread is never poisoned and
        // continues observing subsequent changes until explicitly closed.
        let _ = catch_unwind(AssertUnwindSafe(|| {
            (self.callback)(event);
        }));
    }
}

pub(crate) fn spawn_shape_watcher(
    path: PathBuf,
    max_document_bytes: usize,
    json_limits: JsonLimits,
    options: ShapeWatchOptions,
    baseline: Arc<WatcherBaseline>,
    callback: ShapeWatchCallback,
    location: &'static str,
) -> Result<ShapeWatchHandle, CredentialsHostError> {
    let stop = Arc::new(StopSignal::new());
    let thread_stop = Arc::clone(&stop);
    let ready = Arc::new(ReadyLatch::new());
    let thread_ready = Arc::clone(&ready);

    let poll_interval = Duration::from_millis(options.poll_interval_ms);
    let debounce = Duration::from_millis(options.debounce_ms);

    let handle = thread::Builder::new()
        .name("harness-cred-watch".to_owned())
        .spawn(move || {
            let mut ready_guard = ReadyGuard::new(thread_ready);
            let mut watcher = WatcherLoop {
                path,
                max_document_bytes,
                json_limits,
                poll_interval,
                debounce,
                baseline,
                stop: Arc::clone(&thread_stop),
                callback,
                pending: None,
                last_settled_error_state: None,
                last_emitted_error_code: None,
            };

            // Ready reconcile pass closes the race between `loadInitial` and
            // watcher startup (`index.ts:710-715`).
            let mut next_wait = watcher.step();
            ready_guard.signal();

            while !thread_stop.wait_interval(next_wait) {
                if thread_stop.is_stopped() {
                    break;
                }
                next_wait = watcher.step();
            }
        })
        .map_err(|err| {
            CredentialsHostError::from_io(
                "spawn credentials shape watcher thread",
                &err,
                location,
                "check system thread limits and retry",
            )
        })?;

    ready.wait_ready();

    Ok(ShapeWatchHandle {
        stop,
        thread: Some(handle),
        poll_interval_ms: options.poll_interval_ms,
        debounce_ms: options.debounce_ms,
    })
}

/// Pure-`std` streaming FIPS 180-4 SHA-256 hasher used solely for one-way
/// content and entry fingerprinting (zero third-party deps, `#![forbid(unsafe_code)]`).
///
/// Clears its internal 64-byte block buffer on [`Self::finalize`] and [`Drop`]
/// (best-effort in safe Rust) so secret fragments do not linger on the stack.
pub(crate) struct Sha256Hasher {
    h: [u32; 8],
    buf: [u8; 64],
    buf_len: usize,
    total_bytes: u64,
}

impl Sha256Hasher {
    pub(crate) fn new() -> Self {
        Self {
            h: [
                0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c,
                0x1f83d9ab, 0x5be0cd19,
            ],
            buf: [0u8; 64],
            buf_len: 0,
            total_bytes: 0,
        }
    }

    pub(crate) fn update(&mut self, mut data: &[u8]) {
        self.total_bytes = self.total_bytes.wrapping_add(data.len() as u64);
        if self.buf_len > 0 {
            let space = 64usize.saturating_sub(self.buf_len);
            let take = space.min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == 64 {
                let block = self.buf;
                sha256_compress(&mut self.h, &block);
                self.buf_len = 0;
            }
        }
        while data.len() >= 64 {
            let (head, rest) = data.split_at(64);
            let mut block = [0u8; 64];
            block.copy_from_slice(head);
            sha256_compress(&mut self.h, &block);
            data = rest;
        }
        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buf_len = data.len();
        }
    }

    pub(crate) fn finalize(mut self) -> [u8; 32] {
        let bit_len = self.total_bytes.wrapping_mul(8);
        let rem_len = self.buf_len;
        let mut pad = [0u8; 128];
        pad[..rem_len].copy_from_slice(&self.buf[..rem_len]);
        pad[rem_len] = 0x80;
        let total_pad_len = if rem_len < 56 { 64 } else { 128 };
        pad[total_pad_len - 8..total_pad_len].copy_from_slice(&bit_len.to_be_bytes());

        let mut first = [0u8; 64];
        first.copy_from_slice(&pad[..64]);
        sha256_compress(&mut self.h, &first);
        if total_pad_len == 128 {
            let mut second = [0u8; 64];
            second.copy_from_slice(&pad[64..128]);
            sha256_compress(&mut self.h, &second);
            second.fill(0);
            std::hint::black_box(&second);
        }

        first.fill(0);
        pad.fill(0);
        std::hint::black_box(&first);
        std::hint::black_box(&pad);

        let mut out = [0u8; 32];
        for (idx, word) in self.h.iter().enumerate() {
            let base = idx.saturating_mul(4);
            out[base..base + 4].copy_from_slice(&word.to_be_bytes());
        }
        out
    }
}

impl Drop for Sha256Hasher {
    fn drop(&mut self) {
        self.buf.fill(0);
        std::hint::black_box(&self.buf);
    }
}

fn sha256_compress(h: &mut [u32; 8], block: &[u8; 64]) {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];

    let mut w = [0u32; 64];
    for i in 0..16usize {
        let base = i.saturating_mul(4);
        w[i] = u32::from_be_bytes([
            block[base],
            block[base + 1],
            block[base + 2],
            block[base + 3],
        ]);
    }
    for i in 16..64 {
        let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
        let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16]
            .wrapping_add(s0)
            .wrapping_add(w[i - 7])
            .wrapping_add(s1);
    }

    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = *h;
    for i in 0..64 {
        let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
        let ch = (e & f) ^ ((!e) & g);
        let temp1 = hh
            .wrapping_add(s1)
            .wrapping_add(ch)
            .wrapping_add(K[i])
            .wrapping_add(w[i]);
        let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
        let maj = (a & b) ^ (a & c) ^ (b & c);
        let temp2 = s0.wrapping_add(maj);

        hh = g;
        g = f;
        f = e;
        e = d.wrapping_add(temp1);
        d = c;
        c = b;
        b = a;
        a = temp1.wrapping_add(temp2);
    }

    h[0] = h[0].wrapping_add(a);
    h[1] = h[1].wrapping_add(b);
    h[2] = h[2].wrapping_add(c);
    h[3] = h[3].wrapping_add(d);
    h[4] = h[4].wrapping_add(e);
    h[5] = h[5].wrapping_add(f);
    h[6] = h[6].wrapping_add(g);
    h[7] = h[7].wrapping_add(hh);
}

/// Pure-`std` FIPS 180-4 SHA-256 digest used solely for one-way content
/// fingerprinting (zero third-party deps, `#![forbid(unsafe_code)]`).
fn sha256_digest(data: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256Hasher::new();
    hasher.update(data);
    hasher.finalize()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(bytes: &[u8]) -> String {
        let mut out = String::with_capacity(bytes.len() * 2);
        for b in bytes {
            use std::fmt::Write as _;
            let _ = write!(&mut out, "{b:02x}");
        }
        out
    }

    #[test]
    fn sha256_matches_nist_vectors() {
        assert_eq!(
            hex(&sha256_digest(b"")),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            hex(&sha256_digest(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            hex(&sha256_digest(
                b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
            )),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
    }
}
