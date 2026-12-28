//! Local subprocess provider (`LocalSubprocess`), POSIX process-group termination, and
//! bounded tail-keep output collection with optional full-stream spill files.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/subprocess/subprocess-local/src/index.ts` (`LocalSubprocessRuntime`)
//!   - `upstream/dsh/packages/subprocess/subprocess-local/src/spawn.ts:154-499`
//!     (`validateSubprocessSpec`, `killGroup`, `bindManagedProcess`, `spawnSubprocess`)
//!   - `upstream/dsh/packages/subprocess/subprocess-local/src/output.ts:105-305` (`OutputCollector`
//!     bounded tail retention, lazy exclusive spill file, spill cap discard, offset `readFrom`,
//!     `seal`, `finalize`)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/ownership.txt:39-48` (`#[must_use]` + consuming `close(self)` on
//!     `LocalSubprocessHandle`, Invariant #4)
//!   - `upstream/blood-guide/effects.txt:5-23` (I/O isolated in `harness-exec` provider layer;
//!     `harness-core` retains zero ambient side effects, Invariant #3)
//! - **Own design (`own-design`)**:
//!   - Pure-`std` synchronous provider: `CommandExt::process_group(0)` places each Unix child in
//!     its own process group (`pgid == pid`), with direct `extern "C" kill(-pgid, sig)` delivering
//!     `SIGTERM -> grace_ms -> SIGKILL` without any third-party `libc` crate.
//!   - Linux `process_group_alive` (`M2-011`, Gemini Advisory `dba6411`): after `kill(-pgid, 0)`
//!     reports the group exists, scans `/proc/<pid>/stat` (splitting after the last `')'` to
//!     tolerate spaces/parentheses in `comm`) and treats groups whose remaining members are all
//!     in `Z`/`X` state as exited; unreadable/unparseable `/proc` falls back conservatively to
//!     the `kill(-pgid, 0)` result.
//!   - Dedicated lightweight monitor thread per spawned handle coordinates `try_wait()`, abort
//!     polling, grace escalation, post-exit collect pipe drain, and process-group quiescence.

use std::collections::{BTreeMap, VecDeque};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::PathBuf;
use std::process::{Child, ChildStderr, ChildStdin, ChildStdout, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, Weak};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::subprocess::{
    child_env, resolve_executable, spawn_with_etxtbsy_retry, subprocess_spawn_failure,
    CollectedOutput, SubprocessError, SubprocessErrorCode, SubprocessOutcome, SubprocessOutputMode,
    SubprocessOutputRead, SubprocessOutputReader, SubprocessSpawnSpec, SubprocessStdinMode,
    MAX_TIMER_DELAY_MS,
};

#[cfg(unix)]
mod unix_signal {
    #[cfg(target_os = "linux")]
    use std::fs;
    use std::io;

    // SAFETY: POSIX `kill(2)` is provided by the platform libc linked into every Rust `std`
    // binary on Unix targets. `pid_t` and signal numbers are `i32` (`c_int`) across Linux,
    // macOS, and BSD Unix targets.
    extern "C" {
        fn kill(pid: i32, sig: i32) -> i32;
    }

    pub const SIGHUP: i32 = 1;
    pub const SIGINT: i32 = 2;
    pub const SIGQUIT: i32 = 3;
    pub const SIGABRT: i32 = 6;
    pub const SIGKILL: i32 = 9;
    pub const SIGPIPE: i32 = 13;
    pub const SIGTERM: i32 = 15;

    // POSIX `ESRCH` (no such process / process group) is 3 on Linux, macOS, and BSD.
    const ESRCH: i32 = 3;

    /// Parsed subset of Linux `/proc/<pid>/stat` needed for process-group liveness checks.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(crate) struct ProcStatSummary {
        pub state: char,
        pub pgrp: i32,
    }

    /// Failure mode when reading one `/proc/<pid>/stat` file.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(crate) enum ProcReadIssue {
        /// Process exited concurrently (`ENOENT`/`ESRCH`); safe to ignore.
        Vanished,
        /// Unexpected I/O or permission error; caller must fall back conservatively.
        Unreadable,
    }

    /// Outcome of scanning `/proc` for live (non-`Z`/non-`X`) members of a process group.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(crate) enum ProcGroupProbe {
        /// At least one non-`Z`/non-`X` process belongs to `pgid`.
        LiveMemberFound,
        /// Every process observed in `pgid` is in `Z` (zombie) or `X` (dead) state.
        OnlyDeadOrZombieMembers,
        /// Readable `/proc` entries contained no process belonging to `pgid`.
        NoMembersSeen,
        /// `/proc` could not be read or parsed reliably; fall back to `kill(-pgid, 0)`.
        Indeterminate,
    }

    /// Parse `state` (field 3) and `pgrp` (field 5) from one Linux `/proc/<pid>/stat` line.
    ///
    /// Splits strictly after the last `')'` so process names (`comm`) containing spaces,
    /// newlines, or nested parentheses are handled without misaligning subsequent fields.
    pub(crate) fn parse_proc_stat(content: &str) -> Option<ProcStatSummary> {
        let lparen = content.find('(')?;
        let rparen = content.rfind(')')?;
        if rparen <= lparen {
            return None;
        }
        let pid: i32 = content[..lparen].trim().parse().ok()?;
        if pid <= 0 {
            return None;
        }
        let after = &content[rparen + 1..];
        let mut fields = after.split_ascii_whitespace();
        let state_str = fields.next()?;
        let mut chars = state_str.chars();
        let state = chars.next()?;
        if chars.next().is_some() {
            return None;
        }
        let _ppid: i32 = fields.next()?.parse().ok()?;
        let pgrp: i32 = fields.next()?.parse().ok()?;
        Some(ProcStatSummary { state, pgrp })
    }

    /// Returns `true` for Linux zombie (`Z`) or dead (`X`) process states.
    pub(crate) const fn is_dead_or_zombie_state(state: char) -> bool {
        matches!(state, 'Z' | 'X')
    }

    /// Classify a process group's liveness from a sequence of `/proc/<pid>/stat` samples.
    ///
    /// - Any live (non-`Z`/`X`) member in `pgid` immediately yields `LiveMemberFound`.
    /// - If every observed member in `pgid` is `Z` or `X` and no parse/read error occurred,
    ///   yields `OnlyDeadOrZombieMembers`.
    /// - If `/proc` yielded no parseable entries or encountered an unreadable/malformed stat
    ///   without finding a live member, yields `Indeterminate` so the caller falls back to
    ///   `kill(-pgid, 0)` and never falsely declares a live group dead.
    pub(crate) fn classify_proc_group<'a>(
        pgid: i32,
        entries: impl IntoIterator<Item = Result<&'a str, ProcReadIssue>>,
    ) -> ProcGroupProbe {
        let mut saw_any_parsed = false;
        let mut saw_group_member = false;
        let mut had_error = false;

        for entry in entries {
            match entry {
                Ok(raw) => match parse_proc_stat(raw) {
                    Some(stat) => {
                        saw_any_parsed = true;
                        if stat.pgrp == pgid {
                            saw_group_member = true;
                            if !is_dead_or_zombie_state(stat.state) {
                                return ProcGroupProbe::LiveMemberFound;
                            }
                        }
                    }
                    None => {
                        had_error = true;
                    }
                },
                Err(ProcReadIssue::Vanished) => {}
                Err(ProcReadIssue::Unreadable) => {
                    had_error = true;
                }
            }
        }

        if had_error || !saw_any_parsed {
            ProcGroupProbe::Indeterminate
        } else if saw_group_member {
            ProcGroupProbe::OnlyDeadOrZombieMembers
        } else {
            ProcGroupProbe::NoMembersSeen
        }
    }

    #[cfg(target_os = "linux")]
    fn probe_proc_group_linux(pgid: i32) -> ProcGroupProbe {
        let Ok(read_dir) = fs::read_dir("/proc") else {
            return ProcGroupProbe::Indeterminate;
        };

        let mut samples: Vec<Result<String, ProcReadIssue>> = Vec::new();
        for entry in read_dir {
            let Ok(entry) = entry else {
                samples.push(Err(ProcReadIssue::Unreadable));
                continue;
            };
            let name = entry.file_name();
            let Some(name_str) = name.to_str() else {
                continue;
            };
            if name_str.is_empty() || !name_str.bytes().all(|b| b.is_ascii_digit()) {
                continue;
            }
            let stat_path = entry.path().join("stat");
            match fs::read_to_string(&stat_path) {
                Ok(content) => samples.push(Ok(content)),
                Err(err)
                    if err.kind() == io::ErrorKind::NotFound
                        || err.raw_os_error() == Some(ESRCH) =>
                {
                    samples.push(Err(ProcReadIssue::Vanished));
                }
                Err(_) => samples.push(Err(ProcReadIssue::Unreadable)),
            }
        }

        classify_proc_group(
            pgid,
            samples.iter().map(|item| match item {
                Ok(s) => Ok(s.as_str()),
                Err(issue) => Err(*issue),
            }),
        )
    }

    /// Raw `kill(-pgid, 0)` existence check (`true` unless `ESRCH`).
    fn kill_group_exists(pgid_i32: i32) -> bool {
        // SAFETY: Signal `0` performs an existence/permission check only and sends no signal;
        // `-pgid_i32 < -1` targets only the child's dedicated process group.
        let rc = unsafe { kill(-pgid_i32, 0) };
        if rc == 0 {
            return true;
        }
        let err = io::Error::last_os_error();
        err.raw_os_error() != Some(ESRCH)
    }

    /// Deliver `sig` to the entire POSIX process group `-pgid`.
    pub fn kill_process_group(pgid: u32, sig: i32) -> io::Result<()> {
        let pgid_i32 = i32::try_from(pgid).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidInput, "process group id exceeds i32::MAX")
        })?;
        if pgid_i32 <= 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "process group id must be positive",
            ));
        }
        // SAFETY: `pgid_i32 > 0` guarantees `-pgid_i32 <= -1`; specifically, since the spawned
        // child pid is > 1 on Unix (pid 1 is init), `-pgid_i32 < -1` targets ONLY the child's
        // dedicated process group created by `CommandExt::process_group(0)` and never broadcasts
        // to all processes (`-1`) or signals the caller's own group (`0`).
        if pgid_i32 == 1 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "refusing to signal process group 1",
            ));
        }
        let rc = unsafe { kill(-pgid_i32, sig) };
        if rc == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }

    /// Check whether any live process remains in POSIX process group `pgid`.
    ///
    /// First checks `kill(-pgid, 0)`. On Linux, when `kill` reports the group exists, scans
    /// `/proc/<pid>/stat` to exclude zombie (`Z`) and dead (`X`) members left unreaped under
    /// non-reaping PID 1 containers (Gemini Advisory `dba6411`). Falls back to the `kill`
    /// result if `/proc` is unreadable or fails to parse. Non-Linux Unix behavior is unchanged.
    pub fn process_group_alive(pgid: u32) -> bool {
        let Ok(pgid_i32) = i32::try_from(pgid) else {
            return false;
        };
        if pgid_i32 <= 1 {
            return false;
        }
        if !kill_group_exists(pgid_i32) {
            return false;
        }
        #[cfg(target_os = "linux")]
        {
            match probe_proc_group_linux(pgid_i32) {
                ProcGroupProbe::LiveMemberFound => true,
                ProcGroupProbe::OnlyDeadOrZombieMembers => false,
                ProcGroupProbe::NoMembersSeen => kill_group_exists(pgid_i32),
                ProcGroupProbe::Indeterminate => true,
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            true
        }
    }

    /// Map a Unix signal number to its canonical POSIX signal name.
    pub fn signal_name(sig: i32) -> String {
        match sig {
            SIGHUP => "SIGHUP".to_owned(),
            SIGINT => "SIGINT".to_owned(),
            SIGQUIT => "SIGQUIT".to_owned(),
            SIGABRT => "SIGABRT".to_owned(),
            SIGKILL => "SIGKILL".to_owned(),
            SIGPIPE => "SIGPIPE".to_owned(),
            SIGTERM => "SIGTERM".to_owned(),
            other => format!("SIG{other}"),
        }
    }
}

static SPILL_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Spill storage configuration for one [`OutputCollector`]
/// (`upstream/dsh/packages/subprocess/subprocess-local/src/output.ts:18-26`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpillOptions {
    /// Whole-stream byte cap beyond which an incomplete spill file is discarded.
    pub max_bytes: usize,
    /// Directory receiving spill files.
    pub dir: PathBuf,
}

#[derive(Debug)]
struct CollectorInner {
    max_bytes: usize,
    label: String,
    spill: Option<SpillOptions>,
    chunks: VecDeque<Vec<u8>>,
    bytes: usize,
    dropped: bool,
    total: usize,
    spill_file: Option<File>,
    spill_path: Option<PathBuf>,
    spill_disabled: bool,
    sealed: bool,
}

impl CollectorInner {
    fn new(max_bytes: usize, label: String, spill: Option<SpillOptions>) -> Self {
        let spill_disabled = spill.is_none();
        Self {
            max_bytes,
            label,
            spill,
            chunks: VecDeque::new(),
            bytes: 0,
            dropped: false,
            total: 0,
            spill_file: None,
            spill_path: None,
            spill_disabled,
            sealed: false,
        }
    }

    fn push(&mut self, chunk: &[u8]) {
        if self.sealed || chunk.is_empty() {
            return;
        }
        self.total = self.total.saturating_add(chunk.len());
        let overflows = self.bytes.saturating_add(chunk.len()) > self.max_bytes;

        if !self.spill_disabled && (overflows || self.spill_file.is_some()) {
            if let Some(spill_opts) = self.spill.clone() {
                self.spill_all(&spill_opts, chunk);
            }
        }

        self.chunks.push_back(chunk.to_vec());
        self.bytes += chunk.len();

        while self.bytes > self.max_bytes {
            if self.max_bytes == 0 {
                self.chunks.clear();
                self.bytes = 0;
                self.dropped = true;
                break;
            }
            let excess = self.bytes - self.max_bytes;
            let front_len = self.chunks.front().map_or(0, Vec::len);
            if front_len <= excess {
                self.chunks.pop_front();
                self.bytes -= front_len;
            } else if let Some(front) = self.chunks.front_mut() {
                front.drain(..excess);
                self.bytes -= excess;
            }
            self.dropped = true;
        }
    }

    fn spill_all(&mut self, spill: &SpillOptions, chunk: &[u8]) {
        if self.total > spill.max_bytes {
            self.discard_spill();
            return;
        }

        if self.spill_file.is_none() {
            if let Err(_) = fs::create_dir_all(&spill.dir) {
                self.discard_spill();
                return;
            }
            let seq = SPILL_COUNTER.fetch_add(1, Ordering::Relaxed) + 1;
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos());
            let filename = format!(
                "dsh-subprocess-{}-{}-{:x}-{}.log",
                std::process::id(),
                seq,
                nanos,
                self.label
            );
            let path = spill.dir.join(filename);
            let mut opts = OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            let mut file = match opts.open(&path) {
                Ok(f) => f,
                Err(_) => {
                    self.discard_spill();
                    return;
                }
            };
            self.spill_path = Some(path);
            for prior in &self.chunks {
                if file.write_all(prior).is_err() {
                    drop(file);
                    self.discard_spill();
                    return;
                }
            }
            self.spill_file = Some(file);
        }

        if let Some(file) = self.spill_file.as_mut() {
            if file.write_all(chunk).is_err() {
                self.discard_spill();
            }
        }
    }

    fn discard_spill(&mut self) {
        self.spill_disabled = true;
        if let Some(file) = self.spill_file.take() {
            drop(file);
        }
        if let Some(path) = self.spill_path.take() {
            let _ = fs::remove_file(path);
        }
    }

    fn seal(&mut self) {
        self.sealed = true;
        if let Some(mut file) = self.spill_file.take() {
            if file.flush().is_err() {
                self.spill_path = None;
            }
        }
    }

    fn concat_retained(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.bytes);
        for c in &self.chunks {
            out.extend_from_slice(c);
        }
        out
    }

    fn read_from(&self, from_byte: usize) -> SubprocessOutputRead {
        let window_start = self.total.saturating_sub(self.bytes);
        let buf = self.concat_retained();
        let lossy = from_byte < window_start;
        let slice = if from_byte >= self.total {
            &[][..]
        } else if lossy {
            &buf[..]
        } else {
            let rel = (from_byte - window_start).min(buf.len());
            &buf[rel..]
        };
        SubprocessOutputRead {
            text: String::from_utf8_lossy(slice).into_owned(),
            next_offset: self.total,
            lossy,
            spill_path: self.spill_path.clone(),
        }
    }

    fn finalize(&mut self) -> CollectedOutput {
        self.seal();
        let buf = self.concat_retained();
        CollectedOutput {
            text: String::from_utf8_lossy(&buf).into_owned(),
            truncated: self.dropped,
            spill_path: self.spill_path.clone(),
        }
    }
}

/// Thread-safe, clonable handle to a bounded tail + spill [`OutputCollector`]
/// (`upstream/dsh/packages/subprocess/subprocess-local/src/output.ts:105-305`).
#[derive(Debug, Clone)]
pub struct OutputCollectorHandle {
    inner: Arc<Mutex<CollectorInner>>,
}

impl OutputCollectorHandle {
    /// Create a new bounded tail collector with optional spill storage.
    pub fn new(max_bytes: usize, label: impl Into<String>, spill: Option<SpillOptions>) -> Self {
        Self {
            inner: Arc::new(Mutex::new(CollectorInner::new(
                max_bytes,
                label.into(),
                spill,
            ))),
        }
    }

    /// Append raw stream bytes into the bounded tail (and spill file if overflowing).
    pub fn push(&self, chunk: &[u8]) {
        self.inner
            .lock()
            .expect("output collector mutex poisoned")
            .push(chunk);
    }

    /// Seal the collector and flush/close any open spill file. Idempotent.
    pub fn seal(&self) {
        self.inner
            .lock()
            .expect("output collector mutex poisoned")
            .seal();
    }

    /// Seal and project into a final [`CollectedOutput`].
    pub fn finalize(&self) -> CollectedOutput {
        self.inner
            .lock()
            .expect("output collector mutex poisoned")
            .finalize()
    }
}

impl SubprocessOutputReader for OutputCollectorHandle {
    fn read_from(&self, from_byte: usize) -> SubprocessOutputRead {
        self.inner
            .lock()
            .expect("output collector mutex poisoned")
            .read_from(from_byte)
    }
}

#[derive(Debug)]
struct ProcessState {
    terminate_requested: bool,
    terminated_at: Option<Instant>,
    sigkill_sent: bool,
    direct_exited: bool,
    direct_exited_at: Option<Instant>,
    direct_outcome: Option<SubprocessOutcome>,
    stdout_eof: bool,
    stderr_eof: bool,
    settled_outcome: Option<SubprocessOutcome>,
    range_empty: bool,
}

#[derive(Debug)]
struct ProcessShared {
    pid: u32,
    grace_ms: u64,
    state: Mutex<ProcessState>,
    cv: Condvar,
    stdout_collector: Option<OutputCollectorHandle>,
    stderr_collector: Option<OutputCollectorHandle>,
}

impl ProcessShared {
    fn terminate(&self) {
        let mut st = self.state.lock().expect("process state mutex poisoned");
        if st.range_empty || st.terminate_requested {
            return;
        }
        st.terminate_requested = true;
        st.terminated_at = Some(Instant::now());
        #[cfg(unix)]
        {
            let _ = unix_signal::kill_process_group(self.pid, unix_signal::SIGTERM);
        }
        self.cv.notify_all();
    }
}

/// Live local subprocess handle with bounded collected output readers, raw pipe accessors,
/// idempotent process-group termination, and bounded managed-range exit waiting
/// (`upstream/dsh/packages/subprocess/subprocess/src/types.ts:165-199`).
#[must_use = "subprocess handle should be awaited or explicitly closed/terminated"]
#[derive(Debug)]
pub struct LocalSubprocessHandle {
    shared: Arc<ProcessShared>,
    stdin: Mutex<Option<ChildStdin>>,
    stdout: Mutex<Option<ChildStdout>>,
    stderr: Mutex<Option<ChildStderr>>,
}

impl LocalSubprocessHandle {
    /// OS process identifier (also the POSIX process group leader ID on Unix).
    pub fn pid(&self) -> u32 {
        self.shared.pid
    }

    /// Take the raw piped `stdin`, present iff spawned with [`SubprocessStdinMode::Pipe`].
    pub fn take_stdin(&self) -> Option<ChildStdin> {
        self.stdin.lock().expect("stdin mutex poisoned").take()
    }

    /// Take the raw piped `stdout`, present iff spawned with [`SubprocessOutputMode::Pipe`].
    pub fn take_stdout(&self) -> Option<ChildStdout> {
        self.stdout.lock().expect("stdout mutex poisoned").take()
    }

    /// Take the raw piped `stderr`, present iff spawned with [`SubprocessOutputMode::Pipe`].
    pub fn take_stderr(&self) -> Option<ChildStderr> {
        self.stderr.lock().expect("stderr mutex poisoned").take()
    }

    /// Borrow the offset-based collected `stdout` reader, present iff spawned in collect mode.
    pub fn collected_stdout(&self) -> Option<OutputCollectorHandle> {
        self.shared.stdout_collector.clone()
    }

    /// Borrow the offset-based collected `stderr` reader, present iff spawned in collect mode.
    pub fn collected_stderr(&self) -> Option<OutputCollectorHandle> {
        self.shared.stderr_collector.clone()
    }

    /// Non-blocking check for the settled [`SubprocessOutcome`].
    pub fn outcome(&self) -> Option<SubprocessOutcome> {
        self.shared
            .state
            .lock()
            .expect("process state mutex poisoned")
            .settled_outcome
            .clone()
    }

    /// Block until the direct child settles and collected pipes finish draining (bounded by
    /// `grace_ms`), returning its [`SubprocessOutcome`].
    pub fn wait(&self) -> SubprocessOutcome {
        let mut st = self
            .shared
            .state
            .lock()
            .expect("process state mutex poisoned");
        while st.settled_outcome.is_none() {
            st = self
                .shared
                .cv
                .wait(st)
                .expect("process condvar wait poisoned");
        }
        st.settled_outcome.clone().expect("outcome verified Some")
    }

    /// Wait up to `timeout` for the settled [`SubprocessOutcome`].
    pub fn wait_timeout(&self, timeout: Duration) -> Option<SubprocessOutcome> {
        let deadline = Instant::now() + timeout;
        let mut st = self
            .shared
            .state
            .lock()
            .expect("process state mutex poisoned");
        while st.settled_outcome.is_none() {
            let now = Instant::now();
            if now >= deadline {
                return None;
            }
            let (guard, _) = self
                .shared
                .cv
                .wait_timeout(st, deadline.saturating_duration_since(now))
                .expect("process condvar wait_timeout poisoned");
            st = guard;
        }
        st.settled_outcome.clone()
    }

    /// Idempotently initiate managed-range termination (`SIGTERM` -> `grace_ms` -> `SIGKILL`
    /// on Unix process group `-pgid`; `child.kill()` on non-Unix).
    pub fn terminate(&self) {
        self.shared.terminate();
    }

    /// Wait until the entire managed range (direct child and all same-group descendants) is empty.
    ///
    /// Returns `true` when the range is empty, or `false` if `timeout` elapsed first.
    pub fn wait_for_exit(&self, timeout: Option<Duration>) -> bool {
        let deadline = timeout.map(|d| Instant::now() + d);
        let mut st = self
            .shared
            .state
            .lock()
            .expect("process state mutex poisoned");
        while !st.range_empty {
            match deadline {
                None => {
                    st = self
                        .shared
                        .cv
                        .wait(st)
                        .expect("process condvar wait poisoned");
                }
                Some(dl) => {
                    let now = Instant::now();
                    if now >= dl {
                        return false;
                    }
                    let (guard, _) = self
                        .shared
                        .cv
                        .wait_timeout(st, dl.saturating_duration_since(now))
                        .expect("process condvar wait_timeout poisoned");
                    st = guard;
                }
            }
        }
        true
    }

    /// Explicitly consume the handle (Blood Invariant #4): terminates the managed range if still
    /// alive, waits for settlement and bounded range exit, and returns the [`SubprocessOutcome`].
    pub fn close(self) -> SubprocessOutcome {
        if self.outcome().is_none() {
            self.terminate();
        }
        let outcome = self.wait();
        let _ = self.wait_for_exit(Some(Duration::from_millis(
            self.shared.grace_ms.saturating_add(500),
        )));
        outcome
    }
}

impl Drop for LocalSubprocessHandle {
    fn drop(&mut self) {
        // Defensive teardown prevents orphaned subprocesses if a caller drops a running handle.
        self.shared.terminate();
    }
}

/// Local subprocess provider implementing synchronous spawn, executable lookup, bounded
/// tail/spill collection, and POSIX process-group lifecycle management
/// (`upstream/dsh/packages/subprocess/subprocess-local/src/index.ts`).
#[derive(Debug)]
pub struct LocalSubprocess {
    spill_dir: Mutex<Option<PathBuf>>,
    live: Mutex<Vec<Weak<ProcessShared>>>,
}

impl Default for LocalSubprocess {
    fn default() -> Self {
        Self::new()
    }
}

impl LocalSubprocess {
    /// Create a [`LocalSubprocess`] provider using a lazily-created private spill directory in
    /// the OS temporary directory.
    pub fn new() -> Self {
        Self {
            spill_dir: Mutex::new(None),
            live: Mutex::new(Vec::new()),
        }
    }

    /// Create a [`LocalSubprocess`] provider writing spill files into `spill_dir`.
    pub fn with_spill_dir(spill_dir: impl Into<PathBuf>) -> Self {
        Self {
            spill_dir: Mutex::new(Some(spill_dir.into())),
            live: Mutex::new(Vec::new()),
        }
    }

    fn resolve_spill_dir(&self) -> PathBuf {
        let mut guard = self.spill_dir.lock().expect("spill_dir mutex poisoned");
        if let Some(dir) = guard.as_ref() {
            return dir.clone();
        }
        let seq = SPILL_COUNTER.fetch_add(1, Ordering::Relaxed) + 1;
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let dir = std::env::temp_dir().join(format!(
            "dsh-subprocess-{}-{}-{:x}",
            std::process::id(),
            seq,
            nanos
        ));
        let _ = fs::create_dir_all(&dir);
        *guard = Some(dir.clone());
        dir
    }

    /// Resolve one executable path using scrubbed parent env + optional explicit overrides.
    pub fn resolve_executable(
        &self,
        command: &str,
        explicit_env: Option<&BTreeMap<String, Option<String>>>,
    ) -> Result<PathBuf, SubprocessError> {
        resolve_executable(command, explicit_env)
    }

    /// Validate `spec` and spawn one managed local subprocess.
    pub fn spawn(&self, spec: SubprocessSpawnSpec) -> Result<LocalSubprocessHandle, SubprocessError> {
        validate_spawn_spec(&spec)?;

        let program = &spec.argv[0];
        let mut cmd = Command::new(program);
        cmd.args(&spec.argv[1..]);
        cmd.current_dir(&spec.cwd);
        cmd.env_clear();
        let env = child_env(&spec.env);
        cmd.envs(&env);

        match &spec.stdio.stdin {
            SubprocessStdinMode::Ignore => {
                cmd.stdin(Stdio::null());
            }
            SubprocessStdinMode::Pipe | SubprocessStdinMode::Data(_) => {
                cmd.stdin(Stdio::piped());
            }
        }
        match spec.stdio.stdout {
            SubprocessOutputMode::Inherit => {
                cmd.stdout(Stdio::inherit());
            }
            SubprocessOutputMode::Pipe | SubprocessOutputMode::Collect(_) => {
                cmd.stdout(Stdio::piped());
            }
        }
        match spec.stdio.stderr {
            SubprocessOutputMode::Inherit => {
                cmd.stderr(Stdio::inherit());
            }
            SubprocessOutputMode::Pipe | SubprocessOutputMode::Collect(_) => {
                cmd.stderr(Stdio::piped());
            }
        }

        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            cmd.process_group(0);
        }

        let mut child = spawn_with_etxtbsy_retry(&mut cmd)
            .map_err(|err| subprocess_spawn_failure(&err, program))?;
        let pid = child.id();

        // Batch stdin write + close (spawn a writer thread for non-empty data to prevent deadlock
        // when payload exceeds the OS pipe buffer before readers drain output).
        let exposed_stdin = match spec.stdio.stdin {
            SubprocessStdinMode::Ignore => None,
            SubprocessStdinMode::Pipe => child.stdin.take(),
            SubprocessStdinMode::Data(data) => {
                if let Some(mut stdin_pipe) = child.stdin.take() {
                    if !data.is_empty() {
                        thread::spawn(move || {
                            let _ = stdin_pipe.write_all(data.as_bytes());
                        });
                    }
                }
                None
            }
        };

        let mut stdout_collector = None;
        let mut exposed_stdout = None;
        let mut stdout_pipe_for_reader = None;
        match spec.stdio.stdout {
            SubprocessOutputMode::Inherit => {}
            SubprocessOutputMode::Pipe => {
                exposed_stdout = child.stdout.take();
            }
            SubprocessOutputMode::Collect(cfg) => {
                let spill = cfg.spill.map(|s| SpillOptions {
                    max_bytes: s.max_bytes,
                    dir: self.resolve_spill_dir(),
                });
                stdout_collector = Some(OutputCollectorHandle::new(cfg.max_bytes, "stdout", spill));
                stdout_pipe_for_reader = child.stdout.take();
            }
        }

        let mut stderr_collector = None;
        let mut exposed_stderr = None;
        let mut stderr_pipe_for_reader = None;
        match spec.stdio.stderr {
            SubprocessOutputMode::Inherit => {}
            SubprocessOutputMode::Pipe => {
                exposed_stderr = child.stderr.take();
            }
            SubprocessOutputMode::Collect(cfg) => {
                let spill = cfg.spill.map(|s| SpillOptions {
                    max_bytes: s.max_bytes,
                    dir: self.resolve_spill_dir(),
                });
                stderr_collector = Some(OutputCollectorHandle::new(cfg.max_bytes, "stderr", spill));
                stderr_pipe_for_reader = child.stderr.take();
            }
        }

        let shared = Arc::new(ProcessShared {
            pid,
            grace_ms: spec.grace_ms,
            state: Mutex::new(ProcessState {
                terminate_requested: false,
                terminated_at: None,
                sigkill_sent: false,
                direct_exited: false,
                direct_exited_at: None,
                direct_outcome: None,
                stdout_eof: stdout_pipe_for_reader.is_none(),
                stderr_eof: stderr_pipe_for_reader.is_none(),
                settled_outcome: None,
                range_empty: false,
            }),
            cv: Condvar::new(),
            stdout_collector: stdout_collector.clone(),
            stderr_collector: stderr_collector.clone(),
        });

        // Track live process for `terminate_all` without preventing drop.
        {
            let mut live = self.live.lock().expect("live processes mutex poisoned");
            live.retain(|w| w.strong_count() > 0);
            live.push(Arc::downgrade(&shared));
        }

        if let (Some(pipe), Some(collector)) = (stdout_pipe_for_reader, stdout_collector) {
            spawn_collect_reader(pipe, collector, Arc::clone(&shared), true);
        }
        if let (Some(pipe), Some(collector)) = (stderr_pipe_for_reader, stderr_collector) {
            spawn_collect_reader(pipe, collector, Arc::clone(&shared), false);
        }

        spawn_process_monitor(child, Arc::clone(&shared), spec.abort);

        Ok(LocalSubprocessHandle {
            shared,
            stdin: Mutex::new(exposed_stdin),
            stdout: Mutex::new(exposed_stdout),
            stderr: Mutex::new(exposed_stderr),
        })
    }

    /// Initiate termination on all currently live subprocesses spawned by this provider.
    pub fn terminate_all(&self) {
        let handles: Vec<Arc<ProcessShared>> = {
            let mut live = self.live.lock().expect("live processes mutex poisoned");
            live.retain(|w| w.strong_count() > 0);
            live.iter().filter_map(Weak::upgrade).collect()
        };
        for shared in handles {
            shared.terminate();
        }
    }
}

fn validate_spawn_spec(spec: &SubprocessSpawnSpec) -> Result<(), SubprocessError> {
    if spec.grace_ms == 0 || spec.grace_ms > MAX_TIMER_DELAY_MS {
        return Err(SubprocessError::invalid_argv(format!(
            "subprocess graceMs must be a positive number no greater than {MAX_TIMER_DELAY_MS}"
        )));
    }
    if spec
        .abort
        .as_ref()
        .is_some_and(|flag| flag.load(Ordering::SeqCst))
    {
        return Err(SubprocessError::new(
            SubprocessErrorCode::SpawnFailed,
            "aborted before spawn",
        ));
    }
    match spec.argv.first() {
        Some(program) if !program.is_empty() => {}
        _ => {
            return Err(SubprocessError::invalid_argv(
                "invalid argv: expected a non-empty program name at argv[0]",
            ));
        }
    }
    if !spec.cwd.exists() {
        return Err(SubprocessError::new(
            SubprocessErrorCode::SpawnNotFound,
            format!(
                "cannot start {:?}: working directory does not exist: {}",
                spec.argv[0],
                spec.cwd.display()
            ),
        ));
    }
    if !spec.cwd.is_dir() {
        return Err(SubprocessError::new(
            SubprocessErrorCode::SpawnFailed,
            format!(
                "cannot start {:?}: working directory is not a directory: {}",
                spec.argv[0],
                spec.cwd.display()
            ),
        ));
    }
    Ok(())
}

fn spawn_collect_reader<R: Read + Send + 'static>(
    mut reader: R,
    collector: OutputCollectorHandle,
    shared: Arc<ProcessShared>,
    is_stdout: bool,
) {
    thread::spawn(move || {
        let mut buf = [0u8; 8192];
        loop {
            match reader.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => collector.push(&buf[..n]),
                Err(_) => break,
            }
        }
        collector.seal();
        let mut st = shared.state.lock().expect("process state mutex poisoned");
        if is_stdout {
            st.stdout_eof = true;
        } else {
            st.stderr_eof = true;
        }
        shared.cv.notify_all();
    });
}

fn spawn_process_monitor(
    mut child: Child,
    shared: Arc<ProcessShared>,
    abort: Option<Arc<AtomicBool>>,
) {
    thread::spawn(move || {
        let grace = Duration::from_millis(shared.grace_ms);
        let poll_tick = Duration::from_millis(5);

        loop {
            // 1. Observe caller abort flag if supplied.
            if abort
                .as_ref()
                .is_some_and(|flag| flag.load(Ordering::SeqCst))
            {
                shared.terminate();
            }

            // 2. Drive termination escalation (SIGTERM -> grace -> SIGKILL on Unix; child.kill on non-Unix).
            {
                let mut st = shared.state.lock().expect("process state mutex poisoned");
                if st.terminate_requested && !st.range_empty {
                    #[cfg(unix)]
                    {
                        if st.terminated_at.is_none() {
                            st.terminated_at = Some(Instant::now());
                            if unix_signal::kill_process_group(shared.pid, unix_signal::SIGTERM)
                                .is_err()
                                && !st.direct_exited
                            {
                                let _ = child.kill();
                            }
                        } else if !st.sigkill_sent
                            && st.terminated_at.is_some_and(|t| t.elapsed() >= grace)
                        {
                            st.sigkill_sent = true;
                            if unix_signal::kill_process_group(shared.pid, unix_signal::SIGKILL)
                                .is_err()
                                && !st.direct_exited
                            {
                                let _ = child.kill();
                            }
                        }
                    }
                    #[cfg(not(unix))]
                    {
                        if !st.sigkill_sent && !st.direct_exited {
                            st.sigkill_sent = true;
                            let _ = child.kill();
                        }
                    }
                }
            }

            // 3. Poll direct child exit without holding state lock across OS syscall.
            let direct_exited_already = shared
                .state
                .lock()
                .expect("process state mutex poisoned")
                .direct_exited;
            if !direct_exited_already {
                match child.try_wait() {
                    Ok(Some(status)) => {
                        let outcome = exit_status_to_outcome(status);
                        let mut st = shared.state.lock().expect("process state mutex poisoned");
                        st.direct_exited = true;
                        st.direct_exited_at = Some(Instant::now());
                        st.direct_outcome = Some(outcome);
                        shared.cv.notify_all();
                    }
                    Ok(None) => {}
                    Err(_) => {
                        let mut st = shared.state.lock().expect("process state mutex poisoned");
                        st.direct_exited = true;
                        st.direct_exited_at = Some(Instant::now());
                        st.direct_outcome = Some(SubprocessOutcome {
                            exit_code: None,
                            signal: None,
                        });
                        shared.cv.notify_all();
                    }
                }
            }

            // 4. Settle direct outcome once collected pipes drain or grace_ms elapses, and check
            //    whether the managed process range is completely empty (probing `/proc` outside
            //    the state mutex so concurrent callers of `terminate()`/`wait()` never stall).
            let need_group_probe = {
                let mut st = shared.state.lock().expect("process state mutex poisoned");
                if st.direct_exited && st.settled_outcome.is_none() {
                    let streams_done = st.stdout_eof && st.stderr_eof;
                    let drain_expired = st
                        .direct_exited_at
                        .is_some_and(|exited_at| exited_at.elapsed() >= grace);
                    if streams_done || drain_expired {
                        if let Some(c) = &shared.stdout_collector {
                            c.seal();
                        }
                        if let Some(c) = &shared.stderr_collector {
                            c.seal();
                        }
                        st.settled_outcome = st.direct_outcome.clone();
                        shared.cv.notify_all();
                    }
                }
                st.direct_exited && !st.range_empty
            };

            if need_group_probe {
                #[cfg(unix)]
                let group_alive = unix_signal::process_group_alive(shared.pid);
                #[cfg(not(unix))]
                let group_alive = false;

                if !group_alive {
                    let mut st = shared.state.lock().expect("process state mutex poisoned");
                    st.range_empty = true;
                    shared.cv.notify_all();
                }
            }

            let done = {
                let st = shared.state.lock().expect("process state mutex poisoned");
                st.settled_outcome.is_some() && st.range_empty
            };

            if done {
                break;
            }

            let st = shared.state.lock().expect("process state mutex poisoned");
            let _ = shared
                .cv
                .wait_timeout(st, poll_tick)
                .expect("process condvar wait_timeout poisoned");
        }
    });
}

fn exit_status_to_outcome(status: ExitStatus) -> SubprocessOutcome {
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        if let Some(sig) = status.signal() {
            return SubprocessOutcome {
                exit_code: None,
                signal: Some(unix_signal::signal_name(sig)),
            };
        }
    }
    SubprocessOutcome {
        exit_code: status.code(),
        signal: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::subprocess::{
        SubprocessCollect, SubprocessOutputMode, SubprocessSpillConfig, SubprocessStdio,
        SubprocessStdinMode,
    };

    struct TempDirGuard {
        path: PathBuf,
    }

    impl TempDirGuard {
        fn new(tag: &str) -> Self {
            let seq = SPILL_COUNTER.fetch_add(1, Ordering::Relaxed) + 1;
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let path = std::env::temp_dir().join(format!(
                "harness-exec-local-{tag}-{}-{seq}-{nanos:x}",
                std::process::id()
            ));
            fs::create_dir_all(&path).unwrap();
            Self { path }
        }
    }

    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    fn collect_stdio(stdin: SubprocessStdinMode, max_bytes: usize, spill_max: Option<usize>) -> SubprocessStdio {
        let mode = SubprocessOutputMode::Collect(SubprocessCollect {
            max_bytes,
            spill: spill_max.map(|m| SubprocessSpillConfig { max_bytes: m }),
        });
        SubprocessStdio {
            stdin,
            stdout: mode,
            stderr: mode,
            control: None,
        }
    }

    #[test]
    fn spawn_validates_argv_grace_cwd_and_pre_abort() {
        let tmp = TempDirGuard::new("validate");
        let proc_svc = LocalSubprocess::with_spill_dir(tmp.path.join("spills"));

        // Empty argv
        let err = proc_svc
            .spawn(SubprocessSpawnSpec {
                argv: vec![],
                cwd: tmp.path.clone(),
                stdio: collect_stdio(SubprocessStdinMode::Ignore, 1024, None),
                grace_ms: 500,
                abort: None,
                env: BTreeMap::new(),
            })
            .unwrap_err();
        assert_eq!(err.code, SubprocessErrorCode::InvalidArgv);

        // Zero grace_ms
        let err = proc_svc
            .spawn(SubprocessSpawnSpec {
                argv: vec!["echo".into()],
                cwd: tmp.path.clone(),
                stdio: collect_stdio(SubprocessStdinMode::Ignore, 1024, None),
                grace_ms: 0,
                abort: None,
                env: BTreeMap::new(),
            })
            .unwrap_err();
        assert_eq!(err.code, SubprocessErrorCode::InvalidArgv);

        // Missing cwd
        let err = proc_svc
            .spawn(SubprocessSpawnSpec {
                argv: vec!["echo".into()],
                cwd: tmp.path.join("does-not-exist"),
                stdio: collect_stdio(SubprocessStdinMode::Ignore, 1024, None),
                grace_ms: 500,
                abort: None,
                env: BTreeMap::new(),
            })
            .unwrap_err();
        assert_eq!(err.code, SubprocessErrorCode::SpawnNotFound);

        // Pre-aborted flag
        let aborted = Arc::new(AtomicBool::new(true));
        let err = proc_svc
            .spawn(SubprocessSpawnSpec {
                argv: vec!["echo".into()],
                cwd: tmp.path.clone(),
                stdio: collect_stdio(SubprocessStdinMode::Ignore, 1024, None),
                grace_ms: 500,
                abort: Some(aborted),
                env: BTreeMap::new(),
            })
            .unwrap_err();
        assert_eq!(err.code, SubprocessErrorCode::SpawnFailed);
    }

    #[cfg(unix)]
    #[test]
    fn spawn_echo_nonzero_and_stdin_data_capture() {
        let tmp = TempDirGuard::new("basic");
        let proc_svc = LocalSubprocess::with_spill_dir(tmp.path.join("spills"));

        // 1. echo -> exit 0 + stdout captured
        let handle = proc_svc
            .spawn(SubprocessSpawnSpec {
                argv: vec!["/bin/sh".into(), "-c".into(), "echo hello-world".into()],
                cwd: tmp.path.clone(),
                stdio: collect_stdio(SubprocessStdinMode::Ignore, 4096, None),
                grace_ms: 500,
                abort: None,
                env: BTreeMap::new(),
            })
            .unwrap();
        let outcome = handle.wait();
        assert_eq!(outcome.exit_code, Some(0));
        assert_eq!(outcome.signal, None);
        let out = handle.collected_stdout().unwrap().read_from(0);
        assert_eq!(out.text, "hello-world\n");
        assert!(!out.lossy);
        assert!(out.spill_path.is_none());
        let _ = handle.close();

        // 2. non-zero exit + stderr capture
        let handle = proc_svc
            .spawn(SubprocessSpawnSpec {
                argv: vec!["/bin/sh".into(), "-c".into(), "echo boom >&2; exit 42".into()],
                cwd: tmp.path.clone(),
                stdio: collect_stdio(SubprocessStdinMode::Ignore, 4096, None),
                grace_ms: 500,
                abort: None,
                env: BTreeMap::new(),
            })
            .unwrap();
        let outcome = handle.wait();
        assert_eq!(outcome.exit_code, Some(42));
        assert_eq!(outcome.signal, None);
        assert_eq!(handle.collected_stderr().unwrap().read_from(0).text, "boom\n");
        let _ = handle.close();

        // 3. stdin Data fed to cat
        let payload = "line-1\nline-2\n";
        let handle = proc_svc
            .spawn(SubprocessSpawnSpec {
                argv: vec!["cat".into()],
                cwd: tmp.path.clone(),
                stdio: collect_stdio(SubprocessStdinMode::Data(payload.to_owned()), 4096, None),
                grace_ms: 500,
                abort: None,
                env: BTreeMap::new(),
            })
            .unwrap();
        let outcome = handle.wait();
        assert_eq!(outcome.exit_code, Some(0));
        assert_eq!(handle.collected_stdout().unwrap().read_from(0).text, payload);
        let _ = handle.close();

        // 4. Pipe mode exposes raw stdout
        let handle = proc_svc
            .spawn(SubprocessSpawnSpec {
                argv: vec!["/bin/sh".into(), "-c".into(), "printf raw-pipe".into()],
                cwd: tmp.path.clone(),
                stdio: SubprocessStdio {
                    stdin: SubprocessStdinMode::Ignore,
                    stdout: SubprocessOutputMode::Pipe,
                    stderr: SubprocessOutputMode::Inherit,
                    control: None,
                },
                grace_ms: 500,
                abort: None,
                env: BTreeMap::new(),
            })
            .unwrap();
        let mut raw_stdout = handle.take_stdout().expect("pipe stdout");
        let mut raw_text = String::new();
        raw_stdout.read_to_string(&mut raw_text).unwrap();
        assert_eq!(raw_text, "raw-pipe");
        assert_eq!(handle.close().exit_code, Some(0));
    }

    #[test]
    fn collector_tail_truncation_offset_reads_and_spill_cap() {
        let tmp = TempDirGuard::new("collector");
        let spill_dir = tmp.path.join("spills");

        // 1. Tail truncation + spill within cap + non-consuming offset reads
        let collector = OutputCollectorHandle::new(
            10,
            "stdout",
            Some(SpillOptions {
                max_bytes: 100,
                dir: spill_dir.clone(),
            }),
        );
        collector.push(b"012345");
        let r1 = collector.read_from(0);
        assert_eq!(r1.text, "012345");
        assert_eq!(r1.next_offset, 6);
        assert!(!r1.lossy);
        assert!(r1.spill_path.is_none());

        // Incremental read does not repeat prior bytes
        collector.push(b"6789");
        let r2 = collector.read_from(r1.next_offset);
        assert_eq!(r2.text, "6789");
        assert_eq!(r2.next_offset, 10);
        assert!(!r2.lossy);

        // Overflow tail (total 20, tail holds last 10: "abcdefghij"), spills all 20 bytes
        collector.push(b"abcdefghij");
        let r_from_prev = collector.read_from(r2.next_offset);
        assert_eq!(r_from_prev.text, "abcdefghij");
        assert_eq!(r_from_prev.next_offset, 20);
        assert!(!r_from_prev.lossy);
        let spill_path = r_from_prev.spill_path.clone().expect("spill file created");

        // Independent reader from offset 0 sees lossy=true and retained tail
        let r_from_zero = collector.read_from(0);
        assert!(r_from_zero.lossy);
        assert_eq!(r_from_zero.text, "abcdefghij");
        assert_eq!(r_from_zero.next_offset, 20);

        let final_out = collector.finalize();
        assert!(final_out.truncated);
        assert_eq!(final_out.text, "abcdefghij");
        assert_eq!(final_out.spill_path.as_ref(), Some(&spill_path));
        assert_eq!(fs::read_to_string(&spill_path).unwrap(), "0123456789abcdefghij");

        // 2. Exceeding spill cap discards & deletes spill file while keeping tail
        let capped = OutputCollectorHandle::new(
            8,
            "stdout",
            Some(SpillOptions {
                max_bytes: 20,
                dir: spill_dir,
            }),
        );
        capped.push(b"123456789012345"); // 15 bytes -> spills
        let mid = capped.read_from(0);
        let created_spill = mid.spill_path.clone().expect("spill exists under cap");
        assert!(created_spill.exists());

        capped.push(b"ABCDEFGHIJ"); // total 25 > 20 -> spill discarded & unlinked
        let after = capped.finalize();
        assert!(after.truncated);
        assert!(after.spill_path.is_none());
        assert!(!created_spill.exists(), "discarded spill file must be deleted");
        assert_eq!(after.text, "CDEFGHIJ");
    }

    #[cfg(unix)]
    #[test]
    fn spawn_collect_tail_truncation_spills_full_stream_and_drops_over_cap_spill() {
        let tmp = TempDirGuard::new("spawn-spill");
        let proc_svc = LocalSubprocess::with_spill_dir(tmp.path.join("spills"));

        // 1. Spawn producing 200 bytes with max_bytes=20 and spill cap=500
        let handle = proc_svc
            .spawn(SubprocessSpawnSpec {
                argv: vec![
                    "/bin/sh".into(),
                    "-c".into(),
                    "i=0; while [ $i -lt 20 ]; do printf '0123456789'; i=$((i+1)); done".into(),
                ],
                cwd: tmp.path.clone(),
                stdio: collect_stdio(SubprocessStdinMode::Ignore, 20, Some(500)),
                grace_ms: 500,
                abort: None,
                env: BTreeMap::new(),
            })
            .unwrap();
        let outcome = handle.wait();
        assert_eq!(outcome.exit_code, Some(0));
        let reader = handle.collected_stdout().unwrap();
        let read = reader.read_from(0);
        assert!(read.lossy);
        assert_eq!(read.text.len(), 20);
        assert_eq!(read.text, "01234567890123456789");
        assert_eq!(read.next_offset, 200);
        let spill = read.spill_path.expect("spill file must exist within cap");
        assert_eq!(fs::read_to_string(&spill).unwrap().len(), 200);
        // Subsequent read from next_offset returns empty, non-lossy delta
        let r2 = reader.read_from(read.next_offset);
        assert!(r2.text.is_empty());
        assert!(!r2.lossy);
        let _ = handle.close();

        // 2. Spawn producing 200 bytes with spill cap=50 -> spill discarded & removed
        let handle = proc_svc
            .spawn(SubprocessSpawnSpec {
                argv: vec![
                    "/bin/sh".into(),
                    "-c".into(),
                    "i=0; while [ $i -lt 20 ]; do printf 'abcdefghij'; i=$((i+1)); done".into(),
                ],
                cwd: tmp.path.clone(),
                stdio: collect_stdio(SubprocessStdinMode::Ignore, 20, Some(50)),
                grace_ms: 500,
                abort: None,
                env: BTreeMap::new(),
            })
            .unwrap();
        assert_eq!(handle.wait().exit_code, Some(0));
        let read = handle.collected_stdout().unwrap().read_from(0);
        assert!(read.lossy);
        assert_eq!(read.text, "abcdefghijabcdefghij");
        assert!(read.spill_path.is_none(), "over-cap spill must be discarded");
        let _ = handle.close();
    }

    #[cfg(unix)]
    #[test]
    fn terminate_kills_sleep_and_grandchild_process_group_and_escalates_sigkill() {
        let tmp = TempDirGuard::new("terminate");
        let proc_svc = LocalSubprocess::with_spill_dir(tmp.path.join("spills"));

        // 1. Basic sleep 30 terminated promptly with signal outcome
        let start = Instant::now();
        let handle = proc_svc
            .spawn(SubprocessSpawnSpec {
                argv: vec!["sleep".into(), "30".into()],
                cwd: tmp.path.clone(),
                stdio: collect_stdio(SubprocessStdinMode::Ignore, 1024, None),
                grace_ms: 150,
                abort: None,
                env: BTreeMap::new(),
            })
            .unwrap();
        thread::sleep(Duration::from_millis(30));
        handle.terminate();
        handle.terminate(); // idempotent
        assert!(
            handle.wait_for_exit(Some(Duration::from_secs(3))),
            "terminated sleep 30 must exit within bounded time"
        );
        let outcome = handle.wait();
        assert!(outcome.exit_code.is_none());
        assert!(
            outcome.signal.is_some(),
            "expected signal termination, got {outcome:?}"
        );
        assert!(start.elapsed() < Duration::from_secs(5));
        let _ = handle.close();

        // 2. Grandchild in same process group (`sh -c 'sleep 30 & wait'`) terminated together
        let start = Instant::now();
        let handle = proc_svc
            .spawn(SubprocessSpawnSpec {
                argv: vec!["/bin/sh".into(), "-c".into(), "sleep 30 & wait".into()],
                cwd: tmp.path.clone(),
                stdio: collect_stdio(SubprocessStdinMode::Ignore, 1024, None),
                grace_ms: 150,
                abort: None,
                env: BTreeMap::new(),
            })
            .unwrap();
        thread::sleep(Duration::from_millis(60));
        handle.terminate();
        assert!(
            handle.wait_for_exit(Some(Duration::from_secs(3))),
            "grandchild process group must terminate without hanging for 30s"
        );
        assert!(start.elapsed() < Duration::from_secs(5));
        let _ = handle.close();

        // 3. Process trapping SIGTERM gets escalated to SIGKILL after grace_ms
        let start = Instant::now();
        let handle = proc_svc
            .spawn(SubprocessSpawnSpec {
                argv: vec![
                    "/bin/sh".into(),
                    "-c".into(),
                    "trap '' TERM; sleep 30".into(),
                ],
                cwd: tmp.path.clone(),
                stdio: collect_stdio(SubprocessStdinMode::Ignore, 1024, None),
                grace_ms: 120,
                abort: None,
                env: BTreeMap::new(),
            })
            .unwrap();
        thread::sleep(Duration::from_millis(50));
        handle.terminate();
        assert!(
            handle.wait_for_exit(Some(Duration::from_secs(3))),
            "SIGTERM-trapping process must be SIGKILLed after grace"
        );
        let outcome = handle.wait();
        assert_eq!(outcome.signal.as_deref(), Some("SIGKILL"));
        assert!(start.elapsed() < Duration::from_secs(5));
        let _ = handle.close();
    }

    #[cfg(unix)]
    #[test]
    fn proc_stat_parser_handles_spaces_parens_and_zombie_dead_states() {
        use unix_signal::{parse_proc_stat, ProcStatSummary};

        // Standard single-word comm
        assert_eq!(
            parse_proc_stat("1234 (sleep) S 100 1234 1234 0 -1 4194304\n"),
            Some(ProcStatSummary {
                state: 'S',
                pgrp: 1234,
            })
        );

        // comm containing spaces and nested/unbalanced parentheses + Zombie state
        assert_eq!(
            parse_proc_stat("5678 (my (weird) proc ) name) Z 1 5000 5000 0 -1\n"),
            Some(ProcStatSummary {
                state: 'Z',
                pgrp: 5000,
            })
        );

        // comm containing spaces + Dead ('X') state
        assert_eq!(
            parse_proc_stat("999 (worker thread 2) X 1 5000 5000\n"),
            Some(ProcStatSummary {
                state: 'X',
                pgrp: 5000,
            })
        );

        // Running state ('R') with negative-free ppid/pgrp
        assert_eq!(
            parse_proc_stat("42 (a b (c)) R 10 42 42\n"),
            Some(ProcStatSummary {
                state: 'R',
                pgrp: 42,
            })
        );

        // Malformed inputs fail cleanly with None
        assert_eq!(parse_proc_stat(""), None);
        assert_eq!(parse_proc_stat("1234 no-parens S 1 1234"), None);
        assert_eq!(parse_proc_stat("1234 (only-open S 1 1234"), None);
        assert_eq!(parse_proc_stat("0 (zero-pid) S 1 1234"), None);
        assert_eq!(parse_proc_stat("1234 (bad-state) ZZ 1 1234"), None);
        assert_eq!(parse_proc_stat("1234 (missing-pgrp) S 1"), None);
        assert_eq!(parse_proc_stat("1234 (non-numeric-pgrp) S 1 abc"), None);
    }

    #[cfg(unix)]
    #[test]
    fn proc_group_classifier_marks_zombie_only_groups_dead_and_falls_back_on_errors() {
        use unix_signal::{classify_proc_group, ProcGroupProbe, ProcReadIssue};

        // 1. Group containing only Z and X members (alongside unrelated live processes) -> dead
        let zombie_only = [
            Ok("1 (init) S 0 1 1"),
            Ok("400 (grandchild (1)) Z 1 300 300"),
            Ok("401 (grandchild 2) X 1 300 300"),
            Ok("500 (other-live) R 1 500 500"),
            Err(ProcReadIssue::Vanished),
        ];
        assert_eq!(
            classify_proc_group(300, zombie_only),
            ProcGroupProbe::OnlyDeadOrZombieMembers
        );

        // 2. Group with a zombie AND a live member -> alive
        let mixed = [
            Ok("400 (zombie child) Z 1 300 300"),
            Ok("401 (still alive) S 1 300 300"),
        ];
        assert_eq!(
            classify_proc_group(300, mixed),
            ProcGroupProbe::LiveMemberFound
        );

        // 3. Live member found even if another unrelated stat was unreadable -> alive
        let live_with_error = [
            Err(ProcReadIssue::Unreadable),
            Ok("401 (still alive) R 1 300 300"),
        ];
        assert_eq!(
            classify_proc_group(300, live_with_error),
            ProcGroupProbe::LiveMemberFound
        );

        // 4. Zombie member + malformed or unreadable stat -> Indeterminate (fallback to kill)
        let zombie_with_corrupt = [
            Ok("400 (zombie) Z 1 300 300"),
            Ok("corrupt-stat-line"),
        ];
        assert_eq!(
            classify_proc_group(300, zombie_with_corrupt),
            ProcGroupProbe::Indeterminate
        );
        let zombie_with_unreadable = [
            Ok("400 (zombie) Z 1 300 300"),
            Err(ProcReadIssue::Unreadable),
        ];
        assert_eq!(
            classify_proc_group(300, zombie_with_unreadable),
            ProcGroupProbe::Indeterminate
        );

        // 5. Empty /proc (e.g. unmounted) -> Indeterminate (fallback to kill)
        let empty: [Result<&str, ProcReadIssue>; 0] = [];
        assert_eq!(
            classify_proc_group(300, empty),
            ProcGroupProbe::Indeterminate
        );

        // 6. Readable /proc with no members in target pgid -> NoMembersSeen
        let no_members = [Ok("1 (init) S 0 1 1")];
        assert_eq!(
            classify_proc_group(300, no_members),
            ProcGroupProbe::NoMembersSeen
        );
    }

    #[cfg(unix)]
    #[test]
    fn process_group_alive_reports_true_for_live_group_and_false_after_exit() {
        let tmp = TempDirGuard::new("pg-alive");
        let proc_svc = LocalSubprocess::with_spill_dir(tmp.path.join("spills"));
        let handle = proc_svc
            .spawn(SubprocessSpawnSpec {
                argv: vec!["sleep".into(), "30".into()],
                cwd: tmp.path.clone(),
                stdio: collect_stdio(SubprocessStdinMode::Ignore, 1024, None),
                grace_ms: 150,
                abort: None,
                env: BTreeMap::new(),
            })
            .unwrap();
        let pgid = handle.pid();
        assert!(
            unix_signal::process_group_alive(pgid),
            "live spawned process group must be reported alive"
        );
        let _ = handle.close();
        assert!(
            !unix_signal::process_group_alive(pgid),
            "terminated and closed process group must be reported dead"
        );
    }
}
