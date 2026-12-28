//! Stdio child-process MCP transport with scrubbed parent env, bounded NDJSON reader,
//! explicit `close(self)` teardown, and non-blocking `Drop` fallback.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/mcp/mcp-client/src/transport.ts:15-49` (`buildChildEnv` reusing
//!     `scrubbedParentEnv` + explicit `config.env`; `StdioClientTransport` spawn params)
//!   - `upstream/dsh/packages/mcp/mcp-client/src/types.ts:18-24` (`McpCloseResult`)
//!   - `upstream/dsh/packages/mcp/mcp-client/src/generation.ts:95-118` (bounded close budget
//!     reporting `closeConfirmed` independently from `cleanupError`)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/ownership.txt:39-48` & `AGENTS.md` §4 Invariant #4 (`#[must_use]`
//!     + consuming `close(self)` to prevent orphaned child processes)
//!   - `upstream/blood-guide/effects.txt:5-23` (all subprocess/pipe I/O isolated inside
//!     `harness-mcp::transport`; `harness-core` remains zero ambient I/O)
//!   - `AGENTS.md` §5, §6 (env values and frame payloads never enter errors or logs)
//! - **Own design (`own-design`)**:
//!   - Pure-`std` zero-`unsafe` stdio transport: a dedicated reader thread reads bounded NDJSON
//!     lines from child stdout into a bounded `mpsc::sync_channel` (default capacity
//!     [`DEFAULT_TRANSPORT_CHANNEL_CAPACITY`]) so client requests wait via exact
//!     `recv_timeout(remaining)` deadlines without busy-polling or unbounded buffering.
//!   - Overflow policy (M2-batch10 Advisory A2): once the bounded `sync_channel` reaches capacity,
//!     the stdout reader thread applies **blocking backpressure** (`SyncSender::send`), capping
//!     in-process unread frames without silently discarding JSON-RPC responses. Both
//!     [`StdioTransport::close`] and `Drop` explicitly drop the receiver (`rx.take()`) **before**
//!     joining the reader thread so a stalled `send()` unblocks immediately with `SendError` and
//!     teardown never hangs.
//!   - A lightweight stderr drain thread prevents child deadlock when a server writes verbose
//!     diagnostics to stderr, recording only byte count (never logging unredacted stderr text).
//!   - `close(self)` drops stdin (EOF) and `rx` (unblocking backpressured reader), polls
//!     `try_wait()` for a short grace slice, escalates to `child.kill()` + bounded `try_wait()`
//!     within `close_timeout_ms`, and waits for I/O threads within the remaining budget.
//!   - `Drop` fallback is strictly non-blocking (`stdin` + `rx` drop + best-effort `child.kill()`
//!     + `child.try_wait()`, never blocking on `wait()` or `thread.join()`).

use std::collections::BTreeMap;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError, TryRecvError};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use harness_exec::{
    build_child_env as exec_build_child_env, scrubbed_env_from, scrubbed_parent_env,
};

use crate::config::StdioConfig;
use crate::deadline::Deadline;
use crate::error::{McpError, McpLocalErrorCode, McpToolErrorCode};
use crate::jsonrpc::JsonRpcMessage;

/// Maximum bounded retries when `Command::spawn` fails with `ETXTBSY`
/// (`io::ErrorKind::ExecutableFileBusy`), e.g. under concurrent fork/exec of a freshly written
/// script (M2-batch14 P1-3).
const MAX_ETXTBSY_SPAWN_ATTEMPTS: usize = 50;
/// Sleep between `ETXTBSY` spawn retry attempts (M2-batch14 P1-3).
const ETXTBSY_RETRY_DELAY: Duration = Duration::from_millis(10);

fn is_executable_file_busy(err: &io::Error) -> bool {
    if err.kind() == io::ErrorKind::ExecutableFileBusy {
        return true;
    }
    #[cfg(unix)]
    if err.raw_os_error() == Some(26) {
        return true;
    }
    false
}

fn spawn_with_etxtbsy_retry(cmd: &mut Command) -> io::Result<Child> {
    let mut attempt = 0usize;
    loop {
        match cmd.spawn() {
            Ok(child) => return Ok(child),
            Err(err) if is_executable_file_busy(&err) && attempt + 1 < MAX_ETXTBSY_SPAWN_ATTEMPTS => {
                attempt += 1;
                thread::sleep(ETXTBSY_RETRY_DELAY);
            }
            Err(err) => return Err(err),
        }
    }
}

/// Default bounded `mpsc::sync_channel` capacity for incoming stdout frames (M2-batch10 A2).
///
/// Once full, the stdout reader thread applies blocking backpressure until frames are consumed
/// or the transport is closed (dropping the receiver to unblock `send()` immediately).
pub const DEFAULT_TRANSPORT_CHANNEL_CAPACITY: usize = 256;

/// Transport closure and local cleanup result reported independently
/// (`upstream/dsh/packages/mcp/mcp-client/src/types.ts:19-24`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct McpCloseResult {
    /// True once child termination/reaping is confirmed (or no child remained).
    pub close_confirmed: bool,
    /// Present when cleanup failed or exceeded `close_timeout_ms`.
    pub cleanup_error: Option<String>,
}

/// Build child process environment by scrubbing parent env (dropping credential-shaped
/// `KEY`/`PASSWORD`/`SECRET`/`TOKEN` and `DSH_*` names via `harness-exec`) and merging explicit
/// `config.env` entries on top (`upstream/dsh/packages/mcp/mcp-client/src/transport.ts:20-22`).
pub fn build_child_env(extra: &BTreeMap<String, String>) -> BTreeMap<String, String> {
    let explicit: BTreeMap<String, Option<String>> = extra
        .iter()
        .map(|(k, v)| (k.clone(), Some(v.clone())))
        .collect();
    exec_build_child_env(scrubbed_parent_env(), &explicit)
}

/// Deterministic variant of [`build_child_env`] operating on an explicit ambient map (useful for
/// testing scrubbing without mutating global process environment).
pub fn build_child_env_from<I, K, V>(
    ambient: I,
    extra: &BTreeMap<String, String>,
) -> BTreeMap<String, String>
where
    I: IntoIterator<Item = (K, V)>,
    K: Into<String>,
    V: Into<String>,
{
    let explicit: BTreeMap<String, Option<String>> = extra
        .iter()
        .map(|(k, v)| (k.clone(), Some(v.clone())))
        .collect();
    exec_build_child_env(scrubbed_env_from(ambient), &explicit)
}

#[derive(Debug)]
enum FrameReadError {
    Oversized { max_bytes: usize },
    Io(io::ErrorKind),
}

#[derive(Debug)]
enum ReaderEvent {
    Frame(Vec<u8>),
    Error(FrameReadError),
    Eof,
}

/// Read one `\n`-delimited frame from `reader` without buffering more than `max_bytes` bytes.
///
/// Returns:
/// - `Ok(None)` on clean EOF with zero buffered bytes.
/// - `Ok(Some(bytes))` with trailing `\r`/`\n` stripped.
/// - `Err(FrameReadError::Oversized)` if a single line exceeds `max_bytes`.
fn read_line_bounded<R: BufRead>(
    reader: &mut R,
    max_bytes: usize,
) -> Result<Option<Vec<u8>>, FrameReadError> {
    let mut out = Vec::new();
    loop {
        let available = match reader.fill_buf() {
            Ok(buf) => buf,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(FrameReadError::Io(err.kind())),
        };
        if available.is_empty() {
            if out.is_empty() {
                return Ok(None);
            }
            if out.last() == Some(&b'\r') {
                out.pop();
            }
            return Ok(Some(out));
        }

        if let Some(nl_pos) = available.iter().position(|&b| b == b'\n') {
            let new_len = out.len().saturating_add(nl_pos);
            if new_len > max_bytes {
                let consume = nl_pos + 1;
                reader.consume(consume);
                return Err(FrameReadError::Oversized { max_bytes });
            }
            out.extend_from_slice(&available[..nl_pos]);
            reader.consume(nl_pos + 1);
            if out.last() == Some(&b'\r') {
                out.pop();
            }
            return Ok(Some(out));
        }

        let chunk_len = available.len();
        if out.len().saturating_add(chunk_len) > max_bytes {
            reader.consume(chunk_len);
            return Err(FrameReadError::Oversized { max_bytes });
        }
        out.extend_from_slice(available);
        reader.consume(chunk_len);
    }
}

/// Live stdio transport owning one MCP server child process and its NDJSON pipes.
///
/// Marked `#[must_use]` per Blood Invariant #4: callers must finalize with [`Self::close`].
/// If dropped without calling [`Self::close`], `Drop` performs a strictly non-blocking best-effort
/// `kill()` + `try_wait()` attempt so dropping can never hang.
#[must_use = "StdioTransport owns a child process and must be explicitly finalized with close(self)"]
pub struct StdioTransport {
    child: Option<Child>,
    pid: u32,
    stdin: Option<ChildStdin>,
    rx: Option<mpsc::Receiver<ReaderEvent>>,
    stdout_done: Arc<(Mutex<bool>, Condvar)>,
    stderr_done: Arc<(Mutex<bool>, Condvar)>,
    stdout_thread: Option<JoinHandle<()>>,
    stderr_thread: Option<JoinHandle<()>>,
    stderr_bytes: Arc<AtomicU64>,
    max_frame_bytes: usize,
    channel_capacity: usize,
    close_timeout_ms: u64,
    closed: bool,
}

impl StdioTransport {
    /// Spawn a child process configured by `config` with scrubbed parent environment, piped
    /// stdin/stdout/stderr, and [`DEFAULT_TRANSPORT_CHANNEL_CAPACITY`] bounded channel capacity
    /// (`upstream/dsh/packages/mcp/mcp-client/src/transport.ts:34-41`).
    pub fn spawn(config: &StdioConfig, max_frame_bytes: usize) -> Result<Self, McpError> {
        Self::spawn_with_capacity(config, max_frame_bytes, DEFAULT_TRANSPORT_CHANNEL_CAPACITY)
    }

    /// Spawn a child process with an explicit bounded `sync_channel` capacity (clamped to `>= 1`).
    pub fn spawn_with_capacity(
        config: &StdioConfig,
        max_frame_bytes: usize,
        channel_capacity: usize,
    ) -> Result<Self, McpError> {
        let channel_capacity = channel_capacity.max(1);
        let location =
            "harness-mcp::transport::StdioTransport::spawn (upstream: packages/mcp/mcp-client/src/transport.ts:34-41)";
        let env = build_child_env(&config.env);

        let mut cmd = Command::new(&config.command);
        cmd.args(&config.args);
        if let Some(cwd) = &config.cwd {
            cmd.current_dir(cwd);
        }
        cmd.env_clear();
        cmd.envs(&env);
        cmd.stdin(Stdio::piped());
        cmd.stdout(Stdio::piped());
        cmd.stderr(Stdio::piped());

        let mut child = spawn_with_etxtbsy_retry(&mut cmd).map_err(|err| {
            McpError::transport_io(
                format!("spawn stdio MCP server `{}`", config.server_name),
                format!("spawn failed (io_error_kind={:?})", err.kind()),
                location,
                "verify the configured command exists, is executable, and cwd is valid",
            )
        })?;

        let pid = child.id();
        let stdin = match child.stdin.take() {
            Some(s) => s,
            None => {
                reap_best_effort(&mut child);
                return Err(McpError::transport_io(
                    "piped child stdin",
                    "missing child stdin handle",
                    location,
                    "ensure child process stdin is piped",
                ));
            }
        };
        let stdout = match child.stdout.take() {
            Some(s) => s,
            None => {
                drop(stdin);
                reap_best_effort(&mut child);
                return Err(McpError::transport_io(
                    "piped child stdout",
                    "missing child stdout handle",
                    location,
                    "ensure child process stdout is piped",
                ));
            }
        };
        let stderr = child.stderr.take();

        let (tx, rx) = mpsc::sync_channel(channel_capacity);
        let stdout_done = Arc::new((Mutex::new(false), Condvar::new()));
        let stdout_done_clone = Arc::clone(&stdout_done);
        let stdout_thread = match thread::Builder::new()
            .name(format!("mcp-stdout-{}", config.server_name))
            .spawn(move || {
                let mut reader = BufReader::new(stdout);
                loop {
                    match read_line_bounded(&mut reader, max_frame_bytes) {
                        Ok(Some(line)) => {
                            if tx.send(ReaderEvent::Frame(line)).is_err() {
                                break;
                            }
                        }
                        Ok(None) => {
                            let _ = tx.send(ReaderEvent::Eof);
                            break;
                        }
                        Err(err) => {
                            let _ = tx.send(ReaderEvent::Error(err));
                            break;
                        }
                    }
                }
                signal_done(&stdout_done_clone);
            }) {
            Ok(handle) => handle,
            Err(err) => {
                drop(stdin);
                reap_best_effort(&mut child);
                return Err(McpError::transport_io(
                    "spawn stdout reader thread",
                    format!("thread spawn failed (io_error_kind={:?})", err.kind()),
                    location,
                    "check OS thread limits",
                ));
            }
        };

        let stderr_done = Arc::new((Mutex::new(false), Condvar::new()));
        let stderr_bytes = Arc::new(AtomicU64::new(0));
        let stderr_thread = if let Some(mut err_pipe) = stderr {
            let stderr_done_clone = Arc::clone(&stderr_done);
            let stderr_bytes_clone = Arc::clone(&stderr_bytes);
            match thread::Builder::new()
                .name(format!("mcp-stderr-{}", config.server_name))
                .spawn(move || {
                    let mut buf = [0u8; 4096];
                    loop {
                        match err_pipe.read(&mut buf) {
                            Ok(0) => break,
                            Ok(n) => {
                                stderr_bytes_clone.fetch_add(n as u64, Ordering::Relaxed);
                            }
                            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                            Err(_) => break,
                        }
                    }
                    signal_done(&stderr_done_clone);
                }) {
                Ok(handle) => Some(handle),
                Err(_) => {
                    signal_done(&stderr_done);
                    None
                }
            }
        } else {
            signal_done(&stderr_done);
            None
        };

        Ok(Self {
            child: Some(child),
            pid,
            stdin: Some(stdin),
            rx: Some(rx),
            stdout_done,
            stderr_done,
            stdout_thread: Some(stdout_thread),
            stderr_thread,
            stderr_bytes,
            max_frame_bytes,
            channel_capacity,
            close_timeout_ms: config.close_timeout_ms,
            closed: false,
        })
    }

    /// OS process id of the spawned child process.
    pub const fn child_pid(&self) -> u32 {
        self.pid
    }

    /// Bounded `sync_channel` capacity configured for incoming stdout frames.
    pub const fn channel_capacity(&self) -> usize {
        self.channel_capacity
    }

    /// Total bytes drained from child stderr (content is never logged or put in errors).
    pub fn stderr_bytes(&self) -> u64 {
        self.stderr_bytes.load(Ordering::Relaxed)
    }

    /// Write one encoded JSON-RPC 2.0 NDJSON line to the child's stdin and flush.
    pub fn send(&mut self, msg: &JsonRpcMessage) -> Result<(), McpError> {
        let location = "harness-mcp::transport::StdioTransport::send";
        let stdin = self.stdin.as_mut().ok_or_else(|| {
            McpError::local(
                McpLocalErrorCode::McpConnectionClosed,
                "open MCP stdin pipe",
                "MCP transport stdin already closed",
                location,
                "reconnect the MCP client before sending further requests",
            )
        })?;
        let line = msg.encode_ndjson_line()?;
        stdin.write_all(line.as_bytes()).map_err(|err| {
            McpError::local(
                McpLocalErrorCode::McpConnectionClosed,
                "writable MCP stdin pipe",
                format!("stdin write failed (io_error_kind={:?})", err.kind()),
                location,
                "verify the MCP server child process is still running",
            )
        })?;
        stdin.flush().map_err(|err| {
            McpError::local(
                McpLocalErrorCode::McpConnectionClosed,
                "flushable MCP stdin pipe",
                format!("stdin flush failed (io_error_kind={:?})", err.kind()),
                location,
                "verify the MCP server child process is still running",
            )
        })
    }

    /// Receive and strictly decode the next JSON-RPC 2.0 frame before `deadline` expires.
    pub fn recv(
        &mut self,
        deadline: &Deadline,
        operation: &str,
    ) -> Result<JsonRpcMessage, McpError> {
        let location = "harness-mcp::transport::StdioTransport::recv";
        let Some(remaining) = deadline.remaining() else {
            return Err(deadline.timeout_error(operation, location));
        };
        let Some(rx) = self.rx.as_ref() else {
            return Err(McpError::local(
                McpLocalErrorCode::McpConnectionClosed,
                format!("JSON-RPC frame for `{operation}`"),
                "MCP stdout reader channel closed",
                location,
                "reconnect the MCP client before receiving further responses",
            ));
        };
        match rx.recv_timeout(remaining) {
            Ok(event) => self.decode_event(event, location),
            Err(RecvTimeoutError::Timeout) => Err(deadline.timeout_error(operation, location)),
            Err(RecvTimeoutError::Disconnected) => Err(McpError::local(
                McpLocalErrorCode::McpConnectionClosed,
                format!("JSON-RPC frame for `{operation}`"),
                "MCP stdout reader channel closed",
                location,
                "verify the MCP server did not exit prematurely",
            )),
        }
    }

    /// Non-blocking poll for any already-buffered incoming frame (used to drain notifications).
    pub fn try_recv(&mut self) -> Result<Option<JsonRpcMessage>, McpError> {
        let location = "harness-mcp::transport::StdioTransport::try_recv";
        let Some(rx) = self.rx.as_ref() else {
            return Ok(None);
        };
        match rx.try_recv() {
            Ok(event) => self.decode_event(event, location).map(Some),
            Err(TryRecvError::Empty) => Ok(None),
            Err(TryRecvError::Disconnected) => Ok(None),
        }
    }

    fn decode_event(
        &self,
        event: ReaderEvent,
        location: &'static str,
    ) -> Result<JsonRpcMessage, McpError> {
        match event {
            ReaderEvent::Frame(bytes) => {
                JsonRpcMessage::decode_ndjson_bytes(&bytes, self.max_frame_bytes)
            }
            ReaderEvent::Error(FrameReadError::Oversized { max_bytes }) => Err(McpError::tool(
                McpToolErrorCode::McpInvalidResult,
                format!("NDJSON frame <= {max_bytes} bytes"),
                format!("incoming frame exceeded max_frame_bytes ({max_bytes})"),
                location,
                "reduce server response payload size or increase max_frame_bytes",
            )),
            ReaderEvent::Error(FrameReadError::Io(kind)) => Err(McpError::transport_io(
                "readable MCP stdout stream",
                format!("stdout read failed (io_error_kind={kind:?})"),
                location,
                "inspect MCP server health and OS pipe state",
            )),
            ReaderEvent::Eof => Err(McpError::local(
                McpLocalErrorCode::McpConnectionClosed,
                "JSON-RPC frame on stdout",
                "unexpected EOF from MCP server stdout",
                location,
                "verify the MCP server did not crash or exit before replying",
            )),
        }
    }

    /// Explicitly consume and shut down the stdio child process within `close_timeout_ms`
    /// (Blood Invariant #4; `upstream/dsh/packages/mcp/mcp-client/src/generation.ts:95-118`).
    ///
    /// Sequence:
    /// 1. Drop child `stdin` so cooperative servers observe EOF and exit cleanly.
    /// 2. Poll `child.try_wait()` for a short grace slice (`min(close_timeout_ms / 4, 150ms)`).
    /// 3. If still running, call `child.kill()` and poll `child.try_wait()` until reaped or
    ///    `close_timeout_ms` expires.
    /// 4. Wait for stdout/stderr background threads within the remaining deadline and join them.
    pub fn close(mut self) -> McpCloseResult {
        self.closed = true;
        let deadline = Deadline::from_timeout_ms(self.close_timeout_ms);

        // Step 1: Close stdin to signal clean shutdown AND drop rx immediately so a stdout reader
        // thread backpressured in `sync_channel::send` wakes with `SendError` and never blocks
        // teardown (M2-batch10 Advisory A2).
        let _ = self.stdin.take();
        let _ = self.rx.take();

        let mut close_confirmed = true;
        let mut cleanup_error: Option<String> = None;

        if let Some(mut child) = self.child.take() {
            // Step 2: Brief graceful exit window before escalating to SIGKILL.
            let grace_ms = (self.close_timeout_ms / 4).min(150);
            let grace_deadline = if grace_ms > 0 {
                Some(Deadline::from_timeout_ms(grace_ms))
            } else {
                None
            };

            let mut exited = poll_child_exit(&mut child, grace_deadline.as_ref());

            // Step 3: Force-kill and reap within the remaining close_timeout_ms budget.
            if !exited {
                if let Err(err) = child.kill() {
                    if err.kind() != io::ErrorKind::InvalidInput {
                        cleanup_error = Some(format!(
                            "MCP child kill failed (io_error_kind={:?})",
                            err.kind()
                        ));
                    }
                }
                exited = poll_child_exit(&mut child, Some(&deadline));
            }

            if !exited {
                close_confirmed = false;
                cleanup_error.get_or_insert_with(|| {
                    format!(
                        "MCP_TIMEOUT: child process did not exit within {} ms close budget",
                        self.close_timeout_ms
                    )
                });
            }
        }

        // Step 4: Bounded join of I/O threads so close() never hangs even if a grandchild
        // inherited stdout/stderr.
        if let Some(handle) = self.stdout_thread.take() {
            if wait_done(&self.stdout_done, &deadline) {
                let _ = handle.join();
            } else {
                cleanup_error.get_or_insert_with(|| {
                    "MCP_TIMEOUT: stdout reader thread did not finish within close budget"
                        .to_owned()
                });
            }
        }
        if let Some(handle) = self.stderr_thread.take() {
            if wait_done(&self.stderr_done, &deadline) {
                let _ = handle.join();
            } else {
                cleanup_error.get_or_insert_with(|| {
                    "MCP_TIMEOUT: stderr drain thread did not finish within close budget"
                        .to_owned()
                });
            }
        }

        McpCloseResult {
            close_confirmed,
            cleanup_error,
        }
    }
}

impl Drop for StdioTransport {
    /// Non-blocking fallback teardown if a caller dropped [`StdioTransport`] without calling
    /// [`StdioTransport::close`].
    ///
    /// Drops stdin and issues a best-effort non-blocking `child.kill()` + `child.try_wait()`.
    /// Never blocks on `child.wait()` or `thread.join()` so `Drop` cannot hang.
    fn drop(&mut self) {
        if self.closed {
            return;
        }
        self.closed = true;
        let _ = self.stdin.take();
        let _ = self.rx.take();
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.try_wait();
        }
    }
}

fn reap_best_effort(child: &mut Child) {
    let _ = child.kill();
    let dl = Deadline::from_timeout_ms(200);
    let _ = poll_child_exit(child, Some(&dl));
}

fn poll_child_exit(child: &mut Child, deadline: Option<&Deadline>) -> bool {
    loop {
        match child.try_wait() {
            Ok(Some(_)) => return true,
            Ok(None) => {}
            Err(_) => return false,
        }
        let Some(dl) = deadline else {
            return false;
        };
        let Some(remaining) = dl.remaining() else {
            return matches!(child.try_wait(), Ok(Some(_)));
        };
        thread::sleep(remaining.min(Duration::from_millis(5)));
    }
}

fn signal_done(pair: &(Mutex<bool>, Condvar)) {
    let (lock, cv) = pair;
    if let Ok(mut done) = lock.lock() {
        *done = true;
        cv.notify_all();
    }
}

fn wait_done(pair: &(Mutex<bool>, Condvar), deadline: &Deadline) -> bool {
    let (lock, cv) = pair;
    let Ok(mut done) = lock.lock() else {
        return false;
    };
    while !*done {
        let Some(remaining) = deadline.remaining() else {
            return false;
        };
        match cv.wait_timeout(done, remaining) {
            Ok((guard, _)) => done = guard,
            Err(_) => return false,
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn build_child_env_scrubs_sensitive_and_dsh_and_merges_explicit() {
        let ambient = vec![
            ("PATH", "/usr/bin:/bin"),
            ("HOME", "/home/test"),
            ("MY_API_KEY", "dummy-key"),
            ("SERVICE_SECRET", "dummy-secret"),
            ("AUTH_TOKEN", "dummy-token"),
            ("DB_PASSWORD", "dummy-pass"),
            ("DSH_STALE", "1"),
            ("dsh_lower", "2"),
        ];
        let mut extra = BTreeMap::new();
        extra.insert("EXPLICIT_OPT".to_owned(), "enabled".to_owned());
        extra.insert("PATH".to_owned(), "/custom/bin".to_owned());

        let env = build_child_env_from(ambient, &extra);
        assert_eq!(env.get("PATH").map(String::as_str), Some("/custom/bin"));
        assert_eq!(env.get("HOME").map(String::as_str), Some("/home/test"));
        assert_eq!(env.get("EXPLICIT_OPT").map(String::as_str), Some("enabled"));
        assert!(!env.contains_key("MY_API_KEY"));
        assert!(!env.contains_key("SERVICE_SECRET"));
        assert!(!env.contains_key("AUTH_TOKEN"));
        assert!(!env.contains_key("DB_PASSWORD"));
        assert!(!env.contains_key("DSH_STALE"));
        assert!(!env.contains_key("dsh_lower"));
    }

    #[test]
    fn read_line_bounded_enforces_limit_and_handles_crlf_and_eof() {
        let mut reader = Cursor::new(b"{\"a\":1}\r\n{\"b\":2}\n".to_vec());
        assert_eq!(
            read_line_bounded(&mut reader, 32).unwrap(),
            Some(b"{\"a\":1}".to_vec())
        );
        assert_eq!(
            read_line_bounded(&mut reader, 32).unwrap(),
            Some(b"{\"b\":2}".to_vec())
        );
        assert_eq!(read_line_bounded(&mut reader, 32).unwrap(), None);

        // Oversized line fails immediately without unbounded buffering
        let mut big = Cursor::new(b"0123456789abcdef0123456789\n".to_vec());
        match read_line_bounded(&mut big, 16) {
            Err(FrameReadError::Oversized { max_bytes: 16 }) => {}
            other => panic!("expected Oversized(16), got {other:?}"),
        }
    }

    #[test]
    fn executable_file_busy_classifier_only_matches_etxtbsy() {
        let busy = io::Error::from(io::ErrorKind::ExecutableFileBusy);
        assert!(is_executable_file_busy(&busy));
        #[cfg(unix)]
        {
            let raw_etxtbsy = io::Error::from_raw_os_error(26);
            assert!(is_executable_file_busy(&raw_etxtbsy));
        }
        assert!(!is_executable_file_busy(&io::Error::from(
            io::ErrorKind::NotFound
        )));
        assert!(!is_executable_file_busy(&io::Error::from(
            io::ErrorKind::PermissionDenied
        )));
    }
}
