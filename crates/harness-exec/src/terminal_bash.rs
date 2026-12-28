//! Persistent Unix PTY bash backend (`BashTerminalBackend`, `LocalPtySession`),
//! streaming control-sequence sanitizer (`TerminalSanitizer`), bounded UTF-8 scrollback
//! buffer (`BoundedTextBuffer`), and configuration validation (`TerminalBashConfig`).
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/terminal/terminal-bash/src/config.ts:1-142` (`DEFAULT_BASH_SHELL`,
//!     `DEFAULT_BASH_ARGS`, `DEFAULT_PWSH_ARGS`, `Config`, `ResolvedConfig`, `resolveConfig`,
//!     `validateConfig`)
//!   - `upstream/dsh/packages/terminal/terminal-bash/src/sanitize.ts:1-188`
//!     (`PROMPT_MARKER_PREFIX`, `CONTROLLED_PROMPT`, `SanitizedChunk`, `TerminalSanitizer`,
//!     `normalizeTerminalText`)
//!   - `upstream/dsh/packages/terminal/terminal-bash/src/session.ts:31-798` (`utf8Tail`,
//!     `BoundedTextBuffer`, `LocalSendOperation`, `LocalPtySession`: `initialize`, `startSend`,
//!     `read` backward pagination, `signal`, `status`, `close`, tiered prompt/stdin/silence
//!     readiness)
//!   - `upstream/dsh/packages/terminal/terminal-bash/src/index.ts:61-241` (`childEnvironment`,
//!     `rejectAfterStartupCleanup`, `BashTerminalBackend`)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/effects.txt:5-23` (all OS PTY/process FFI confined to
//!     `harness-exec`; `harness-core` retains zero ambient side effects, Invariant #3)
//!   - `upstream/blood-guide/ownership.txt:39-48` (`#[must_use]` + consuming `close(self, reason)`
//!     on [`LocalPtySession`], RAII `OwnedFd` preventing master/slave fd leaks, Invariant #4)
//!   - `upstream/blood-guide/traps.txt` (UTF-8 char-boundary-safe streaming decode, sanitizer
//!     slicing, and `BoundedTextBuffer` eviction)
//!   - `docs/blood-design.md` §1 & §7, `AGENTS.md` §6 (credential env scrubbing via
//!     `crate::subprocess::child_env`, five-field structured errors)
//! - **Own design (`own-design`) & M2-batch9 Advisory fixes (A1, A2, A4)**:
//!   - Pure-`std` Unix PTY allocation using minimal `extern "C"` FFI (`posix_openpt`, `grantpt`,
//!     `unlockpt`, `ptsname_r`/`ptsname`, `setsid`, `ioctl` `TIOCSCTTY`/`TIOCSWINSZ`/`TIOCGPGRP`,
//!     `fcntl`, `poll`, `kill`) with explicit `// SAFETY:` comments and zero third-party crates.
//!   - Advisory A1: `UnixPtyTransport::terminate` queries `TIOCGPGRP` strictly inside the
//!     `self.master` lock via `current_foreground_pgid()` rather than caching a bare `master_fd`
//!     across lock boundaries, eliminating fd-close/reuse races.
//!   - Advisory A2: `UnixPtyTransport::spawn` kills and reaps the spawned `Child` if
//!     `master_file.try_clone()` fails, preventing orphan/zombie processes.
//!   - Advisory A4: POSIX `poll(2)` uses platform `NfdsT` (`usize` on Linux, `c_uint` on
//!     macOS/non-Linux Unix).
//!   - Non-Unix targets and `ShellDialect::Pwsh` return structured `SUBPROCESS_PTY_UNAVAILABLE`
//!     errors (Windows/pwsh deferred to a subsequent batch).
//!   - `@xterm/headless` terminal-protocol emulator replies are omitted (`TERM=dumb` keeps
//!     bash line-oriented; registered in `known_differences`).
//!   - Sandbox confinement (`ctx.sandbox.confine`, `ensureSandboxModeFence`) is NOT implemented
//!     in this batch (P0 sandbox belongs to the dedicated sandbox batch).

use std::collections::{BTreeMap, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use crate::shell::ShellDialect;
use crate::subprocess::{child_env, resolve_executable_with_env};
use crate::terminal::{
    TerminalBackend, TerminalBackendSession, TerminalBackendSpawnSpec, TerminalError,
    TerminalErrorCode, TerminalReadRequest, TerminalReadResult, TerminalSendOperation,
    TerminalSendRead, TerminalSendRequest, TerminalSendResult, TerminalSessionStatus,
    TerminalSignal, TerminalSignalResult, TerminalWaitReason,
};

/// Bash dialect default executable (`upstream/dsh/packages/terminal/terminal-bash/src/config.ts:66`).
pub const DEFAULT_BASH_SHELL: &str = "/bin/bash";

/// Bash dialect default arguments: interactive and profile-free
/// (`upstream/dsh/packages/terminal/terminal-bash/src/config.ts:68`).
pub const DEFAULT_BASH_ARGS: [&str; 3] = ["--noprofile", "--norc", "-i"];

/// Pwsh dialect default arguments (`upstream/dsh/packages/terminal/terminal-bash/src/config.ts:70`).
pub const DEFAULT_PWSH_ARGS: [&str; 2] = ["-NoLogo", "-NoProfile"];

/// OSC marker emitted by the controlled bash before each prompt
/// (`upstream/dsh/packages/terminal/terminal-bash/src/sanitize.ts:6`).
pub const PROMPT_MARKER_PREFIX: &str = "133;D;";

/// Exact printable prompt emitted after the private marker
/// (`upstream/dsh/packages/terminal/terminal-bash/src/sanitize.ts:9`).
pub const CONTROLLED_PROMPT: &str = "dsh> ";

/// Configuration for [`BashTerminalBackend`]
/// (`upstream/dsh/packages/terminal/terminal-bash/src/config.ts:10-56,97-113`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TerminalBashConfig {
    pub backend_type: String,
    pub shell_dialect: ShellDialect,
    pub shell_path: Option<String>,
    pub shell_args: Option<Vec<String>>,
    pub rows: u16,
    pub cols: u16,
    pub scrollback_lines: usize,
    pub scrollback_max_bytes: usize,
    pub max_read_bytes: usize,
    pub poll_interval_ms: u64,
    pub exact_probe_after_ms: u64,
    pub idle_silence_ms: u64,
    pub handoff_grace_ms: u64,
    pub prompt_tail_grace_ms: u64,
    pub timeout_ms: u64,
    pub dispose_grace_ms: u64,
}

impl Default for TerminalBashConfig {
    fn default() -> Self {
        Self {
            backend_type: "shell".to_owned(),
            shell_dialect: ShellDialect::Bash,
            shell_path: None,
            shell_args: None,
            rows: 40,
            cols: 160,
            scrollback_lines: 10_000,
            scrollback_max_bytes: 4 * 1024 * 1024,
            max_read_bytes: 256 * 1024,
            poll_interval_ms: 50,
            exact_probe_after_ms: 150,
            idle_silence_ms: 3_000,
            handoff_grace_ms: 500,
            prompt_tail_grace_ms: 0,
            timeout_ms: 30_000,
            dispose_grace_ms: 3_000,
        }
    }
}

/// Configuration after dialect resolution (`upstream/dsh/packages/terminal/terminal-bash/src/config.ts:59-93`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedTerminalBashConfig {
    pub backend_type: String,
    pub shell_dialect: ShellDialect,
    pub shell_path: String,
    pub shell_args: Vec<String>,
    pub rows: u16,
    pub cols: u16,
    pub scrollback_lines: usize,
    pub scrollback_max_bytes: usize,
    pub max_read_bytes: usize,
    pub poll_interval_ms: u64,
    pub exact_probe_after_ms: u64,
    pub idle_silence_ms: u64,
    pub handoff_grace_ms: u64,
    pub prompt_tail_grace_ms: u64,
    pub timeout_ms: u64,
    pub dispose_grace_ms: u64,
}

impl TerminalBashConfig {
    /// Resolve dialect defaults for `shell_path` and `shell_args` (empty values fall back to
    /// dialect defaults matching `config.ts:79-93`).
    pub fn resolve(&self) -> ResolvedTerminalBashConfig {
        let shell_path = match &self.shell_path {
            Some(p) if !p.is_empty() => p.clone(),
            _ => match self.shell_dialect {
                ShellDialect::Bash => DEFAULT_BASH_SHELL.to_owned(),
                ShellDialect::Pwsh => "pwsh".to_owned(),
            },
        };
        let shell_args = match &self.shell_args {
            Some(args) if !args.is_empty() => args.clone(),
            _ => match self.shell_dialect {
                ShellDialect::Bash => DEFAULT_BASH_ARGS.iter().map(|s| (*s).to_owned()).collect(),
                ShellDialect::Pwsh => DEFAULT_PWSH_ARGS.iter().map(|s| (*s).to_owned()).collect(),
            },
        };
        ResolvedTerminalBashConfig {
            backend_type: self.backend_type.clone(),
            shell_dialect: self.shell_dialect,
            shell_path,
            shell_args,
            rows: self.rows,
            cols: self.cols,
            scrollback_lines: self.scrollback_lines,
            scrollback_max_bytes: self.scrollback_max_bytes,
            max_read_bytes: self.max_read_bytes,
            poll_interval_ms: self.poll_interval_ms,
            exact_probe_after_ms: self.exact_probe_after_ms,
            idle_silence_ms: self.idle_silence_ms,
            handoff_grace_ms: self.handoff_grace_ms,
            prompt_tail_grace_ms: self.prompt_tail_grace_ms,
            timeout_ms: self.timeout_ms,
            dispose_grace_ms: self.dispose_grace_ms,
        }
    }

    /// Resolve dialect defaults and validate every numeric/relational bound.
    pub fn resolve_and_validate(&self) -> Result<ResolvedTerminalBashConfig, TerminalError> {
        let resolved = self.resolve();
        resolved.validate()?;
        Ok(resolved)
    }
}

impl ResolvedTerminalBashConfig {
    /// Assert every config invariant matching `validateConfig`
    /// (`upstream/dsh/packages/terminal/terminal-bash/src/config.ts:121-141`).
    pub fn validate(&self) -> Result<(), TerminalError> {
        let loc = "harness-exec::terminal_bash::ResolvedTerminalBashConfig::validate (dsh terminal-bash/src/config.ts:121-141)";
        if self.backend_type.is_empty() {
            return Err(TerminalError::invalid_input(
                "terminal-bash: backendType must be non-empty",
                "non-empty backend_type",
                "empty backend_type",
                loc,
                "set backend_type to a non-empty identifier such as \"shell\"",
            ));
        }
        if self.shell_path.is_empty() {
            return Err(TerminalError::invalid_input(
                "terminal-bash: shellPath must be non-empty",
                "non-empty shell_path",
                "empty shell_path",
                loc,
                "set shell_path to a valid shell executable such as \"/bin/bash\"",
            ));
        }
        let check_pos = |name: &str, val: u64| -> Result<(), TerminalError> {
            if val == 0 {
                return Err(TerminalError::invalid_input(
                    format!("terminal-bash: {name} must be a positive safe integer"),
                    format!("{name} > 0"),
                    format!("{name} = 0"),
                    loc,
                    format!("configure a positive value for {name}"),
                ));
            }
            Ok(())
        };
        check_pos("rows", u64::from(self.rows))?;
        check_pos("cols", u64::from(self.cols))?;
        check_pos("scrollbackLines", self.scrollback_lines as u64)?;
        check_pos("scrollbackMaxBytes", self.scrollback_max_bytes as u64)?;
        check_pos("maxReadBytes", self.max_read_bytes as u64)?;
        check_pos("pollIntervalMs", self.poll_interval_ms)?;
        check_pos("exactProbeAfterMs", self.exact_probe_after_ms)?;
        check_pos("idleSilenceMs", self.idle_silence_ms)?;
        check_pos("handoffGraceMs", self.handoff_grace_ms)?;
        check_pos("timeoutMs", self.timeout_ms)?;
        check_pos("disposeGraceMs", self.dispose_grace_ms)?;

        if self.max_read_bytes > self.scrollback_max_bytes {
            return Err(TerminalError::invalid_input(
                "terminal-bash: maxReadBytes must not exceed scrollbackMaxBytes",
                format!("max_read_bytes <= {}", self.scrollback_max_bytes),
                format!("max_read_bytes = {}", self.max_read_bytes),
                loc,
                "set max_read_bytes <= scrollback_max_bytes",
            ));
        }
        if self.handoff_grace_ms < self.poll_interval_ms {
            return Err(TerminalError::invalid_input(
                "terminal-bash: handoffGraceMs must be at least pollIntervalMs so one readiness poll runs inside the grace window",
                format!("handoff_grace_ms >= {}", self.poll_interval_ms),
                format!("handoff_grace_ms = {}", self.handoff_grace_ms),
                loc,
                "set handoff_grace_ms >= poll_interval_ms",
            ));
        }
        if self.prompt_tail_grace_ms != 0 && self.prompt_tail_grace_ms < self.poll_interval_ms {
            return Err(TerminalError::invalid_input(
                "terminal-bash: promptTailGraceMs must be zero or at least pollIntervalMs so a nonzero tolerance contains one readiness poll",
                format!("prompt_tail_grace_ms == 0 or >= {}", self.poll_interval_ms),
                format!("prompt_tail_grace_ms = {}", self.prompt_tail_grace_ms),
                loc,
                "set prompt_tail_grace_ms to 0 or >= poll_interval_ms",
            ));
        }
        Ok(())
    }
}

/// One sanitized chunk plus whether it contained the owned prompt marker
/// (`upstream/dsh/packages/terminal/terminal-bash/src/sanitize.ts:12-17`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SanitizedChunk {
    pub text: String,
    pub prompt: bool,
    /// Printable text after the latest owned marker in this chunk.
    pub prompt_tail: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DiscardMode {
    Osc,
    Csi,
}

/// Streaming terminal-control sanitizer removing CSI/OSC/short escape sequences while
/// preserving split-sequence carry and detecting the private `133;D;` prompt marker
/// (`upstream/dsh/packages/terminal/terminal-bash/src/sanitize.ts:24-179`).
#[derive(Debug)]
pub struct TerminalSanitizer {
    max_pending_bytes: usize,
    pending: String,
    discard_mode: Option<DiscardMode>,
    discard_osc_escape: bool,
    trailing_carriage_return: bool,
    tracking_prompt_tail: bool,
}

impl TerminalSanitizer {
    /// Construct a sanitizer with a maximum pending escape-carry buffer of `max_pending_bytes`.
    pub fn new(max_pending_bytes: usize) -> Self {
        Self {
            max_pending_bytes,
            pending: String::new(),
            discard_mode: None,
            discard_osc_escape: false,
            trailing_carriage_return: false,
            tracking_prompt_tail: false,
        }
    }

    /// Consume one decoded terminal data chunk
    /// (`upstream/dsh/packages/terminal/terminal-bash/src/sanitize.ts:38-111`).
    pub fn push(&mut self, chunk: &str) -> SanitizedChunk {
        let filtered = self.discard_prefix(chunk);
        self.pending.push_str(filtered);

        let mut text = String::new();
        let mut prompt = false;
        let mut include_prompt_tail = self.tracking_prompt_tail;
        let mut prompt_tail = String::new();
        let mut index = 0usize;

        while index < self.pending.len() {
            let slice = &self.pending[index..];
            let Some(rel_esc) = slice.find('\x1b') else {
                text.push_str(slice);
                if self.tracking_prompt_tail {
                    prompt_tail.push_str(slice);
                }
                index = self.pending.len();
                break;
            };
            let escape = index + rel_esc;
            let plain = &self.pending[index..escape];
            text.push_str(plain);
            if self.tracking_prompt_tail {
                prompt_tail.push_str(plain);
            }

            if escape + 1 >= self.pending.len() {
                index = escape;
                break;
            }

            let bytes = self.pending.as_bytes();
            let kind = bytes[escape + 1];
            if kind == b']' {
                let rest = &self.pending[escape + 2..];
                let bel = rest.find('\x07').map(|p| escape + 2 + p + 1);
                let st = rest.find("\x1b\\").map(|p| escape + 2 + p + 2);
                let end = match (bel, st) {
                    (Some(a), Some(b)) => Some(a.min(b)),
                    (Some(a), None) => Some(a),
                    (None, Some(b)) => Some(b),
                    (None, None) => None,
                };
                let Some(end) = end else {
                    index = escape;
                    break;
                };
                let terminator_bytes = if bytes[end - 1] == 0x07 { 1 } else { 2 };
                let content = &self.pending[escape + 2..end - terminator_bytes];
                if content.starts_with(PROMPT_MARKER_PREFIX) {
                    prompt = true;
                    self.tracking_prompt_tail = true;
                    include_prompt_tail = true;
                    prompt_tail.clear();
                }
                index = end;
                continue;
            }
            if kind == b'[' {
                let mut end = escape + 2;
                while end < bytes.len() {
                    let b = bytes[end];
                    if (0x40..=0x7e).contains(&b) {
                        break;
                    }
                    end += 1;
                }
                if end >= bytes.len() {
                    index = escape;
                    break;
                }
                index = end + 1;
                continue;
            }
            // Two-byte escape family (advance by one full UTF-8 char after ESC so we never
            // split a multi-byte UTF-8 character; Blood `traps.txt`).
            let next_char_len = self.pending[escape + 1..]
                .chars()
                .next()
                .map_or(1, char::len_utf8);
            index = escape + 1 + next_char_len;
        }

        if index > 0 {
            self.pending.drain(..index);
        }
        self.enforce_pending_bound();

        SanitizedChunk {
            text: self.normalize_text(&text),
            prompt,
            prompt_tail: if include_prompt_tail {
                Some(prompt_tail)
            } else {
                None
            },
        }
    }

    /// Flush any trailing printable fragment when the PTY exits
    /// (`upstream/dsh/packages/terminal/terminal-bash/src/sanitize.ts:117-127`).
    pub fn flush(&mut self) -> String {
        let text = if self.pending.starts_with('\x1b') {
            String::new()
        } else {
            std::mem::take(&mut self.pending)
        };
        self.pending.clear();
        self.discard_mode = None;
        self.discard_osc_escape = false;
        self.tracking_prompt_tail = false;
        let normalized = self.normalize_text(&text);
        if !self.trailing_carriage_return {
            return normalized;
        }
        self.trailing_carriage_return = false;
        format!("{normalized}\n")
    }

    fn normalize_text(&mut self, text: &str) -> String {
        let mut complete = if self.trailing_carriage_return {
            let mut s = String::with_capacity(text.len() + 1);
            s.push('\r');
            s.push_str(text);
            s
        } else {
            text.to_owned()
        };
        self.trailing_carriage_return = false;
        if complete.ends_with('\r') {
            complete.pop();
            self.trailing_carriage_return = true;
        }
        normalize_terminal_text(&complete)
    }

    fn enforce_pending_bound(&mut self) {
        if self.pending.len() <= self.max_pending_bytes {
            return;
        }
        self.discard_mode = if self.pending.as_bytes().get(1) == Some(&b']') {
            Some(DiscardMode::Osc)
        } else {
            Some(DiscardMode::Csi)
        };
        self.pending.clear();
    }

    fn discard_prefix<'a>(&mut self, chunk: &'a str) -> &'a str {
        let Some(mode) = self.discard_mode else {
            return chunk;
        };
        let bytes = chunk.as_bytes();
        if mode == DiscardMode::Csi {
            for (idx, &b) in bytes.iter().enumerate() {
                if (0x40..=0x7e).contains(&b) {
                    self.discard_mode = None;
                    return &chunk[idx + 1..];
                }
            }
            return "";
        }

        // DiscardMode::Osc
        if self.discard_osc_escape {
            self.discard_osc_escape = false;
            if let Some(rest) = chunk.strip_prefix('\\') {
                self.discard_mode = None;
                return rest;
            }
        }
        let mut index = 0usize;
        while index < bytes.len() {
            if bytes[index] == 0x07 {
                self.discard_mode = None;
                return &chunk[index + 1..];
            }
            if bytes[index] == 0x1b {
                if bytes.get(index + 1) == Some(&b'\\') {
                    self.discard_mode = None;
                    return &chunk[index + 2..];
                }
                if index + 1 == bytes.len() {
                    self.discard_osc_escape = true;
                }
            }
            index += 1;
        }
        ""
    }
}

/// Normalize CRLF and standalone carriage returns for line-oriented rendering and remove BEL
/// (`upstream/dsh/packages/terminal/terminal-bash/src/sanitize.ts:185-187`).
pub fn normalize_terminal_text(text: &str) -> String {
    text.replace("\r\n", "\n")
        .replace('\r', "\n")
        .replace('\x07', "")
}

/// Keep the longest UTF-8 suffix of `text` whose byte length does not exceed `max_bytes`
/// (`upstream/dsh/packages/terminal/terminal-bash/src/session.ts:31-42`).
pub fn utf8_tail(text: &str, max_bytes: usize) -> (String, bool) {
    if text.len() <= max_bytes {
        return (text.to_owned(), false);
    }
    let mut bytes = 0usize;
    let mut start_byte = text.len();
    for (idx, ch) in text.char_indices().rev() {
        let len = ch.len_utf8();
        if bytes + len > max_bytes {
            break;
        }
        bytes += len;
        start_byte = idx;
    }
    (text[start_byte..].to_owned(), true)
}

const COALESCED_CHUNK_BYTES: usize = 4096;

/// Amortized UTF-8 bounded text buffer retaining the newest `max_bytes` bytes and at most
/// `max_lines` newline-delimited logical lines
/// (`upstream/dsh/packages/terminal/terminal-bash/src/session.ts:52-145`).
#[derive(Debug)]
pub struct BoundedTextBuffer {
    max_bytes: usize,
    max_lines: Option<usize>,
    chunks: VecDeque<String>,
    head_offset: usize,
    bytes: usize,
    newlines: usize,
    dropped: bool,
}

impl BoundedTextBuffer {
    /// Construct a bounded buffer capped by `max_bytes` UTF-8 bytes and optional `max_lines`.
    pub fn new(max_bytes: usize, max_lines: Option<usize>) -> Self {
        Self {
            max_bytes,
            max_lines,
            chunks: VecDeque::new(),
            head_offset: 0,
            bytes: 0,
            newlines: 0,
            dropped: false,
        }
    }

    /// True if any prior output was evicted from this buffer.
    pub const fn truncated(&self) -> bool {
        self.dropped
    }

    /// True if no bytes are currently retained.
    pub const fn is_empty(&self) -> bool {
        self.bytes == 0
    }

    /// Append UTF-8 `text`, evicting whole UTF-8 characters from the head when byte or line
    /// limits are exceeded (`session.ts:72-123`).
    pub fn append(&mut self, text: &str) {
        if text.is_empty() {
            return;
        }
        self.bytes += text.len();
        self.newlines += text.as_bytes().iter().filter(|&&b| b == b'\n').count();

        if self.chunks.len() >= 2
            && self
                .chunks
                .back()
                .is_some_and(|back| back.len() + text.len() <= COALESCED_CHUNK_BYTES)
        {
            if let Some(back) = self.chunks.back_mut() {
                back.push_str(text);
            }
        } else {
            self.chunks.push_back(text.to_owned());
        }

        while !self.chunks.is_empty()
            && (self.bytes > self.max_bytes
                || self.max_lines.is_some_and(|ml| self.newlines >= ml))
        {
            let front = self.chunks.front().expect("non-empty chunks");
            let ch = front[self.head_offset..]
                .chars()
                .next()
                .expect("head_offset < front.len()");
            let ch_len = ch.len_utf8();
            self.bytes -= ch_len;
            if ch == '\n' {
                self.newlines -= 1;
            }
            self.head_offset += ch_len;
            if self.head_offset == front.len() {
                self.chunks.pop_front();
                self.head_offset = 0;
            }
            self.dropped = true;
        }

        if let Some(front) = self.chunks.front_mut() {
            if self.head_offset > 0 && self.head_offset >= front.len() / 2 {
                let remaining = front[self.head_offset..].to_owned();
                *front = remaining;
                self.head_offset = 0;
            }
        }
    }

    /// Assemble the currently retained text plus whether truncation occurred.
    pub fn snapshot(&self) -> (String, bool) {
        let mut out = String::with_capacity(self.bytes);
        for (idx, chunk) in self.chunks.iter().enumerate() {
            if idx == 0 {
                out.push_str(&chunk[self.head_offset..]);
            } else {
                out.push_str(chunk);
            }
        }
        (out, self.dropped)
    }

    /// Consume all retained text and reset `truncated` to `false` (`session.ts:132-139`).
    pub fn consume(&mut self) -> TerminalSendRead {
        let (delta, truncated) = self.snapshot();
        self.chunks.clear();
        self.head_offset = 0;
        self.bytes = 0;
        self.newlines = 0;
        self.dropped = false;
        TerminalSendRead { delta, truncated }
    }
}

/// Incremental non-fatal UTF-8 stream decoder mirroring JS `TextDecoder({ stream: true })`.
#[derive(Debug, Default)]
struct Utf8StreamDecoder {
    pending: Vec<u8>,
}

impl Utf8StreamDecoder {
    fn decode(&mut self, chunk: &[u8]) -> String {
        if chunk.is_empty() {
            return String::new();
        }
        let mut combined = Vec::with_capacity(self.pending.len() + chunk.len());
        combined.extend_from_slice(&self.pending);
        combined.extend_from_slice(chunk);
        self.pending.clear();

        let mut out = String::with_capacity(combined.len());
        let mut pos = 0usize;
        while pos < combined.len() {
            match std::str::from_utf8(&combined[pos..]) {
                Ok(valid) => {
                    out.push_str(valid);
                    break;
                }
                Err(err) => {
                    let valid_up_to = err.valid_up_to();
                    if valid_up_to > 0 {
                        let prefix = std::str::from_utf8(&combined[pos..pos + valid_up_to])
                            .expect("valid_up_to guarantees valid UTF-8");
                        out.push_str(prefix);
                        pos += valid_up_to;
                    }
                    match err.error_len() {
                        Some(invalid_len) => {
                            out.push('\u{FFFD}');
                            pos += invalid_len;
                        }
                        None => {
                            // Incomplete trailing sequence; carry to next chunk.
                            self.pending.extend_from_slice(&combined[pos..]);
                            break;
                        }
                    }
                }
            }
        }
        out
    }

    fn finish(&mut self) -> String {
        if self.pending.is_empty() {
            return String::new();
        }
        let leftover = std::mem::take(&mut self.pending);
        String::from_utf8_lossy(&leftover).into_owned()
    }
}

/// Build the scrubbed child environment for a persistent shell PTY session
/// (`upstream/dsh/packages/terminal/terminal-bash/src/index.ts:61-86`).
///
/// Reuses [`crate::subprocess::child_env`] to strip sensitive credential-shaped ambient
/// variables (`KEY|PASSWORD|SECRET|TOKEN`) and stale ambient `DSH_*` entries before applying
/// the controlled terminal overrides.
pub fn bash_terminal_env(
    spec: &TerminalBackendSpawnSpec,
    dialect: ShellDialect,
) -> BTreeMap<String, String> {
    let mut explicit: BTreeMap<String, Option<String>> = BTreeMap::new();
    explicit.insert("TERM".to_owned(), Some("dumb".to_owned()));
    explicit.insert("PAGER".to_owned(), Some("cat".to_owned()));
    explicit.insert("GIT_PAGER".to_owned(), Some("cat".to_owned()));
    explicit.insert("DSH_SHELL".to_owned(), Some("1".to_owned()));
    explicit.insert(
        "DSH_SESSION_ID".to_owned(),
        Some(spec.owner.as_str().to_owned()),
    );
    explicit.insert(
        "DSH_PTY_SESSION_ID".to_owned(),
        Some(spec.session_id.as_str().to_owned()),
    );

    match dialect {
        ShellDialect::Pwsh => {
            explicit.insert("NO_COLOR".to_owned(), Some("1".to_owned()));
        }
        ShellDialect::Bash => {
            explicit.insert("PS1".to_owned(), Some(CONTROLLED_PROMPT.to_owned()));
            explicit.insert(
                "PROMPT_COMMAND".to_owned(),
                Some(format!(
                    "printf \"\\033]133;D;%s\\007\" \"$?\"; PS1='{CONTROLLED_PROMPT}'"
                )),
            );
            explicit.insert(
                "BASH_SILENCE_DEPRECATION_WARNING".to_owned(),
                Some("1".to_owned()),
            );
        }
    }

    child_env(&explicit)
}

/// Observed foreground process-group state of a PTY transport.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct PtyForegroundInfo {
    pub process_group_id: u32,
    pub input_waiting: bool,
}

/// Internal transport seam separating PTY mechanics (real Unix PTY vs deterministic test
/// doubles) from [`LocalPtySession`] buffer/sanitizer/readiness state.
pub(crate) trait PtyTransport: Send + Sync {
    fn pid(&self) -> u32;
    fn write(&self, data: &[u8]) -> Result<(), TerminalError>;
    fn inspect_foreground(&self) -> Option<PtyForegroundInfo>;
    fn signal_foreground(&self, signal: TerminalSignal) -> Result<u32, TerminalError>;
    fn terminate(&self, grace_ms: u64) -> Result<(), TerminalError>;
}

#[cfg(unix)]
mod unix_pty {
    use std::collections::BTreeSet;
    use std::ffi::{c_char, c_int, c_short, CStr};
    use std::fs::{self, File, OpenOptions};
    use std::io::{self, Read, Write};
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::os::unix::fs::OpenOptionsExt;
    use std::os::unix::process::{CommandExt, ExitStatusExt};
    use std::path::Path;
    use std::process::{Child, Command, ExitStatus, Stdio};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Condvar, Mutex};
    use std::thread::{self, JoinHandle};
    use std::time::{Duration, Instant};

    use super::{PtyForegroundInfo, PtyTransport};
    use crate::terminal::{
        TerminalError, TerminalErrorCode, TerminalSessionStatus, TerminalSignal,
    };

    #[cfg(target_env = "musl")]
    type IoctlRequest = c_int;
    #[cfg(not(target_env = "musl"))]
    type IoctlRequest = std::ffi::c_ulong;

    /// Platform `nfds_t` for POSIX `poll(2)` (Linux `unsigned long` / `usize`,
    /// macOS/non-Linux Unix `unsigned int` / `c_uint`; Advisory A4).
    #[cfg(target_os = "linux")]
    pub(super) type NfdsT = usize;
    #[cfg(not(target_os = "linux"))]
    pub(super) type NfdsT = std::ffi::c_uint;

    const O_RDWR: c_int = 2;
    #[cfg(target_os = "linux")]
    const O_NOCTTY: c_int = 0x100;
    #[cfg(not(target_os = "linux"))]
    const O_NOCTTY: c_int = 0x20000;

    const F_SETFD: c_int = 2;
    const FD_CLOEXEC: c_int = 1;

    #[cfg(target_os = "linux")]
    const TIOCSCTTY: IoctlRequest = 0x540E;
    #[cfg(not(target_os = "linux"))]
    const TIOCSCTTY: IoctlRequest = 0x2000_7461;

    #[cfg(target_os = "linux")]
    const TIOCSWINSZ: IoctlRequest = 0x5414;
    #[cfg(not(target_os = "linux"))]
    const TIOCSWINSZ: IoctlRequest = 0x8008_7467;

    #[cfg(target_os = "linux")]
    const TIOCGPGRP: IoctlRequest = 0x540F;
    #[cfg(not(target_os = "linux"))]
    const TIOCGPGRP: IoctlRequest = 0x4004_7477;

    const POLLIN: c_short = 0x0001;
    const POLLERR: c_short = 0x0008;
    const POLLHUP: c_short = 0x0010;

    const EINTR: i32 = 4;
    const EIO: i32 = 5;
    const ESRCH: i32 = 3;

    const SIGTERM: i32 = 15;
    const SIGKILL: i32 = 9;

    #[repr(C)]
    struct Winsize {
        ws_row: u16,
        ws_col: u16,
        ws_xpixel: u16,
        ws_ypixel: u16,
    }

    #[repr(C)]
    struct PollFd {
        fd: c_int,
        events: c_short,
        revents: c_short,
    }

    // SAFETY: POSIX PTY and process-control functions (`posix_openpt`, `grantpt`, `unlockpt`,
    // `ptsname_r`/`ptsname`, `setsid`, `ioctl`, `fcntl`, `poll`, `kill`) are provided by the
    // platform libc linked into every Unix Rust `std` binary.
    extern "C" {
        fn posix_openpt(flags: c_int) -> c_int;
        fn grantpt(fd: c_int) -> c_int;
        fn unlockpt(fd: c_int) -> c_int;
        #[cfg(target_os = "linux")]
        fn ptsname_r(fd: c_int, buf: *mut c_char, buflen: usize) -> c_int;
        #[cfg(not(target_os = "linux"))]
        fn ptsname(fd: c_int) -> *const c_char;
        fn fcntl(fd: c_int, cmd: c_int, ...) -> c_int;
        fn ioctl(fd: c_int, request: IoctlRequest, ...) -> c_int;
        fn setsid() -> c_int;
        fn kill(pid: c_int, sig: c_int) -> c_int;
        fn poll(fds: *mut PollFd, nfds: NfdsT, timeout: c_int) -> c_int;
    }

    #[cfg(not(target_os = "linux"))]
    static PTSNAME_LOCK: Mutex<()> = Mutex::new(());

    fn slave_pty_path(master_fd: c_int) -> io::Result<String> {
        #[cfg(target_os = "linux")]
        {
            let mut buf = [0u8; 256];
            // SAFETY: `buf` is valid writable memory of `buf.len()` bytes; `master_fd` is a
            // live PTY master descriptor opened by `posix_openpt`.
            let rc = unsafe { ptsname_r(master_fd, buf.as_mut_ptr().cast::<c_char>(), buf.len()) };
            if rc != 0 {
                return Err(io::Error::from_raw_os_error(rc));
            }
            let cstr = CStr::from_bytes_until_nul(&buf).map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidData, "ptsname_r returned unterminated path")
            })?;
            cstr.to_str()
                .map(str::to_owned)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _guard = PTSNAME_LOCK.lock().expect("ptsname lock poisoned");
            // SAFETY: `PTSNAME_LOCK` serializes access to the static buffer returned by
            // `ptsname`, and we copy the NUL-terminated path into an owned `String` before
            // dropping the lock.
            let ptr = unsafe { ptsname(master_fd) };
            if ptr.is_null() {
                return Err(io::Error::last_os_error());
            }
            let cstr = unsafe { CStr::from_ptr(ptr) };
            cstr.to_str()
                .map(str::to_owned)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
        }
    }

    fn set_winsize(master_fd: c_int, rows: u16, cols: u16) -> io::Result<()> {
        let ws = Winsize {
            ws_row: rows,
            ws_col: cols,
            ws_xpixel: 0,
            ws_ypixel: 0,
        };
        // SAFETY: `master_fd` is a valid PTY descriptor and `&ws` points to a properly
        // initialized `#[repr(C)] Winsize` struct for `TIOCSWINSZ`.
        let rc = unsafe { ioctl(master_fd, TIOCSWINSZ, &ws) };
        if rc == -1 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }

    fn query_foreground_pgid(master_fd: c_int) -> Option<u32> {
        let mut pgid: c_int = 0;
        // SAFETY: `master_fd` is a live PTY master descriptor and `&mut pgid` is a valid
        // writable `c_int` for `TIOCGPGRP`.
        let rc = unsafe { ioctl(master_fd, TIOCGPGRP, &mut pgid) };
        if rc == 0 && pgid > 1 {
            u32::try_from(pgid).ok()
        } else {
            None
        }
    }

    fn kill_pgid(pgid: u32, sig: i32) -> io::Result<()> {
        let pgid_i32 = i32::try_from(pgid).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidInput, "pgid exceeds i32::MAX")
        })?;
        if pgid_i32 <= 1 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "refusing to signal process group <= 1",
            ));
        }
        // SAFETY: `pgid_i32 > 1` ensures `-pgid_i32 < -1`, targeting only the child's
        // dedicated process group and never `-1` (broadcast) or `0` (caller's group).
        let rc = unsafe { kill(-pgid_i32, sig) };
        if rc == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }

    fn kill_pid(pid: i32, sig: i32) {
        if pid <= 1 {
            return;
        }
        // SAFETY: `pid > 1` targets only a specific non-init process.
        unsafe {
            let _ = kill(pid, sig);
        }
    }

    fn signal_name(sig: i32) -> String {
        match sig {
            1 => "SIGHUP".to_owned(),
            2 => "SIGINT".to_owned(),
            3 => "SIGQUIT".to_owned(),
            6 => "SIGABRT".to_owned(),
            9 => "SIGKILL".to_owned(),
            13 => "SIGPIPE".to_owned(),
            15 => "SIGTERM".to_owned(),
            #[cfg(target_os = "linux")]
            20 => "SIGTSTP".to_owned(),
            #[cfg(not(target_os = "linux"))]
            18 => "SIGTSTP".to_owned(),
            other => format!("SIG{other}"),
        }
    }

    fn exit_status_to_terminal_status(status: ExitStatus) -> TerminalSessionStatus {
        if let Some(sig) = status.signal() {
            TerminalSessionStatus::Exited {
                exit_code: None,
                signal: Some(signal_name(sig)),
            }
        } else {
            TerminalSessionStatus::Exited {
                exit_code: status.code(),
                signal: None,
            }
        }
    }

    #[cfg(target_os = "linux")]
    struct ProcEntry {
        pid: i32,
        state: char,
        pgrp: i32,
        session: i32,
    }

    #[cfg(target_os = "linux")]
    fn parse_proc_stat_entry(content: &str) -> Option<ProcEntry> {
        let lparen = content.find('(')?;
        let rparen = content.rfind(')')?;
        if rparen <= lparen {
            return None;
        }
        let pid: i32 = content[..lparen].trim().parse().ok()?;
        let mut fields = content[rparen + 1..].split_ascii_whitespace();
        let state = fields.next()?.chars().next()?;
        let _ppid: i32 = fields.next()?.parse().ok()?;
        let pgrp: i32 = fields.next()?.parse().ok()?;
        let session: i32 = fields.next()?.parse().ok()?;
        Some(ProcEntry {
            pid,
            state,
            pgrp,
            session,
        })
    }

    #[cfg(target_os = "linux")]
    fn live_session_members(session_id: i32) -> Vec<ProcEntry> {
        let Ok(entries) = fs::read_dir("/proc") else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for entry in entries.flatten() {
            let name = entry.file_name();
            let Some(name_str) = name.to_str() else {
                continue;
            };
            if name_str.is_empty() || !name_str.bytes().all(|b| b.is_ascii_digit()) {
                continue;
            }
            let Ok(stat) = fs::read_to_string(entry.path().join("stat")) else {
                continue;
            };
            if let Some(parsed) = parse_proc_stat_entry(&stat) {
                if parsed.session == session_id && !matches!(parsed.state, 'Z' | 'X') {
                    out.push(parsed);
                }
            }
        }
        out
    }

    /// Best-effort Linux `/proc/<pid>/syscall` check for whether a member of `fg_pgid` in
    /// `session_id` is currently blocked in a `read(2)` syscall (input waiting).
    #[cfg(target_os = "linux")]
    fn probe_input_waiting_linux(session_id: i32, fg_pgid: u32) -> bool {
        let Ok(fg_i32) = i32::try_from(fg_pgid) else {
            return false;
        };
        #[cfg(target_arch = "x86_64")]
        const SYS_READ: i64 = 0;
        #[cfg(target_arch = "aarch64")]
        const SYS_READ: i64 = 63;
        #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
        const SYS_READ: i64 = -1;

        if SYS_READ < 0 {
            return false;
        }
        for member in live_session_members(session_id) {
            if member.pgrp != fg_i32 {
                continue;
            }
            let path = format!("/proc/{}/syscall", member.pid);
            let Ok(raw) = fs::read_to_string(path) else {
                continue;
            };
            let mut parts = raw.split_ascii_whitespace();
            let Some(nr_str) = parts.next() else {
                continue;
            };
            if nr_str.parse::<i64>().ok() == Some(SYS_READ) {
                return true;
            }
        }
        false
    }

    /// Signal the shell's session tree (shell pgid, optional foreground pgid captured under
    /// `self.master` lock, and Linux `/proc` session members; Advisory A1).
    fn signal_session_tree(shell_pid: u32, fg_pgid: Option<u32>, sig: i32) {
        let mut pgids = BTreeSet::new();
        pgids.insert(shell_pid);
        if let Some(fg) = fg_pgid {
            if fg > 1 {
                pgids.insert(fg);
            }
        }
        #[cfg(target_os = "linux")]
        let members = i32::try_from(shell_pid)
            .map(live_session_members)
            .unwrap_or_default();
        #[cfg(target_os = "linux")]
        for m in &members {
            if let Ok(pg) = u32::try_from(m.pgrp) {
                if pg > 1 {
                    pgids.insert(pg);
                }
            }
        }
        for pg in pgids {
            let _ = kill_pgid(pg, sig);
        }
        #[cfg(target_os = "linux")]
        for m in members {
            kill_pid(m.pid, sig);
        }
        #[cfg(not(target_os = "linux"))]
        if let Ok(pid_i32) = i32::try_from(shell_pid) {
            kill_pid(pid_i32, sig);
        }
    }

    fn session_tree_alive(shell_pid: u32) -> bool {
        let Ok(pid_i32) = i32::try_from(shell_pid) else {
            return false;
        };
        if pid_i32 <= 1 {
            return false;
        }
        #[cfg(target_os = "linux")]
        {
            if !live_session_members(pid_i32).is_empty() {
                return true;
            }
        }
        // SAFETY: signal 0 checks process group existence without sending a signal.
        let rc = unsafe { kill(-pid_i32, 0) };
        if rc == 0 {
            #[cfg(target_os = "linux")]
            {
                // On Linux, if `live_session_members` saw zero live processes, any remaining
                // entry in `-pid_i32` is a zombie/dead process (same check as local.rs M2-011).
                return false;
            }
            #[cfg(not(target_os = "linux"))]
            {
                return true;
            }
        }
        let err = io::Error::last_os_error();
        err.raw_os_error() != Some(ESRCH)
    }

    /// Force-kill and reap an already-spawned child when post-spawn setup fails (Advisory A2,
    /// Blood Invariant #4 / `ownership.txt`).
    fn reap_orphaned_child(mut child: Child) {
        let pid = child.id();
        signal_session_tree(pid, None, SIGKILL);
        let _ = child.kill();
        let _ = child.wait();
    }

    /// Duplicate the PTY master fd for the reader thread; if duplication fails after
    /// `Command::spawn` already created the child process, kill and wait on the child before
    /// returning the structured `IoError` (Advisory A2).
    pub(super) fn clone_master_or_reap_child<F>(
        child: &mut Option<Child>,
        clone_master: F,
        loc: &str,
    ) -> Result<File, TerminalError>
    where
        F: FnOnce() -> io::Result<File>,
    {
        match clone_master() {
            Ok(reader) => Ok(reader),
            Err(err) => {
                if let Some(orphaned) = child.take() {
                    reap_orphaned_child(orphaned);
                }
                Err(TerminalError::io_error(
                    format!("failed to clone PTY master fd for reader thread: {err}"),
                    "duplicated PTY master fd",
                    err.to_string(),
                    loc,
                    "check process file descriptor limits",
                ))
            }
        }
    }

    struct ExitState {
        exited: bool,
        terminate_requested: bool,
    }

    pub(crate) struct UnixPtyTransport {
        pid: u32,
        master: Mutex<Option<File>>,
        exit_state: Arc<(Mutex<ExitState>, Condvar)>,
        stop_reader: Arc<AtomicBool>,
        reader_thread: Mutex<Option<JoinHandle<()>>>,
        monitor_thread: Mutex<Option<JoinHandle<()>>>,
    }

    impl UnixPtyTransport {
        #[allow(clippy::too_many_arguments)]
        pub(crate) fn spawn(
            argv: &[String],
            cwd: &Path,
            env: &std::collections::BTreeMap<String, String>,
            rows: u16,
            cols: u16,
            dispose_grace_ms: u64,
            on_data: Arc<dyn Fn(&[u8]) + Send + Sync>,
            on_end: Arc<dyn Fn() + Send + Sync>,
            on_exit: Arc<dyn Fn(TerminalSessionStatus) + Send + Sync>,
        ) -> Result<Self, TerminalError> {
            let loc = "harness-exec::terminal_bash::unix_pty::UnixPtyTransport::spawn";
            if argv.is_empty() || argv[0].is_empty() {
                return Err(TerminalError::invalid_input(
                    "terminal-bash: argv must be non-empty",
                    "non-empty argv[0] shell executable",
                    "empty argv",
                    loc,
                    "configure a non-empty shell_path",
                ));
            }
            if !cwd.is_dir() {
                return Err(TerminalError::io_error(
                    format!("cannot start PTY: working directory does not exist or is not a directory: {}", cwd.display()),
                    "existing working directory",
                    cwd.display().to_string(),
                    loc,
                    "pass an existing directory as cwd",
                ));
            }

            // 1. Open master PTY descriptor via POSIX `posix_openpt` and wrap in `OwnedFd`
            //    immediately so no early error path can leak the descriptor.
            // SAFETY: `posix_openpt` is a standard POSIX syscall taking `O_RDWR | O_NOCTTY`.
            let master_raw = unsafe { posix_openpt(O_RDWR | O_NOCTTY) };
            if master_raw < 0 {
                let err = io::Error::last_os_error();
                return Err(TerminalError::pty_unavailable(
                    format!("failed to allocate PTY master (posix_openpt): {err}"),
                    "available POSIX PTY device",
                    err.to_string(),
                    loc,
                    "ensure /dev/ptmx is accessible on this Unix host",
                ));
            }
            // SAFETY: `master_raw >= 0` is a freshly opened unique file descriptor owned here.
            let master_owned = unsafe { OwnedFd::from_raw_fd(master_raw) };

            // Mark master FD_CLOEXEC so the child shell does not inherit the master side.
            // SAFETY: `master_owned.as_raw_fd()` is a live descriptor.
            if unsafe { fcntl(master_owned.as_raw_fd(), F_SETFD, FD_CLOEXEC) } == -1 {
                let err = io::Error::last_os_error();
                return Err(TerminalError::pty_unavailable(
                    format!("failed to set FD_CLOEXEC on PTY master: {err}"),
                    "FD_CLOEXEC set on master fd",
                    err.to_string(),
                    loc,
                    "check OS file descriptor permissions",
                ));
            }

            // 2. Grant and unlock the slave PTY.
            // SAFETY: `master_owned` is a valid PTY master fd.
            if unsafe { grantpt(master_owned.as_raw_fd()) } != 0 {
                let err = io::Error::last_os_error();
                return Err(TerminalError::pty_unavailable(
                    format!("grantpt failed: {err}"),
                    "granted PTY slave",
                    err.to_string(),
                    loc,
                    "verify PTY device permissions on host",
                ));
            }
            // SAFETY: `master_owned` is a valid PTY master fd.
            if unsafe { unlockpt(master_owned.as_raw_fd()) } != 0 {
                let err = io::Error::last_os_error();
                return Err(TerminalError::pty_unavailable(
                    format!("unlockpt failed: {err}"),
                    "unlocked PTY slave",
                    err.to_string(),
                    loc,
                    "verify PTY device permissions on host",
                ));
            }

            let slave_path = slave_pty_path(master_owned.as_raw_fd()).map_err(|err| {
                TerminalError::pty_unavailable(
                    format!("failed to resolve PTY slave path: {err}"),
                    "valid /dev/pts/* slave path",
                    err.to_string(),
                    loc,
                    "verify devpts is mounted on this Unix host",
                )
            })?;

            // Set initial window size before spawning the shell.
            set_winsize(master_owned.as_raw_fd(), rows, cols).map_err(|err| {
                TerminalError::io_error(
                    format!("failed to set PTY window size ({rows}x{cols}): {err}"),
                    "TIOCSWINSZ ioctl success",
                    err.to_string(),
                    loc,
                    "pass valid positive rows and cols",
                )
            })?;

            // 3. Open the slave PTY with O_NOCTTY so the parent does NOT acquire it as its own
            //    controlling terminal, then attach to child stdin/stdout/stderr.
            let slave_in = OpenOptions::new()
                .read(true)
                .write(true)
                .custom_flags(O_NOCTTY)
                .open(&slave_path)
                .map_err(|err| {
                    TerminalError::pty_unavailable(
                        format!("failed to open PTY slave {slave_path}: {err}"),
                        "openable PTY slave device",
                        err.to_string(),
                        loc,
                        "verify permissions on the allocated PTY slave device",
                    )
                })?;
            let slave_out = slave_in.try_clone().map_err(|err| {
                TerminalError::io_error(
                    format!("failed to dup PTY slave for stdout: {err}"),
                    "duplicated PTY slave fd",
                    err.to_string(),
                    loc,
                    "check process file descriptor limits (ulimit -n)",
                )
            })?;
            let slave_err = slave_in.try_clone().map_err(|err| {
                TerminalError::io_error(
                    format!("failed to dup PTY slave for stderr: {err}"),
                    "duplicated PTY slave fd",
                    err.to_string(),
                    loc,
                    "check process file descriptor limits (ulimit -n)",
                )
            })?;

            // 4. Spawn child with `setsid()` + `ioctl(0, TIOCSCTTY, 0)` in `pre_exec`.
            let mut cmd = Command::new(&argv[0]);
            cmd.args(&argv[1..]);
            cmd.current_dir(cwd);
            cmd.env_clear();
            cmd.envs(env);
            cmd.stdin(Stdio::from(slave_in));
            cmd.stdout(Stdio::from(slave_out));
            cmd.stderr(Stdio::from(slave_err));

            // SAFETY: The `pre_exec` closure runs in the forked child after `dup2` attaches
            // fds 0/1/2 to the PTY slave and before `execve`. It calls only async-signal-safe
            // POSIX syscalls (`setsid`, `ioctl(0, TIOCSCTTY, 0)`).
            unsafe {
                cmd.pre_exec(|| {
                    if setsid() == -1 {
                        return Err(io::Error::last_os_error());
                    }
                    if ioctl(0, TIOCSCTTY, 0 as c_int) == -1 {
                        return Err(io::Error::last_os_error());
                    }
                    Ok(())
                });
            }

            let child = crate::subprocess::spawn_with_etxtbsy_retry(&mut cmd).map_err(|err| {
                TerminalError::io_error(
                    format!("failed to spawn PTY shell {:?}: {err}", argv[0]),
                    format!("executable shell {:?}", argv[0]),
                    err.to_string(),
                    loc,
                    "verify shell_path exists, is executable, and cwd is accessible",
                )
            })?;
            // Parent's slave fds were moved into `cmd` and dropped when `cmd` drops.
            drop(cmd);

            let pid = child.id();
            let mut child_opt = Some(child);
            let master_file = File::from(master_owned);
            // Advisory A2: if `try_clone` fails after `cmd.spawn()`, kill+wait `child` so no
            // orphan or zombie process escapes.
            let mut master_reader =
                clone_master_or_reap_child(&mut child_opt, || master_file.try_clone(), loc)?;
            let child = child_opt.expect("child remains Some after try_clone succeeds");

            let stop_reader = Arc::new(AtomicBool::new(false));
            let reader_stop = Arc::clone(&stop_reader);
            let reader_thread = thread::spawn(move || {
                let mut buf = [0u8; 4096];
                let fd = master_reader.as_raw_fd();
                loop {
                    if reader_stop.load(Ordering::SeqCst) {
                        break;
                    }
                    let mut pfd = PollFd {
                        fd,
                        events: POLLIN,
                        revents: 0,
                    };
                    // SAFETY: `&mut pfd` is a valid single-element `PollFd` array; 50ms timeout
                    // lets `stop_reader` break cleanly even if a descendant holds a slave fd.
                    let rc = unsafe { poll(&mut pfd, 1, 50) };
                    if rc < 0 {
                        let err = io::Error::last_os_error();
                        if err.raw_os_error() == Some(EINTR) {
                            continue;
                        }
                        break;
                    }
                    if rc == 0 {
                        continue;
                    }
                    if (pfd.revents & POLLIN) != 0 {
                        match master_reader.read(&mut buf) {
                            Ok(0) => break,
                            Ok(n) => on_data(&buf[..n]),
                            Err(err) if err.raw_os_error() == Some(EINTR) => continue,
                            Err(err) if err.raw_os_error() == Some(EIO) => break,
                            Err(_) => break,
                        }
                    } else if (pfd.revents & (POLLHUP | POLLERR)) != 0 {
                        break;
                    }
                }
                on_end();
            });

            let exit_state = Arc::new((
                Mutex::new(ExitState {
                    exited: false,
                    terminate_requested: false,
                }),
                Condvar::new(),
            ));
            let monitor_exit = Arc::clone(&exit_state);
            let monitor_thread = spawn_exit_monitor(child, pid, dispose_grace_ms, monitor_exit, on_exit);

            Ok(Self {
                pid,
                master: Mutex::new(Some(master_file)),
                exit_state,
                stop_reader,
                reader_thread: Mutex::new(Some(reader_thread)),
                monitor_thread: Mutex::new(Some(monitor_thread)),
            })
        }
    }

    fn spawn_exit_monitor(
        mut child: Child,
        pid: u32,
        dispose_grace_ms: u64,
        exit_state: Arc<(Mutex<ExitState>, Condvar)>,
        on_exit: Arc<dyn Fn(TerminalSessionStatus) + Send + Sync>,
    ) -> JoinHandle<()> {
        thread::spawn(move || {
            let grace = Duration::from_millis(dispose_grace_ms);
            let mut term_sent_at: Option<Instant> = None;
            let mut kill_sent = false;
            loop {
                match child.try_wait() {
                    Ok(Some(status)) => {
                        let term_status = exit_status_to_terminal_status(status);
                        {
                            let (lock, cv) = &*exit_state;
                            let mut st = lock.lock().expect("pty exit state mutex poisoned");
                            st.exited = true;
                            cv.notify_all();
                        }
                        on_exit(term_status);
                        break;
                    }
                    Ok(None) => {}
                    Err(_) => {
                        {
                            let (lock, cv) = &*exit_state;
                            let mut st = lock.lock().expect("pty exit state mutex poisoned");
                            st.exited = true;
                            cv.notify_all();
                        }
                        on_exit(TerminalSessionStatus::Exited {
                            exit_code: None,
                            signal: None,
                        });
                        break;
                    }
                }

                let terminate_now = {
                    let (lock, _) = &*exit_state;
                    lock.lock()
                        .expect("pty exit state mutex poisoned")
                        .terminate_requested
                };
                if terminate_now {
                    if term_sent_at.is_none() {
                        term_sent_at = Some(Instant::now());
                        signal_session_tree(pid, None, SIGTERM);
                    } else if !kill_sent && term_sent_at.is_some_and(|t| t.elapsed() >= grace) {
                        kill_sent = true;
                        signal_session_tree(pid, None, SIGKILL);
                        let _ = child.kill();
                    }
                }

                let (lock, cv) = &*exit_state;
                let st = lock.lock().expect("pty exit state mutex poisoned");
                let _ = cv
                    .wait_timeout(st, Duration::from_millis(10))
                    .expect("pty exit state condvar poisoned");
            }
        })
    }

    impl UnixPtyTransport {
        /// Query the PTY's foreground process group strictly while holding `self.master`.
        ///
        /// Structural proof (Advisory A1): `File::as_raw_fd()` is consumed immediately inside
        /// the `self.master` lock guard and never returned or cached across lock boundaries.
        /// Any concurrent `terminate()` calling `self.master.lock().take()` either runs after
        /// `ioctl(TIOCGPGRP)` finishes or before this guard acquires the lock (in which case
        /// `guard.as_ref()` is `None` and `ioctl` is skipped), preventing fd-close/reuse races.
        fn current_foreground_pgid(&self) -> Option<u32> {
            let guard = self.master.lock().expect("pty master mutex poisoned");
            let master = guard.as_ref()?;
            query_foreground_pgid(master.as_raw_fd())
        }
    }

    impl PtyTransport for UnixPtyTransport {
        fn pid(&self) -> u32 {
            self.pid
        }

        fn write(&self, data: &[u8]) -> Result<(), TerminalError> {
            let mut guard = self.master.lock().expect("pty master mutex poisoned");
            let Some(master) = guard.as_mut() else {
                return Err(TerminalError::new(
                    TerminalErrorCode::SessionClosing,
                    "PTY master is closed",
                    "open PTY master descriptor",
                    "closed master descriptor",
                    "harness-exec::terminal_bash::unix_pty::UnixPtyTransport::write",
                    "do not write to a closed PTY session",
                ));
            };
            master.write_all(data).map_err(|err| {
                TerminalError::io_error(
                    format!("PTY write failed: {err}"),
                    "successful write to PTY master",
                    err.to_string(),
                    "harness-exec::terminal_bash::unix_pty::UnixPtyTransport::write",
                    "verify the PTY session has not exited before sending input",
                )
            })
        }

        fn inspect_foreground(&self) -> Option<PtyForegroundInfo> {
            let pgid = self.current_foreground_pgid()?;
            #[cfg(target_os = "linux")]
            let input_waiting = i32::try_from(self.pid)
                .map(|sid| probe_input_waiting_linux(sid, pgid))
                .unwrap_or(false);
            #[cfg(not(target_os = "linux"))]
            let input_waiting = false;
            Some(PtyForegroundInfo {
                process_group_id: pgid,
                input_waiting,
            })
        }

        fn signal_foreground(&self, signal: TerminalSignal) -> Result<u32, TerminalError> {
            let loc = "harness-exec::terminal_bash::unix_pty::UnixPtyTransport::signal_foreground";
            let fg_pgid = {
                let guard = self.master.lock().expect("pty master mutex poisoned");
                let Some(master) = guard.as_ref() else {
                    return Err(TerminalError::new(
                        TerminalErrorCode::SessionClosing,
                        "PTY session is closing",
                        "open PTY session",
                        "master descriptor already closed",
                        loc,
                        "do not signal a closed PTY session",
                    ));
                };
                query_foreground_pgid(master.as_raw_fd()).unwrap_or(self.pid)
            };
            let sig = signal.to_unix_sig();
            kill_pgid(fg_pgid, sig).map_err(|err| {
                if err.raw_os_error() == Some(ESRCH) {
                    TerminalError::new(
                        TerminalErrorCode::SessionExited,
                        format!("cannot deliver {signal}: foreground process group {fg_pgid} has exited"),
                        format!("live foreground process group {fg_pgid}"),
                        "ESRCH (no such process group)",
                        loc,
                        "check session status before signalling",
                    )
                } else {
                    TerminalError::io_error(
                        format!("failed to deliver {signal} to pgid {fg_pgid}: {err}"),
                        format!("signal {signal} delivered to pgid {fg_pgid}"),
                        err.to_string(),
                        loc,
                        "inspect OS permissions for the PTY process group",
                    )
                }
            })?;
            Ok(fg_pgid)
        }

        fn terminate(&self, grace_ms: u64) -> Result<(), TerminalError> {
            // Trigger monitor escalation and deliver initial SIGTERM across the entire session.
            // Advisory A1: never cache a raw master fd across lock boundaries; query `TIOCGPGRP`
            // inside `self.master` lock via `current_foreground_pgid()` at each signal point.
            {
                let (lock, cv) = &*self.exit_state;
                let mut st = lock.lock().expect("pty exit state mutex poisoned");
                st.terminate_requested = true;
                cv.notify_all();
            }
            signal_session_tree(self.pid, self.current_foreground_pgid(), SIGTERM);

            let grace = Duration::from_millis(grace_ms);
            let deadline = Instant::now() + grace;
            // Wait for direct child exit up to grace_ms.
            {
                let (lock, cv) = &*self.exit_state;
                let mut st = lock.lock().expect("pty exit state mutex poisoned");
                while !st.exited {
                    let now = Instant::now();
                    if now >= deadline {
                        break;
                    }
                    let (guard, _) = cv
                        .wait_timeout(st, deadline.saturating_duration_since(now))
                        .expect("pty exit condvar poisoned");
                    st = guard;
                }
            }

            // Escalate to SIGKILL if direct child or any same-session descendant remains alive.
            let still_alive = {
                let (lock, _) = &*self.exit_state;
                !lock.lock().expect("pty exit mutex poisoned").exited
            } || session_tree_alive(self.pid);
            if still_alive {
                signal_session_tree(self.pid, self.current_foreground_pgid(), SIGKILL);
                let kill_deadline = Instant::now() + Duration::from_millis(1_500);
                while session_tree_alive(self.pid) && Instant::now() < kill_deadline {
                    signal_session_tree(self.pid, self.current_foreground_pgid(), SIGKILL);
                    thread::sleep(Duration::from_millis(10));
                }
            }

            // Wait for monitor thread to reap the child.
            if let Some(handle) = self
                .monitor_thread
                .lock()
                .expect("monitor thread mutex poisoned")
                .take()
            {
                let _ = handle.join();
            }

            // Close master writer and stop/join the reader thread cleanly.
            self.stop_reader.store(true, Ordering::SeqCst);
            let _ = self.master.lock().expect("pty master mutex poisoned").take();
            if let Some(handle) = self
                .reader_thread
                .lock()
                .expect("reader thread mutex poisoned")
                .take()
            {
                let _ = handle.join();
            }

            Ok(())
        }
    }
}

struct SendOpState {
    output: BoundedTextBuffer,
    result: Option<Result<TerminalSendResult, TerminalError>>,
    cancel_requested: bool,
    initial_fg_pgid: Option<u32>,
    initial_fg_left_wait: bool,
}

struct LocalSendOp {
    started_at: Instant,
    state: Mutex<SendOpState>,
    cv: Condvar,
    on_cancel: Mutex<Option<Box<dyn Fn() + Send + Sync>>>,
}

impl LocalSendOp {
    fn new(max_bytes: usize, on_cancel: Box<dyn Fn() + Send + Sync>) -> Self {
        Self {
            started_at: Instant::now(),
            state: Mutex::new(SendOpState {
                output: BoundedTextBuffer::new(max_bytes, None),
                result: None,
                cancel_requested: false,
                initial_fg_pgid: None,
                initial_fg_left_wait: true,
            }),
            cv: Condvar::new(),
            on_cancel: Mutex::new(Some(on_cancel)),
        }
    }

    fn append(&self, text: &str) {
        let mut st = self.state.lock().expect("send op mutex poisoned");
        if st.result.is_none() {
            st.output.append(text);
        }
    }

    fn set_initial_foreground(&self, fg: Option<PtyForegroundInfo>) {
        let mut st = self.state.lock().expect("send op mutex poisoned");
        st.initial_fg_pgid = fg.map(|f| f.process_group_id);
        st.initial_fg_left_wait = fg.is_none_or(|f| !f.input_waiting);
    }

    fn accepts_stdin_wait(&self, pgid: u32, waiting: bool) -> bool {
        let mut st = self.state.lock().expect("send op mutex poisoned");
        if st.initial_fg_pgid != Some(pgid) {
            return waiting;
        }
        if !waiting {
            st.initial_fg_left_wait = true;
        }
        waiting && st.initial_fg_left_wait
    }

    fn cancel_requested(&self) -> bool {
        self.state
            .lock()
            .expect("send op mutex poisoned")
            .cancel_requested
    }

    fn settle(
        &self,
        wait_reason: TerminalWaitReason,
        session_status: TerminalSessionStatus,
        inherited_truncation: bool,
    ) {
        let mut st = self.state.lock().expect("send op mutex poisoned");
        if st.result.is_some() {
            return;
        }
        let (viewport, op_truncated) = st.output.snapshot();
        st.result = Some(Ok(TerminalSendResult {
            viewport,
            wait_reason,
            session_status,
            truncated: op_truncated || inherited_truncation,
        }));
        self.cv.notify_all();
    }

    fn fail(&self, err: TerminalError) {
        let mut st = self.state.lock().expect("send op mutex poisoned");
        if st.result.is_some() {
            return;
        }
        st.result = Some(Err(err));
        self.cv.notify_all();
    }
}

impl TerminalSendOperation for LocalSendOp {
    fn wait(&self) -> Result<TerminalSendResult, TerminalError> {
        let mut st = self.state.lock().expect("send op mutex poisoned");
        while st.result.is_none() {
            st = self.cv.wait(st).expect("send op condvar poisoned");
        }
        st.result.clone().expect("result verified Some")
    }

    fn wait_timeout(&self, timeout: Duration) -> Option<Result<TerminalSendResult, TerminalError>> {
        let deadline = Instant::now() + timeout;
        let mut st = self.state.lock().expect("send op mutex poisoned");
        while st.result.is_none() {
            let now = Instant::now();
            if now >= deadline {
                return None;
            }
            let (guard, _) = self
                .cv
                .wait_timeout(st, deadline.saturating_duration_since(now))
                .expect("send op condvar wait_timeout poisoned");
            st = guard;
        }
        st.result.clone()
    }

    fn try_result(&self) -> Option<Result<TerminalSendResult, TerminalError>> {
        self.state
            .lock()
            .expect("send op mutex poisoned")
            .result
            .clone()
    }

    fn read_output(&self) -> TerminalSendRead {
        self.state
            .lock()
            .expect("send op mutex poisoned")
            .output
            .consume()
    }

    fn cancel(&self) -> bool {
        let should_fire = {
            let mut st = self.state.lock().expect("send op mutex poisoned");
            if st.result.is_some() {
                return false;
            }
            let first = !st.cancel_requested;
            st.cancel_requested = true;
            first
        };
        if should_fire {
            let cb = self.on_cancel.lock().expect("on_cancel mutex poisoned").take();
            if let Some(fire) = cb {
                fire();
            }
        }
        true
    }
}

struct SessionInner {
    decoder: Utf8StreamDecoder,
    sanitizer: TerminalSanitizer,
    scrollback: BoundedTextBuffer,
    status: TerminalSessionStatus,
    output_ended: bool,
    closing: bool,
    closed: bool,
    active: Option<Arc<LocalSendOp>>,
    prompt_seen: bool,
    prompt_text_seen: bool,
    prompt_tail: String,
    shell_pgid: Option<u32>,
    initializing: bool,
    last_output_at: Instant,
    motd: String,
}

struct SessionCore {
    config: ResolvedTerminalBashConfig,
    inner: Mutex<SessionInner>,
    cv: Condvar,
}

impl SessionCore {
    fn new(config: ResolvedTerminalBashConfig) -> Self {
        let sanitizer = TerminalSanitizer::new(config.max_read_bytes);
        let scrollback = BoundedTextBuffer::new(
            config.scrollback_max_bytes,
            Some(config.scrollback_lines),
        );
        Self {
            config,
            inner: Mutex::new(SessionInner {
                decoder: Utf8StreamDecoder::default(),
                sanitizer,
                scrollback,
                status: TerminalSessionStatus::Running,
                output_ended: false,
                closing: false,
                closed: false,
                active: None,
                prompt_seen: false,
                prompt_text_seen: false,
                prompt_tail: String::new(),
                shell_pgid: None,
                initializing: false,
                last_output_at: Instant::now(),
                motd: String::new(),
            }),
            cv: Condvar::new(),
        }
    }

    fn on_raw_bytes(&self, bytes: &[u8]) {
        let mut st = self.inner.lock().expect("pty session mutex poisoned");
        let decoded = st.decoder.decode(bytes);
        if !decoded.is_empty() {
            self.ingest_decoded_locked(&mut st, &decoded);
        }
    }

    fn on_output_end(&self) {
        let mut st = self.inner.lock().expect("pty session mutex poisoned");
        let tail_utf8 = st.decoder.finish();
        if !tail_utf8.is_empty() {
            self.ingest_decoded_locked(&mut st, &tail_utf8);
        }
        let flushed = st.sanitizer.flush();
        if !flushed.is_empty() {
            st.last_output_at = Instant::now();
            st.scrollback.append(&flushed);
            if let Some(active) = &st.active {
                active.append(&flushed);
            }
        }
        st.output_ended = true;
        self.cv.notify_all();
    }

    fn on_exit(&self, exit_status: TerminalSessionStatus) {
        let mut st = self.inner.lock().expect("pty session mutex poisoned");
        // Wait briefly for the reader thread to finish flushing trailing output before settling.
        let drain_deadline = Instant::now() + Duration::from_millis(200);
        while !st.output_ended {
            let now = Instant::now();
            if now >= drain_deadline {
                break;
            }
            let (guard, _) = self
                .cv
                .wait_timeout(st, drain_deadline.saturating_duration_since(now))
                .expect("pty session condvar poisoned");
            st = guard;
        }
        st.status = exit_status.clone();
        let scrollback_truncated = st.scrollback.truncated();
        if let Some(active) = st.active.take() {
            active.settle(
                TerminalWaitReason::SessionExit,
                exit_status,
                scrollback_truncated,
            );
        }
        self.cv.notify_all();
    }

    fn ingest_decoded_locked(&self, st: &mut SessionInner, data: &str) {
        let sanitized = st.sanitizer.push(data);
        if !sanitized.text.is_empty() {
            st.last_output_at = Instant::now();
            st.scrollback.append(&sanitized.text);
            if let Some(active) = &st.active {
                active.append(&sanitized.text);
            }
        }
        if sanitized.prompt {
            st.prompt_seen = true;
            st.prompt_tail.clear();
            st.last_output_at = Instant::now();
        }
        if st.prompt_seen {
            if let Some(tail_piece) = sanitized.prompt_tail.as_deref() {
                let cap = CONTROLLED_PROMPT.len() + 1;
                let remaining = cap.saturating_sub(st.prompt_tail.len());
                if tail_piece.len() <= remaining {
                    st.prompt_tail.push_str(tail_piece);
                } else {
                    st.prompt_tail = format!("{CONTROLLED_PROMPT}\0");
                }
                st.prompt_text_seen = st.prompt_tail == CONTROLLED_PROMPT;
            }
        }
        self.cv.notify_all();
    }
}

/// Persistent backend session wrapping one local PTY process
/// (`upstream/dsh/packages/terminal/terminal-bash/src/session.ts:212-607`).
///
/// Explicitly consume via [`Self::close`] (Blood Invariant #4) or manage through
/// [`crate::terminal::TerminalSessionService`].
#[must_use = "LocalPtySession owns a live PTY process and must be explicitly closed via close(self, reason)"]
pub struct LocalPtySession {
    core: Arc<SessionCore>,
    transport: Arc<dyn PtyTransport>,
    motd_snapshot: String,
    dropped_closed: AtomicBool,
}

impl LocalPtySession {
    #[cfg(unix)]
    fn spawn_unix(
        argv: &[String],
        cwd: &Path,
        env: &BTreeMap<String, String>,
        config: ResolvedTerminalBashConfig,
        abort: Option<Arc<AtomicBool>>,
    ) -> Result<Self, TerminalError> {
        let core = Arc::new(SessionCore::new(config.clone()));
        let core_data = Arc::clone(&core);
        let core_end = Arc::clone(&core);
        let core_exit = Arc::clone(&core);

        let transport = unix_pty::UnixPtyTransport::spawn(
            argv,
            cwd,
            env,
            config.rows,
            config.cols,
            config.dispose_grace_ms,
            Arc::new(move |bytes| core_data.on_raw_bytes(bytes)),
            Arc::new(move || core_end.on_output_end()),
            Arc::new(move |status| core_exit.on_exit(status)),
        )?;

        let mut session = Self {
            core,
            transport: Arc::new(transport),
            motd_snapshot: String::new(),
            dropped_closed: AtomicBool::new(false),
        };

        if let Err(err) = session.initialize(abort) {
            if let Err(cleanup_err) = session.close_session("PTY startup failed") {
                return Err(TerminalError::cleanup_failed(
                    err.to_string(),
                    cleanup_err.to_string(),
                    "harness-exec::terminal_bash::LocalPtySession::spawn_unix (dsh terminal-bash/src/index.ts:164-171)",
                ));
            }
            return Err(err);
        }

        Ok(session)
    }

    #[cfg(test)]
    fn from_transport_for_test(
        core: Arc<SessionCore>,
        transport: Arc<dyn PtyTransport>,
    ) -> Self {
        Self {
            core,
            transport,
            motd_snapshot: String::new(),
            dropped_closed: AtomicBool::new(false),
        }
    }

    fn initialize(&mut self, abort: Option<Arc<AtomicBool>>) -> Result<(), TerminalError> {
        {
            let mut st = self.core.inner.lock().expect("pty session mutex poisoned");
            st.initializing = true;
        }
        let op_res = self.start_send(TerminalSendRequest {
            text: String::new(),
            submit: false,
            abort: abort.clone(),
        });
        let init_result = match op_res {
            Ok(op) => match op.wait() {
                Ok(res) => match res.wait_reason {
                    TerminalWaitReason::SessionExit => Err(TerminalError::new(
                        TerminalErrorCode::StartupExited,
                        "PTY shell exited during startup",
                        "shell reaching initial controlled prompt",
                        format!("session exited during startup: {:?}", res.session_status),
                        "harness-exec::terminal_bash::LocalPtySession::initialize (dsh terminal-bash/src/session.ts:266)",
                        "verify shell_path and shell_args start an interactive shell",
                    )),
                    TerminalWaitReason::Timeout => Err(TerminalError::new(
                        TerminalErrorCode::StartupTimeout,
                        "PTY shell did not reach readiness before startup timeout",
                        "shell readiness within timeout_ms",
                        format!("timed out after {} ms", self.core.config.timeout_ms),
                        "harness-exec::terminal_bash::LocalPtySession::initialize (dsh terminal-bash/src/session.ts:267)",
                        "increase timeout_ms or verify PROMPT_COMMAND emits the controlled prompt",
                    )),
                    TerminalWaitReason::StdinRead | TerminalWaitReason::InferredIdle => {
                        self.motd_snapshot = res.viewport.clone();
                        let mut st = self.core.inner.lock().expect("pty session mutex poisoned");
                        st.motd = res.viewport;
                        Ok(())
                    }
                },
                Err(err) => Err(err),
            },
            Err(err) => Err(err),
        };
        {
            let mut st = self.core.inner.lock().expect("pty session mutex poisoned");
            st.initializing = false;
        }
        if abort.as_ref().is_some_and(|a| a.load(Ordering::SeqCst)) {
            return Err(TerminalError::aborted(
                "PTY startup aborted",
                "harness-exec::terminal_bash::LocalPtySession::initialize (dsh terminal-bash/src/session.ts:270)",
            ));
        }
        init_result
    }

    /// Explicitly consume and close this PTY session (Blood Invariant #4).
    pub fn close(self, reason: &str) -> Result<(), TerminalError> {
        self.dropped_closed.store(true, Ordering::SeqCst);
        self.close_session(reason)
    }
}

impl Drop for LocalPtySession {
    fn drop(&mut self) {
        if !self.dropped_closed.swap(true, Ordering::SeqCst) {
            let _ = self.close_session("LocalPtySession dropped");
        }
    }
}

impl TerminalBackendSession for LocalPtySession {
    fn motd(&self) -> &str {
        &self.motd_snapshot
    }

    fn pid(&self) -> Option<u32> {
        Some(self.transport.pid())
    }

    fn start_send(
        &self,
        request: TerminalSendRequest,
    ) -> Result<Arc<dyn TerminalSendOperation>, TerminalError> {
        let loc = "harness-exec::terminal_bash::LocalPtySession::start_send (dsh terminal-bash/src/session.ts:276-312)";
        if request
            .abort
            .as_ref()
            .is_some_and(|flag| flag.load(Ordering::SeqCst))
        {
            return Err(TerminalError::aborted("PTY send aborted before write", loc));
        }

        let op = {
            let mut st = self.core.inner.lock().expect("pty session mutex poisoned");
            if st.closing {
                return Err(TerminalError::new(
                    TerminalErrorCode::SessionClosing,
                    "PTY session is closing",
                    "open PTY session",
                    "session is closing",
                    loc,
                    "spawn a new PTY session instead of sending to a closing session",
                ));
            }
            if st.status.is_exited() {
                return Err(TerminalError::new(
                    TerminalErrorCode::SessionExited,
                    "PTY session has exited",
                    "running PTY session",
                    format!("exited session: {:?}", st.status),
                    loc,
                    "spawn a new PTY session after the shell exits",
                ));
            }
            if st.active.as_ref().is_some_and(|a| !a.is_settled()) {
                return Err(TerminalError::new(
                    TerminalErrorCode::SendActive,
                    "PTY session already has an active send",
                    "no unsettled send operation",
                    "another send is still active",
                    loc,
                    "wait for or cancel the active send before starting another",
                ));
            }

            let transport_for_cancel = Arc::clone(&self.transport);
            let op = Arc::new(LocalSendOp::new(
                self.core.config.max_read_bytes,
                Box::new(move || {
                    let _ = transport_for_cancel.signal_foreground(TerminalSignal::SigInt);
                }),
            ));
            st.active = Some(Arc::clone(&op));
            st.last_output_at = Instant::now();
            st.prompt_seen = false;
            st.prompt_text_seen = false;
            st.prompt_tail.clear();
            op
        };

        let core = Arc::clone(&self.core);
        let transport = Arc::clone(&self.transport);
        let op_worker = Arc::clone(&op);
        thread::spawn(move || {
            run_send_worker(core, transport, op_worker, request);
        });

        Ok(op)
    }

    fn read(&self, request: TerminalReadRequest) -> Result<TerminalReadResult, TerminalError> {
        let loc = "harness-exec::terminal_bash::LocalPtySession::read (dsh terminal-bash/src/session.ts:355-371)";
        let offset = request.offset.unwrap_or(0);
        let count = request.count.unwrap_or(500);
        if count == 0 {
            return Err(TerminalError::invalid_input(
                "PTY read count must be a positive safe integer",
                "count >= 1",
                "count = 0",
                loc,
                "omit count (defaults to 500) or pass a positive integer",
            ));
        }

        let (text, scrollback_truncated) = {
            let st = self.core.inner.lock().expect("pty session mutex poisoned");
            st.scrollback.snapshot()
        };

        let lines: Vec<&str> = text.split('\n').collect();
        let total_lines = if text.is_empty() { 0 } else { lines.len() };
        if offset >= total_lines {
            return Ok(TerminalReadResult {
                text: String::new(),
                total_lines,
                line_begin: offset,
                line_end: offset,
                truncated: scrollback_truncated,
            });
        }
        let end = total_lines - offset;
        let start = end.saturating_sub(count);
        let requested = lines[start..end].join("\n");
        let (bounded_text, read_truncated) = utf8_tail(&requested, self.core.config.max_read_bytes);
        let returned_lines = if bounded_text.is_empty() {
            0
        } else {
            bounded_text.split('\n').count()
        };
        Ok(TerminalReadResult {
            text: bounded_text,
            total_lines,
            line_begin: offset,
            line_end: offset + returned_lines,
            truncated: scrollback_truncated || read_truncated,
        })
    }

    fn signal(&self, signal: TerminalSignal) -> Result<TerminalSignalResult, TerminalError> {
        let loc = "harness-exec::terminal_bash::LocalPtySession::signal (dsh terminal-bash/src/session.ts:373-376)";
        {
            let st = self.core.inner.lock().expect("pty session mutex poisoned");
            if st.closing {
                return Err(TerminalError::new(
                    TerminalErrorCode::SessionClosing,
                    "PTY session is closing",
                    "open PTY session",
                    "session is closing",
                    loc,
                    "do not signal a closing PTY session",
                ));
            }
            if st.status.is_exited() {
                return Err(TerminalError::new(
                    TerminalErrorCode::SessionExited,
                    "PTY session has exited",
                    "running PTY session",
                    "session has exited",
                    loc,
                    "do not signal an exited PTY session",
                ));
            }
        }
        let target_pgid = self.transport.signal_foreground(signal)?;
        Ok(TerminalSignalResult {
            delivered: true,
            target_pgid,
        })
    }

    fn status(&self) -> TerminalSessionStatus {
        self.core
            .inner
            .lock()
            .expect("pty session mutex poisoned")
            .status
            .clone()
    }

    fn close_session(&self, _reason: &str) -> Result<(), TerminalError> {
        {
            let mut st = self.core.inner.lock().expect("pty session mutex poisoned");
            if st.closed {
                return Ok(());
            }
            st.closing = true;
            self.core.cv.notify_all();
        }

        let term_res = self.transport.terminate(self.core.config.dispose_grace_ms);

        {
            let mut st = self.core.inner.lock().expect("pty session mutex poisoned");
            if st.status.is_running() {
                st.status = TerminalSessionStatus::Exited {
                    exit_code: None,
                    signal: Some("SIGTERM".to_owned()),
                };
            }
            let scrollback_truncated = st.scrollback.truncated();
            let status_now = st.status.clone();
            if let Some(active) = st.active.take() {
                active.settle(
                    TerminalWaitReason::SessionExit,
                    status_now,
                    scrollback_truncated,
                );
            }
            if term_res.is_ok() {
                st.closed = true;
            }
            self.core.cv.notify_all();
        }

        term_res
    }
}

fn run_send_worker(
    core: Arc<SessionCore>,
    transport: Arc<dyn PtyTransport>,
    op: Arc<LocalSendOp>,
    request: TerminalSendRequest,
) {
    let fg_before = transport.inspect_foreground();
    op.set_initial_foreground(fg_before);

    let mut payload = request.text;
    if request.submit {
        payload.push('\r');
    }

    if !payload.is_empty() && !op.cancel_requested() {
        {
            let mut st = core.inner.lock().expect("pty session mutex poisoned");
            if st.closing || st.status.is_exited() {
                let status = st.status.clone();
                let trunc = st.scrollback.truncated();
                if st.active.as_ref().is_some_and(|a| Arc::ptr_eq(a, &op)) {
                    st.active = None;
                }
                op.settle(TerminalWaitReason::SessionExit, status, trunc);
                return;
            }
            st.last_output_at = Instant::now();
            st.prompt_seen = false;
            st.prompt_text_seen = false;
            st.prompt_tail.clear();
        }
        if let Err(err) = transport.write(payload.as_bytes()) {
            let mut st = core.inner.lock().expect("pty session mutex poisoned");
            if st.active.as_ref().is_some_and(|a| Arc::ptr_eq(a, &op)) {
                st.active = None;
            }
            if st.status.is_exited() || st.closing {
                op.settle(
                    TerminalWaitReason::SessionExit,
                    st.status.clone(),
                    st.scrollback.truncated(),
                );
            } else {
                op.fail(err);
            }
            return;
        }
    }

    let poll_interval = Duration::from_millis(core.config.poll_interval_ms);
    let exact_probe_after = Duration::from_millis(core.config.exact_probe_after_ms);
    let timeout_limit = Duration::from_millis(core.config.timeout_ms);

    loop {
        if op.is_settled() {
            return;
        }

        if request
            .abort
            .as_ref()
            .is_some_and(|flag| flag.load(Ordering::SeqCst))
        {
            let _ = op.cancel();
        }

        // Wait one poll interval (or wake immediately on session exit / close).
        {
            let st = core.inner.lock().expect("pty session mutex poisoned");
            if !st.status.is_exited() && !st.closing {
                let _ = core
                    .cv
                    .wait_timeout(st, poll_interval)
                    .expect("pty session condvar poisoned");
            }
        }

        if op.is_settled() {
            return;
        }

        // Check foreground outside session mutex.
        let foreground = transport.inspect_foreground();

        let mut st = core.inner.lock().expect("pty session mutex poisoned");
        if st.status.is_exited() {
            let status = st.status.clone();
            let trunc = st.scrollback.truncated();
            if st.active.as_ref().is_some_and(|a| Arc::ptr_eq(a, &op)) {
                st.active = None;
            }
            op.settle(TerminalWaitReason::SessionExit, status, trunc);
            return;
        }
        if st.closing {
            // Let `close_session` settle as `SessionExit`.
            return;
        }

        let elapsed = op.started_at.elapsed();
        if elapsed >= timeout_limit {
            let status = st.status.clone();
            let trunc = st.scrollback.truncated();
            if st.active.as_ref().is_some_and(|a| Arc::ptr_eq(a, &op)) {
                st.active = None;
            }
            op.settle(TerminalWaitReason::Timeout, status, trunc);
            return;
        }

        let idle_for = st.last_output_at.elapsed();
        if st.prompt_seen && st.shell_pgid.is_none() {
            if let Some(fg) = foreground {
                st.shell_pgid = Some(fg.process_group_id);
            }
        }

        // Tier 1: Exact controlled-prompt readiness (`session.ts:471-476`).
        let fg_matches_shell = match (foreground, st.shell_pgid) {
            (Some(fg), Some(shell)) => fg.process_group_id == shell,
            (None, None) => true,
            _ => false,
        };
        if st.prompt_seen && st.prompt_text_seen && idle_for >= poll_interval && fg_matches_shell {
            let status = st.status.clone();
            let trunc = st.scrollback.truncated();
            if st.active.as_ref().is_some_and(|a| Arc::ptr_eq(a, &op)) {
                st.active = None;
            }
            op.settle(TerminalWaitReason::StdinRead, status, trunc);
            return;
        }

        // Tier 2: Exact Linux input-wait probe (`session.ts:478-484`).
        let startup_has_output = !st.initializing || !st.scrollback.is_empty();
        let accepts_wait = startup_has_output
            && foreground.is_some_and(|fg| op.accepts_stdin_wait(fg.process_group_id, fg.input_waiting));
        if elapsed >= exact_probe_after && accepts_wait {
            let status = st.status.clone();
            let trunc = st.scrollback.truncated();
            if st.active.as_ref().is_some_and(|a| Arc::ptr_eq(a, &op)) {
                st.active = None;
            }
            op.settle(TerminalWaitReason::StdinRead, status, trunc);
            return;
        }

        // Tier 3: Bounded silence fallback (`session.ts:489-504`).
        let handoff_grace_ms = if st.prompt_seen {
            core.config.handoff_grace_ms
        } else {
            0
        };
        let tail_pending =
            st.prompt_seen && !st.prompt_text_seen && CONTROLLED_PROMPT.starts_with(&st.prompt_tail);
        let tail_grace_ms = if tail_pending {
            core.config.prompt_tail_grace_ms
        } else {
            0
        };
        let idle_bound = Duration::from_millis(
            core.config
                .idle_silence_ms
                .saturating_add(handoff_grace_ms)
                .saturating_add(tail_grace_ms),
        );
        if startup_has_output && idle_for >= idle_bound {
            let status = st.status.clone();
            let trunc = st.scrollback.truncated();
            if st.active.as_ref().is_some_and(|a| Arc::ptr_eq(a, &op)) {
                st.active = None;
            }
            op.settle(TerminalWaitReason::InferredIdle, status, trunc);
            return;
        }
    }
}

/// Local Unix bash PTY backend registered under `config.backend_type` (default `"shell"`)
/// (`upstream/dsh/packages/terminal/terminal-bash/src/index.ts:174-233`).
#[derive(Debug, Clone)]
pub struct BashTerminalBackend {
    config: ResolvedTerminalBashConfig,
    default_cwd: Option<PathBuf>,
}

impl BashTerminalBackend {
    /// Validate `config` and construct a [`BashTerminalBackend`].
    pub fn new(
        config: TerminalBashConfig,
        default_cwd: Option<PathBuf>,
    ) -> Result<Self, TerminalError> {
        let resolved = config.resolve_and_validate()?;
        Ok(Self {
            config: resolved,
            default_cwd,
        })
    }

    /// Borrow the resolved backend configuration.
    pub fn config(&self) -> &ResolvedTerminalBashConfig {
        &self.config
    }
}

impl TerminalBackend for BashTerminalBackend {
    fn backend_type(&self) -> &str {
        &self.config.backend_type
    }

    fn spawn(
        &self,
        spec: TerminalBackendSpawnSpec,
    ) -> Result<Arc<dyn TerminalBackendSession>, TerminalError> {
        let loc = "harness-exec::terminal_bash::BashTerminalBackend::spawn (dsh terminal-bash/src/index.ts:191-224)";
        if spec
            .abort
            .as_ref()
            .is_some_and(|flag| flag.load(Ordering::SeqCst))
        {
            return Err(TerminalError::aborted("PTY spawn aborted before launch", loc));
        }

        if self.config.shell_dialect == ShellDialect::Pwsh {
            return Err(TerminalError::pty_unavailable(
                "terminal-bash: pwsh PTY dialect is not supported in this Unix bash batch",
                "ShellDialect::Bash on a Unix host",
                "ShellDialect::Pwsh",
                loc,
                "configure ShellDialect::Bash (pwsh/Windows PTY is deferred to a later batch)",
            ));
        }

        #[cfg(not(unix))]
        {
            let _ = spec;
            return Err(TerminalError::pty_unavailable(
                "terminal-bash: POSIX PTY backend is only supported on Unix targets",
                "Unix target supporting posix_openpt/grantpt/unlockpt/setsid/TIOCSCTTY",
                std::env::consts::OS,
                loc,
                "run on a Unix host or wait for the Windows/pwsh PTY backend batch",
            ));
        }

        #[cfg(unix)]
        {
            let cwd = match (&spec.cwd, &self.default_cwd) {
                (Some(p), _) => p.clone(),
                (None, Some(d)) => d.clone(),
                (None, None) => std::env::current_dir().map_err(|err| {
                    TerminalError::io_error(
                        format!("cannot resolve default working directory: {err}"),
                        "readable current working directory",
                        err.to_string(),
                        loc,
                        "pass an explicit cwd on TerminalSpawnRequest or BashTerminalBackend::new",
                    )
                })?,
            };

            let env = bash_terminal_env(&spec, self.config.shell_dialect);
            let resolved_shell =
                resolve_executable_with_env(&self.config.shell_path, &env).map_err(|err| {
                    TerminalError::from_subprocess(
                        err,
                        loc,
                        "configure shell_path to an existing executable bash binary (e.g. /bin/bash)",
                    )
                })?;

            let mut argv = Vec::with_capacity(1 + self.config.shell_args.len());
            argv.push(resolved_shell.to_string_lossy().into_owned());
            argv.extend(self.config.shell_args.iter().cloned());

            let session = LocalPtySession::spawn_unix(
                &argv,
                &cwd,
                &env,
                self.config.clone(),
                spec.abort,
            )?;
            Ok(Arc::new(session))
        }
    }
}

/// Pure helper returning the structured unsupported-platform error used on non-Unix hosts
/// (exposed for cross-platform contract testing on Unix CI).
pub fn unsupported_platform_pty_error(platform: &str) -> TerminalError {
    TerminalError::pty_unavailable(
        format!("terminal-bash: POSIX PTY backend is not supported on platform \"{platform}\""),
        "Unix target supporting posix_openpt/grantpt/unlockpt/setsid/TIOCSCTTY",
        platform,
        "harness-exec::terminal_bash::BashTerminalBackend::spawn",
        "run on a Unix host or use the Windows/pwsh PTY backend once implemented",
    )
}

#[cfg(test)]
mod unit_tests {
    use super::*;

    struct MockTransport {
        core: Arc<SessionCore>,
    }

    impl PtyTransport for MockTransport {
        fn pid(&self) -> u32 {
            123
        }
        fn write(&self, _data: &[u8]) -> Result<(), TerminalError> {
            Ok(())
        }
        fn inspect_foreground(&self) -> Option<PtyForegroundInfo> {
            None
        }
        fn signal_foreground(&self, _signal: TerminalSignal) -> Result<u32, TerminalError> {
            Ok(123)
        }
        fn terminate(&self, _grace_ms: u64) -> Result<(), TerminalError> {
            self.core.on_output_end();
            self.core.on_exit(TerminalSessionStatus::Exited {
                exit_code: Some(0),
                signal: None,
            });
            Ok(())
        }
    }

    #[test]
    fn mock_session_buffer_utf8_split_and_truncation_stickiness() {
        let mut cfg = TerminalBashConfig::default();
        cfg.scrollback_lines = 3;
        cfg.scrollback_max_bytes = 64;
        cfg.max_read_bytes = 64;
        cfg.poll_interval_ms = 50;
        cfg.handoff_grace_ms = 50;
        cfg.idle_silence_ms = 60_000;
        cfg.timeout_ms = 60_000;
        let resolved = cfg.resolve_and_validate().unwrap();
        let core = Arc::new(SessionCore::new(resolved));
        let transport = Arc::new(MockTransport {
            core: Arc::clone(&core),
        });
        let session = LocalPtySession::from_transport_for_test(Arc::clone(&core), transport);

        core.on_raw_bytes(b"a\nb\n");
        let r1 = session.read(TerminalReadRequest::default()).unwrap();
        assert_eq!(r1.text, "a\nb\n");
        assert_eq!(r1.total_lines, 3);
        assert_eq!(r1.line_begin, 0);
        assert_eq!(r1.line_end, 3);
        assert!(!r1.truncated);

        core.on_raw_bytes(b"\n");
        let r2 = session.read(TerminalReadRequest::default()).unwrap();
        assert_eq!(r2.text, "b\n\n");
        assert_eq!(r2.total_lines, 3);
        assert!(r2.truncated);

        let r3 = session
            .read(TerminalReadRequest {
                offset: None,
                count: Some(1),
            })
            .unwrap();
        assert_eq!(r3.text, "");
        assert_eq!(r3.total_lines, 3);
        assert_eq!(r3.line_begin, 0);
        assert_eq!(r3.line_end, 0);
        assert!(r3.truncated);

        let r4 = session
            .read(TerminalReadRequest {
                offset: Some(2),
                count: Some(1),
            })
            .unwrap();
        assert_eq!(r4.text, "b");

        let r5 = session
            .read(TerminalReadRequest {
                offset: Some(3),
                count: None,
            })
            .unwrap();
        assert!(r5.truncated);
        assert_eq!(r5.text, "");

        session.close("unit test cleanup").unwrap();
    }

    #[test]
    fn mock_session_decodes_split_utf8_and_bounds_multibyte_eviction() {
        let mut cfg = TerminalBashConfig::default();
        cfg.scrollback_max_bytes = 11;
        cfg.max_read_bytes = 11;
        cfg.poll_interval_ms = 20;
        cfg.handoff_grace_ms = 20;
        cfg.idle_silence_ms = 60_000;
        cfg.timeout_ms = 60_000;
        let resolved = cfg.resolve_and_validate().unwrap();
        let core = Arc::new(SessionCore::new(resolved));
        let transport = Arc::new(MockTransport {
            core: Arc::clone(&core),
        });
        let session = LocalPtySession::from_transport_for_test(Arc::clone(&core), transport);

        let op = session
            .start_send(TerminalSendRequest::new("", false))
            .unwrap();
        core.on_raw_bytes(b"abc");
        let encoded = "界😀éz".as_bytes();
        core.on_raw_bytes(&encoded[..5]);
        core.on_raw_bytes(&encoded[5..7]);
        core.on_raw_bytes(&encoded[7..]);

        assert_eq!(
            session.read(TerminalReadRequest::default()).unwrap().text,
            "c界😀éz"
        );
        let d1 = op.read_output();
        assert_eq!(d1.delta, "c界😀éz");
        assert!(d1.truncated);

        let d2 = op.read_output();
        assert_eq!(d2.delta, "");
        assert!(!d2.truncated);

        core.on_raw_bytes(b"ok");
        core.on_output_end();
        core.on_exit(TerminalSessionStatus::Exited {
            exit_code: Some(0),
            signal: None,
        });

        let settled = op
            .wait_timeout(Duration::from_secs(2))
            .expect("send op must settle on exit")
            .unwrap();
        assert_eq!(settled.viewport, "ok");
        assert_eq!(settled.wait_reason, TerminalWaitReason::SessionExit);
        assert!(settled.truncated);

        session.close("unit test cleanup").unwrap();
    }

    #[cfg(unix)]
    fn run_unit_with_timeout<F>(name: &str, timeout: Duration, f: F)
    where
        F: FnOnce() + Send + 'static,
    {
        let (tx, rx) = std::sync::mpsc::channel();
        let handle = thread::spawn(move || {
            let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(f));
            let _ = tx.send(res);
        });
        match rx.recv_timeout(timeout) {
            Ok(Ok(())) => {
                let _ = handle.join();
            }
            Ok(Err(payload)) => {
                let _ = handle.join();
                std::panic::resume_unwind(payload);
            }
            Err(_) => panic!("unit test `{name}` exceeded hard timeout guard of {timeout:?}"),
        }
    }

    #[cfg(unix)]
    #[test]
    fn advisory_a1_concurrent_terminate_and_foreground_inspect_no_fd_race() {
        run_unit_with_timeout(
            "advisory_a1_concurrent_terminate_and_foreground_inspect_no_fd_race",
            Duration::from_secs(10),
            || {
                use std::sync::Barrier;

                let cwd = std::env::temp_dir();
                let mut env = BTreeMap::new();
                env.insert("PATH".to_owned(), "/usr/bin:/bin".to_owned());
                env.insert("TERM".to_owned(), "dumb".to_owned());
                let argv = vec![
                    "/bin/sh".to_owned(),
                    "-c".to_owned(),
                    r#"trap "" TERM; sleep 60"#.to_owned(),
                ];

                let transport = Arc::new(
                    unix_pty::UnixPtyTransport::spawn(
                        &argv,
                        &cwd,
                        &env,
                        24,
                        80,
                        120,
                        Arc::new(|_| {}),
                        Arc::new(|| {}),
                        Arc::new(|_| {}),
                    )
                    .expect("spawn unix pty transport"),
                );
                let pid = transport.pid();
                let done = Arc::new(AtomicBool::new(false));
                let barrier = Arc::new(Barrier::new(4));

                let mut term_handles = Vec::new();
                for _ in 0..2 {
                    let t = Arc::clone(&transport);
                    let b = Arc::clone(&barrier);
                    term_handles.push(thread::spawn(move || {
                        b.wait();
                        t.terminate(120)
                    }));
                }

                let mut inspect_handles = Vec::new();
                for _ in 0..2 {
                    let t = Arc::clone(&transport);
                    let b = Arc::clone(&barrier);
                    let d = Arc::clone(&done);
                    inspect_handles.push(thread::spawn(move || {
                        b.wait();
                        while !d.load(Ordering::SeqCst) {
                            let _ = t.inspect_foreground();
                            // Churn fds concurrently to catch any stale raw-fd reuse.
                            let _ = std::fs::File::open("/dev/null");
                            thread::yield_now();
                        }
                    }));
                }

                for h in term_handles {
                    h.join().unwrap().unwrap();
                }
                done.store(true, Ordering::SeqCst);
                for h in inspect_handles {
                    h.join().unwrap();
                }

                assert!(
                    transport.inspect_foreground().is_none(),
                    "master fd must be closed after terminate"
                );
                // Verify process is reaped (ESRCH).
                extern "C" {
                    fn kill(pid: std::ffi::c_int, sig: std::ffi::c_int) -> std::ffi::c_int;
                }
                let pid_i32 = i32::try_from(pid).unwrap();
                // SAFETY: signal 0 performs existence check only.
                let rc = unsafe { kill(pid_i32, 0) };
                if rc == 0 {
                    // Allow brief kernel cleanup after SIGKILL.
                    thread::sleep(Duration::from_millis(50));
                    // SAFETY: signal 0 performs existence check only.
                    assert_ne!(unsafe { kill(pid_i32, 0) }, 0, "child {pid} must be reaped");
                }
            },
        );
    }

    #[cfg(unix)]
    #[test]
    fn advisory_a2_try_clone_failure_kills_and_reaps_child() {
        run_unit_with_timeout(
            "advisory_a2_try_clone_failure_kills_and_reaps_child",
            Duration::from_secs(10),
            || {
                use std::os::unix::process::CommandExt;
                use std::process::{Command, Stdio};

                let mut cmd = Command::new("sleep");
                cmd.arg("60")
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .process_group(0);
                let child = crate::subprocess::spawn_with_etxtbsy_retry(&mut cmd)
                    .expect("spawn sleep child");
                let pid = child.id();
                let mut child_opt = Some(child);

                let err = unix_pty::clone_master_or_reap_child(
                    &mut child_opt,
                    || Err(std::io::Error::from_raw_os_error(24)),
                    "test::advisory_a2",
                )
                .unwrap_err();

                assert!(child_opt.is_none(), "child handle must be consumed and reaped");
                assert_eq!(err.code, crate::terminal::TerminalErrorKind::IoError);
                assert!(!err.expected.is_empty());
                assert!(!err.found.is_empty());
                assert!(!err.location.is_empty());
                assert!(!err.fix_hint.is_empty());

                // Child must be both dead and reaped (kill(pid, 0) == -1 with ESRCH).
                extern "C" {
                    fn kill(pid: std::ffi::c_int, sig: std::ffi::c_int) -> std::ffi::c_int;
                }
                let pid_i32 = i32::try_from(pid).unwrap();
                // SAFETY: signal 0 performs existence check only.
                let rc = unsafe { kill(pid_i32, 0) };
                assert_eq!(rc, -1, "orphaned child {pid} must be killed and reaped");
                assert_eq!(
                    std::io::Error::last_os_error().raw_os_error(),
                    Some(3),
                    "expected ESRCH (3) confirming child {pid} is reaped, not zombie"
                );
            },
        );
    }

    #[cfg(unix)]
    #[test]
    fn advisory_a4_poll_nfds_t_matches_platform_width() {
        #[cfg(target_os = "linux")]
        assert_eq!(
            std::mem::size_of::<unix_pty::NfdsT>(),
            std::mem::size_of::<usize>()
        );
        #[cfg(not(target_os = "linux"))]
        assert_eq!(
            std::mem::size_of::<unix_pty::NfdsT>(),
            std::mem::size_of::<std::ffi::c_uint>()
        );
    }
}
