//! Real host capability implementation (`LiveHost`) confined to a canonical workspace root
//! directory with deny-by-default `CapabilityGate` checks, symlink-escape refusal, clean
//! subprocess environment, execution timeouts, and bounded output truncation.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/bundle/base/cordis.patch.yml:248-262` (workspace-confined filesystem
//!     and shell timeout defaults)
//!   - `upstream/dsh/packages/util/workspace-path/src/index.ts:88-103` (workspace root confinement)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/effects.txt:5-23` (`LiveHost` is provided at the host boundary;
//!     `harness-core` retains zero ambient `std::fs` / `SystemTime` / `Command` calls, Invariant #3)
//!   - `upstream/blood-guide/packages.txt:15-30` (deny-by-default `CapabilityGate` enforcement,
//!     Invariant #2; child processes clear ambient env secrets per `docs/blood-design.md` §1)
//! - **Own design (`own-design`)**:
//!   - Component-by-component `symlink_metadata` traversal + canonical workspace root prefix
//!     assertion rejects every symlink (intermediate directory or final target) to eliminate
//!     symlink workspace escapes in pure `std`.
//!   - Pure-`std` thread-based bounded pipe reader + `try_wait` deadline loop guarantees both
//!     output truncation (without pipe deadlock) and timeout termination (no orphan child).

use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use harness_types::{ErrorCode, HarnessError, SafePath};

use crate::gate::{Cap, CapabilityGate, Grant};
use crate::host::{ClockCap, FsCap, ProcessCap, ProcessOutput, ProcessSpec};

/// Default subprocess timeout enforced by [`LiveHost`] (`30_000 ms`).
pub const DEFAULT_PROCESS_TIMEOUT_MS: u64 = 30_000;
/// Default per-stream (stdout/stderr) output cap enforced by [`LiveHost`] (`64 KiB`).
pub const DEFAULT_MAX_OUTPUT_BYTES: usize = 65_536;

/// Configuration for [`LiveHost`] process limits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LiveHostConfig {
    /// Default timeout in milliseconds when [`ProcessSpec::timeout_ms`] is `None`.
    pub default_timeout_ms: u64,
    /// Hard ceiling on timeout in milliseconds (caller specs cannot exceed this).
    pub max_timeout_ms: u64,
    /// Default per-stream output byte limit when [`ProcessSpec::max_output_bytes`] is `None`.
    pub default_max_output_bytes: usize,
    /// Hard ceiling on per-stream output bytes.
    pub max_output_bytes_ceiling: usize,
}

impl Default for LiveHostConfig {
    fn default() -> Self {
        Self {
            default_timeout_ms: DEFAULT_PROCESS_TIMEOUT_MS,
            max_timeout_ms: 120_000,
            default_max_output_bytes: DEFAULT_MAX_OUTPUT_BYTES,
            max_output_bytes_ceiling: 1024 * 1024,
        }
    }
}

/// Real OS host implementation of [`HostCaps`](crate::HostCaps) confined to a canonical workspace
/// root directory and governed by [`CapabilityGate`].
#[derive(Debug)]
pub struct LiveHost {
    workspace_root: PathBuf,
    gate: CapabilityGate,
    config: LiveHostConfig,
}

impl LiveHost {
    /// Create a [`LiveHost`] confined to `workspace_root` (which must exist and be a directory)
    /// and governed by `gate`.
    pub fn new(
        workspace_root: impl AsRef<Path>,
        gate: CapabilityGate,
    ) -> Result<Self, HarnessError> {
        Self::with_config(workspace_root, gate, LiveHostConfig::default())
    }

    /// Create a [`LiveHost`] with explicit [`LiveHostConfig`] process limits.
    pub fn with_config(
        workspace_root: impl AsRef<Path>,
        gate: CapabilityGate,
        config: LiveHostConfig,
    ) -> Result<Self, HarnessError> {
        let raw_root = workspace_root.as_ref();
        let canonical = fs::canonicalize(raw_root).map_err(|err| {
            HarnessError::new(
                ErrorCode::InvalidPath,
                "existing canonicalizable workspace root directory",
                format!("cannot canonicalize `{}`: {err}", raw_root.display()),
                "harness-caps::live::LiveHost::with_config",
                "create the workspace directory before constructing LiveHost",
            )
        })?;
        if !canonical.is_dir() {
            return Err(HarnessError::new(
                ErrorCode::InvalidPath,
                "directory path for LiveHost workspace_root",
                format!("`{}` is not a directory", canonical.display()),
                "harness-caps::live::LiveHost::with_config",
                "pass a directory path as LiveHost workspace_root",
            ));
        }
        Ok(Self {
            workspace_root: canonical,
            gate,
            config,
        })
    }

    /// Create a [`LiveHost`] initialized with `caps = []` (deny-all, Invariant #2).
    pub fn deny_all(workspace_root: impl AsRef<Path>) -> Result<Self, HarnessError> {
        Self::new(workspace_root, CapabilityGate::deny_all("live-host"))
    }

    /// Create a [`LiveHost`] with explicit `Fs`, `Clock`, and `Process` grants (for host-layer
    /// wiring after approval).
    pub fn with_host_grants(
        workspace_root: impl AsRef<Path>,
        caps: impl IntoIterator<Item = Cap>,
    ) -> Result<Self, HarnessError> {
        let gate = CapabilityGate::from_grants("live-host", [Grant::direct(caps)]);
        Self::new(workspace_root, gate)
    }

    /// Canonical workspace root directory.
    pub fn workspace_root(&self) -> &Path {
        &self.workspace_root
    }

    /// Active [`CapabilityGate`].
    pub fn gate(&self) -> &CapabilityGate {
        &self.gate
    }

    /// Active [`LiveHostConfig`].
    pub const fn config(&self) -> LiveHostConfig {
        self.config
    }

    /// Resolve a [`SafePath`] inside `self.workspace_root`, rejecting every symlink along any
    /// intermediate component or at the target itself, and verifying canonical prefix confinement.
    fn resolve_confined(
        &self,
        rel: &SafePath,
        create_parents: bool,
        location: &'static str,
    ) -> Result<PathBuf, HarnessError> {
        let segments: Vec<&str> = rel.as_str().split('/').collect();
        let mut current = self.workspace_root.clone();

        for (idx, seg) in segments.iter().enumerate() {
            let is_last = idx + 1 == segments.len();
            current.push(seg);

            match fs::symlink_metadata(&current) {
                Ok(meta) => {
                    if meta.file_type().is_symlink() {
                        return Err(HarnessError::new(
                            ErrorCode::InvalidPath,
                            format!("non-symlink workspace path `{rel}`"),
                            format!("symlink rejected at component `{seg}` in `{rel}`"),
                            location,
                            "avoid symlinks inside the confined workspace root",
                        ));
                    }
                    let canonical = fs::canonicalize(&current).map_err(|err| {
                        HarnessError::new(
                            ErrorCode::IoError,
                            format!("canonicalizable path `{rel}`"),
                            err.to_string(),
                            location,
                            "check filesystem permissions under the workspace root",
                        )
                    })?;
                    if !canonical.starts_with(&self.workspace_root) {
                        return Err(HarnessError::new(
                            ErrorCode::InvalidPath,
                            format!("path confined within `{}`", self.workspace_root.display()),
                            format!("resolved path escapes workspace root: `{rel}`"),
                            location,
                            "keep all file accesses strictly within the workspace root",
                        ));
                    }
                    if !is_last && !meta.is_dir() {
                        return Err(HarnessError::new(
                            ErrorCode::IoError,
                            format!("directory prefix `{seg}` for `{rel}`"),
                            format!("regular file already exists at ancestor `{seg}`"),
                            location,
                            "choose a path that does not nest under an existing file",
                        ));
                    }
                }
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                    if !is_last && create_parents {
                        fs::create_dir(&current).map_err(|mk_err| {
                            HarnessError::new(
                                ErrorCode::IoError,
                                format!("creatable directory `{seg}` under workspace"),
                                mk_err.to_string(),
                                location,
                                "check write permissions on the workspace directory",
                            )
                        })?;
                    }
                }
                Err(err) => {
                    return Err(HarnessError::new(
                        ErrorCode::IoError,
                        format!("accessible metadata for `{rel}`"),
                        err.to_string(),
                        location,
                        "check filesystem permissions under the workspace root",
                    ));
                }
            }
        }

        Ok(current)
    }

    fn collect_files_recursive(
        &self,
        dir: &Path,
        rel_prefix: &str,
        out: &mut Vec<SafePath>,
    ) -> Result<(), HarnessError> {
        let mut entries: Vec<fs::DirEntry> = fs::read_dir(dir)
            .map_err(|err| {
                HarnessError::new(
                    ErrorCode::IoError,
                    "readable directory under workspace",
                    err.to_string(),
                    "harness-caps::live::LiveHost::list_dir",
                    "verify directory permissions",
                )
            })?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|err| {
                HarnessError::new(
                    ErrorCode::IoError,
                    "readable directory entry",
                    err.to_string(),
                    "harness-caps::live::LiveHost::list_dir",
                    "verify directory entries",
                )
            })?;
        entries.sort_by_key(|e| e.file_name());

        for entry in entries {
            let path = entry.path();
            let meta = fs::symlink_metadata(&path).map_err(|err| {
                HarnessError::new(
                    ErrorCode::IoError,
                    "readable entry metadata",
                    err.to_string(),
                    "harness-caps::live::LiveHost::list_dir",
                    "verify directory permissions",
                )
            })?;
            // Never follow or expose symlinks during directory enumeration.
            if meta.file_type().is_symlink() {
                continue;
            }
            let name = entry.file_name().to_string_lossy().into_owned();
            let child_rel = if rel_prefix.is_empty() {
                name
            } else {
                format!("{rel_prefix}/{name}")
            };
            if meta.is_dir() {
                self.collect_files_recursive(&path, &child_rel, out)?;
            } else if meta.is_file() {
                out.push(SafePath::new(&child_rel)?);
            }
        }
        Ok(())
    }
}

impl FsCap for LiveHost {
    fn read_bytes(&self, path: &SafePath) -> Result<Vec<u8>, HarnessError> {
        self.gate.check(Cap::Fs)?;
        let full = self.resolve_confined(path, false, "harness-caps::live::LiveHost::read_bytes")?;
        match fs::symlink_metadata(&full) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(HarnessError::new(
                        ErrorCode::InvalidPath,
                        format!("non-symlink file `{path}`"),
                        format!("symlink rejected at `{path}`"),
                        "harness-caps::live::LiveHost::read_bytes",
                        "do not target symlinks inside the confined workspace",
                    ));
                }
                if meta.is_dir() {
                    return Err(HarnessError::new(
                        ErrorCode::IoError,
                        format!("regular file `{path}`"),
                        format!("`{path}` is a directory"),
                        "harness-caps::live::LiveHost::read_bytes",
                        "pass a file path rather than a directory path",
                    ));
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                return Err(HarnessError::new(
                    ErrorCode::NotFound,
                    format!("existing file at `{path}`"),
                    format!("file `{path}` not found"),
                    "harness-caps::live::LiveHost::read_bytes",
                    "create the file via FsCap::write_bytes or check the relative path",
                ));
            }
            Err(err) => {
                return Err(HarnessError::new(
                    ErrorCode::IoError,
                    format!("readable file `{path}`"),
                    err.to_string(),
                    "harness-caps::live::LiveHost::read_bytes",
                    "check filesystem permissions",
                ));
            }
        }
        fs::read(&full).map_err(|err| {
            HarnessError::new(
                ErrorCode::IoError,
                format!("readable file `{path}`"),
                err.to_string(),
                "harness-caps::live::LiveHost::read_bytes",
                "check filesystem permissions",
            )
        })
    }

    fn write_bytes(&self, path: &SafePath, data: &[u8]) -> Result<(), HarnessError> {
        self.gate.check(Cap::Fs)?;
        let full = self.resolve_confined(path, true, "harness-caps::live::LiveHost::write_bytes")?;
        if let Ok(meta) = fs::symlink_metadata(&full) {
            if meta.file_type().is_symlink() {
                return Err(HarnessError::new(
                    ErrorCode::InvalidPath,
                    format!("non-symlink file `{path}`"),
                    format!("symlink rejected at `{path}`"),
                    "harness-caps::live::LiveHost::write_bytes",
                    "do not overwrite symlinks inside the confined workspace",
                ));
            }
            if meta.is_dir() {
                return Err(HarnessError::new(
                    ErrorCode::IoError,
                    format!("regular file path `{path}`"),
                    format!("directory already exists at `{path}`"),
                    "harness-caps::live::LiveHost::write_bytes",
                    "write to a file inside the directory instead of the directory itself",
                ));
            }
        }
        fs::write(&full, data).map_err(|err| {
            HarnessError::new(
                ErrorCode::IoError,
                format!("writable file `{path}`"),
                err.to_string(),
                "harness-caps::live::LiveHost::write_bytes",
                "check write permissions and disk space",
            )
        })
    }

    fn append_line(&self, path: &SafePath, line: &str) -> Result<(), HarnessError> {
        self.gate.check(Cap::Fs)?;
        if line.contains('\n') || line.contains('\r') {
            return Err(HarnessError::new(
                ErrorCode::SerializationError,
                "single-line record without raw '\\n' or '\\r'",
                "line containing embedded newline",
                "harness-caps::live::LiveHost::append_line",
                "escape newlines before calling FsCap::append_line",
            ));
        }
        let full = self.resolve_confined(path, true, "harness-caps::live::LiveHost::append_line")?;
        if let Ok(meta) = fs::symlink_metadata(&full) {
            if meta.file_type().is_symlink() {
                return Err(HarnessError::new(
                    ErrorCode::InvalidPath,
                    format!("non-symlink file `{path}`"),
                    format!("symlink rejected at `{path}`"),
                    "harness-caps::live::LiveHost::append_line",
                    "do not append to symlinks inside the confined workspace",
                ));
            }
            if meta.is_dir() {
                return Err(HarnessError::new(
                    ErrorCode::IoError,
                    format!("regular file path `{path}`"),
                    format!("directory already exists at `{path}`"),
                    "harness-caps::live::LiveHost::append_line",
                    "append to a file path rather than a directory",
                ));
            }
        }
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&full)
            .map_err(|err| {
                HarnessError::new(
                    ErrorCode::IoError,
                    format!("appendable file `{path}`"),
                    err.to_string(),
                    "harness-caps::live::LiveHost::append_line",
                    "check file permissions under the workspace root",
                )
            })?;
        file.write_all(line.as_bytes())
            .and_then(|_| file.write_all(b"\n"))
            .map_err(|err| {
                HarnessError::new(
                    ErrorCode::IoError,
                    format!("writable line in `{path}`"),
                    err.to_string(),
                    "harness-caps::live::LiveHost::append_line",
                    "check disk space and write permissions",
                )
            })
    }

    fn exists(&self, path: &SafePath) -> Result<bool, HarnessError> {
        self.gate.check(Cap::Fs)?;
        let full = self.resolve_confined(path, false, "harness-caps::live::LiveHost::exists")?;
        match fs::symlink_metadata(&full) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(HarnessError::new(
                        ErrorCode::InvalidPath,
                        format!("non-symlink file `{path}`"),
                        format!("symlink rejected at `{path}`"),
                        "harness-caps::live::LiveHost::exists",
                        "avoid symlinks inside the confined workspace",
                    ));
                }
                Ok(meta.is_file())
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(err) => Err(HarnessError::new(
                ErrorCode::IoError,
                format!("accessible path `{path}`"),
                err.to_string(),
                "harness-caps::live::LiveHost::exists",
                "check filesystem permissions",
            )),
        }
    }

    fn list_dir(&self, prefix: Option<&SafePath>) -> Result<Vec<SafePath>, HarnessError> {
        self.gate.check(Cap::Fs)?;
        let (target_dir, rel_prefix) = match prefix {
            None => (self.workspace_root.clone(), String::new()),
            Some(p) => {
                let full =
                    self.resolve_confined(p, false, "harness-caps::live::LiveHost::list_dir")?;
                match fs::symlink_metadata(&full) {
                    Ok(meta) if meta.is_dir() => (full, p.as_str().to_owned()),
                    Ok(_) => return Ok(Vec::new()),
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                        return Ok(Vec::new());
                    }
                    Err(err) => {
                        return Err(HarnessError::new(
                            ErrorCode::IoError,
                            format!("readable directory `{p}`"),
                            err.to_string(),
                            "harness-caps::live::LiveHost::list_dir",
                            "check directory permissions",
                        ));
                    }
                }
            }
        };
        let mut results = Vec::new();
        self.collect_files_recursive(&target_dir, &rel_prefix, &mut results)?;
        results.sort();
        Ok(results)
    }
}

impl ClockCap for LiveHost {
    fn now_ms(&self) -> Result<u64, HarnessError> {
        self.gate.check(Cap::Clock)?;
        let dur = SystemTime::now().duration_since(UNIX_EPOCH).map_err(|err| {
            HarnessError::new(
                ErrorCode::IoError,
                "system clock at or after UNIX_EPOCH",
                err.to_string(),
                "harness-caps::live::LiveHost::now_ms",
                "check system clock configuration",
            )
        })?;
        Ok(dur.as_millis() as u64)
    }
}

impl ProcessCap for LiveHost {
    fn run(&self, spec: &ProcessSpec) -> Result<ProcessOutput, HarnessError> {
        self.gate.check(Cap::Process)?;
        if spec.program.trim().is_empty() {
            return Err(HarnessError::new(
                ErrorCode::InvalidInput,
                "non-empty executable program name",
                "empty program string",
                "harness-caps::live::LiveHost::run",
                "specify a valid executable name in ProcessSpec::program",
            ));
        }

        let cwd = match &spec.cwd {
            None => self.workspace_root.clone(),
            Some(rel) => {
                let resolved =
                    self.resolve_confined(rel, false, "harness-caps::live::LiveHost::run")?;
                if !resolved.is_dir() {
                    return Err(HarnessError::new(
                        ErrorCode::NotFound,
                        format!("existing workspace directory `{rel}` for process cwd"),
                        format!("`{rel}` does not exist or is not a directory"),
                        "harness-caps::live::LiveHost::run",
                        "pass an existing workspace-relative directory as `cwd`",
                    ));
                }
                resolved
            }
        };

        let timeout_ms = spec
            .timeout_ms
            .unwrap_or(self.config.default_timeout_ms)
            .clamp(1, self.config.max_timeout_ms);
        let max_bytes = spec
            .max_output_bytes
            .unwrap_or(self.config.default_max_output_bytes)
            .min(self.config.max_output_bytes_ceiling);

        let mut cmd = Command::new(&spec.program);
        cmd.args(&spec.args)
            .current_dir(&cwd)
            // Clear ambient environment so host secrets (API keys/tokens) NEVER leak into child
            // processes (`docs/blood-design.md` §1).
            .env_clear()
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        // Forward ONLY safe executable lookup PATH when caller did not override it explicitly.
        if !spec.env.contains_key("PATH") {
            if let Ok(path_val) = std::env::var("PATH") {
                cmd.env("PATH", path_val);
            }
        }
        for (k, v) in &spec.env {
            cmd.env(k, v);
        }

        let mut child = cmd.spawn().map_err(|err| {
            HarnessError::new(
                ErrorCode::ProcessFailed,
                format!("spawnable subprocess `{}`", spec.program),
                format!("failed to spawn `{}`: {err}", spec.program),
                "harness-caps::live::LiveHost::run",
                "verify the executable exists on PATH and permissions allow execution",
            )
        })?;

        let stdout_pipe = child.stdout.take();
        let stderr_pipe = child.stderr.take();

        let stdout_handle = thread::spawn(move || read_bounded_stream(stdout_pipe, max_bytes));
        let stderr_handle = thread::spawn(move || read_bounded_stream(stderr_pipe, max_bytes));

        let deadline = Instant::now() + Duration::from_millis(timeout_ms);
        let status = loop {
            match child.try_wait() {
                Ok(Some(st)) => break Some(st),
                Ok(None) => {
                    if Instant::now() >= deadline {
                        let _ = child.kill();
                        let _ = child.wait();
                        break None;
                    }
                    thread::sleep(Duration::from_millis(5));
                }
                Err(err) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = stdout_handle.join();
                    let _ = stderr_handle.join();
                    return Err(HarnessError::new(
                        ErrorCode::ProcessFailed,
                        format!("waitable subprocess `{}`", spec.program),
                        err.to_string(),
                        "harness-caps::live::LiveHost::run",
                        "inspect OS process wait error",
                    ));
                }
            }
        };

        let Some(exit_status) = status else {
            // Do not block on reader-thread join on timeout: a grandchild process may still hold
            // an inherited pipe FD briefly; returning immediately enforces the timeout deadline.
            return Err(HarnessError::new(
                ErrorCode::ProcessFailed,
                format!(
                    "subprocess `{}` completion within {timeout_ms}ms",
                    spec.program
                ),
                format!(
                    "subprocess `{}` timed out after {timeout_ms}ms and was terminated",
                    spec.program
                ),
                "harness-caps::live::LiveHost::run",
                "optimize the command or increase `timeout_ms` within host limits",
            ));
        };

        let stdout = stdout_handle.join().unwrap_or_default();
        let stderr = stderr_handle.join().unwrap_or_default();

        Ok(ProcessOutput {
            exit_code: exit_status.code().unwrap_or(-1),
            stdout,
            stderr,
        })
    }
}

fn read_bounded_stream<R: Read>(mut reader: Option<R>, max_bytes: usize) -> String {
    let Some(ref mut r) = reader else {
        return String::new();
    };
    let mut kept: Vec<u8> = Vec::new();
    let mut truncated = false;
    let mut buf = [0u8; 4096];
    loop {
        match r.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                if kept.len() < max_bytes {
                    let take = (max_bytes - kept.len()).min(n);
                    kept.extend_from_slice(&buf[..take]);
                    if take < n {
                        truncated = true;
                    }
                } else {
                    truncated = true;
                }
            }
            Err(_) => break,
        }
    }
    let mut text = String::from_utf8_lossy(&kept).into_owned();
    if truncated {
        text.push_str("\n...[truncated]");
    }
    text
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sim::SimHost;

    struct TempWorkspace {
        dir: PathBuf,
    }

    impl TempWorkspace {
        fn new(tag: &str) -> Self {
            let unique = format!(
                "harnessx-live-{}-{}-{}",
                tag,
                std::process::id(),
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            );
            let dir = std::env::temp_dir().join(unique);
            fs::create_dir_all(&dir).unwrap();
            Self { dir }
        }
    }

    impl Drop for TempWorkspace {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.dir);
        }
    }

    #[test]
    fn live_host_and_sim_host_satisfy_identical_fscap_contract() {
        let ws = TempWorkspace::new("fscap-parity");
        let live = LiveHost::with_host_grants(&ws.dir, [Cap::Fs, Cap::Clock, Cap::Process]).unwrap();
        let sim = SimHost::new(1_000);

        let p1 = SafePath::new("sub/a.txt").unwrap();
        let p2 = SafePath::new("sub/b.log").unwrap();
        let root_file = SafePath::new("top.txt").unwrap();

        for host in [&sim as &dyn FsCap, &live as &dyn FsCap] {
            assert!(!host.exists(&p1).unwrap());
            assert_eq!(host.read_to_string(&p1).unwrap_err().code, ErrorCode::NotFound);

            host.write_string(&p1, "hello").unwrap();
            assert!(host.exists(&p1).unwrap());
            assert_eq!(host.read_to_string(&p1).unwrap(), "hello");

            host.append_line(&p2, "line-1").unwrap();
            host.append_line(&p2, "line-2").unwrap();
            assert_eq!(host.read_to_string(&p2).unwrap(), "line-1\nline-2\n");
            assert_eq!(
                host.append_line(&p2, "bad\nline").unwrap_err().code,
                ErrorCode::SerializationError
            );

            host.write_string(&root_file, "top").unwrap();
            let sub = SafePath::new("sub").unwrap();
            assert_eq!(host.list_dir(Some(&sub)).unwrap(), vec![p1.clone(), p2.clone()]);
            assert_eq!(
                host.list_dir(None).unwrap(),
                vec![p1.clone(), p2.clone(), root_file.clone()]
            );
        }
    }

    #[test]
    fn live_host_deny_all_blocks_fs_clock_and_process() {
        let ws = TempWorkspace::new("deny-all");
        let host = LiveHost::deny_all(&ws.dir).unwrap();
        let p = SafePath::new("blocked.txt").unwrap();

        assert_eq!(host.write_string(&p, "x").unwrap_err().code, ErrorCode::CapabilityDenied);
        assert_eq!(host.read_to_string(&p).unwrap_err().code, ErrorCode::CapabilityDenied);
        assert_eq!(host.now_ms().unwrap_err().code, ErrorCode::CapabilityDenied);
        assert_eq!(
            host.run(&ProcessSpec::new("echo")).unwrap_err().code,
            ErrorCode::CapabilityDenied
        );
        assert!(!ws.dir.join("blocked.txt").exists());
    }

    #[cfg(unix)]
    #[test]
    fn live_host_rejects_symlink_file_and_symlink_directory_escapes() {
        use std::os::unix::fs::symlink;

        let ws = TempWorkspace::new("symlink-ws");
        let outside = TempWorkspace::new("symlink-outside");
        let outside_file = outside.dir.join("secret.txt");
        fs::write(&outside_file, "outside-secret").unwrap();

        // 1. Direct symlink pointing to a file outside workspace.
        symlink(&outside_file, ws.dir.join("link_file.txt")).unwrap();
        // 2. Symlink directory pointing outside workspace.
        symlink(&outside.dir, ws.dir.join("link_dir")).unwrap();

        let live = LiveHost::with_host_grants(&ws.dir, [Cap::Fs, Cap::Process]).unwrap();

        let p_file = SafePath::new("link_file.txt").unwrap();
        assert_eq!(live.read_to_string(&p_file).unwrap_err().code, ErrorCode::InvalidPath);
        assert_eq!(
            live.write_string(&p_file, "pwned").unwrap_err().code,
            ErrorCode::InvalidPath
        );
        assert_eq!(live.exists(&p_file).unwrap_err().code, ErrorCode::InvalidPath);

        let p_nested = SafePath::new("link_dir/secret.txt").unwrap();
        assert_eq!(live.read_to_string(&p_nested).unwrap_err().code, ErrorCode::InvalidPath);
        assert_eq!(
            live.write_string(&p_nested, "pwned").unwrap_err().code,
            ErrorCode::InvalidPath
        );

        // Process cwd pointing into symlink directory is also rejected.
        let mut proc_spec = ProcessSpec::new("sh");
        proc_spec.args = vec!["-c".into(), "pwd".into()];
        proc_spec.cwd = Some(SafePath::new("link_dir").unwrap());
        assert_eq!(live.run(&proc_spec).unwrap_err().code, ErrorCode::InvalidPath);

        // External file must remain completely untouched.
        assert_eq!(fs::read_to_string(&outside_file).unwrap(), "outside-secret");
    }

    #[cfg(unix)]
    #[test]
    fn live_host_process_enforces_timeout_truncation_and_clean_env() {
        let ws = TempWorkspace::new("process");
        let live = LiveHost::with_host_grants(&ws.dir, [Cap::Process]).unwrap();

        // 1. Clean env: explicit env arrives, arbitrary ambient vars do not.
        let mut env_spec = ProcessSpec::new("sh");
        env_spec.args = vec!["-c".into(), "printf '%s|%s' \"$EXPLICIT_VAR\" \"$HOME\"".into()];
        env_spec.env.insert("EXPLICIT_VAR".into(), "visible".into());
        let env_out = live.run(&env_spec).unwrap();
        assert_eq!(env_out.exit_code, 0);
        assert_eq!(env_out.stdout, "visible|");

        // 2. Output truncation caps oversized stdout.
        let mut trunc_spec = ProcessSpec::new("sh").with_max_output_bytes(32);
        trunc_spec.args = vec![
            "-c".into(),
            "printf '0123456789abcdef0123456789abcdef0123456789abcdef'".into(),
        ];
        let trunc_out = live.run(&trunc_spec).unwrap();
        assert_eq!(trunc_out.exit_code, 0);
        assert!(trunc_out.stdout.ends_with("...[truncated]"));
        assert!(trunc_out.stdout.starts_with("0123456789abcdef0123456789abcdef"));

        // 3. Timeout kills slow child cleanly within deadline.
        let mut slow_spec = ProcessSpec::new("sh").with_timeout_ms(80);
        slow_spec.args = vec!["-c".into(), "exec sleep 5".into()];
        let err = live.run(&slow_spec).unwrap_err();
        assert_eq!(err.code, ErrorCode::ProcessFailed);
        assert!(err.found.contains("timed out"));
    }
}
