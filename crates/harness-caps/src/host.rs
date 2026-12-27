//! Fine-grained capability traits (`FsCap`, `ClockCap`, `ProcessCap`) and `HostCaps` aggregate.
//!
//! Provenance:
//! - Blood: `upstream/blood-guide/effects.txt:5-23` (`needs { ... }` / `provide { ... }`),
//!   `~/.blood/toolchains/v0.0.23/share/skill/SKILL.md` (`std.sys.Fs`, `std.sys.Clock`, `std.sys.Process`).
//! - Docs: `docs/blood-design.md` §2 & `AGENTS.md` §4 Invariant #3 (Zero Ambient Side Effects in Core).
//! - Own design (`own-design`): `Send + Sync` fine-grained Rust traits using `SafePath` so core
//!   semantic crates never invoke `std::fs`, `SystemTime`, or `std::process::Command` directly.

use std::collections::BTreeMap;
use std::sync::Arc;

use harness_types::{ErrorCode, HarnessError, SafePath};

/// Filesystem capability constrained to validated workspace-relative [`SafePath`] values.
pub trait FsCap: Send + Sync {
    /// Read raw bytes from a relative path.
    fn read_bytes(&self, path: &SafePath) -> Result<Vec<u8>, HarnessError>;

    /// Write raw bytes to a relative path (creating parent directories as needed).
    fn write_bytes(&self, path: &SafePath, data: &[u8]) -> Result<(), HarnessError>;

    /// Append one UTF-8 line followed by `'\n'` to a relative path (creating it if absent).
    ///
    /// Rejects lines containing embedded `'\n'` or `'\r'` to preserve line-oriented log integrity.
    fn append_line(&self, path: &SafePath, line: &str) -> Result<(), HarnessError>;

    /// Check whether a file exists at `path`.
    fn exists(&self, path: &SafePath) -> Result<bool, HarnessError>;

    /// List files beneath an optional relative directory prefix, sorted deterministically.
    fn list_dir(&self, prefix: Option<&SafePath>) -> Result<Vec<SafePath>, HarnessError>;

    /// Read a UTF-8 file as a `String`.
    fn read_to_string(&self, path: &SafePath) -> Result<String, HarnessError> {
        let bytes = self.read_bytes(path)?;
        String::from_utf8(bytes).map_err(|err| {
            HarnessError::new(
                ErrorCode::IoError,
                "valid UTF-8 file content",
                format!("invalid UTF-8 at byte {}", err.utf8_error().valid_up_to()),
                "harness-caps::host::FsCap::read_to_string",
                "ensure the file is encoded as UTF-8 or use FsCap::read_bytes",
            )
        })
    }

    /// Write a UTF-8 string to a relative path.
    fn write_string(&self, path: &SafePath, content: &str) -> Result<(), HarnessError> {
        self.write_bytes(path, content.as_bytes())
    }
}

/// Virtualizable clock capability returning Unix epoch milliseconds.
///
/// Aligns with DSH `SessionEvent.time` (Unix epoch milliseconds,
/// `upstream/dsh/packages/core/session/src/types.ts:436`) and Blood `std.sys.Clock`.
/// Own design (`own-design`): Fallible `Result<u64, HarnessError>` so gated hosts fail closed
/// with `ErrorCode::CapabilityDenied` instead of silently returning epoch `0`.
pub trait ClockCap: Send + Sync {
    /// Current timestamp in Unix epoch milliseconds, or `Err` if clock access is denied/unavailable.
    fn now_ms(&self) -> Result<u64, HarnessError>;
}

/// Explicit subprocess invocation specification.
///
/// Carries an explicit `env` map (empty by default) so child processes do not inherit ambient
/// host secrets (`docs/blood-design.md` §1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessSpec {
    /// Executable name or program identifier.
    pub program: String,
    /// Argument list passed to the executable.
    pub args: Vec<String>,
    /// Optional workspace-relative working directory.
    pub cwd: Option<SafePath>,
    /// Explicit environment variables (never populated with ambient secrets by default).
    pub env: BTreeMap<String, String>,
    /// Optional execution timeout in milliseconds (host applies its default when `None`).
    pub timeout_ms: Option<u64>,
    /// Optional per-stream output byte cap (host applies its default when `None`).
    pub max_output_bytes: Option<usize>,
}

impl ProcessSpec {
    /// Construct a minimal subprocess specification with empty `args`, `cwd = None`, `env = {}`,
    /// and host-default timeout/output limits.
    pub fn new(program: impl Into<String>) -> Self {
        Self {
            program: program.into(),
            args: Vec::new(),
            cwd: None,
            env: BTreeMap::new(),
            timeout_ms: None,
            max_output_bytes: None,
        }
    }

    /// Set a per-invocation execution timeout in milliseconds.
    pub fn with_timeout_ms(mut self, timeout_ms: u64) -> Self {
        self.timeout_ms = Some(timeout_ms);
        self
    }

    /// Set a per-stream maximum output size in bytes before truncation.
    pub fn with_max_output_bytes(mut self, max_output_bytes: usize) -> Self {
        self.max_output_bytes = Some(max_output_bytes);
        self
    }
}

/// Captured output of a completed subprocess invocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessOutput {
    /// Process exit status (`0` indicates success).
    pub exit_code: i32,
    /// Captured standard output.
    pub stdout: String,
    /// Captured standard error.
    pub stderr: String,
}

/// Subprocess execution capability (`Send + Sync`).
pub trait ProcessCap: Send + Sync {
    /// Execute a subprocess according to `spec`.
    fn run(&self, spec: &ProcessSpec) -> Result<ProcessOutput, HarnessError>;
}

/// Aggregate host capability bundle (`FsCap + ClockCap + ProcessCap`, `Send + Sync`).
///
/// Mirrors Blood's `std.sys.Host` bundle (`upstream/blood-guide/effects.txt:21`).
pub trait HostCaps: FsCap + ClockCap + ProcessCap + Send + Sync {}

impl<T: FsCap + ClockCap + ProcessCap + Send + Sync + ?Sized> HostCaps for T {}

impl<T: FsCap + ?Sized> FsCap for &T {
    fn read_bytes(&self, path: &SafePath) -> Result<Vec<u8>, HarnessError> {
        (**self).read_bytes(path)
    }

    fn write_bytes(&self, path: &SafePath, data: &[u8]) -> Result<(), HarnessError> {
        (**self).write_bytes(path, data)
    }

    fn append_line(&self, path: &SafePath, line: &str) -> Result<(), HarnessError> {
        (**self).append_line(path, line)
    }

    fn exists(&self, path: &SafePath) -> Result<bool, HarnessError> {
        (**self).exists(path)
    }

    fn list_dir(&self, prefix: Option<&SafePath>) -> Result<Vec<SafePath>, HarnessError> {
        (**self).list_dir(prefix)
    }
}

impl<T: FsCap + ?Sized> FsCap for Arc<T> {
    fn read_bytes(&self, path: &SafePath) -> Result<Vec<u8>, HarnessError> {
        (**self).read_bytes(path)
    }

    fn write_bytes(&self, path: &SafePath, data: &[u8]) -> Result<(), HarnessError> {
        (**self).write_bytes(path, data)
    }

    fn append_line(&self, path: &SafePath, line: &str) -> Result<(), HarnessError> {
        (**self).append_line(path, line)
    }

    fn exists(&self, path: &SafePath) -> Result<bool, HarnessError> {
        (**self).exists(path)
    }

    fn list_dir(&self, prefix: Option<&SafePath>) -> Result<Vec<SafePath>, HarnessError> {
        (**self).list_dir(prefix)
    }
}

impl<T: ClockCap + ?Sized> ClockCap for &T {
    fn now_ms(&self) -> Result<u64, HarnessError> {
        (**self).now_ms()
    }
}

impl<T: ClockCap + ?Sized> ClockCap for Arc<T> {
    fn now_ms(&self) -> Result<u64, HarnessError> {
        (**self).now_ms()
    }
}

impl<T: ProcessCap + ?Sized> ProcessCap for &T {
    fn run(&self, spec: &ProcessSpec) -> Result<ProcessOutput, HarnessError> {
        (**self).run(spec)
    }
}

impl<T: ProcessCap + ?Sized> ProcessCap for Arc<T> {
    fn run(&self, spec: &ProcessSpec) -> Result<ProcessOutput, HarnessError> {
        (**self).run(spec)
    }
}
