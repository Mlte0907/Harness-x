//! `harness-host-environment` — Pure-`std` DeepSeek host-environment pure
//! logic: platform name normalization, independent `read` field validation,
//! bounded Windows version/CPU JSON parsing, macOS `sw_vers`/`sysctl` line
//! parsing, unsupported-platform handling, and ordered OTLP telemetry field
//! flattening.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/telemetry/host-environment/src/environment-query.ts:5-18`
//!     (`MissingReason` 6 variants, `QueryResult`, `QueryOptions`)
//!   - `upstream/dsh/packages/telemetry/host-environment/src/environment.ts:8-37`
//!     (`EnvironmentAttributes`, `EnvironmentField`, `windowsVersion` &
//!     `windowsCpu` schemas)
//!   - `upstream/dsh/packages/telemetry/host-environment/src/environment.ts:52-56`
//!     (`platformName`: `darwin -> macos`, `win32 -> windows`, other verbatim)
//!   - `upstream/dsh/packages/telemetry/host-environment/src/environment.ts:62-92`
//!     (`collectEnvironment` independent `read` validation for `os_version`,
//!     `memory_total_bytes`, `cpu_model`, `cpu_logical_count`)
//!   - `upstream/dsh/packages/telemetry/host-environment/src/environment.ts:94-146`
//!     (Windows `SystemRoot` presence check, version JSON parsing with
//!     `os_version` override & missing clear, CPU socket JSON parsing with
//!     checked core sum & uniform architecture map `{0:ia32,5:arm,9:x64,12:arm64}`)
//!   - `upstream/dsh/packages/telemetry/host-environment/src/environment.ts:147-184`
//!     (macOS `sw_vers` `ProductVersion`/`ProductVersionExtra`/`BuildVersion`
//!     parsing, `sysctl` `hw.physicalcpu`/`hw.optional.arm64` parsing,
//!     unsupported platform 4-field `unsupported` marking)
//!   - `upstream/dsh/packages/telemetry/host-environment/src/environment.ts:188-206`
//!     (`environmentTelemetryFields`, `TELEMETRY_FIELDS` fixed order, `lines`)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/packages.txt:27-30` & `AGENTS.md` §4 Invariant #2
//!     (`declared_caps() -> vec![]`)
//!   - `upstream/blood-guide/effects.txt:5-23` & Invariant #3 (pure `std`,
//!     zero direct Process/Env/FS/Net/Clock IO; platform facts and command
//!     stdout are caller-injected)
//!   - `upstream/blood-guide/style.txt:36-46` (closed enums for
//!     [`MissingReason`], [`QueryResult`], [`EnvironmentField`],
//!     [`TelemetryValue`])
//!   - `upstream/blood-guide/traps.txt:19-28` (Bar v2 caps
//!     [`MAX_QUERY_STDOUT_BYTES`], [`MAX_JSON_DEPTH`], [`MAX_JSON_NODES`],
//!     [`MAX_WINDOWS_CPU_SOCKETS`], [`MAX_LINES`], [`MAX_SCALAR_TEXT_BYTES`];
//!     checked arithmetic; zero panics on public APIs; structured five-field
//!     error per `AGENTS.md` §6)
//!   - Raw command output (`stdout`), `cpu_model`, `system_root`, and
//!     free-form OS text never enter `Debug` (byte lengths only) or error fields.
//! - **Known differences** (`docs/tasks/M2-batch28.yaml`):
//!   - Subprocess execution (`queryEnvironment` via `execFile`, `AbortSignal`
//!     disposal), `node:os` calls, and `process.env.SystemRoot` lookup are
//!     deferred to the host wiring batch; pure [`collect_environment`] accepts
//!     caller-injected [`HostEnvironmentInput`].
//!   - Bar v2 caps bound JSON depth/nodes/bytes, CPU socket count, line count,
//!     and scalar text byte length; Windows CPU core summation uses checked
//!     `u64` arithmetic plus `<= MAX_SAFE_INTEGER` (overflow fails closed to
//!     [`MissingReason::Unavailable`]).
//!   - `parse_key_value_lines` ignores lines without `:` rather than slicing
//!     index `-1` as JS `String.prototype.slice(0, -1)` does, and rejects inputs
//!     exceeding [`MAX_QUERY_STDOUT_BYTES`] or [`MAX_LINES`] fail-closed.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fmt;

use harness_caps::Cap;
use harness_types::{
    parse_json_with_limits, ErrorCode, HarnessError, JsonLimits, JsonValue,
};

/// IEEE-754 `Number.MAX_SAFE_INTEGER` (`2^53 - 1`, `environment.ts:78,173`).
pub const MAX_SAFE_INTEGER: u64 = (1u64 << 53) - 1;

/// Bar v2 cap on command stdout bytes accepted by JSON or line parsers.
pub const MAX_QUERY_STDOUT_BYTES: usize = 65_536;
/// Bar v2 cap on JSON container nesting depth for Windows metadata queries.
pub const MAX_JSON_DEPTH: usize = 16;
/// Bar v2 cap on total JSON value nodes parsed from one Windows query output.
pub const MAX_JSON_NODES: usize = 8_192;
/// Bar v2 cap on Windows CPU socket objects accepted in one CPU query output.
pub const MAX_WINDOWS_CPU_SOCKETS: usize = 1_024;
/// Bar v2 cap on lines parsed from one macOS `sw_vers` or `sysctl` output.
pub const MAX_LINES: usize = 1_024;
/// Bar v2 cap on UTF-8 bytes accepted in one scalar text field (e.g. `cpu_model`, `os_version`).
pub const MAX_SCALAR_TEXT_BYTES: usize = 4_096;

/// Fixed scalar telemetry field order (`environment.ts:199-202`).
pub const TELEMETRY_FIELDS: [&str; 10] = [
    "os_name",
    "os_version",
    "os_version_full",
    "os_build",
    "os_arch",
    "app_arch",
    "cpu_model",
    "cpu_logical_count",
    "cpu_physical_core_count",
    "memory_total_bytes",
];

/// Zero host capabilities: pure logic declares none (Invariant #2).
pub fn declared_caps() -> Vec<Cap> {
    Vec::new()
}

/// Closed machine-routable error codes for configuration/validation failures.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HostEnvironmentErrorCode {
    /// Query options failed bounds validation.
    InvalidOptions,
    /// Input exceeded a Bar v2 byte/line/count cap.
    InputTooLarge,
}

impl HostEnvironmentErrorCode {
    /// Stable uppercase wire string.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InvalidOptions => "INVALID_OPTIONS",
            Self::InputTooLarge => "INPUT_TOO_LARGE",
        }
    }

    /// Parse a wire error code string.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "INVALID_OPTIONS" => Some(Self::InvalidOptions),
            "INPUT_TOO_LARGE" => Some(Self::InputTooLarge),
            _ => None,
        }
    }

    const fn fix_hint(self) -> &'static str {
        match self {
            Self::InvalidOptions => {
                "set timeout_millis in 1..=MAX_SAFE_INTEGER and max_output_bytes in 1..=MAX_QUERY_STDOUT_BYTES"
            }
            Self::InputTooLarge => "bound host-environment query input within documented Bar v2 caps",
        }
    }
}

/// Structured five-field error (`AGENTS.md` §6); never carries raw command
/// output, paths, or hardware strings.
#[derive(Clone, PartialEq, Eq)]
pub struct HostEnvironmentError {
    /// Machine-routable failure class.
    pub code: HostEnvironmentErrorCode,
    /// Redacted summary message.
    pub message: String,
    /// Expected precondition.
    pub expected: String,
    /// Observed failure summary (counts/lengths only).
    pub found: String,
    /// Provenance location.
    pub location: &'static str,
    /// Remediation hint.
    pub fix_hint: &'static str,
}

impl HostEnvironmentError {
    fn new(
        code: HostEnvironmentErrorCode,
        expected: impl Into<String>,
        found: impl Into<String>,
        location: &'static str,
    ) -> Self {
        Self {
            code,
            message: code.as_str().to_string(),
            expected: expected.into(),
            found: found.into(),
            location,
            fix_hint: code.fix_hint(),
        }
    }

    /// Convert into a workspace-standard [`HarnessError`].
    pub fn into_harness_error(self) -> HarnessError {
        HarnessError::new(
            ErrorCode::InvalidInput,
            self.expected,
            self.found,
            self.location,
            self.fix_hint,
        )
    }
}

impl fmt::Debug for HostEnvironmentError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HostEnvironmentError")
            .field("code", &self.code)
            .field("expected", &self.expected)
            .field("found", &self.found)
            .field("location", &self.location)
            .finish()
    }
}

impl fmt::Display for HostEnvironmentError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}: expected {}, found {}",
            self.code.as_str(),
            self.expected,
            self.found
        )
    }
}

impl std::error::Error for HostEnvironmentError {}

/// Fixed reasons exposed instead of command output or raw errors
/// (`environment-query.ts:5`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MissingReason {
    /// `'unavailable'`
    Unavailable,
    /// `'invalid-value'`
    InvalidValue,
    /// `'query-failed'`
    QueryFailed,
    /// `'timeout'`
    Timeout,
    /// `'output-limit'`
    OutputLimit,
    /// `'unsupported'`
    Unsupported,
}

impl MissingReason {
    /// Stable wire string (`environment-query.ts:5`).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unavailable => "unavailable",
            Self::InvalidValue => "invalid-value",
            Self::QueryFailed => "query-failed",
            Self::Timeout => "timeout",
            Self::OutputLimit => "output-limit",
            Self::Unsupported => "unsupported",
        }
    }

    /// Parse one wire reason string.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "unavailable" => Some(Self::Unavailable),
            "invalid-value" => Some(Self::InvalidValue),
            "query-failed" => Some(Self::QueryFailed),
            "timeout" => Some(Self::Timeout),
            "output-limit" => Some(Self::OutputLimit),
            "unsupported" => Some(Self::Unsupported),
            _ => None,
        }
    }
}

impl fmt::Display for MissingReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Successful stdout or an isolated query failure (`environment-query.ts:8`).
///
/// `Debug` redacts `stdout` (reporting only byte length) so raw command output
/// never leaks into diagnostics.
#[derive(Clone, PartialEq, Eq)]
pub enum QueryResult {
    /// Command completed and returned UTF-8 stdout.
    Value {
        /// Raw command stdout (redacted in `Debug`).
        stdout: String,
    },
    /// Command failed or was aborted with a fixed reason.
    Missing {
        /// Fixed failure classification.
        reason: MissingReason,
    },
}

impl fmt::Debug for QueryResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Value { stdout } => f
                .debug_struct("QueryResult::Value")
                .field("stdout_len", &stdout.len())
                .finish(),
            Self::Missing { reason } => f
                .debug_struct("QueryResult::Missing")
                .field("reason", reason)
                .finish(),
        }
    }
}

/// Deployment limits for bounded OS metadata commands (`environment-query.ts:11-18`).
///
/// Runtime cancellation (`AbortSignal`) is owned by the host wiring layer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QueryOptions {
    /// Maximum execution time of each query, in milliseconds (`1..=MAX_SAFE_INTEGER`).
    pub timeout_millis: u64,
    /// Maximum bytes captured from either output stream (`1..=MAX_QUERY_STDOUT_BYTES`).
    pub max_output_bytes: usize,
}

impl QueryOptions {
    /// Validate pure deployment bounds.
    pub fn validate(self) -> Result<Self, HostEnvironmentError> {
        if self.timeout_millis == 0 || self.timeout_millis > MAX_SAFE_INTEGER {
            return Err(HostEnvironmentError::new(
                HostEnvironmentErrorCode::InvalidOptions,
                format!("timeout_millis in 1..={MAX_SAFE_INTEGER}"),
                format!("timeout_millis={}", self.timeout_millis),
                "harness-host-environment::QueryOptions::validate (environment-query.ts:13)",
            ));
        }
        if self.max_output_bytes == 0 || self.max_output_bytes > MAX_QUERY_STDOUT_BYTES {
            return Err(HostEnvironmentError::new(
                HostEnvironmentErrorCode::InvalidOptions,
                format!("max_output_bytes in 1..={MAX_QUERY_STDOUT_BYTES}"),
                format!("max_output_bytes={}", self.max_output_bytes),
                "harness-host-environment::QueryOptions::validate (environment-query.ts:15)",
            ));
        }
        Ok(self)
    }
}

/// Optional host-environment fields tracked in `missing_fields` (`environment.ts:30`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum EnvironmentField {
    /// `os_version`
    OsVersion,
    /// `os_version_full`
    OsVersionFull,
    /// `os_build`
    OsBuild,
    /// `os_arch`
    OsArch,
    /// `cpu_model`
    CpuModel,
    /// `cpu_logical_count`
    CpuLogicalCount,
    /// `cpu_physical_core_count`
    CpuPhysicalCoreCount,
    /// `memory_total_bytes`
    MemoryTotalBytes,
}

impl EnvironmentField {
    /// Stable telemetry attribute name (`environment.ts:8-28,30`).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::OsVersion => "os_version",
            Self::OsVersionFull => "os_version_full",
            Self::OsBuild => "os_build",
            Self::OsArch => "os_arch",
            Self::CpuModel => "cpu_model",
            Self::CpuLogicalCount => "cpu_logical_count",
            Self::CpuPhysicalCoreCount => "cpu_physical_core_count",
            Self::MemoryTotalBytes => "memory_total_bytes",
        }
    }

    /// Parse one optional attribute field name.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "os_version" => Some(Self::OsVersion),
            "os_version_full" => Some(Self::OsVersionFull),
            "os_build" => Some(Self::OsBuild),
            "os_arch" => Some(Self::OsArch),
            "cpu_model" => Some(Self::CpuModel),
            "cpu_logical_count" => Some(Self::CpuLogicalCount),
            "cpu_physical_core_count" => Some(Self::CpuPhysicalCoreCount),
            "memory_total_bytes" => Some(Self::MemoryTotalBytes),
            _ => None,
        }
    }
}

impl fmt::Display for EnvironmentField {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Approved scalar host attributes; missing fields carry fixed reasons
/// (`environment.ts:8-28`).
///
/// `Debug` redacts free-form text (`cpu_model`, `os_version`, `os_version_full`,
/// `os_build`) to byte lengths only.
#[derive(Clone, PartialEq, Eq)]
pub struct EnvironmentAttributes {
    /// Platform name: `windows`, `macos`, or the unsupported Node platform.
    pub os_name: String,
    /// Windows `major.minor.build.UBR` (falling back to `win32 <kernel release>`),
    /// or `<platform> <kernel release>` on other platforms.
    pub os_version: Option<String>,
    /// Windows `major.minor.build.revision` or macOS product version.
    pub os_version_full: Option<String>,
    /// Windows build or macOS product build.
    pub os_build: Option<String>,
    /// Native system architecture, independent of process emulation.
    pub os_arch: Option<String>,
    /// Architecture of the running application binary.
    pub app_arch: String,
    /// Model reported by the first logical processor.
    pub cpu_model: Option<String>,
    /// System-reported logical processor count, not available parallelism.
    pub cpu_logical_count: Option<u64>,
    /// Total physical cores across CPU sockets; never inferred from logical processors.
    pub cpu_physical_core_count: Option<u64>,
    /// Total physical memory in bytes.
    pub memory_total_bytes: Option<u64>,
    /// Only failed fields, with no raw commands, output, or errors.
    pub missing_fields: BTreeMap<EnvironmentField, MissingReason>,
}

impl fmt::Debug for EnvironmentAttributes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EnvironmentAttributes")
            .field("os_name", &self.os_name)
            .field("os_version_len", &self.os_version.as_ref().map(String::len))
            .field(
                "os_version_full_len",
                &self.os_version_full.as_ref().map(String::len),
            )
            .field("os_build_len", &self.os_build.as_ref().map(String::len))
            .field("os_arch", &self.os_arch)
            .field("app_arch", &self.app_arch)
            .field("cpu_model_len", &self.cpu_model.as_ref().map(String::len))
            .field("cpu_logical_count", &self.cpu_logical_count)
            .field("cpu_physical_core_count", &self.cpu_physical_core_count)
            .field("memory_total_bytes", &self.memory_total_bytes)
            .field("missing_fields", &self.missing_fields)
            .finish()
    }
}

/// Scalar telemetry attribute value produced by [`environment_telemetry_fields`]
/// (`environment.ts:190`).
///
/// `Debug` redacts string payloads to byte length only.
#[derive(Clone, PartialEq, Eq)]
pub enum TelemetryValue {
    /// UTF-8 scalar string attribute.
    String(String),
    /// Positive safe-integer attribute.
    Integer(u64),
}

impl fmt::Debug for TelemetryValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::String(s) => write!(f, "TelemetryValue::String(<{} bytes>)", s.len()),
            Self::Integer(n) => write!(f, "TelemetryValue::Integer({n})"),
        }
    }
}

/// Product-analytics platform names for the two hosts with platform queries;
/// other hosts keep the Node platform name verbatim (`environment.ts:52-56`).
pub fn platform_name(host_platform: &str) -> &str {
    match host_platform {
        "darwin" => "macos",
        "win32" => "windows",
        other => other,
    }
}

/// Pure `read` string check (`environment.ts:72-82`): rejects `None`, empty
/// string `""`, or strings exceeding [`MAX_SCALAR_TEXT_BYTES`] with
/// [`MissingReason::Unavailable`].
pub fn validate_read_string(value: Option<&str>) -> Result<String, MissingReason> {
    match value {
        Some(s) if !s.is_empty() && s.len() <= MAX_SCALAR_TEXT_BYTES => Ok(s.to_string()),
        _ => Err(MissingReason::Unavailable),
    }
}

/// Pure `read` numeric check for `f64` OS sources (e.g. `os.totalmem()`):
/// mirrors JS `Number.isSafeInteger(value) && value > 0` (`environment.ts:78`),
/// rejecting `NaN`, infinities, fractions, `<= 0`, and values `> MAX_SAFE_INTEGER`.
pub fn validate_positive_safe_int(value: f64) -> Option<u64> {
    if !value.is_finite() || value.fract() != 0.0 || value < 1.0 || value > (MAX_SAFE_INTEGER as f64)
    {
        return None;
    }
    let as_u64 = value as u64;
    if as_u64 == 0 || as_u64 > MAX_SAFE_INTEGER {
        return None;
    }
    Some(as_u64)
}

/// Pure `read` numeric check for `u64` OS sources (e.g. `cpus().length`):
/// accepts `1..=MAX_SAFE_INTEGER` (`environment.ts:78`).
pub const fn validate_positive_safe_u64(value: u64) -> Option<u64> {
    if value == 0 || value > MAX_SAFE_INTEGER {
        None
    } else {
        Some(value)
    }
}

// ---------------------------------------------------------------------------
// Bounded JSON helpers for Windows queries (`environment.ts:32-37,118-145`)
// ---------------------------------------------------------------------------

fn json_as_safe_i64(value: &JsonValue) -> Option<i64> {
    match value {
        JsonValue::Int(n) => {
            if n.unsigned_abs() <= MAX_SAFE_INTEGER {
                Some(*n)
            } else {
                None
            }
        }
        JsonValue::Float(v) => {
            if v.is_finite() && v.fract() == 0.0 && v.abs() <= (MAX_SAFE_INTEGER as f64) {
                Some(*v as i64)
            } else {
                None
            }
        }
        _ => None,
    }
}

fn json_as_nullable_nonneg_int(value: &JsonValue) -> Option<Option<u64>> {
    match value {
        JsonValue::Null => Some(None),
        other => {
            let n = json_as_safe_i64(other)?;
            if n < 0 {
                return None;
            }
            Some(Some(n as u64))
        }
    }
}

fn json_as_nullable_positive_int(value: &JsonValue) -> Option<Option<u64>> {
    match value {
        JsonValue::Null => Some(None),
        other => {
            let n = json_as_safe_i64(other)?;
            if n <= 0 {
                return None;
            }
            Some(Some(n as u64))
        }
    }
}

fn json_as_nullable_safe_i64(value: &JsonValue) -> Option<Option<i64>> {
    match value {
        JsonValue::Null => Some(None),
        other => Some(Some(json_as_safe_i64(other)?)),
    }
}

fn is_ascii_digits_nonempty(s: &str) -> bool {
    !s.is_empty() && s.len() <= MAX_SCALAR_TEXT_BYTES && s.bytes().all(|b| b.is_ascii_digit())
}

fn json_as_nullable_digits_string(value: &JsonValue) -> Option<Option<String>> {
    match value {
        JsonValue::Null => Some(None),
        JsonValue::String(s) if is_ascii_digits_nonempty(s) => Some(Some(s.clone())),
        _ => None,
    }
}

/// Validated Windows registry version JSON (`environment.ts:32-36`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WindowsVersionInfo {
    /// `CurrentMajorVersionNumber`: non-negative safe integer or `None`.
    pub major: Option<u64>,
    /// `CurrentMinorVersionNumber`: non-negative safe integer or `None`.
    pub minor: Option<u64>,
    /// `CurrentBuildNumber`: non-empty ASCII digits string or `None`.
    pub build: Option<String>,
    /// `UBR`: non-negative safe integer or `None`.
    pub revision: Option<u64>,
}

/// Parse bounded Windows version JSON (`environment.ts:32-36,120-131`).
///
/// Malformed JSON, oversized stdout, missing required keys, or schema violations
/// fail closed with `Err(MissingReason::InvalidValue)`.
pub fn parse_windows_version_json(stdout: &str) -> Result<WindowsVersionInfo, MissingReason> {
    let limits = JsonLimits::new(MAX_JSON_DEPTH, MAX_JSON_NODES, MAX_QUERY_STDOUT_BYTES);
    let value = parse_json_with_limits(stdout, limits).map_err(|_| MissingReason::InvalidValue)?;
    let obj = value.as_object().ok_or(MissingReason::InvalidValue)?;

    let major = obj
        .get("major")
        .and_then(json_as_nullable_nonneg_int)
        .ok_or(MissingReason::InvalidValue)?;
    let minor = obj
        .get("minor")
        .and_then(json_as_nullable_nonneg_int)
        .ok_or(MissingReason::InvalidValue)?;
    let build = obj
        .get("build")
        .and_then(json_as_nullable_digits_string)
        .ok_or(MissingReason::InvalidValue)?;
    let revision = obj
        .get("revision")
        .and_then(json_as_nullable_nonneg_int)
        .ok_or(MissingReason::InvalidValue)?;

    Ok(WindowsVersionInfo {
        major,
        minor,
        build,
        revision,
    })
}

/// One validated Windows `Win32_Processor` socket entry (`environment.ts:37`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WindowsCpuSocket {
    /// Positive safe integer core count or `None`.
    pub cores: Option<u64>,
    /// Safe integer `Win32_Processor.Architecture` code or `None`.
    pub architecture: Option<i64>,
}

/// Map a Windows `Win32_Processor.Architecture` integer code to its telemetry
/// architecture label (`environment.ts:141`).
pub const fn windows_architecture_name(code: i64) -> Option<&'static str> {
    match code {
        0 => Some("ia32"),
        5 => Some("arm"),
        9 => Some("x64"),
        12 => Some("arm64"),
        _ => None,
    }
}

/// Parse bounded Windows CPU socket JSON (`environment.ts:37,135-145`).
///
/// Requires a non-empty array (`1..=MAX_WINDOWS_CPU_SOCKETS`) where each object
/// carries `cores` (positive safe int or `null`) and `architecture` (safe int or
/// `null`). Malformed JSON or schema violations fail closed with
/// `Err(MissingReason::InvalidValue)`.
pub fn parse_windows_cpu_json(stdout: &str) -> Result<Vec<WindowsCpuSocket>, MissingReason> {
    let limits = JsonLimits::new(MAX_JSON_DEPTH, MAX_JSON_NODES, MAX_QUERY_STDOUT_BYTES);
    let value = parse_json_with_limits(stdout, limits).map_err(|_| MissingReason::InvalidValue)?;
    let items = value.as_array().ok_or(MissingReason::InvalidValue)?;
    if items.is_empty() || items.len() > MAX_WINDOWS_CPU_SOCKETS {
        return Err(MissingReason::InvalidValue);
    }

    let mut sockets = Vec::with_capacity(items.len());
    for item in items {
        let obj = item.as_object().ok_or(MissingReason::InvalidValue)?;
        let cores = obj
            .get("cores")
            .and_then(json_as_nullable_positive_int)
            .ok_or(MissingReason::InvalidValue)?;
        let architecture = obj
            .get("architecture")
            .and_then(json_as_nullable_safe_i64)
            .ok_or(MissingReason::InvalidValue)?;
        sockets.push(WindowsCpuSocket {
            cores,
            architecture,
        });
    }
    Ok(sockets)
}

/// Reduce validated Windows CPU sockets into `(cpu_physical_core_count, os_arch)`
/// (`environment.ts:138-145`):
/// - Core sum requires every socket to report `Some(cores)` and uses checked
///   `u64` addition bounded by [`MAX_SAFE_INTEGER`]; any `None` or overflow
///   yields `Err(MissingReason::Unavailable)`.
/// - Architecture requires every socket to agree on the same mapped code in
///   `{0: ia32, 5: arm, 9: x64, 12: arm64}`; otherwise `Err(MissingReason::Unavailable)`.
pub fn resolve_windows_cpu_sockets(
    sockets: &[WindowsCpuSocket],
) -> (Result<u64, MissingReason>, Result<&'static str, MissingReason>) {
    if sockets.is_empty() {
        return (
            Err(MissingReason::Unavailable),
            Err(MissingReason::Unavailable),
        );
    }

    let mut total_cores: Option<u64> = Some(0);
    for socket in sockets {
        match (total_cores, socket.cores) {
            (Some(acc), Some(c)) => {
                total_cores = acc.checked_add(c).filter(|&sum| sum <= MAX_SAFE_INTEGER);
            }
            _ => {
                total_cores = None;
                break;
            }
        }
    }
    let cores_res = total_cores
        .and_then(validate_positive_safe_u64)
        .ok_or(MissingReason::Unavailable);

    let arch_res = match sockets[0].architecture {
        Some(first) if sockets.iter().all(|s| s.architecture == Some(first)) => {
            windows_architecture_name(first).ok_or(MissingReason::Unavailable)
        }
        _ => Err(MissingReason::Unavailable),
    };

    (cores_res, arch_res)
}

// ---------------------------------------------------------------------------
// Bounded line parsing for macOS queries (`environment.ts:154-179,200-206`)
// ---------------------------------------------------------------------------

/// Parse `Key: Value` lines from `sw_vers` or `sysctl` output
/// (`environment.ts:200-206`), bounded by [`MAX_QUERY_STDOUT_BYTES`] and
/// [`MAX_LINES`].
pub fn parse_key_value_lines(stdout: &str) -> Result<BTreeMap<String, String>, MissingReason> {
    if stdout.len() > MAX_QUERY_STDOUT_BYTES {
        return Err(MissingReason::InvalidValue);
    }
    let trimmed = stdout.trim();
    let mut map = BTreeMap::new();
    if trimmed.is_empty() {
        return Ok(map);
    }
    let mut count: usize = 0;
    for raw_line in trimmed.split('\n') {
        count = count
            .checked_add(1)
            .ok_or(MissingReason::InvalidValue)?;
        if count > MAX_LINES {
            return Err(MissingReason::InvalidValue);
        }
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        if let Some((k, v)) = line.split_once(':') {
            map.insert(k.trim().to_string(), v.trim().to_string());
        }
    }
    Ok(map)
}

fn is_macos_extra_suffix(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 3 && b[0] == b'(' && b[1].is_ascii_lowercase() && b[2] == b')'
}

/// Match `^(\d+(?:\.\d+){1,2})(?: (\([a-z]\)))?$` (`environment.ts:159`).
fn parse_macos_product_version(product: &str) -> Option<(&str, Option<&str>)> {
    if product.is_empty() || product.len() > MAX_SCALAR_TEXT_BYTES {
        return None;
    }
    let (base, inline_suffix) = match product.split_once(' ') {
        Some((b, suf)) => {
            if !is_macos_extra_suffix(suf) {
                return None;
            }
            (b, Some(suf))
        }
        None => (product, None),
    };

    let mut parts = base.split('.');
    let first = parts.next()?;
    let second = parts.next()?;
    let third = parts.next();
    if parts.next().is_some() {
        return None;
    }
    if !is_ascii_digits_nonempty(first) || !is_ascii_digits_nonempty(second) {
        return None;
    }
    if let Some(t) = third {
        if !is_ascii_digits_nonempty(t) {
            return None;
        }
    }
    Some((base, inline_suffix))
}

/// Match `^\d+[A-Za-z]\d+[a-z]?$` (`environment.ts:165`).
fn is_valid_macos_build_version(build: &str) -> bool {
    let bytes = build.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_SCALAR_TEXT_BYTES {
        return false;
    }
    let mut i = 0;
    let d1_start = i;
    while i < bytes.len() && bytes[i].is_ascii_digit() {
        i += 1;
    }
    if i == d1_start || i >= bytes.len() {
        return false;
    }
    if !bytes[i].is_ascii_alphabetic() {
        return false;
    }
    i += 1;
    let d2_start = i;
    while i < bytes.len() && bytes[i].is_ascii_digit() {
        i += 1;
    }
    if i == d2_start {
        return false;
    }
    if i == bytes.len() {
        return true;
    }
    i + 1 == bytes.len() && bytes[i].is_ascii_lowercase()
}

/// Parsed macOS `sw_vers` output (`environment.ts:154-166`).
#[derive(Clone, PartialEq, Eq)]
pub struct MacosSwVersResult {
    /// Validated `os_version_full` (with consistent security-response suffix)
    /// or `Err(MissingReason::InvalidValue)`.
    pub os_version_full: Result<String, MissingReason>,
    /// Validated `os_build` or `Err(MissingReason::InvalidValue)`.
    pub os_build: Result<String, MissingReason>,
}

impl fmt::Debug for MacosSwVersResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MacosSwVersResult")
            .field(
                "os_version_full",
                &self.os_version_full.as_ref().map(String::len),
            )
            .field("os_build", &self.os_build.as_ref().map(String::len))
            .finish()
    }
}

/// Parse macOS `sw_vers` stdout lines (`environment.ts:154-166`).
pub fn parse_macos_sw_vers(stdout: &str) -> MacosSwVersResult {
    let Ok(values) = parse_key_value_lines(stdout) else {
        return MacosSwVersResult {
            os_version_full: Err(MissingReason::InvalidValue),
            os_build: Err(MissingReason::InvalidValue),
        };
    };

    let product = values.get("ProductVersion").map(String::as_str);
    let extra = values
        .get("ProductVersionExtra")
        .map(String::as_str)
        .filter(|s| !s.is_empty());

    let os_version_full = match product.and_then(|p| parse_macos_product_version(p).map(|m| (p, m)))
    {
        Some((raw_product, (base, inline_suffix)))
            if extra.is_none_or(is_macos_extra_suffix)
                && (inline_suffix.is_none() || extra.is_none() || inline_suffix == extra) =>
        {
            match inline_suffix.or(extra) {
                None => Ok(raw_product.to_string()),
                Some(suffix) => Ok(format!("{base} {suffix}")),
            }
        }
        _ => Err(MissingReason::InvalidValue),
    };

    let os_build = match values.get("BuildVersion").map(String::as_str) {
        Some(build) if is_valid_macos_build_version(build) => Ok(build.to_string()),
        _ => Err(MissingReason::InvalidValue),
    };

    MacosSwVersResult {
        os_version_full,
        os_build,
    }
}

/// Parsed macOS `sysctl` output (`environment.ts:168-179`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MacosSysctlResult {
    /// Positive safe-integer physical core count or `Err(MissingReason::InvalidValue)`.
    pub cpu_physical_core_count: Result<u64, MissingReason>,
    /// Native architecture (`"arm64"` or `"x64"`) or `Err(MissingReason::InvalidValue)`.
    pub os_arch: Result<&'static str, MissingReason>,
}

/// Parse macOS `sysctl -i hw.physicalcpu hw.optional.arm64` stdout lines
/// (`environment.ts:168-179`).
pub fn parse_macos_sysctl(stdout: &str) -> MacosSysctlResult {
    let Ok(values) = parse_key_value_lines(stdout) else {
        return MacosSysctlResult {
            cpu_physical_core_count: Err(MissingReason::InvalidValue),
            os_arch: Err(MissingReason::InvalidValue),
        };
    };

    let cpu_physical_core_count = match values.get("hw.physicalcpu").map(String::as_str) {
        Some(raw) if is_ascii_digits_nonempty(raw) => raw
            .parse::<u64>()
            .ok()
            .and_then(validate_positive_safe_u64)
            .ok_or(MissingReason::InvalidValue),
        _ => Err(MissingReason::InvalidValue),
    };

    let os_arch = match values.get("hw.optional.arm64").map(String::as_str) {
        Some("1") => Ok("arm64"),
        None | Some("0") => Ok("x64"),
        _ => Err(MissingReason::InvalidValue),
    };

    MacosSysctlResult {
        cpu_physical_core_count,
        os_arch,
    }
}

// ---------------------------------------------------------------------------
// Pure snapshot collection & OTLP flattening (`environment.ts:62-197`)
// ---------------------------------------------------------------------------

/// Caller-injected host metadata snapshot inputs for pure [`collect_environment`]
/// (zero ambient OS/env/process IO; Invariant #3).
///
/// `Debug` redacts `kernel_release`, `first_cpu_model`, `system_root`,
/// `version_query`, and `cpu_query`.
#[derive(Clone, PartialEq)]
pub struct HostEnvironmentInput {
    /// Node-style platform name (e.g. `"win32"`, `"darwin"`, `"linux"`).
    pub host_platform: String,
    /// Running application binary architecture (e.g. `"x64"`, `"arm64"`).
    pub app_arch: String,
    /// Output of `os.release()`, or `None` if the OS call failed.
    pub kernel_release: Option<String>,
    /// Output of `os.totalmem()` as `f64`, or `None` if the OS call failed.
    pub memory_total_bytes: Option<f64>,
    /// Raw model string of `os.cpus()[0]?.model`, or `None` if empty/failed.
    pub first_cpu_model: Option<String>,
    /// Logical processor count (`os.cpus().length`), or `None` if `os.cpus()` failed.
    pub cpu_logical_count: Option<u64>,
    /// Windows `SystemRoot` environment variable (consulted only on `"win32"`).
    pub system_root: Option<String>,
    /// Injected version command output (Windows registry JSON or macOS `sw_vers`).
    pub version_query: Option<QueryResult>,
    /// Injected CPU command output (Windows CIM JSON or macOS `sysctl`).
    pub cpu_query: Option<QueryResult>,
}

impl fmt::Debug for HostEnvironmentInput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HostEnvironmentInput")
            .field("host_platform", &self.host_platform)
            .field("app_arch", &self.app_arch)
            .field(
                "kernel_release_len",
                &self.kernel_release.as_ref().map(String::len),
            )
            .field("memory_total_bytes", &self.memory_total_bytes)
            .field(
                "first_cpu_model_len",
                &self.first_cpu_model.as_ref().map(String::len),
            )
            .field("cpu_logical_count", &self.cpu_logical_count)
            .field(
                "system_root_len",
                &self.system_root.as_ref().map(String::len),
            )
            .field("version_query", &self.version_query)
            .field("cpu_query", &self.cpu_query)
            .finish()
    }
}

fn mark_missing(
    missing_fields: &mut BTreeMap<EnvironmentField, MissingReason>,
    keys: &[EnvironmentField],
    reason: MissingReason,
) {
    for &key in keys {
        missing_fields.insert(key, reason);
    }
}

/// Pure snapshot assembly mirroring `collectEnvironment` (`environment.ts:62-184`).
///
/// Every source is isolated: a failure or invalid value in one field never
/// invalidates independently collected fields. Never panics on any input.
pub fn collect_environment(input: &HostEnvironmentInput) -> EnvironmentAttributes {
    let mut fields = EnvironmentAttributes {
        os_name: platform_name(&input.host_platform).to_string(),
        os_version: None,
        os_version_full: None,
        os_build: None,
        os_arch: None,
        app_arch: input.app_arch.clone(),
        cpu_model: None,
        cpu_logical_count: None,
        cpu_physical_core_count: None,
        memory_total_bytes: None,
        missing_fields: BTreeMap::new(),
    };

    // read('os_version', () => `${hostPlatform} ${release()}`)
    match &input.kernel_release {
        Some(release) => {
            let total_len = input
                .host_platform
                .len()
                .checked_add(1)
                .and_then(|n| n.checked_add(release.len()));
            match total_len {
                Some(len) if len <= MAX_SCALAR_TEXT_BYTES => {
                    let combined = format!("{} {}", input.host_platform, release);
                    match validate_read_string(Some(&combined)) {
                        Ok(v) => fields.os_version = Some(v),
                        Err(reason) => {
                            mark_missing(
                                &mut fields.missing_fields,
                                &[EnvironmentField::OsVersion],
                                reason,
                            );
                        }
                    }
                }
                _ => mark_missing(
                    &mut fields.missing_fields,
                    &[EnvironmentField::OsVersion],
                    MissingReason::Unavailable,
                ),
            }
        }
        None => mark_missing(
            &mut fields.missing_fields,
            &[EnvironmentField::OsVersion],
            MissingReason::Unavailable,
        ),
    }

    // read('memory_total_bytes', totalmem)
    match input.memory_total_bytes.and_then(validate_positive_safe_int) {
        Some(mem) => fields.memory_total_bytes = Some(mem),
        None => mark_missing(
            &mut fields.missing_fields,
            &[EnvironmentField::MemoryTotalBytes],
            MissingReason::Unavailable,
        ),
    }

    // read('cpu_model', () => processors[0]?.model.trim())
    match &input.first_cpu_model {
        Some(raw) if raw.len() <= MAX_SCALAR_TEXT_BYTES => {
            match validate_read_string(Some(raw.trim())) {
                Ok(v) => fields.cpu_model = Some(v),
                Err(reason) => mark_missing(
                    &mut fields.missing_fields,
                    &[EnvironmentField::CpuModel],
                    reason,
                ),
            }
        }
        _ => mark_missing(
            &mut fields.missing_fields,
            &[EnvironmentField::CpuModel],
            MissingReason::Unavailable,
        ),
    }

    // read('cpu_logical_count', () => processors.length)
    match input.cpu_logical_count.and_then(validate_positive_safe_u64) {
        Some(count) => fields.cpu_logical_count = Some(count),
        None => mark_missing(
            &mut fields.missing_fields,
            &[EnvironmentField::CpuLogicalCount],
            MissingReason::Unavailable,
        ),
    }

    if input.host_platform == "win32" {
        let root_ok = matches!(input.system_root.as_deref(), Some(r) if !r.is_empty());
        if !root_ok {
            mark_missing(
                &mut fields.missing_fields,
                &[
                    EnvironmentField::OsVersionFull,
                    EnvironmentField::OsBuild,
                    EnvironmentField::OsArch,
                    EnvironmentField::CpuPhysicalCoreCount,
                ],
                MissingReason::Unavailable,
            );
            return fields;
        }

        match input.version_query.as_ref() {
            None => mark_missing(
                &mut fields.missing_fields,
                &[EnvironmentField::OsVersionFull, EnvironmentField::OsBuild],
                MissingReason::Unavailable,
            ),
            Some(QueryResult::Missing { reason }) => mark_missing(
                &mut fields.missing_fields,
                &[EnvironmentField::OsVersionFull, EnvironmentField::OsBuild],
                *reason,
            ),
            Some(QueryResult::Value { stdout }) => match parse_windows_version_json(stdout) {
                Err(reason) => mark_missing(
                    &mut fields.missing_fields,
                    &[EnvironmentField::OsVersionFull, EnvironmentField::OsBuild],
                    reason,
                ),
                Ok(parsed) => {
                    match &parsed.build {
                        None => mark_missing(
                            &mut fields.missing_fields,
                            &[EnvironmentField::OsBuild],
                            MissingReason::Unavailable,
                        ),
                        Some(build) => fields.os_build = Some(build.clone()),
                    }
                    match (parsed.major, parsed.minor, parsed.build, parsed.revision) {
                        (Some(major), Some(minor), Some(build), Some(revision)) => {
                            let full_version = format!("{major}.{minor}.{build}.{revision}");
                            fields.os_version_full = Some(full_version.clone());
                            fields.os_version = Some(full_version);
                            fields.missing_fields.remove(&EnvironmentField::OsVersion);
                        }
                        _ => mark_missing(
                            &mut fields.missing_fields,
                            &[EnvironmentField::OsVersionFull],
                            MissingReason::Unavailable,
                        ),
                    }
                }
            },
        }

        match input.cpu_query.as_ref() {
            None => mark_missing(
                &mut fields.missing_fields,
                &[
                    EnvironmentField::OsArch,
                    EnvironmentField::CpuPhysicalCoreCount,
                ],
                MissingReason::Unavailable,
            ),
            Some(QueryResult::Missing { reason }) => mark_missing(
                &mut fields.missing_fields,
                &[
                    EnvironmentField::OsArch,
                    EnvironmentField::CpuPhysicalCoreCount,
                ],
                *reason,
            ),
            Some(QueryResult::Value { stdout }) => match parse_windows_cpu_json(stdout) {
                Err(reason) => mark_missing(
                    &mut fields.missing_fields,
                    &[
                        EnvironmentField::OsArch,
                        EnvironmentField::CpuPhysicalCoreCount,
                    ],
                    reason,
                ),
                Ok(sockets) => {
                    let (cores_res, arch_res) = resolve_windows_cpu_sockets(&sockets);
                    match cores_res {
                        Ok(total) => fields.cpu_physical_core_count = Some(total),
                        Err(reason) => mark_missing(
                            &mut fields.missing_fields,
                            &[EnvironmentField::CpuPhysicalCoreCount],
                            reason,
                        ),
                    }
                    match arch_res {
                        Ok(arch) => fields.os_arch = Some(arch.to_string()),
                        Err(reason) => mark_missing(
                            &mut fields.missing_fields,
                            &[EnvironmentField::OsArch],
                            reason,
                        ),
                    }
                }
            },
        }
    } else if input.host_platform == "darwin" {
        match input.version_query.as_ref() {
            None => mark_missing(
                &mut fields.missing_fields,
                &[EnvironmentField::OsVersionFull, EnvironmentField::OsBuild],
                MissingReason::Unavailable,
            ),
            Some(QueryResult::Missing { reason }) => mark_missing(
                &mut fields.missing_fields,
                &[EnvironmentField::OsVersionFull, EnvironmentField::OsBuild],
                *reason,
            ),
            Some(QueryResult::Value { stdout }) => {
                let parsed = parse_macos_sw_vers(stdout);
                match parsed.os_version_full {
                    Ok(v) => fields.os_version_full = Some(v),
                    Err(reason) => mark_missing(
                        &mut fields.missing_fields,
                        &[EnvironmentField::OsVersionFull],
                        reason,
                    ),
                }
                match parsed.os_build {
                    Ok(v) => fields.os_build = Some(v),
                    Err(reason) => mark_missing(
                        &mut fields.missing_fields,
                        &[EnvironmentField::OsBuild],
                        reason,
                    ),
                }
            }
        }

        match input.cpu_query.as_ref() {
            None => mark_missing(
                &mut fields.missing_fields,
                &[
                    EnvironmentField::OsArch,
                    EnvironmentField::CpuPhysicalCoreCount,
                ],
                MissingReason::Unavailable,
            ),
            Some(QueryResult::Missing { reason }) => mark_missing(
                &mut fields.missing_fields,
                &[
                    EnvironmentField::OsArch,
                    EnvironmentField::CpuPhysicalCoreCount,
                ],
                *reason,
            ),
            Some(QueryResult::Value { stdout }) => {
                let parsed = parse_macos_sysctl(stdout);
                match parsed.cpu_physical_core_count {
                    Ok(v) => fields.cpu_physical_core_count = Some(v),
                    Err(reason) => mark_missing(
                        &mut fields.missing_fields,
                        &[EnvironmentField::CpuPhysicalCoreCount],
                        reason,
                    ),
                }
                match parsed.os_arch {
                    Ok(v) => fields.os_arch = Some(v.to_string()),
                    Err(reason) => mark_missing(
                        &mut fields.missing_fields,
                        &[EnvironmentField::OsArch],
                        reason,
                    ),
                }
            }
        }
    } else {
        mark_missing(
            &mut fields.missing_fields,
            &[
                EnvironmentField::OsVersionFull,
                EnvironmentField::OsBuild,
                EnvironmentField::OsArch,
                EnvironmentField::CpuPhysicalCoreCount,
            ],
            MissingReason::Unsupported,
        );
    }

    fields
}

/// Flatten one snapshot into the ordered scalar attributes OTLP session-log
/// records send (`environment.ts:190-202`).
///
/// Emits fields strictly in [`TELEMETRY_FIELDS`] order, omitting absent fields;
/// failure reasons remain on `attributes.missing_fields`.
pub fn environment_telemetry_fields(
    attributes: &EnvironmentAttributes,
) -> Vec<(&'static str, TelemetryValue)> {
    let mut out = Vec::with_capacity(TELEMETRY_FIELDS.len());
    for key in TELEMETRY_FIELDS {
        let value = match key {
            "os_name" => Some(TelemetryValue::String(attributes.os_name.clone())),
            "os_version" => attributes
                .os_version
                .as_ref()
                .map(|v| TelemetryValue::String(v.clone())),
            "os_version_full" => attributes
                .os_version_full
                .as_ref()
                .map(|v| TelemetryValue::String(v.clone())),
            "os_build" => attributes
                .os_build
                .as_ref()
                .map(|v| TelemetryValue::String(v.clone())),
            "os_arch" => attributes
                .os_arch
                .as_ref()
                .map(|v| TelemetryValue::String(v.clone())),
            "app_arch" => Some(TelemetryValue::String(attributes.app_arch.clone())),
            "cpu_model" => attributes
                .cpu_model
                .as_ref()
                .map(|v| TelemetryValue::String(v.clone())),
            "cpu_logical_count" => attributes.cpu_logical_count.map(TelemetryValue::Integer),
            "cpu_physical_core_count" => attributes
                .cpu_physical_core_count
                .map(TelemetryValue::Integer),
            "memory_total_bytes" => attributes.memory_total_bytes.map(TelemetryValue::Integer),
            _ => None,
        };
        if let Some(val) = value {
            out.push((key, val));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const WIN_VERSION_JSON: &str =
        r#"{"major":10,"minor":0,"build":"26300","revision":9457}"#;
    const WIN_CPU_JSON: &str = r#"[{"cores":8,"architecture":9},{"cores":6,"architecture":9}]"#;
    const MAC_VERSION: &str = "ProductName: macOS\nProductVersion: 27.0.1\nBuildVersion: 26A434\n";
    const MAC_CPU: &str = "hw.physicalcpu: 8\nhw.optional.arm64: 1\n";

    fn base_windows_input() -> HostEnvironmentInput {
        HostEnvironmentInput {
            host_platform: "win32".to_string(),
            app_arch: "x64".to_string(),
            kernel_release: Some("10.0.26300".to_string()),
            memory_total_bytes: Some((32u64 * 1024 * 1024 * 1024) as f64),
            first_cpu_model: Some("  Fixture CPU  ".to_string()),
            cpu_logical_count: Some(20),
            system_root: Some(r"C:\Windows".to_string()),
            version_query: Some(QueryResult::Value {
                stdout: WIN_VERSION_JSON.to_string(),
            }),
            cpu_query: Some(QueryResult::Value {
                stdout: WIN_CPU_JSON.to_string(),
            }),
        }
    }

    #[test]
    fn caps_platform_name_and_enum_roundtrips() {
        assert_eq!(declared_caps().len(), 0);
        assert_eq!(platform_name("darwin"), "macos");
        assert_eq!(platform_name("win32"), "windows");
        assert_eq!(platform_name("linux"), "linux");
        assert_eq!(platform_name("freebsd"), "freebsd");
        assert_eq!(platform_name(""), "");
        assert_eq!(platform_name("系统"), "系统");

        for reason in [
            MissingReason::Unavailable,
            MissingReason::InvalidValue,
            MissingReason::QueryFailed,
            MissingReason::Timeout,
            MissingReason::OutputLimit,
            MissingReason::Unsupported,
        ] {
            assert_eq!(MissingReason::parse(reason.as_str()), Some(reason));
            assert_eq!(reason.to_string(), reason.as_str());
        }
        assert_eq!(MissingReason::parse("other"), None);

        for field in [
            EnvironmentField::OsVersion,
            EnvironmentField::OsVersionFull,
            EnvironmentField::OsBuild,
            EnvironmentField::OsArch,
            EnvironmentField::CpuModel,
            EnvironmentField::CpuLogicalCount,
            EnvironmentField::CpuPhysicalCoreCount,
            EnvironmentField::MemoryTotalBytes,
        ] {
            assert_eq!(EnvironmentField::parse(field.as_str()), Some(field));
            assert_eq!(field.to_string(), field.as_str());
        }
        assert_eq!(EnvironmentField::parse("os_name"), None);

        for code in [
            HostEnvironmentErrorCode::InvalidOptions,
            HostEnvironmentErrorCode::InputTooLarge,
        ] {
            assert_eq!(HostEnvironmentErrorCode::parse(code.as_str()), Some(code));
        }
        assert_eq!(HostEnvironmentErrorCode::parse("NOPE"), None);
    }

    #[test]
    fn query_options_validation_and_structured_error() {
        let ok = QueryOptions {
            timeout_millis: 5_000,
            max_output_bytes: 16_384,
        }
        .validate()
        .unwrap();
        assert_eq!(ok.timeout_millis, 5_000);

        let zero_timeout = QueryOptions {
            timeout_millis: 0,
            max_output_bytes: 16_384,
        }
        .validate()
        .unwrap_err();
        assert_eq!(zero_timeout.code, HostEnvironmentErrorCode::InvalidOptions);
        assert_eq!(zero_timeout.into_harness_error().code, ErrorCode::InvalidInput);

        let over_timeout = QueryOptions {
            timeout_millis: MAX_SAFE_INTEGER + 1,
            max_output_bytes: 16_384,
        }
        .validate()
        .unwrap_err();
        assert_eq!(over_timeout.code, HostEnvironmentErrorCode::InvalidOptions);

        let zero_bytes = QueryOptions {
            timeout_millis: 1000,
            max_output_bytes: 0,
        }
        .validate()
        .unwrap_err();
        assert_eq!(zero_bytes.code, HostEnvironmentErrorCode::InvalidOptions);

        let over_bytes = QueryOptions {
            timeout_millis: 1000,
            max_output_bytes: MAX_QUERY_STDOUT_BYTES + 1,
        }
        .validate()
        .unwrap_err();
        assert_eq!(over_bytes.code, HostEnvironmentErrorCode::InvalidOptions);
    }

    #[test]
    fn windows_full_collection_revision_zero_and_fallback_recovery() {
        let attrs = collect_environment(&base_windows_input());
        assert_eq!(attrs.os_name, "windows");
        assert_eq!(attrs.os_version.as_deref(), Some("10.0.26300.9457"));
        assert_eq!(attrs.os_version_full.as_deref(), Some("10.0.26300.9457"));
        assert_eq!(attrs.os_build.as_deref(), Some("26300"));
        assert_eq!(attrs.os_arch.as_deref(), Some("x64"));
        assert_eq!(attrs.app_arch, "x64");
        assert_eq!(attrs.cpu_model.as_deref(), Some("Fixture CPU"));
        assert_eq!(attrs.cpu_logical_count, Some(20));
        assert_eq!(attrs.cpu_physical_core_count, Some(14));
        assert_eq!(attrs.memory_total_bytes, Some(34_359_738_368));
        assert!(attrs.missing_fields.is_empty());

        // Revision 0 is genuine and preserved.
        let mut rev0 = base_windows_input();
        rev0.version_query = Some(QueryResult::Value {
            stdout: r#"{"major":10,"minor":0,"build":"26300","revision":0}"#.to_string(),
        });
        let r0 = collect_environment(&rev0);
        assert_eq!(r0.os_version.as_deref(), Some("10.0.26300.0"));
        assert_eq!(r0.os_version_full.as_deref(), Some("10.0.26300.0"));

        // Failed kernel_release is recovered when registry full version succeeds,
        // clearing os_version from missing_fields.
        let mut recovered_in = base_windows_input();
        recovered_in.kernel_release = None;
        recovered_in.memory_total_bytes = None;
        recovered_in.first_cpu_model = None;
        recovered_in.cpu_logical_count = None;
        let recovered = collect_environment(&recovered_in);
        assert_eq!(recovered.os_version.as_deref(), Some("10.0.26300.9457"));
        assert!(!recovered.missing_fields.contains_key(&EnvironmentField::OsVersion));
        assert_eq!(
            recovered.missing_fields.get(&EnvironmentField::MemoryTotalBytes),
            Some(&MissingReason::Unavailable)
        );
        assert_eq!(
            recovered.missing_fields.get(&EnvironmentField::CpuModel),
            Some(&MissingReason::Unavailable)
        );
        assert_eq!(
            recovered.missing_fields.get(&EnvironmentField::CpuLogicalCount),
            Some(&MissingReason::Unavailable)
        );

        // Null revision does not invent 0; falls back to win32 <kernel release>.
        let mut null_rev = base_windows_input();
        null_rev.version_query = Some(QueryResult::Value {
            stdout: r#"{"major":10,"minor":0,"build":"26300","revision":null}"#.to_string(),
        });
        let nr = collect_environment(&null_rev);
        assert_eq!(nr.os_version.as_deref(), Some("win32 10.0.26300"));
        assert_eq!(nr.os_build.as_deref(), Some("26300"));
        assert_eq!(nr.os_version_full, None);
        assert_eq!(
            nr.missing_fields,
            BTreeMap::from([(EnvironmentField::OsVersionFull, MissingReason::Unavailable)])
        );

        // All null fields mark os_build & os_version_full unavailable without affecting CPU.
        let mut all_null = base_windows_input();
        all_null.version_query = Some(QueryResult::Value {
            stdout: r#"{"major":null,"minor":null,"build":null,"revision":null}"#.to_string(),
        });
        let an = collect_environment(&all_null);
        assert_eq!(an.cpu_physical_core_count, Some(14));
        assert_eq!(
            an.missing_fields,
            BTreeMap::from([
                (EnvironmentField::OsVersionFull, MissingReason::Unavailable),
                (EnvironmentField::OsBuild, MissingReason::Unavailable),
            ])
        );
    }

    #[test]
    fn windows_invalid_json_cpu_architectures_overflow_and_missing_system_root() {
        for bad_ver in [
            r#"{"major":-1,"minor":0,"build":"26300","revision":9457}"#,
            r#"{"major":10,"minor":0,"build":"26300","revision":"9457"}"#,
            r#"{"major":10,"minor":0,"build":"26300.9457","revision":9457}"#,
            r#"{"major":10,"minor":0,"build":"","revision":9457}"#,
            r#"{"major":10,"minor":0,"revision":9457}"#,
            "private malformed output",
            "",
        ] {
            let mut input = base_windows_input();
            input.version_query = Some(QueryResult::Value {
                stdout: bad_ver.to_string(),
            });
            let attrs = collect_environment(&input);
            assert_eq!(
                attrs.missing_fields.get(&EnvironmentField::OsVersionFull),
                Some(&MissingReason::InvalidValue)
            );
            assert_eq!(
                attrs.missing_fields.get(&EnvironmentField::OsBuild),
                Some(&MissingReason::InvalidValue)
            );
        }

        for bad_cpu in [
            "[]",
            r#"[{"cores":0,"architecture":9}]"#,
            r#"[{"cores":-1,"architecture":9}]"#,
            r#"[{"cores":"8","architecture":9}]"#,
            r#"[{"cores":8}]"#,
            "not json",
        ] {
            let mut input = base_windows_input();
            input.cpu_query = Some(QueryResult::Value {
                stdout: bad_cpu.to_string(),
            });
            let attrs = collect_environment(&input);
            assert_eq!(
                attrs.missing_fields.get(&EnvironmentField::OsArch),
                Some(&MissingReason::InvalidValue)
            );
            assert_eq!(
                attrs.missing_fields.get(&EnvironmentField::CpuPhysicalCoreCount),
                Some(&MissingReason::InvalidValue)
            );
        }

        // Architecture code mapping {0: ia32, 5: arm, 9: x64, 12: arm64}.
        for (code, expected) in [(0, "ia32"), (5, "arm"), (9, "x64"), (12, "arm64")] {
            let mut input = base_windows_input();
            input.cpu_query = Some(QueryResult::Value {
                stdout: format!(r#"[{{"cores":4,"architecture":{code}}}]"#),
            });
            let attrs = collect_environment(&input);
            assert_eq!(attrs.os_arch.as_deref(), Some(expected));
        }

        // Conflicting socket architectures or unknown/null code -> unavailable.
        for cpu in [
            r#"[{"cores":4,"architecture":9},{"cores":4,"architecture":12}]"#,
            r#"[{"cores":4,"architecture":99}]"#,
            r#"[{"cores":4,"architecture":null}]"#,
        ] {
            let mut input = base_windows_input();
            input.cpu_query = Some(QueryResult::Value {
                stdout: cpu.to_string(),
            });
            let attrs = collect_environment(&input);
            assert_eq!(attrs.os_arch, None);
            assert_eq!(
                attrs.missing_fields.get(&EnvironmentField::OsArch),
                Some(&MissingReason::Unavailable)
            );
        }

        // Any null core count -> unavailable; checked overflow across sockets -> unavailable.
        let mut null_cores = base_windows_input();
        null_cores.cpu_query = Some(QueryResult::Value {
            stdout: r#"[{"cores":4,"architecture":9},{"cores":null,"architecture":9}]"#.to_string(),
        });
        assert_eq!(
            collect_environment(&null_cores)
                .missing_fields
                .get(&EnvironmentField::CpuPhysicalCoreCount),
            Some(&MissingReason::Unavailable)
        );

        let mut overflow_cores = base_windows_input();
        overflow_cores.cpu_query = Some(QueryResult::Value {
            stdout: format!(
                r#"[{{"cores":{MAX_SAFE_INTEGER},"architecture":9}},{{"cores":1,"architecture":9}}]"#
            ),
        });
        let ov = collect_environment(&overflow_cores);
        assert_eq!(ov.cpu_physical_core_count, None);
        assert_eq!(
            ov.missing_fields.get(&EnvironmentField::CpuPhysicalCoreCount),
            Some(&MissingReason::Unavailable)
        );

        // Missing or empty SystemRoot skips queries and marks 4 fields unavailable.
        for root in [None, Some(String::new())] {
            let mut input = base_windows_input();
            input.system_root = root;
            let attrs = collect_environment(&input);
            assert_eq!(attrs.os_version.as_deref(), Some("win32 10.0.26300"));
            assert_eq!(
                attrs.missing_fields,
                BTreeMap::from([
                    (EnvironmentField::OsVersionFull, MissingReason::Unavailable),
                    (EnvironmentField::OsBuild, MissingReason::Unavailable),
                    (EnvironmentField::OsArch, MissingReason::Unavailable),
                    (
                        EnvironmentField::CpuPhysicalCoreCount,
                        MissingReason::Unavailable
                    ),
                ])
            );
        }

        // Query failure reasons isolate from local OS fields.
        for reason in [
            MissingReason::Timeout,
            MissingReason::OutputLimit,
            MissingReason::QueryFailed,
        ] {
            let mut input = base_windows_input();
            input.version_query = Some(QueryResult::Missing { reason });
            input.cpu_query = Some(QueryResult::Missing { reason });
            let attrs = collect_environment(&input);
            assert_eq!(attrs.os_version.as_deref(), Some("win32 10.0.26300"));
            assert_eq!(attrs.cpu_model.as_deref(), Some("Fixture CPU"));
            assert_eq!(
                attrs.missing_fields,
                BTreeMap::from([
                    (EnvironmentField::OsVersionFull, reason),
                    (EnvironmentField::OsBuild, reason),
                    (EnvironmentField::OsArch, reason),
                    (EnvironmentField::CpuPhysicalCoreCount, reason),
                ])
            );
        }
    }

    #[test]
    fn macos_sw_vers_and_sysctl_parsing() {
        let make_mac = |ver: &str, cpu: &str| HostEnvironmentInput {
            host_platform: "darwin".to_string(),
            app_arch: "arm64".to_string(),
            kernel_release: Some("26.0.0".to_string()),
            memory_total_bytes: Some(17_179_869_184.0),
            first_cpu_model: Some("Apple M3".to_string()),
            cpu_logical_count: Some(8),
            system_root: None,
            version_query: Some(QueryResult::Value {
                stdout: ver.to_string(),
            }),
            cpu_query: Some(QueryResult::Value {
                stdout: cpu.to_string(),
            }),
        };

        // arm64 = 1, 0, absent
        for (cpu_out, expected_arch) in [
            (MAC_CPU, "arm64"),
            ("hw.physicalcpu: 8\nhw.optional.arm64: 0\n", "x64"),
            ("hw.physicalcpu: 8\n", "x64"),
        ] {
            let attrs = collect_environment(&make_mac(MAC_VERSION, cpu_out));
            assert_eq!(attrs.os_name, "macos");
            assert_eq!(attrs.os_version.as_deref(), Some("darwin 26.0.0"));
            assert_eq!(attrs.os_version_full.as_deref(), Some("27.0.1"));
            assert_eq!(attrs.os_build.as_deref(), Some("26A434"));
            assert_eq!(attrs.os_arch.as_deref(), Some(expected_arch));
            assert_eq!(attrs.cpu_physical_core_count, Some(8));
            assert!(attrs.missing_fields.is_empty());
        }

        // Security response suffix via ProductVersionExtra, inline, matching both, or empty extra.
        let with_extra = format!("{MAC_VERSION}ProductVersionExtra: (a)\n");
        assert_eq!(
            collect_environment(&make_mac(&with_extra, MAC_CPU))
                .os_version_full
                .as_deref(),
            Some("27.0.1 (a)")
        );
        for extra in ["", "ProductVersionExtra: (a)\n", "ProductVersionExtra:\n"] {
            let inline = format!(
                "{}{}",
                MAC_VERSION.replace("27.0.1", "13.4.1 (a)"),
                extra
            );
            assert_eq!(
                collect_environment(&make_mac(&inline, MAC_CPU))
                    .os_version_full
                    .as_deref(),
                Some("13.4.1 (a)")
            );
        }

        // Two-part ProductVersion and trailing lowercase letter in BuildVersion.
        let two_part = "ProductVersion: 15.0\nBuildVersion: 24A335a\n";
        let tp = collect_environment(&make_mac(two_part, MAC_CPU));
        assert_eq!(tp.os_version_full.as_deref(), Some("15.0"));
        assert_eq!(tp.os_build.as_deref(), Some("24A335a"));

        // Conflicting suffixes, invalid build, invalid sysctl values.
        let conflict = format!(
            "{}ProductVersionExtra: (b)\n",
            MAC_VERSION.replace("27.0.1", "13.4.1 (a)")
        );
        assert_eq!(
            collect_environment(&make_mac(&conflict, MAC_CPU))
                .missing_fields
                .get(&EnvironmentField::OsVersionFull),
            Some(&MissingReason::InvalidValue)
        );

        for bad_ver in [
            "",
            "ProductVersion: garbage\nBuildVersion: private\nProductVersionExtra: invalid",
            "ProductVersion: 27.0.1\nBuildVersion: 26A434A\nProductVersionExtra: invalid",
            "ProductVersion: 1\nBuildVersion: 26AA434\n",
            "ProductVersion: 1.2.3.4\nBuildVersion: A434\n",
        ] {
            let attrs = collect_environment(&make_mac(
                bad_ver,
                "hw.physicalcpu: 0\nhw.optional.arm64: unknown",
            ));
            assert_eq!(
                attrs.missing_fields,
                BTreeMap::from([
                    (EnvironmentField::OsVersionFull, MissingReason::InvalidValue),
                    (EnvironmentField::OsBuild, MissingReason::InvalidValue),
                    (
                        EnvironmentField::CpuPhysicalCoreCount,
                        MissingReason::InvalidValue
                    ),
                    (EnvironmentField::OsArch, MissingReason::InvalidValue),
                ])
            );
        }

        // Overflowing hw.physicalcpu -> invalid-value.
        let huge_cores = format!("hw.physicalcpu: {}\nhw.optional.arm64: 1\n", MAX_SAFE_INTEGER + 1);
        assert_eq!(
            collect_environment(&make_mac(MAC_VERSION, &huge_cores))
                .missing_fields
                .get(&EnvironmentField::CpuPhysicalCoreCount),
            Some(&MissingReason::InvalidValue)
        );
    }

    #[test]
    fn unsupported_platform_read_validation_and_telemetry_order() {
        let input = HostEnvironmentInput {
            host_platform: "linux".to_string(),
            app_arch: "x64".to_string(),
            kernel_release: Some("6.8.0".to_string()),
            memory_total_bytes: Some(f64::NAN),
            first_cpu_model: Some("   ".to_string()),
            cpu_logical_count: Some(0),
            system_root: None,
            version_query: None,
            cpu_query: None,
        };
        let attrs = collect_environment(&input);
        assert_eq!(attrs.os_name, "linux");
        assert_eq!(attrs.os_version.as_deref(), Some("linux 6.8.0"));
        assert_eq!(attrs.memory_total_bytes, None);
        assert_eq!(attrs.cpu_model, None);
        assert_eq!(attrs.cpu_logical_count, None);
        assert_eq!(
            attrs.missing_fields,
            BTreeMap::from([
                (EnvironmentField::OsVersionFull, MissingReason::Unsupported),
                (EnvironmentField::OsBuild, MissingReason::Unsupported),
                (EnvironmentField::OsArch, MissingReason::Unsupported),
                (
                    EnvironmentField::CpuPhysicalCoreCount,
                    MissingReason::Unsupported
                ),
                (
                    EnvironmentField::MemoryTotalBytes,
                    MissingReason::Unavailable
                ),
                (EnvironmentField::CpuModel, MissingReason::Unavailable),
                (
                    EnvironmentField::CpuLogicalCount,
                    MissingReason::Unavailable
                ),
            ])
        );

        // Non-safe / non-positive f64 values rejected by validate_positive_safe_int.
        for bad in [
            0.0,
            -0.0,
            -1.0,
            1.5,
            f64::NAN,
            f64::INFINITY,
            f64::NEG_INFINITY,
            (MAX_SAFE_INTEGER + 1) as f64,
        ] {
            assert_eq!(validate_positive_safe_int(bad), None);
        }
        assert_eq!(validate_positive_safe_int(1.0), Some(1));
        assert_eq!(
            validate_positive_safe_int(MAX_SAFE_INTEGER as f64),
            Some(MAX_SAFE_INTEGER)
        );

        // environment_telemetry_fields emits in exact TELEMETRY_FIELDS order and omits absent.
        let full = collect_environment(&base_windows_input());
        let flat = environment_telemetry_fields(&full);
        let keys: Vec<&str> = flat.iter().map(|(k, _)| *k).collect();
        assert_eq!(keys, TELEMETRY_FIELDS.to_vec());

        let partial = environment_telemetry_fields(&attrs);
        assert_eq!(
            partial,
            vec![
                ("os_name", TelemetryValue::String("linux".to_string())),
                ("os_version", TelemetryValue::String("linux 6.8.0".to_string())),
                ("app_arch", TelemetryValue::String("x64".to_string())),
            ]
        );
    }

    #[test]
    fn bar_v2_bounds_non_ascii_and_debug_redaction() {
        // Oversized Windows stdout, socket count, macOS line count, scalar text fail closed.
        let huge_stdout = " ".repeat(MAX_QUERY_STDOUT_BYTES + 1);
        assert_eq!(
            parse_windows_version_json(&huge_stdout),
            Err(MissingReason::InvalidValue)
        );
        assert_eq!(
            parse_windows_cpu_json(&huge_stdout),
            Err(MissingReason::InvalidValue)
        );
        assert_eq!(
            parse_key_value_lines(&huge_stdout),
            Err(MissingReason::InvalidValue)
        );

        let too_many_sockets = format!(
            "[{}]",
            vec![r#"{"cores":1,"architecture":9}"#; MAX_WINDOWS_CPU_SOCKETS + 1].join(",")
        );
        assert_eq!(
            parse_windows_cpu_json(&too_many_sockets),
            Err(MissingReason::InvalidValue)
        );

        let too_many_lines = "k: v\n".repeat(MAX_LINES + 1);
        assert_eq!(
            parse_key_value_lines(&too_many_lines),
            Err(MissingReason::InvalidValue)
        );

        let huge_model = "x".repeat(MAX_SCALAR_TEXT_BYTES + 1);
        assert_eq!(
            validate_read_string(Some(&huge_model)),
            Err(MissingReason::Unavailable)
        );

        // Non-ASCII inputs never panic.
        let non_ascii_ver = "ProductVersion: 27.0.1\nBuildVersion: 26A434\n备注: 中文\n没有冒号\n";
        let mac = parse_macos_sw_vers(non_ascii_ver);
        assert_eq!(mac.os_version_full.as_deref(), Ok("27.0.1"));
        assert_eq!(mac.os_build.as_deref(), Ok("26A434"));

        // Debug redacts raw command output, cpu_model, system_root, os_version.
        let mut input = base_windows_input();
        input.first_cpu_model = Some("SECRET_CPU_MODEL_XYZ".to_string());
        input.system_root = Some(r"C:\SECRET_SYS_ROOT".to_string());
        input.version_query = Some(QueryResult::Value {
            stdout: r#"{"major":10,"minor":0,"build":"26300","revision":9457,"secret":"SECRET_STDOUT"}"#
                .to_string(),
        });
        let dbg_in = format!("{input:?}");
        assert!(!dbg_in.contains("SECRET_CPU_MODEL_XYZ"));
        assert!(!dbg_in.contains("SECRET_SYS_ROOT"));
        assert!(!dbg_in.contains("SECRET_STDOUT"));

        let attrs = collect_environment(&input);
        let dbg_attrs = format!("{attrs:?}");
        assert!(!dbg_attrs.contains("SECRET_CPU_MODEL_XYZ"));
        assert!(!dbg_attrs.contains("10.0.26300.9457"));
        assert!(dbg_attrs.contains("cpu_model_len"));

        let flat = environment_telemetry_fields(&attrs);
        let dbg_flat = format!("{flat:?}");
        assert!(!dbg_flat.contains("SECRET_CPU_MODEL_XYZ"));
    }

    #[test]
    fn macos_query_timeout_isolation_and_windows_float_integer_edges() {
        // macOS query failure isolates from local Node/OS fields (environment.spec.ts:171-176).
        let mac_timeout = HostEnvironmentInput {
            host_platform: "darwin".to_string(),
            app_arch: "arm64".to_string(),
            kernel_release: Some("26.0.0".to_string()),
            memory_total_bytes: Some(17_179_869_184.0),
            first_cpu_model: Some("Apple M3".to_string()),
            cpu_logical_count: Some(8),
            system_root: None,
            version_query: Some(QueryResult::Missing {
                reason: MissingReason::Timeout,
            }),
            cpu_query: Some(QueryResult::Missing {
                reason: MissingReason::Timeout,
            }),
        };
        let attrs = collect_environment(&mac_timeout);
        assert_eq!(attrs.os_version.as_deref(), Some("darwin 26.0.0"));
        assert_eq!(attrs.cpu_model.as_deref(), Some("Apple M3"));
        assert_eq!(
            attrs.missing_fields,
            BTreeMap::from([
                (EnvironmentField::OsVersionFull, MissingReason::Timeout),
                (EnvironmentField::OsBuild, MissingReason::Timeout),
                (EnvironmentField::OsArch, MissingReason::Timeout),
                (
                    EnvironmentField::CpuPhysicalCoreCount,
                    MissingReason::Timeout
                ),
            ])
        );

        // Windows JSON whole-number float accepted, fractional float rejected; empty socket slice fails closed.
        let whole_float =
            parse_windows_version_json(r#"{"major":10.0,"minor":0.0,"build":"26300","revision":0.0}"#)
                .unwrap();
        assert_eq!(whole_float.major, Some(10));
        assert_eq!(whole_float.revision, Some(0));
        assert_eq!(
            parse_windows_version_json(r#"{"major":10.5,"minor":0,"build":"26300","revision":0}"#),
            Err(MissingReason::InvalidValue)
        );
        assert_eq!(
            resolve_windows_cpu_sockets(&[]),
            (
                Err(MissingReason::Unavailable),
                Err(MissingReason::Unavailable)
            )
        );
    }
}
