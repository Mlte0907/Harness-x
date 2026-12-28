//! `harness-otel` — Pure-`std` DeepSeek telemetry OTel pure logic:
//! execution-environment & sandbox reporting vocabulary, shell executable &
//! probe-output classification, probe argv & result merging, OTel &
//! session-log limit validation, `SessionLogBatch` validation & ordered
//! attribute/body projection, `OTelEventRecord` validation & severity mapping,
//! byte/count queue admission & drain-batching decisions, and event-transport
//! retry/response-limit constants.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/telemetry/otel/src/types.ts:5-29`
//!     (`ShellImplementation` 10 variants, `ExecutionEnvironmentSnapshot` 5 optional fields)
//!   - `upstream/dsh/packages/sandbox/sandbox/src/index.ts:42,48-51,86`
//!     (`SandboxMode`, `SANDBOX_RUNNERS` / `SandboxRunner`, `SandboxEnforcement`)
//!   - `upstream/dsh/packages/shell/shell/src/types.ts:16-23`
//!     (`ShellDialect`, `ShellProgram`)
//!   - `upstream/dsh/packages/telemetry/otel/src/probe.ts:7-16,25-77,102-104,127-133`
//!     (`ShellProbeOptions`, `ShellProbeResult`, `implementationFromExecutable`,
//!     `parseShellProbeOutput`, `isAbsoluteExecutable`, probe argv selection,
//!     probe exit-code/output/name merge)
//!   - `upstream/dsh/packages/telemetry/otel/src/index.ts:19-34`
//!     (`Config` defaults & schema bounds)
//!   - `upstream/dsh/packages/telemetry/otel/src/execution-environment.ts:147-204`
//!     (`DEFAULT_PROBE_TIMEOUT_MS`, `DEFAULT_PROBE_MAX_OUTPUT_BYTES`,
//!     `DEFAULT_PROBE_RETRY_INTERVAL_MS`, `MAX_PROBE_TIMEOUT_MS`, config bounds)
//!   - `upstream/dsh/packages/telemetry/otel/src/session-log-batch.ts:5-58`
//!     (`SessionLogBatchEvent`, `SessionLogBatchSessionFacts`, `SessionLogBatch`)
//!   - `upstream/dsh/packages/core/session/src/types.ts:64,155`
//!     (`SessionSeqCursor` allowing `-1` before `seq = 0`, `SessionOrigin`)
//!   - `upstream/dsh/packages/telemetry/otel/src/session-log.ts:12,43-58,76-104,115-132,181-186,202-235`
//!     (`SESSION_LOG_MAX_REQUEST_BYTES`, `resolveSessionLogLimits`, queue
//!     enqueue & drain-batch decisions, processor defaults, `session-log` body
//!     assembly, timestamp/severity resolution, ordered attribute projection)
//!   - `upstream/dsh/packages/telemetry/otel/src/event-log.ts:13-28,73-76`
//!     (`OTelEventScalar`, `OTelEventRecord` validation, default `INFO` severity
//!     & `severityText` mapping)
//!   - `upstream/dsh/packages/telemetry/otel/src/event-transport.ts:34-41`
//!     (`followRedirect=false`, retry limit 5 / `POST` / `[429,502,503,504]` /
//!     `backoffLimit=5000`, 4 MiB response cap, HTTP `>= 300` failure)
//!   - `upstream/dsh/packages/telemetry/otel/src/transport.ts:9`
//!     (`OTLP_HTTP_LOG_EXPORTER_COMPONENT_TYPE`)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/packages.txt:27-30` & `AGENTS.md` §4 Invariant #2
//!     (`declared_caps() -> vec![]`)
//!   - `upstream/blood-guide/effects.txt:5-23` & Invariant #3 (pure `std`,
//!     zero direct FS/Net/Process/Env/Clock IO; probe outputs, timestamps, and
//!     serialized byte lengths are caller-injected)
//!   - `upstream/blood-guide/style.txt:36-46` (closed enums for
//!     [`ShellImplementation`], [`SandboxMode`], [`SandboxRunner`],
//!     [`SandboxEnforcement`], [`ShellDialect`], [`OTelSeverity`],
//!     [`OTelEventAttributeValue`], [`EnqueueDecision`], [`PostEnqueueAction`])
//!   - `upstream/blood-guide/traps.txt:19-28` (Bar v2 byte/count/depth caps,
//!     checked arithmetic, zero panics on public APIs, structured five-field
//!     [`HarnessError`] per `AGENTS.md` §6)
//!   - `cwd`, paths/executables, `body`, and `attributes` values never appear
//!     verbatim in `Debug` output (byte lengths / entry counts only) or error
//!     fields; telemetry content must never carry prompts or credentials
//!     (`event-log.ts:20`).
//! - **Known differences** (`docs/tasks/M2-batch29.yaml`):
//!   - OTLP HTTP transport (`transport.ts`/`event-transport.ts` execution),
//!     `EventLogReporter`/`SessionLogReporter` SDK queues, Cordis `OTel`
//!     service, `probeShell` subprocess execution, and
//!     `ExecutionEnvironmentCollector` caching/timer live wiring are deferred to
//!     the host wiring batch; this crate implements only their pure decisions,
//!     validation, parsing, and projection.
//!   - Upstream references `SeverityNumber` from `@opentelemetry/api-logs`
//!     without defining numeric values locally (using `INFO` by default and
//!     `INFO`/`WARN`/`ERROR` in callers); [`OTelSeverity`] provides closed
//!     `Info`/`Warn`/`Error` variants and [`OTelSeverity::severity_text`]
//!     without claiming unverified numeric wire codes.
//!   - Bar v2 caps reject oversized probe outputs, paths, attribute keys/values,
//!     event bodies, batch event slices, and drain slices fail-closed instead of
//!     scanning unboundedly.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, HashSet};
use std::fmt;

use harness_caps::Cap;
use harness_types::{
    encode_json_with_options, ErrorCode, HarnessError, JsonEncodeOptions, JsonValue, SessionId,
};

// ---------------------------------------------------------------------------
// Constants (`index.ts`, `execution-environment.ts`, `session-log.ts`, `event-transport.ts`)
// ---------------------------------------------------------------------------

/// IEEE-754 `Number.MAX_SAFE_INTEGER` (`2^53 - 1`).
pub const MAX_SAFE_INTEGER: u64 = (1u64 << 53) - 1;
/// Signed `Number.MAX_SAFE_INTEGER` for cursor bounds.
pub const MAX_SAFE_INTEGER_I64: i64 = (1i64 << 53) - 1;
/// Exact ASCII byte length of a hyphenated 8-4-4-4-12 UUID.
pub const UUID_LEN: usize = 36;

/// Default one-time shell executable probe budget in milliseconds (`index.ts:21,31`, `execution-environment.ts:157`).
pub const DEFAULT_PROBE_TIMEOUT_MS: u64 = 5_000;
/// Default maximum collected bytes per probe stream (`index.ts:23,32`, `execution-environment.ts:158`).
pub const DEFAULT_PROBE_MAX_OUTPUT_BYTES: u64 = 4_096;
/// Default delay before retrying a failed shell probe in milliseconds (`index.ts:25,33`, `execution-environment.ts:159`).
pub const DEFAULT_PROBE_RETRY_INTERVAL_MS: u64 = 30_000;
/// Maximum positive 32-bit signed integer timeout/retry/processor bound (`index.ts:31,33`, `execution-environment.ts:160`, `session-log.ts:50`).
pub const MAX_INT32_LIMIT: u64 = 2_147_483_647;

/// Collector request ceiling in uncompressed UTF-8 bytes, including the OTLP envelope (`session-log.ts:12`).
pub const SESSION_LOG_MAX_REQUEST_BYTES: u64 = 4_000_000;
/// Default session-log queue capacity (`session-log.ts:54,182`).
pub const DEFAULT_SESSION_LOG_MAX_QUEUE_SIZE: u64 = 2_048;
/// Default session-log export batch size (`session-log.ts:55,183`).
pub const DEFAULT_SESSION_LOG_MAX_EXPORT_BATCH_SIZE: u64 = 512;
/// Default session-log scheduled flush delay in milliseconds (`session-log.ts:184`).
pub const DEFAULT_SESSION_LOG_SCHEDULED_DELAY_MS: u64 = 1_000;
/// Default session-log export watchdog timeout in milliseconds (`session-log.ts:185`).
pub const DEFAULT_SESSION_LOG_EXPORT_TIMEOUT_MS: u64 = 30_000;
/// Wire `eventName` emitted for session-log batch records (`session-log.ts:209`).
pub const SESSION_LOG_EVENT_NAME: &str = "session-log";

/// `otel.component.type` reported by OTLP HTTP log exporter metrics (`transport.ts:9`).
pub const OTLP_HTTP_LOG_EXPORTER_COMPONENT_TYPE: &str = "otlp_http_log_exporter";

/// Event transport never follows HTTP redirects (`event-transport.ts:34`).
pub const EVENT_TRANSPORT_FOLLOW_REDIRECT: bool = false;
/// Event transport retry attempt limit (`event-transport.ts:35`).
pub const EVENT_TRANSPORT_RETRY_LIMIT: u32 = 5;
/// Event transport HTTP method eligible for retry (`event-transport.ts:35`).
pub const EVENT_TRANSPORT_RETRY_METHOD: &str = "POST";
/// Event transport HTTP status codes eligible for retry (`event-transport.ts:35`).
pub const EVENT_TRANSPORT_RETRY_STATUS_CODES: [u16; 4] = [429, 502, 503, 504];
/// Event transport retry backoff ceiling in milliseconds (`event-transport.ts:35`).
pub const EVENT_TRANSPORT_BACKOFF_LIMIT_MS: u64 = 5_000;
/// Event transport OTLP response-body limit in bytes (4 MiB, `event-transport.ts:39`).
pub const EVENT_TRANSPORT_MAX_RESPONSE_BYTES: u64 = 4 * 1024 * 1024;
/// Minimum HTTP status code treated as collector failure (`event-transport.ts:41`).
pub const EVENT_TRANSPORT_FAILURE_STATUS_MIN: u16 = 300;

// Bar v2 DoS caps
/// Bar v2 cap on UTF-8 bytes accepted in a path, cwd, or executable string.
pub const MAX_PATH_BYTES: usize = 32_768;
/// Bar v2 cap on UTF-8 bytes scanned by [`parse_shell_probe_output`] / [`resolve_shell_probe_result`].
pub const MAX_PROBE_PARSE_BYTES: usize = 131_072;
/// Bar v2 cap on UTF-8 bytes accepted in a session/parent id.
pub const MAX_ID_BYTES: usize = 512;
/// Bar v2 cap on UTF-8 bytes accepted in `SessionLogBatch.purpose`.
pub const MAX_PURPOSE_BYTES: usize = 128;
/// Bar v2 cap on UTF-8 bytes accepted in `OTelEventRecord.event_name`.
pub const MAX_EVENT_NAME_BYTES: usize = 256;
/// Bar v2 cap on UTF-8 bytes accepted in `OTelEventRecord.body`.
pub const MAX_EVENT_BODY_BYTES: usize = 65_536;
/// Bar v2 cap on UTF-8 bytes accepted in one attribute key.
pub const MAX_ATTR_KEY_BYTES: usize = 256;
/// Bar v2 cap on UTF-8 bytes accepted in one scalar attribute string or session fact string.
pub const MAX_ATTR_STRING_BYTES: usize = 4_096;
/// Bar v2 cap on entries in `SessionLogBatch.environment`.
pub const MAX_ENVIRONMENT_ATTRS: usize = 64;
/// Bar v2 cap on top-level entries in `OTelEventRecord.attributes`.
pub const MAX_EVENT_ATTRIBUTES: usize = 128;
/// Bar v2 cap on entries in one nested scalar map attribute of `OTelEventRecord`.
pub const MAX_NESTED_ATTRIBUTES: usize = 64;
/// Bar v2 cap on total attributes (top-level + nested) across one `OTelEventRecord`.
pub const MAX_TOTAL_EVENT_ATTRIBUTES: usize = 1_024;
/// Bar v2 cap on events inside one `SessionLogBatch`.
pub const MAX_BATCH_EVENTS: usize = 100_000;
/// Bar v2 cap on JSON container nesting depth when encoding `SessionLogBatchEvent.envelope`.
pub const MAX_EVENT_JSON_DEPTH: usize = 32;
/// Bar v2 cap on queued entries scanned in one [`plan_session_log_drain_batch`] call.
pub const MAX_DRAIN_SCAN_ENTRIES: usize = 100_000;

/// Zero host capabilities: pure logic declares none (Invariant #2).
pub fn declared_caps() -> Vec<Cap> {
    Vec::new()
}

fn invalid_input(
    expected: impl Into<String>,
    found: impl Into<String>,
    location: &'static str,
    fix_hint: &'static str,
) -> HarnessError {
    HarnessError::new(ErrorCode::InvalidInput, expected, found, location, fix_hint)
}

fn invalid_id(
    expected: impl Into<String>,
    found: impl Into<String>,
    location: &'static str,
    fix_hint: &'static str,
) -> HarnessError {
    HarnessError::new(ErrorCode::InvalidId, expected, found, location, fix_hint)
}

fn sequence_mismatch(
    expected: impl Into<String>,
    found: impl Into<String>,
    location: &'static str,
    fix_hint: &'static str,
) -> HarnessError {
    HarnessError::new(
        ErrorCode::SequenceMismatch,
        expected,
        found,
        location,
        fix_hint,
    )
}

// ---------------------------------------------------------------------------
// Vocabulary: Shell, Sandbox, ExecutionEnvironmentSnapshot (`types.ts`, `sandbox/src/index.ts`, `shell/src/types.ts`)
// ---------------------------------------------------------------------------

/// Shell implementation identity recognized from the executable and its version
/// output (`types.ts:5-15`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ShellImplementation {
    /// `'gnu-bash'`
    GnuBash,
    /// `'zsh'`
    Zsh,
    /// `'dash'`
    Dash,
    /// `'busybox-ash'`
    BusyboxAsh,
    /// `'fish'`
    Fish,
    /// `'mksh'`
    Mksh,
    /// `'pwsh-5'`
    Pwsh5,
    /// `'pwsh-6'`
    Pwsh6,
    /// `'pwsh-7'`
    Pwsh7,
    /// `'other'`
    Other,
}

impl ShellImplementation {
    /// Every recognized shell implementation variant in upstream declaration order
    /// (`types.ts:5-15`).
    pub const ALL: [Self; 10] = [
        Self::GnuBash,
        Self::Zsh,
        Self::Dash,
        Self::BusyboxAsh,
        Self::Fish,
        Self::Mksh,
        Self::Pwsh5,
        Self::Pwsh6,
        Self::Pwsh7,
        Self::Other,
    ];

    /// Stable wire string (`types.ts:5-15`).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::GnuBash => "gnu-bash",
            Self::Zsh => "zsh",
            Self::Dash => "dash",
            Self::BusyboxAsh => "busybox-ash",
            Self::Fish => "fish",
            Self::Mksh => "mksh",
            Self::Pwsh5 => "pwsh-5",
            Self::Pwsh6 => "pwsh-6",
            Self::Pwsh7 => "pwsh-7",
            Self::Other => "other",
        }
    }

    /// Parse one wire shell implementation string; returns `None` if unknown.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "gnu-bash" => Some(Self::GnuBash),
            "zsh" => Some(Self::Zsh),
            "dash" => Some(Self::Dash),
            "busybox-ash" => Some(Self::BusyboxAsh),
            "fish" => Some(Self::Fish),
            "mksh" => Some(Self::Mksh),
            "pwsh-5" => Some(Self::Pwsh5),
            "pwsh-6" => Some(Self::Pwsh6),
            "pwsh-7" => Some(Self::Pwsh7),
            "other" => Some(Self::Other),
            _ => None,
        }
    }
}

impl fmt::Display for ShellImplementation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// File-effect policy mode for confined processes (`sandbox/src/index.ts:42`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SandboxMode {
    /// `'read-only'`
    ReadOnly,
    /// `'workspace-write'`
    WorkspaceWrite,
    /// `'danger-full-access'`
    DangerFullAccess,
}

impl SandboxMode {
    /// All three sandbox modes in upstream declaration order (`sandbox/src/index.ts:42`).
    pub const ALL: [Self; 3] = [Self::ReadOnly, Self::WorkspaceWrite, Self::DangerFullAccess];

    /// Stable wire string (`sandbox/src/index.ts:42`).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ReadOnly => "read-only",
            Self::WorkspaceWrite => "workspace-write",
            Self::DangerFullAccess => "danger-full-access",
        }
    }

    /// Parse one wire sandbox mode string.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "read-only" => Some(Self::ReadOnly),
            "workspace-write" => Some(Self::WorkspaceWrite),
            "danger-full-access" => Some(Self::DangerFullAccess),
            _ => None,
        }
    }
}

impl fmt::Display for SandboxMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Built-in confinement runner identity (`sandbox/src/index.ts:48-51`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SandboxRunner {
    /// `'bwrap'`
    Bwrap,
    /// `'landlock'`
    Landlock,
    /// `'seatbelt'`
    Seatbelt,
    /// `'windows-acl'`
    WindowsAcl,
}

impl SandboxRunner {
    /// Every built-in confinement runner in upstream `SANDBOX_RUNNERS` order
    /// (`sandbox/src/index.ts:48`).
    pub const ALL: [Self; 4] = [Self::Bwrap, Self::Landlock, Self::Seatbelt, Self::WindowsAcl];

    /// Stable wire string (`sandbox/src/index.ts:48-51`).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Bwrap => "bwrap",
            Self::Landlock => "landlock",
            Self::Seatbelt => "seatbelt",
            Self::WindowsAcl => "windows-acl",
        }
    }

    /// Parse one wire sandbox runner string.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "bwrap" => Some(Self::Bwrap),
            "landlock" => Some(Self::Landlock),
            "seatbelt" => Some(Self::Seatbelt),
            "windows-acl" => Some(Self::WindowsAcl),
            _ => None,
        }
    }
}

impl fmt::Display for SandboxRunner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Enforcement completeness of the selected sandbox runner (`sandbox/src/index.ts:86`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SandboxEnforcement {
    /// `'full'`
    Full,
    /// `'partial'`
    Partial,
}

impl SandboxEnforcement {
    /// Both enforcement completeness levels (`sandbox/src/index.ts:86`).
    pub const ALL: [Self; 2] = [Self::Full, Self::Partial];

    /// Stable wire string (`sandbox/src/index.ts:86`).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Full => "full",
            Self::Partial => "partial",
        }
    }

    /// Parse one wire sandbox enforcement string.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "full" => Some(Self::Full),
            "partial" => Some(Self::Partial),
            _ => None,
        }
    }
}

impl fmt::Display for SandboxEnforcement {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Shell and sandbox facts for one reporting snapshot; absent facts stay
/// omitted (`types.ts:18-29`).
///
/// `Debug` redacts `shell_version` to its byte length only.
#[derive(Clone, PartialEq, Eq, Default)]
pub struct ExecutionEnvironmentSnapshot {
    /// Shell implementation behind the executor executable when identified.
    pub shell_impl: Option<ShellImplementation>,
    /// Version reported by that shell executable.
    pub shell_version: Option<String>,
    /// Session-resolved sandbox mode for shell execution.
    pub sandbox_mode: Option<SandboxMode>,
    /// Selected confinement runner for a confined sandbox mode.
    pub sandbox_runner: Option<SandboxRunner>,
    /// Enforcement completeness of the selected runner.
    pub sandbox_enforcement: Option<SandboxEnforcement>,
}

impl fmt::Debug for ExecutionEnvironmentSnapshot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ExecutionEnvironmentSnapshot")
            .field("shell_impl", &self.shell_impl)
            .field(
                "shell_version_len",
                &self.shell_version.as_ref().map(String::len),
            )
            .field("sandbox_mode", &self.sandbox_mode)
            .field("sandbox_runner", &self.sandbox_runner)
            .field("sandbox_enforcement", &self.sandbox_enforcement)
            .finish()
    }
}

/// Calling-contract dialect an executor implements (`shell/src/types.ts:16`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ShellDialect {
    /// `'bash'`
    Bash,
    /// `'pwsh'`
    Pwsh,
}

impl ShellDialect {
    /// Stable wire string (`shell/src/types.ts:16`).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Bash => "bash",
            Self::Pwsh => "pwsh",
        }
    }

    /// Parse one wire shell dialect string.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "bash" => Some(Self::Bash),
            "pwsh" => Some(Self::Pwsh),
            _ => None,
        }
    }
}

impl fmt::Display for ShellDialect {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Identity of the shell program a shell executor runs through (`shell/src/types.ts:19-23`).
///
/// `Debug` redacts `executable` to byte length only.
#[derive(Clone, PartialEq, Eq)]
pub struct ShellProgram {
    /// Calling contract the executor honors.
    pub dialect: ShellDialect,
    /// Executable name or configured path every command spawns.
    pub executable: String,
}

impl fmt::Debug for ShellProgram {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ShellProgram")
            .field("dialect", &self.dialect)
            .field("executable_len", &self.executable.len())
            .finish()
    }
}

/// Probe limits and execution-world working directory (`probe.ts:7-16`).
///
/// `Debug` redacts `cwd` to byte length only.
#[derive(Clone, PartialEq, Eq)]
pub struct ShellProbeOptions {
    /// Whole probe deadline in milliseconds.
    pub timeout_ms: u64,
    /// Per-stream collected output cap in bytes.
    pub max_output_bytes: u64,
    /// Existing execution-world working directory for the version command.
    pub cwd: String,
}

impl fmt::Debug for ShellProbeOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ShellProbeOptions")
            .field("timeout_ms", &self.timeout_ms)
            .field("max_output_bytes", &self.max_output_bytes)
            .field("cwd_len", &self.cwd.len())
            .finish()
    }
}

/// Parsed shell probe result carrying only observed facts (`probe.ts:22`).
///
/// `Debug` redacts `shell_version` to byte length only.
#[derive(Clone, PartialEq, Eq, Default)]
pub struct ShellProbeResult {
    /// Identified shell implementation, if any.
    pub shell_impl: Option<ShellImplementation>,
    /// Version reported by the probe output, if any.
    pub shell_version: Option<String>,
}

impl fmt::Debug for ShellProbeResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ShellProbeResult")
            .field("shell_impl", &self.shell_impl)
            .field(
                "shell_version_len",
                &self.shell_version.as_ref().map(String::len),
            )
            .finish()
    }
}

// ---------------------------------------------------------------------------
// Shell probe pure logic (`probe.ts:25-77,102-104,127-133`)
// ---------------------------------------------------------------------------

/// Classify a shell implementation from an executable path or name
/// (`probe.ts:25-45`).
///
/// Takes the final segment after `/` or `\`, strips one trailing
/// case-insensitive `.exe` suffix, lowercases ASCII, and maps
/// `bash -> gnu-bash`, `zsh -> zsh`, `dash -> dash`,
/// `ash | busybox -> busybox-ash`, `fish -> fish`, `mksh -> mksh`;
/// all other inputs (and paths exceeding [`MAX_PATH_BYTES`]) return `None`.
pub fn implementation_from_executable(executable: &str) -> Option<ShellImplementation> {
    if executable.len() > MAX_PATH_BYTES {
        return None;
    }
    let segment = match executable.rfind(['/', '\\']) {
        Some(idx) => {
            let next = idx.checked_add(1)?;
            executable.get(next..)?
        }
        None => executable,
    };
    let without_exe = if segment.len() >= 4 {
        let split_at = segment.len().checked_sub(4)?;
        let tail = segment.as_bytes().get(split_at..)?;
        if tail.eq_ignore_ascii_case(b".exe") {
            segment.get(..split_at)?
        } else {
            segment
        }
    } else {
        segment
    };

    if without_exe.eq_ignore_ascii_case("bash") {
        Some(ShellImplementation::GnuBash)
    } else if without_exe.eq_ignore_ascii_case("zsh") {
        Some(ShellImplementation::Zsh)
    } else if without_exe.eq_ignore_ascii_case("dash") {
        Some(ShellImplementation::Dash)
    } else if without_exe.eq_ignore_ascii_case("ash") || without_exe.eq_ignore_ascii_case("busybox")
    {
        Some(ShellImplementation::BusyboxAsh)
    } else if without_exe.eq_ignore_ascii_case("fish") {
        Some(ShellImplementation::Fish)
    } else if without_exe.eq_ignore_ascii_case("mksh") {
        Some(ShellImplementation::Mksh)
    } else {
        None
    }
}

/// Whether `executable` already names an absolute POSIX, Windows drive, or UNC
/// path (`probe.ts:75-77`).
///
/// Matches `/`, `[a-zA-Z]:[\\/]`, or `\\` prefix. Inputs exceeding
/// [`MAX_PATH_BYTES`] fail closed (`false`).
pub fn is_absolute_executable(executable: &str) -> bool {
    if executable.len() > MAX_PATH_BYTES {
        return false;
    }
    let bytes = executable.as_bytes();
    if bytes.first() == Some(&b'/') {
        return true;
    }
    if let (Some(&first), Some(&second), Some(&third)) =
        (bytes.first(), bytes.get(1), bytes.get(2))
    {
        if first.is_ascii_alphabetic() && second == b':' && (third == b'\\' || third == b'/') {
            return true;
        }
    }
    matches!((bytes.first(), bytes.get(1)), (Some(&b'\\'), Some(&b'\\')))
}

/// Construct the fixed version-probe argv for `dialect` and `resolved_executable`
/// (`probe.ts:102-104`).
///
/// - `ShellDialect::Pwsh`: `[executable, "-NoLogo", "-NoProfile", "-NonInteractive", "-Command", "$PSVersionTable.PSVersion.ToString()"]`
/// - `ShellDialect::Bash`: `[executable, "--version"]`
pub fn probe_shell_argv(
    dialect: ShellDialect,
    resolved_executable: &str,
) -> Result<Vec<String>, HarnessError> {
    if resolved_executable.is_empty() {
        return Err(invalid_input(
            "non-empty resolved executable",
            "executable_len=0",
            "harness-otel::probe_shell_argv (probe.ts:102-104)",
            "supply a non-empty resolved executable path or name",
        ));
    }
    if resolved_executable.len() > MAX_PATH_BYTES {
        return Err(invalid_input(
            format!("resolved executable <= {MAX_PATH_BYTES} bytes"),
            format!("executable_len={}", resolved_executable.len()),
            "harness-otel::probe_shell_argv (probe.ts:102-104)",
            "bound resolved executable length within MAX_PATH_BYTES",
        ));
    }
    Ok(match dialect {
        ShellDialect::Pwsh => vec![
            resolved_executable.to_string(),
            "-NoLogo".to_string(),
            "-NoProfile".to_string(),
            "-NonInteractive".to_string(),
            "-Command".to_string(),
            "$PSVersionTable.PSVersion.ToString()".to_string(),
        ],
        ShellDialect::Bash => vec![resolved_executable.to_string(), "--version".to_string()],
    })
}

const fn is_js_line_terminator(c: char) -> bool {
    matches!(c, '\n' | '\r' | '\u{2028}' | '\u{2029}')
}

fn is_js_whitespace(c: char) -> bool {
    c.is_whitespace() || c == '\u{FEFF}'
}

/// Collect byte `(start, end)` ranges of every JS `/m` line in `input`.
fn js_line_ranges(input: &str) -> Vec<(usize, usize)> {
    let mut ranges = Vec::new();
    let mut start = 0usize;
    for (idx, ch) in input.char_indices() {
        if is_js_line_terminator(ch) {
            ranges.push((start, idx));
            start = idx.saturating_add(ch.len_utf8());
        }
    }
    ranges.push((start, input.len()));
    ranges
}

/// Match `\d+(?:\.\d+){min_dots,max_dots}` at the start of `s`, returning
/// `(matched_version, trailing_rest)`.
fn parse_dotted_version(s: &str, min_dots: usize, max_dots: usize) -> Option<(&str, &str)> {
    let bytes = s.as_bytes();
    let mut pos = 0usize;
    while let Some(&b) = bytes.get(pos) {
        if b.is_ascii_digit() {
            pos = pos.checked_add(1)?;
        } else {
            break;
        }
    }
    if pos == 0 {
        return None;
    }

    let mut dots = 0usize;
    while dots < max_dots {
        if bytes.get(pos) != Some(&b'.') {
            break;
        }
        let digit_start = pos.checked_add(1)?;
        let mut next = digit_start;
        while let Some(&b) = bytes.get(next) {
            if b.is_ascii_digit() {
                next = next.checked_add(1)?;
            } else {
                break;
            }
        }
        if next == digit_start {
            break;
        }
        pos = next;
        dots = dots.checked_add(1)?;
    }

    if dots < min_dots {
        return None;
    }
    Some((s.get(..pos)?, s.get(pos..)?))
}

/// Parse bounded stdout/stderr text from a shell version probe into
/// implementation and version facts (`probe.ts:52-72`).
///
/// Priority order (first matching pattern wins across the entire output):
/// 1. `gnu-bash`: `/^GNU bash, version (\d+(?:\.\d+){1,2})/mu`
/// 2. `busybox-ash`: `/BusyBox v(\d+(?:\.\d+){1,2})/u`
/// 3. `zsh`: `/^zsh\s+(\d+(?:\.\d+){1,2})/mu`
/// 4. `fish`: `/^fish, version (\d+(?:\.\d+){1,2})/mu`
/// 5. `mksh`: `/^mksh.*MIRBSD KSH (R\d+)/mu`
/// 6. `pwsh`: `/^v?(\d+(?:\.\d+){1,3})\s*$/mu` (major `5`/`6`/`7` -> `pwsh-N`, else `other`)
///
/// Fails closed with [`ErrorCode::InvalidInput`] if `output.len() > MAX_PROBE_PARSE_BYTES`.
pub fn parse_shell_probe_output(output: &str) -> Result<ShellProbeResult, HarnessError> {
    if output.len() > MAX_PROBE_PARSE_BYTES {
        return Err(invalid_input(
            format!("probe output <= {MAX_PROBE_PARSE_BYTES} UTF-8 bytes"),
            format!("output_bytes={}", output.len()),
            "harness-otel::parse_shell_probe_output (probe.ts:52-72)",
            "bound collected probe output within MAX_PROBE_PARSE_BYTES",
        ));
    }
    if output.is_empty() {
        return Ok(ShellProbeResult::default());
    }

    let ranges = js_line_ranges(output);

    // 1. gnu-bash: /^GNU bash, version (\d+(?:\.\d+){1,2})/mu
    for &(start, end) in &ranges {
        if let Some(line) = output.get(start..end) {
            if let Some(rest) = line.strip_prefix("GNU bash, version ") {
                if let Some((ver, _)) = parse_dotted_version(rest, 1, 2) {
                    return Ok(ShellProbeResult {
                        shell_impl: Some(ShellImplementation::GnuBash),
                        shell_version: Some(ver.to_string()),
                    });
                }
            }
        }
    }

    // 2. busybox-ash: /BusyBox v(\d+(?:\.\d+){1,2})/u (unanchored)
    const BUSYBOX_PREFIX: &str = "BusyBox v";
    let mut search_from = 0usize;
    while let Some(slice) = output.get(search_from..) {
        let Some(rel) = slice.find(BUSYBOX_PREFIX) else {
            break;
        };
        let Some(after_prefix) = search_from
            .checked_add(rel)
            .and_then(|p| p.checked_add(BUSYBOX_PREFIX.len()))
        else {
            break;
        };
        if let Some(rest) = output.get(after_prefix..) {
            if let Some((ver, _)) = parse_dotted_version(rest, 1, 2) {
                return Ok(ShellProbeResult {
                    shell_impl: Some(ShellImplementation::BusyboxAsh),
                    shell_version: Some(ver.to_string()),
                });
            }
        }
        search_from = after_prefix;
    }

    // 3. zsh: /^zsh\s+(\d+(?:\.\d+){1,2})/mu
    for &(start, _end) in &ranges {
        if let Some(tail) = output.get(start..) {
            if let Some(after_zsh) = tail.strip_prefix("zsh") {
                let mut ws_end = 0usize;
                for (idx, ch) in after_zsh.char_indices() {
                    if is_js_whitespace(ch) {
                        ws_end = idx.saturating_add(ch.len_utf8());
                    } else {
                        break;
                    }
                }
                if ws_end > 0 {
                    if let Some(after_ws) = after_zsh.get(ws_end..) {
                        if let Some((ver, _)) = parse_dotted_version(after_ws, 1, 2) {
                            return Ok(ShellProbeResult {
                                shell_impl: Some(ShellImplementation::Zsh),
                                shell_version: Some(ver.to_string()),
                            });
                        }
                    }
                }
            }
        }
    }

    // 4. fish: /^fish, version (\d+(?:\.\d+){1,2})/mu
    for &(start, end) in &ranges {
        if let Some(line) = output.get(start..end) {
            if let Some(rest) = line.strip_prefix("fish, version ") {
                if let Some((ver, _)) = parse_dotted_version(rest, 1, 2) {
                    return Ok(ShellProbeResult {
                        shell_impl: Some(ShellImplementation::Fish),
                        shell_version: Some(ver.to_string()),
                    });
                }
            }
        }
    }

    // 5. mksh: /^mksh.*MIRBSD KSH (R\d+)/mu
    const MKSH_MARKER: &str = "MIRBSD KSH R";
    for &(start, end) in &ranges {
        if let Some(line) = output.get(start..end) {
            if let Some(after_mksh) = line.strip_prefix("mksh") {
                let mut cursor = 0usize;
                let mut rightmost_ver: Option<&str> = None;
                while let Some(slice) = after_mksh.get(cursor..) {
                    let Some(rel) = slice.find(MKSH_MARKER) else {
                        break;
                    };
                    let Some(marker_pos) = cursor.checked_add(rel) else {
                        break;
                    };
                    let Some(digits_start) = marker_pos.checked_add(MKSH_MARKER.len()) else {
                        break;
                    };
                    let mut digits_end = digits_start;
                    while let Some(&b) = after_mksh.as_bytes().get(digits_end) {
                        if b.is_ascii_digit() {
                            digits_end = match digits_end.checked_add(1) {
                                Some(next) => next,
                                None => break,
                            };
                        } else {
                            break;
                        }
                    }
                    if digits_end > digits_start {
                        if let Some(r_pos) = digits_start.checked_sub(1) {
                            if let Some(ver) = after_mksh.get(r_pos..digits_end) {
                                rightmost_ver = Some(ver);
                            }
                        }
                    }
                    cursor = digits_start;
                }
                if let Some(ver) = rightmost_ver {
                    return Ok(ShellProbeResult {
                        shell_impl: Some(ShellImplementation::Mksh),
                        shell_version: Some(ver.to_string()),
                    });
                }
            }
        }
    }

    // 6. pwsh: /^v?(\d+(?:\.\d+){1,3})\s*$/mu
    for &(start, end) in &ranges {
        if let Some(line) = output.get(start..end) {
            let after_v = line.strip_prefix('v').unwrap_or(line);
            if let Some((ver, trailing)) = parse_dotted_version(after_v, 1, 3) {
                if trailing.chars().all(is_js_whitespace) {
                    let major = ver.split('.').next().unwrap_or("");
                    let shell_impl = match major {
                        "5" => ShellImplementation::Pwsh5,
                        "6" => ShellImplementation::Pwsh6,
                        "7" => ShellImplementation::Pwsh7,
                        _ => ShellImplementation::Other,
                    };
                    return Ok(ShellProbeResult {
                        shell_impl: Some(shell_impl),
                        shell_version: Some(ver.to_string()),
                    });
                }
            }
        }
    }

    Ok(ShellProbeResult::default())
}

/// Merge a completed probe's exit code, collected streams, and resolved
/// executable into observed shell facts (`probe.ts:127-133`).
///
/// - When `exit_code != Some(0)`, stdout/stderr are NOT parsed.
/// - `shell_impl = parsed.shell_impl.or_else(|| implementation_from_executable(resolved_executable))`.
/// - `shell_version` comes exclusively from parsed output.
pub fn resolve_shell_probe_result(
    resolved_executable: &str,
    exit_code: Option<i32>,
    stdout: &str,
    stderr: &str,
) -> Result<ShellProbeResult, HarnessError> {
    if resolved_executable.len() > MAX_PATH_BYTES {
        return Err(invalid_input(
            format!("resolved executable <= {MAX_PATH_BYTES} bytes"),
            format!("executable_len={}", resolved_executable.len()),
            "harness-otel::resolve_shell_probe_result (probe.ts:127-133)",
            "bound resolved executable length within MAX_PATH_BYTES",
        ));
    }

    let parsed = if exit_code == Some(0) {
        let total_len = stdout
            .len()
            .checked_add(1)
            .and_then(|n| n.checked_add(stderr.len()))
            .ok_or_else(|| {
                invalid_input(
                    format!("combined probe output <= {MAX_PROBE_PARSE_BYTES} bytes"),
                    "combined_len overflow",
                    "harness-otel::resolve_shell_probe_result (probe.ts:129)",
                    "bound collected stdout and stderr within MAX_PROBE_PARSE_BYTES",
                )
            })?;
        if total_len > MAX_PROBE_PARSE_BYTES {
            return Err(invalid_input(
                format!("combined probe output <= {MAX_PROBE_PARSE_BYTES} bytes"),
                format!("combined_bytes={total_len}"),
                "harness-otel::resolve_shell_probe_result (probe.ts:129)",
                "bound collected stdout and stderr within MAX_PROBE_PARSE_BYTES",
            ));
        }
        let mut combined = String::with_capacity(total_len);
        combined.push_str(stdout);
        combined.push('\n');
        combined.push_str(stderr);
        parse_shell_probe_output(&combined)?
    } else {
        ShellProbeResult::default()
    };

    let shell_impl = parsed
        .shell_impl
        .or_else(|| implementation_from_executable(resolved_executable));
    Ok(ShellProbeResult {
        shell_impl,
        shell_version: parsed.shell_version,
    })
}

// ---------------------------------------------------------------------------
// Config validation (`index.ts:19-34`, `execution-environment.ts:147-160,189-204`)
// ---------------------------------------------------------------------------

/// Unvalidated OTel probe configuration (`index.ts:19-26`, `execution-environment.ts:147-155`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct OTelConfigInput {
    /// One-time shell executable probe budget in milliseconds. Defaults to `5000`.
    pub probe_timeout_ms: Option<u64>,
    /// Maximum collected bytes per probe output stream. Defaults to `4096`.
    pub probe_max_output_bytes: Option<u64>,
    /// Delay before retrying a failed shell probe in milliseconds. Defaults to `30000`.
    pub probe_retry_interval_ms: Option<u64>,
}

/// Validated OTel probe configuration (`index.ts:30-34`, `execution-environment.ts:189-201`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResolvedOTelConfig {
    /// Positive safe integer in `1..=2_147_483_647`.
    pub probe_timeout_ms: u64,
    /// Positive safe integer in `1..=MAX_SAFE_INTEGER`.
    pub probe_max_output_bytes: u64,
    /// Positive safe integer in `1..=2_147_483_647`.
    pub probe_retry_interval_ms: u64,
}

impl Default for ResolvedOTelConfig {
    fn default() -> Self {
        Self {
            probe_timeout_ms: DEFAULT_PROBE_TIMEOUT_MS,
            probe_max_output_bytes: DEFAULT_PROBE_MAX_OUTPUT_BYTES,
            probe_retry_interval_ms: DEFAULT_PROBE_RETRY_INTERVAL_MS,
        }
    }
}

/// Validate and apply defaults to [`OTelConfigInput`]
/// (`index.ts:19-34`, `execution-environment.ts:147-160,189-204`).
pub fn resolve_otel_config(input: &OTelConfigInput) -> Result<ResolvedOTelConfig, HarnessError> {
    let probe_timeout_ms = input.probe_timeout_ms.unwrap_or(DEFAULT_PROBE_TIMEOUT_MS);
    if probe_timeout_ms < 1 || probe_timeout_ms > MAX_INT32_LIMIT {
        return Err(invalid_input(
            format!("probeTimeoutMs in 1..={MAX_INT32_LIMIT}"),
            format!("probeTimeoutMs={probe_timeout_ms}"),
            "harness-otel::resolve_otel_config (execution-environment.ts:59-61)",
            "set probeTimeoutMs to a positive safe integer no greater than 2147483647",
        ));
    }

    let probe_max_output_bytes = input
        .probe_max_output_bytes
        .unwrap_or(DEFAULT_PROBE_MAX_OUTPUT_BYTES);
    if probe_max_output_bytes < 1 || probe_max_output_bytes > MAX_SAFE_INTEGER {
        return Err(invalid_input(
            format!("probeMaxOutputBytes in 1..={MAX_SAFE_INTEGER}"),
            format!("probeMaxOutputBytes={probe_max_output_bytes}"),
            "harness-otel::resolve_otel_config (execution-environment.ts:62-64)",
            "set probeMaxOutputBytes to a positive safe integer",
        ));
    }

    let probe_retry_interval_ms = input
        .probe_retry_interval_ms
        .unwrap_or(DEFAULT_PROBE_RETRY_INTERVAL_MS);
    if probe_retry_interval_ms < 1 || probe_retry_interval_ms > MAX_INT32_LIMIT {
        return Err(invalid_input(
            format!("probeRetryIntervalMs in 1..={MAX_INT32_LIMIT}"),
            format!("probeRetryIntervalMs={probe_retry_interval_ms}"),
            "harness-otel::resolve_otel_config (execution-environment.ts:65-67)",
            "set probeRetryIntervalMs to a positive safe integer no greater than 2147483647",
        ));
    }

    Ok(ResolvedOTelConfig {
        probe_timeout_ms,
        probe_max_output_bytes,
        probe_retry_interval_ms,
    })
}

// ---------------------------------------------------------------------------
// Session-log limits (`session-log.ts:12,43-58,181-186`)
// ---------------------------------------------------------------------------

/// Optional session-log batch processor settings (`session-log.ts:20,48-56,181-186`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SessionLogProcessorOptions {
    /// Queue capacity; defaults to `2048`.
    pub max_queue_size: Option<u64>,
    /// Maximum records per export batch; defaults to `512`.
    pub max_export_batch_size: Option<u64>,
    /// Scheduled flush delay in milliseconds; defaults to `1000`.
    pub scheduled_delay_millis: Option<u64>,
    /// Export watchdog timeout in milliseconds; defaults to `30000`.
    pub export_timeout_millis: Option<u64>,
}

/// Input to [`resolve_session_log_limits`] (`session-log.ts:43`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SessionLogLimitsInput {
    /// May lower, but never exceed, [`SESSION_LOG_MAX_REQUEST_BYTES`].
    pub max_request_bytes: Option<u64>,
    /// Optional queue/batch/timer processor limits.
    pub processor: Option<SessionLogProcessorOptions>,
}

/// Validated and defaulted session-log request & processor limits
/// (`session-log.ts:43-58,181-186`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResolvedSessionLogLimits {
    /// Collector request byte limit (`1..=SESSION_LOG_MAX_REQUEST_BYTES`).
    pub max_request_bytes: u64,
    /// Queue capacity (`1..=MAX_INT32_LIMIT`, `>= max_export_batch_size`).
    pub max_queue_size: u64,
    /// Maximum records per export batch (`1..=MAX_INT32_LIMIT`, `<= max_queue_size`).
    pub max_export_batch_size: u64,
    /// Scheduled flush delay in milliseconds (`1..=MAX_INT32_LIMIT`).
    pub scheduled_delay_millis: u64,
    /// Export watchdog timeout in milliseconds (`1..=MAX_INT32_LIMIT`).
    pub export_timeout_millis: u64,
}

impl Default for ResolvedSessionLogLimits {
    fn default() -> Self {
        Self {
            max_request_bytes: SESSION_LOG_MAX_REQUEST_BYTES,
            max_queue_size: DEFAULT_SESSION_LOG_MAX_QUEUE_SIZE,
            max_export_batch_size: DEFAULT_SESSION_LOG_MAX_EXPORT_BATCH_SIZE,
            scheduled_delay_millis: DEFAULT_SESSION_LOG_SCHEDULED_DELAY_MS,
            export_timeout_millis: DEFAULT_SESSION_LOG_EXPORT_TIMEOUT_MS,
        }
    }
}

impl ResolvedSessionLogLimits {
    /// Re-validate invariants in case a caller constructed or mutated fields directly.
    pub fn validate(&self) -> Result<(), HarnessError> {
        let input = SessionLogLimitsInput {
            max_request_bytes: Some(self.max_request_bytes),
            processor: Some(SessionLogProcessorOptions {
                max_queue_size: Some(self.max_queue_size),
                max_export_batch_size: Some(self.max_export_batch_size),
                scheduled_delay_millis: Some(self.scheduled_delay_millis),
                export_timeout_millis: Some(self.export_timeout_millis),
            }),
        };
        let _ = resolve_session_log_limits(&input)?;
        Ok(())
    }
}

fn validate_processor_int32(
    field_name: &'static str,
    value: Option<u64>,
    default: u64,
) -> Result<u64, HarnessError> {
    if let Some(v) = value {
        if v < 1 || v > MAX_INT32_LIMIT {
            return Err(invalid_input(
                format!("processor.{field_name} in 1..={MAX_INT32_LIMIT}"),
                format!("processor.{field_name}={v}"),
                "harness-otel::resolve_session_log_limits (session-log.ts:48-52)",
                "set processor field to a positive integer no greater than 2147483647",
            ));
        }
        Ok(v)
    } else {
        Ok(default)
    }
}

/// Validate byte and processor queue settings before constructing a pipeline
/// (`session-log.ts:43-58,181-186`).
pub fn resolve_session_log_limits(
    input: &SessionLogLimitsInput,
) -> Result<ResolvedSessionLogLimits, HarnessError> {
    let max_request_bytes = input
        .max_request_bytes
        .unwrap_or(SESSION_LOG_MAX_REQUEST_BYTES);
    if max_request_bytes < 1 || max_request_bytes > SESSION_LOG_MAX_REQUEST_BYTES {
        return Err(invalid_input(
            format!("maxRequestBytes in 1..={SESSION_LOG_MAX_REQUEST_BYTES}"),
            format!("maxRequestBytes={max_request_bytes}"),
            "harness-otel::resolve_session_log_limits (session-log.ts:44-47)",
            "set maxRequestBytes between 1 and SESSION_LOG_MAX_REQUEST_BYTES (4_000_000)",
        ));
    }

    let proc_opts = input.processor.unwrap_or_default();
    let max_queue_size = validate_processor_int32(
        "maxQueueSize",
        proc_opts.max_queue_size,
        DEFAULT_SESSION_LOG_MAX_QUEUE_SIZE,
    )?;
    let max_export_batch_size = validate_processor_int32(
        "maxExportBatchSize",
        proc_opts.max_export_batch_size,
        DEFAULT_SESSION_LOG_MAX_EXPORT_BATCH_SIZE,
    )?;
    let scheduled_delay_millis = validate_processor_int32(
        "scheduledDelayMillis",
        proc_opts.scheduled_delay_millis,
        DEFAULT_SESSION_LOG_SCHEDULED_DELAY_MS,
    )?;
    let export_timeout_millis = validate_processor_int32(
        "exportTimeoutMillis",
        proc_opts.export_timeout_millis,
        DEFAULT_SESSION_LOG_EXPORT_TIMEOUT_MS,
    )?;

    if max_export_batch_size > max_queue_size {
        return Err(invalid_input(
            "maxExportBatchSize <= maxQueueSize",
            format!(
                "maxExportBatchSize={max_export_batch_size} > maxQueueSize={max_queue_size}"
            ),
            "harness-otel::resolve_session_log_limits (session-log.ts:54-56)",
            "lower maxExportBatchSize or raise maxQueueSize so batch <= queue",
        ));
    }

    Ok(ResolvedSessionLogLimits {
        max_request_bytes,
        max_queue_size,
        max_export_batch_size,
        scheduled_delay_millis,
        export_timeout_millis,
    })
}

// ---------------------------------------------------------------------------
// Severity, SessionOrigin, UUID, Attribute Scalars (`event-log.ts`, `session-log-batch.ts`)
// ---------------------------------------------------------------------------

/// OTel log severity level (`event-log.ts:25,73-75`, `session-log.ts:207,213-214`,
/// `session-log-batch.ts:56`).
///
/// Only models `Info` / `Warn` / `Error` and their `severityText` mapping;
/// does not claim numeric `SeverityNumber` wire codes (see module known differences).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum OTelSeverity {
    /// Default severity (`"INFO"`).
    #[default]
    Info,
    /// Warning severity (`"WARN"`).
    Warn,
    /// Error severity (`"ERROR"`).
    Error,
}

impl OTelSeverity {
    /// Upstream `severityText` string (`event-log.ts:75`, `session-log.ts:214`).
    pub const fn severity_text(self) -> &'static str {
        match self {
            Self::Info => "INFO",
            Self::Warn => "WARN",
            Self::Error => "ERROR",
        }
    }

    /// Parse one wire `severityText` string.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "INFO" => Some(Self::Info),
            "WARN" => Some(Self::Warn),
            "ERROR" => Some(Self::Error),
            _ => None,
        }
    }
}

impl fmt::Display for OTelSeverity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.severity_text())
    }
}

/// Coarse product classification of a Session (`core/session/src/types.ts:155`,
/// referenced by `session-log-batch.ts:19`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SessionOrigin {
    /// `'subagent'`
    Subagent,
    /// `'side'`
    Side,
    /// `'rewind'`
    Rewind,
}

impl SessionOrigin {
    /// Stable wire string (`core/session/src/types.ts:155`).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Subagent => "subagent",
            Self::Side => "side",
            Self::Rewind => "rewind",
        }
    }

    /// Parse one wire session origin string.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "subagent" => Some(Self::Subagent),
            "side" => Some(Self::Side),
            "rewind" => Some(Self::Rewind),
            _ => None,
        }
    }
}

impl fmt::Display for SessionOrigin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Validate an exact 36-byte ASCII 8-4-4-4-12 hexadecimal UUID
/// (case-insensitive) for `SessionLogBatch.batch_id` (`session-log-batch.ts:46`).
pub fn is_valid_uuid(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    if bytes.len() != UUID_LEN {
        return false;
    }
    for (idx, &b) in bytes.iter().enumerate() {
        if matches!(idx, 8 | 13 | 18 | 23) {
            if b != b'-' {
                return false;
            }
        } else if !b.is_ascii_hexdigit() {
            return false;
        }
    }
    true
}

/// Scalar values accepted in OTel event and projected batch attributes
/// (`event-log.ts:14`).
///
/// `Debug` redacts all values (printing only byte length for strings and
/// `<redacted>` for numeric/boolean scalars).
#[derive(Clone, PartialEq)]
pub enum OTelEventScalar {
    /// UTF-8 string value.
    String(String),
    /// Signed 64-bit integer value.
    Int(i64),
    /// Finite IEEE-754 floating-point value.
    Float(f64),
    /// Boolean value.
    Bool(bool),
}

impl fmt::Debug for OTelEventScalar {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::String(s) => write!(f, "OTelEventScalar::String(<{} bytes>)", s.len()),
            Self::Int(_) => f.write_str("OTelEventScalar::Int(<redacted>)"),
            Self::Float(_) => f.write_str("OTelEventScalar::Float(<redacted>)"),
            Self::Bool(_) => f.write_str("OTelEventScalar::Bool(<redacted>)"),
        }
    }
}

/// Environment attribute value (`string | number`, `session-log-batch.ts:44`).
///
/// `Debug` redacts values.
#[derive(Clone, PartialEq)]
pub enum EnvironmentAttrValue {
    /// UTF-8 string value.
    String(String),
    /// Signed 64-bit integer value.
    Int(i64),
    /// Finite IEEE-754 floating-point value.
    Float(f64),
}

impl EnvironmentAttrValue {
    fn to_event_scalar(&self) -> OTelEventScalar {
        match self {
            Self::String(s) => OTelEventScalar::String(s.clone()),
            Self::Int(n) => OTelEventScalar::Int(*n),
            Self::Float(v) => OTelEventScalar::Float(*v),
        }
    }
}

impl fmt::Debug for EnvironmentAttrValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::String(s) => write!(f, "EnvironmentAttrValue::String(<{} bytes>)", s.len()),
            Self::Int(_) => f.write_str("EnvironmentAttrValue::Int(<redacted>)"),
            Self::Float(_) => f.write_str("EnvironmentAttrValue::Float(<redacted>)"),
        }
    }
}

fn validate_attr_key(key: &str, location: &'static str) -> Result<(), HarnessError> {
    if key.is_empty() {
        return Err(invalid_input(
            "non-empty attribute key",
            "key_len=0",
            location,
            "supply a non-empty attribute key within MAX_ATTR_KEY_BYTES",
        ));
    }
    if key.len() > MAX_ATTR_KEY_BYTES {
        return Err(invalid_input(
            format!("attribute key <= {MAX_ATTR_KEY_BYTES} bytes"),
            format!("key_len={}", key.len()),
            location,
            "bound attribute key length within MAX_ATTR_KEY_BYTES",
        ));
    }
    Ok(())
}

fn validate_event_scalar(
    scalar: &OTelEventScalar,
    location: &'static str,
) -> Result<(), HarnessError> {
    match scalar {
        OTelEventScalar::String(s) => {
            if s.len() > MAX_ATTR_STRING_BYTES {
                return Err(invalid_input(
                    format!("attribute string value <= {MAX_ATTR_STRING_BYTES} bytes"),
                    format!("value_len={}", s.len()),
                    location,
                    "bound attribute string length within MAX_ATTR_STRING_BYTES",
                ));
            }
            Ok(())
        }
        OTelEventScalar::Float(v) => {
            if !v.is_finite() {
                return Err(invalid_input(
                    "finite float attribute value",
                    "non-finite float",
                    location,
                    "replace NaN/Infinity with a finite number",
                ));
            }
            Ok(())
        }
        OTelEventScalar::Int(_) | OTelEventScalar::Bool(_) => Ok(()),
    }
}

fn validate_environment_value(
    value: &EnvironmentAttrValue,
    location: &'static str,
) -> Result<(), HarnessError> {
    match value {
        EnvironmentAttrValue::String(s) => {
            if s.len() > MAX_ATTR_STRING_BYTES {
                return Err(invalid_input(
                    format!("environment string value <= {MAX_ATTR_STRING_BYTES} bytes"),
                    format!("value_len={}", s.len()),
                    location,
                    "bound environment attribute string length within MAX_ATTR_STRING_BYTES",
                ));
            }
            Ok(())
        }
        EnvironmentAttrValue::Float(v) => {
            if !v.is_finite() {
                return Err(invalid_input(
                    "finite float environment value",
                    "non-finite float",
                    location,
                    "replace NaN/Infinity with a finite number",
                ));
            }
            Ok(())
        }
        EnvironmentAttrValue::Int(_) => Ok(()),
    }
}

// ---------------------------------------------------------------------------
// SessionLogBatch validation & projection (`session-log-batch.ts:5-58`, `session-log.ts:202-235`)
// ---------------------------------------------------------------------------

/// One canonical event envelope inside a [`SessionLogBatch`]
/// (`session-log-batch.ts:5`).
///
/// `envelope` carries the redacted canonical event JSON object; `JsonValue`'s
/// `Debug` already redacts string contents and object keys.
#[derive(Debug, Clone, PartialEq)]
pub struct SessionLogBatchEvent {
    /// Event sequence number (non-negative safe integer `0..=MAX_SAFE_INTEGER`).
    pub seq: u64,
    /// Event timestamp in Unix epoch milliseconds (`0..=MAX_SAFE_INTEGER`).
    pub time: u64,
    /// Complete event envelope JSON object (`type`, `seq`, `time`, `data`, ...).
    pub envelope: JsonValue,
}

/// One delivery batch reported as one OTLP `session-log` record
/// (`session-log-batch.ts:8-58`).
///
/// `Debug` redacts `cwd`, string session facts, `environment` values, and
/// event contents (reporting lengths/counts only).
#[derive(Clone, PartialEq)]
pub struct SessionLogBatch {
    /// Session the whole contiguous range belongs to (`session-log-batch.ts:35`).
    pub session_id: SessionId,
    /// Session format generation (`session-log-batch.ts:37`).
    pub format_version: u64,
    /// Sequence before this batch's first event (`-1..=MAX_SAFE_INTEGER`; `-1`
    /// when the first event is `seq = 0`, matching `SessionSeqCursor`).
    pub after_seq: i64,
    /// Highest sequence represented by `events` (`session-log-batch.ts:41`).
    pub through_seq: u64,
    /// Host facts stamped on the record in caller-supplied order (`session-log-batch.ts:44`).
    pub environment: Option<Vec<(String, EnvironmentAttrValue)>>,
    /// Idempotency key: 36-byte UUID unique to this formed batch (`session-log-batch.ts:46`).
    pub batch_id: String,
    /// Delivery purpose, e.g. `"conversation"` (`session-log-batch.ts:51`).
    pub purpose: String,
    /// Complete event envelopes for `after_seq + 1 ..= through_seq` (`session-log-batch.ts:53`).
    pub events: Vec<SessionLogBatchEvent>,
    /// Highest event severity in the batch; `None` defaults to [`OTelSeverity::Info`].
    pub severity: Option<OTelSeverity>,
    // Session facts (`SessionLogBatchSessionFacts`, `session-log-batch.ts:8-27`):
    /// Session working directory at capture time.
    pub cwd: Option<String>,
    /// Parent Session id of a seeded (forked) Session.
    pub parent_session_id: Option<String>,
    /// Exact inherited prefix length of a seeded Session.
    pub seed_length: Option<u64>,
    /// Session creation time in Unix epoch milliseconds.
    pub created_at: Option<u64>,
    /// Session origin (`subagent` / `side` / `rewind`).
    pub origin: Option<SessionOrigin>,
    /// Subagent delegation depth.
    pub delegation_depth: Option<u64>,
    /// Agent preset in force at the first event.
    pub agent_preset: Option<String>,
    /// Model the batch's first event was requested with.
    pub model_name: Option<String>,
    /// Reasoning effort in force at the batch's first event.
    pub thinking_effort: Option<String>,
}

impl fmt::Debug for SessionLogBatch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionLogBatch")
            .field("session_id", &self.session_id)
            .field("format_version", &self.format_version)
            .field("after_seq", &self.after_seq)
            .field("through_seq", &self.through_seq)
            .field(
                "environment_len",
                &self.environment.as_ref().map(Vec::len),
            )
            .field("batch_id", &self.batch_id)
            .field("purpose_len", &self.purpose.len())
            .field("events_len", &self.events.len())
            .field("severity", &self.severity)
            .field("cwd_len", &self.cwd.as_ref().map(String::len))
            .field(
                "parent_session_id_len",
                &self.parent_session_id.as_ref().map(String::len),
            )
            .field("seed_length", &self.seed_length)
            .field("created_at", &self.created_at)
            .field("origin", &self.origin)
            .field("delegation_depth", &self.delegation_depth)
            .field(
                "agent_preset_len",
                &self.agent_preset.as_ref().map(String::len),
            )
            .field("model_name_len", &self.model_name.as_ref().map(String::len))
            .field(
                "thinking_effort_len",
                &self.thinking_effort.as_ref().map(String::len),
            )
            .finish()
    }
}

/// Projected `session-log` OTLP log record produced from a validated
/// [`SessionLogBatch`] (`session-log.ts:202-235`).
///
/// `Debug` redacts `body` and `attributes` (lengths/counts only).
#[derive(Clone, PartialEq)]
pub struct ProjectedSessionLogRecord {
    /// Always `"session-log"` (`session-log.ts:209`).
    pub event_name: &'static str,
    /// Compact JSON payload `{"events":[...]}` (`session-log.ts:210`).
    pub body: String,
    /// Newest event's timestamp in Unix milliseconds (`session-log.ts:206,211`).
    pub timestamp: u64,
    /// Mirrors `timestamp` (`session-log.ts:212`).
    pub observed_timestamp: u64,
    /// Resolved severity (`session-log.ts:207,213`).
    pub severity: OTelSeverity,
    /// Resolved `severityText` (`"INFO"` / `"WARN"` / `"ERROR"`, `session-log.ts:214`).
    pub severity_text: &'static str,
    /// Ordered attributes following `session-log.ts:216-234`.
    pub attributes: Vec<(String, OTelEventScalar)>,
}

impl fmt::Debug for ProjectedSessionLogRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProjectedSessionLogRecord")
            .field("event_name", &self.event_name)
            .field("body_len", &self.body.len())
            .field("timestamp", &self.timestamp)
            .field("observed_timestamp", &self.observed_timestamp)
            .field("severity", &self.severity)
            .field("severity_text", &self.severity_text)
            .field("attributes_len", &self.attributes.len())
            .finish()
    }
}

fn validate_safe_u64(
    field: &'static str,
    value: u64,
    location: &'static str,
) -> Result<(), HarnessError> {
    if value > MAX_SAFE_INTEGER {
        return Err(invalid_input(
            format!("{field} <= {MAX_SAFE_INTEGER}"),
            format!("{field}={value}"),
            location,
            "supply a non-negative safe integer (<= 2^53 - 1)",
        ));
    }
    Ok(())
}

fn validate_optional_bounded_str(
    field: &'static str,
    value: Option<&str>,
    max_bytes: usize,
    require_non_empty: bool,
    location: &'static str,
) -> Result<(), HarnessError> {
    let Some(s) = value else {
        return Ok(());
    };
    if require_non_empty && s.is_empty() {
        return Err(invalid_input(
            format!("non-empty {field}"),
            format!("{field}_len=0"),
            location,
            "omit absent optional fields instead of passing an empty string",
        ));
    }
    if s.len() > max_bytes {
        return Err(invalid_input(
            format!("{field} <= {max_bytes} UTF-8 bytes"),
            format!("{field}_len={}", s.len()),
            location,
            "bound optional string field within Bar v2 byte cap",
        ));
    }
    Ok(())
}

/// Validate a [`SessionLogBatch`] against upstream invariants and Bar v2 bounds
/// (`session-log-batch.ts:30-58`, `session-log.ts:203-204`).
///
/// Checks:
/// - `session_id` within [`MAX_ID_BYTES`]
/// - `format_version`, `through_seq`, `seed_length`, `created_at`, `delegation_depth`
///   are non-negative safe integers (`<= MAX_SAFE_INTEGER`)
/// - `after_seq` in `-1..=MAX_SAFE_INTEGER_I64` (`SessionSeqCursor`)
/// - `batch_id` matches 8-4-4-4-12 ASCII hex UUID syntax
/// - `purpose` non-blank and `<= MAX_PURPOSE_BYTES`
/// - `events` non-empty and `<= MAX_BATCH_EVENTS`
/// - Every event has `seq` contiguous from `after_seq + 1` through `through_seq`
///   with no holes (checked arithmetic), `time <= MAX_SAFE_INTEGER`, and
///   `envelope` is a `JsonValue::Object` (and if `"seq"` is present as an int
///   in `envelope`, it agrees with `event.seq`)
/// - Optional session facts and `environment` entries are bounded with unique keys
pub fn validate_session_log_batch(batch: &SessionLogBatch) -> Result<(), HarnessError> {
    if batch.session_id.as_str().len() > MAX_ID_BYTES {
        return Err(invalid_id(
            format!("session_id <= {MAX_ID_BYTES} bytes"),
            format!("session_id_len={}", batch.session_id.as_str().len()),
            "harness-otel::validate_session_log_batch (session-log-batch.ts:35)",
            "bound session_id within MAX_ID_BYTES",
        ));
    }

    validate_safe_u64(
        "format_version",
        batch.format_version,
        "harness-otel::validate_session_log_batch (session-log-batch.ts:37)",
    )?;
    validate_safe_u64(
        "through_seq",
        batch.through_seq,
        "harness-otel::validate_session_log_batch (session-log-batch.ts:41)",
    )?;

    if batch.after_seq < -1 || batch.after_seq > MAX_SAFE_INTEGER_I64 {
        return Err(invalid_input(
            format!("after_seq in -1..={MAX_SAFE_INTEGER_I64}"),
            format!("after_seq={}", batch.after_seq),
            "harness-otel::validate_session_log_batch (session-log-batch.ts:39)",
            "set after_seq to -1 before seq 0 or a non-negative safe integer",
        ));
    }

    if !is_valid_uuid(&batch.batch_id) {
        return Err(invalid_id(
            "36-byte ASCII UUID (8-4-4-4-12 hex) for batch_id",
            format!("batch_id_len={}", batch.batch_id.len()),
            "harness-otel::validate_session_log_batch (session-log-batch.ts:46)",
            "generate a 36-byte hyphenated UUID for batch_id",
        ));
    }

    if batch.purpose.len() > MAX_PURPOSE_BYTES {
        return Err(invalid_input(
            format!("purpose <= {MAX_PURPOSE_BYTES} bytes"),
            format!("purpose_len={}", batch.purpose.len()),
            "harness-otel::validate_session_log_batch (session-log-batch.ts:51)",
            "bound delivery purpose within MAX_PURPOSE_BYTES",
        ));
    }
    if batch.purpose.trim().is_empty() {
        return Err(invalid_input(
            "non-blank delivery purpose",
            format!("purpose_len={}", batch.purpose.len()),
            "harness-otel::validate_session_log_batch (session-log-batch.ts:51)",
            "set delivery purpose to a non-empty label such as 'conversation'",
        ));
    }

    if batch.events.is_empty() {
        return Err(invalid_input(
            "non-empty events slice",
            "events_len=0",
            "harness-otel::validate_session_log_batch (session-log.ts:204)",
            "include at least one SessionLogBatchEvent in the batch",
        ));
    }
    if batch.events.len() > MAX_BATCH_EVENTS {
        return Err(invalid_input(
            format!("events.len() <= {MAX_BATCH_EVENTS}"),
            format!("events_len={}", batch.events.len()),
            "harness-otel::validate_session_log_batch (session-log-batch.ts:53)",
            "split oversized batches within MAX_BATCH_EVENTS",
        ));
    }

    // Contiguous sequence range: after_seq + 1 ..= through_seq with no holes.
    let first_expected_i64 = batch.after_seq.checked_add(1).ok_or_else(|| {
        sequence_mismatch(
            "after_seq + 1 within i64",
            format!("after_seq={}", batch.after_seq),
            "harness-otel::validate_session_log_batch (session-log-batch.ts:32)",
            "ensure after_seq + 1 does not overflow",
        )
    })?;
    let first_expected = u64::try_from(first_expected_i64).map_err(|_| {
        sequence_mismatch(
            "after_seq + 1 >= 0",
            format!("after_seq={}", batch.after_seq),
            "harness-otel::validate_session_log_batch (session-log-batch.ts:32)",
            "set after_seq >= -1 so after_seq + 1 is non-negative",
        )
    })?;
    if first_expected > MAX_SAFE_INTEGER {
        return Err(sequence_mismatch(
            format!("after_seq + 1 <= {MAX_SAFE_INTEGER}"),
            format!("after_seq={}", batch.after_seq),
            "harness-otel::validate_session_log_batch (session-log-batch.ts:32)",
            "keep sequence numbers within MAX_SAFE_INTEGER",
        ));
    }

    let mut expected_seq = first_expected;
    for (idx, event) in batch.events.iter().enumerate() {
        validate_safe_u64(
            "event.seq",
            event.seq,
            "harness-otel::validate_session_log_batch (session-log-batch.ts:53)",
        )?;
        validate_safe_u64(
            "event.time",
            event.time,
            "harness-otel::validate_session_log_batch (session-log.ts:206)",
        )?;
        if event.seq != expected_seq {
            return Err(sequence_mismatch(
                format!("events[{idx}].seq == {expected_seq}"),
                format!("events[{idx}].seq={}", event.seq),
                "harness-otel::validate_session_log_batch (session-log-batch.ts:32)",
                "supply contiguous events covering after_seq + 1 ..= through_seq with no holes",
            ));
        }
        let Some(obj) = event.envelope.as_object() else {
            return Err(invalid_input(
                "JsonValue::Object for event.envelope",
                format!("events[{idx}].envelope={}", event.envelope.kind_name()),
                "harness-otel::validate_session_log_batch (session-log-batch.ts:5)",
                "supply a canonical JSON object envelope for each SessionLogBatchEvent",
            ));
        };
        if let Some(env_seq) = obj.get("seq") {
            let matches_seq = env_seq
                .as_i64()
                .and_then(|n| u64::try_from(n).ok())
                .map(|n| n == event.seq)
                .unwrap_or(false);
            if !matches_seq {
                return Err(sequence_mismatch(
                    format!("envelope.seq == {}", event.seq),
                    format!("events[{idx}].envelope.seq mismatch"),
                    "harness-otel::validate_session_log_batch (session-log-batch.ts:5)",
                    "ensure envelope.seq matches event.seq",
                ));
            }
        }
        if idx.checked_add(1) < Some(batch.events.len()) {
            expected_seq = expected_seq.checked_add(1).ok_or_else(|| {
                sequence_mismatch(
                    "next expected seq within u64",
                    format!("seq={expected_seq} overflow"),
                    "harness-otel::validate_session_log_batch (session-log-batch.ts:32)",
                    "keep sequence numbers within MAX_SAFE_INTEGER",
                )
            })?;
            if expected_seq > MAX_SAFE_INTEGER {
                return Err(sequence_mismatch(
                    format!("seq <= {MAX_SAFE_INTEGER}"),
                    format!("expected_seq={expected_seq}"),
                    "harness-otel::validate_session_log_batch (session-log-batch.ts:32)",
                    "keep sequence numbers within MAX_SAFE_INTEGER",
                ));
            }
        }
    }

    if expected_seq != batch.through_seq {
        return Err(sequence_mismatch(
            format!("through_seq == {expected_seq}"),
            format!("through_seq={}", batch.through_seq),
            "harness-otel::validate_session_log_batch (session-log-batch.ts:32,41)",
            "set through_seq to the final event's seq",
        ));
    }

    // Optional session facts
    validate_optional_bounded_str(
        "cwd",
        batch.cwd.as_deref(),
        MAX_PATH_BYTES,
        false,
        "harness-otel::validate_session_log_batch (session-log-batch.ts:11)",
    )?;
    validate_optional_bounded_str(
        "parent_session_id",
        batch.parent_session_id.as_deref(),
        MAX_ID_BYTES,
        true,
        "harness-otel::validate_session_log_batch (session-log-batch.ts:13)",
    )?;
    if let Some(seed_length) = batch.seed_length {
        validate_safe_u64(
            "seed_length",
            seed_length,
            "harness-otel::validate_session_log_batch (session-log-batch.ts:15)",
        )?;
    }
    if let Some(created_at) = batch.created_at {
        validate_safe_u64(
            "created_at",
            created_at,
            "harness-otel::validate_session_log_batch (session-log-batch.ts:17)",
        )?;
    }
    if let Some(delegation_depth) = batch.delegation_depth {
        validate_safe_u64(
            "delegation_depth",
            delegation_depth,
            "harness-otel::validate_session_log_batch (session-log-batch.ts:21)",
        )?;
    }
    validate_optional_bounded_str(
        "agent_preset",
        batch.agent_preset.as_deref(),
        MAX_ATTR_STRING_BYTES,
        false,
        "harness-otel::validate_session_log_batch (session-log-batch.ts:23)",
    )?;
    validate_optional_bounded_str(
        "model_name",
        batch.model_name.as_deref(),
        MAX_ATTR_STRING_BYTES,
        false,
        "harness-otel::validate_session_log_batch (session-log-batch.ts:25)",
    )?;
    validate_optional_bounded_str(
        "thinking_effort",
        batch.thinking_effort.as_deref(),
        MAX_ATTR_STRING_BYTES,
        false,
        "harness-otel::validate_session_log_batch (session-log-batch.ts:27)",
    )?;

    // Optional environment attributes
    if let Some(env) = &batch.environment {
        if env.len() > MAX_ENVIRONMENT_ATTRS {
            return Err(invalid_input(
                format!("environment.len() <= {MAX_ENVIRONMENT_ATTRS}"),
                format!("environment_len={}", env.len()),
                "harness-otel::validate_session_log_batch (session-log-batch.ts:44)",
                "bound environment attribute count within MAX_ENVIRONMENT_ATTRS",
            ));
        }
        let mut seen_keys: HashSet<&str> = HashSet::with_capacity(env.len());
        for (key, value) in env {
            validate_attr_key(
                key,
                "harness-otel::validate_session_log_batch (session-log-batch.ts:44)",
            )?;
            if !seen_keys.insert(key.as_str()) {
                return Err(invalid_input(
                    "unique environment attribute keys",
                    "duplicate environment key",
                    "harness-otel::validate_session_log_batch (session-log-batch.ts:44)",
                    "deduplicate environment attribute keys before forming the batch",
                ));
            }
            validate_environment_value(
                value,
                "harness-otel::validate_session_log_batch (session-log-batch.ts:44)",
            )?;
        }
    }

    Ok(())
}

/// Insert or replace an attribute in-place, preserving JS object spread order
/// (`session-log.ts:216-234`).
fn upsert_attr(attrs: &mut Vec<(String, OTelEventScalar)>, key: &str, value: OTelEventScalar) {
    if let Some((_, existing)) = attrs.iter_mut().find(|(k, _)| k == key) {
        *existing = value;
    } else {
        attrs.push((key.to_string(), value));
    }
}

/// Validate and project a [`SessionLogBatch`] into its wire-ready
/// [`ProjectedSessionLogRecord`] (`session-log.ts:202-235`).
///
/// - Attribute keys and order strictly match `session-log.ts:216-234`:
///   `session.id`, `session.format_version`, optional `session.cwd`,
///   `session.parent_id`, `session.seed_length`, `session.created_at`,
///   `session.origin`, `session.delegation_depth`, `session.agent_preset`,
///   `model_name`, `thinking_effort`, expanded `environment` entries,
///   `delivery.batch_id`, `delivery.after_seq`, `delivery.through_seq`,
///   `delivery.event_count`, `delivery.purpose`.
/// - Absent optional fields are omitted.
/// - `body` is assembled as `{"events":[...]}` bounded by
///   [`SESSION_LOG_MAX_REQUEST_BYTES`] and [`MAX_EVENT_JSON_DEPTH`].
/// - `timestamp` and `observed_timestamp` equal the last event's `time`.
/// - `severity` defaults to [`OTelSeverity::Info`] (`"INFO"`).
pub fn project_session_log_batch(
    batch: &SessionLogBatch,
) -> Result<ProjectedSessionLogRecord, HarnessError> {
    validate_session_log_batch(batch)?;

    let body_cap = usize::try_from(SESSION_LOG_MAX_REQUEST_BYTES).map_err(|_| {
        invalid_input(
            "body cap representable as usize",
            format!("SESSION_LOG_MAX_REQUEST_BYTES={SESSION_LOG_MAX_REQUEST_BYTES}"),
            "harness-otel::project_session_log_batch (session-log.ts:210)",
            "run on a 32-bit or 64-bit platform where 4_000_000 fits in usize",
        )
    })?;

    const PREFIX: &str = "{\"events\":[";
    const SUFFIX: &str = "]}";
    let mut body = String::from(PREFIX);

    for (idx, event) in batch.events.iter().enumerate() {
        let sep_len = usize::from(idx > 0);
        let used = body
            .len()
            .checked_add(sep_len)
            .and_then(|n| n.checked_add(SUFFIX.len()))
            .ok_or_else(|| {
                invalid_input(
                    format!("body <= {body_cap} bytes"),
                    "body length overflow",
                    "harness-otel::project_session_log_batch (session-log.ts:210)",
                    "split session-log batch to fit within SESSION_LOG_MAX_REQUEST_BYTES",
                )
            })?;
        if used > body_cap {
            return Err(invalid_input(
                format!("body <= {body_cap} bytes"),
                format!("body_bytes>{body_cap}"),
                "harness-otel::project_session_log_batch (session-log.ts:210)",
                "split session-log batch to fit within SESSION_LOG_MAX_REQUEST_BYTES",
            ));
        }
        let remaining = body_cap.saturating_sub(used);
        let encoded = encode_json_with_options(
            &event.envelope,
            JsonEncodeOptions::new(MAX_EVENT_JSON_DEPTH, remaining),
        )
        .map_err(|err| err.into_harness_error())?;
        if idx > 0 {
            body.push(',');
        }
        body.push_str(&encoded);
    }
    body.push_str(SUFFIX);

    let last = batch.events.last().ok_or_else(|| {
        invalid_input(
            "non-empty events slice",
            "events_len=0",
            "harness-otel::project_session_log_batch (session-log.ts:203-204)",
            "include at least one SessionLogBatchEvent in the batch",
        )
    })?;
    let time = last.time;
    let severity = batch.severity.unwrap_or(OTelSeverity::Info);

    let format_version_i64 = i64::try_from(batch.format_version).map_err(|_| {
        invalid_input(
            "format_version within i64",
            format!("format_version={}", batch.format_version),
            "harness-otel::project_session_log_batch (session-log.ts:218)",
            "keep format_version within MAX_SAFE_INTEGER",
        )
    })?;
    let through_seq_i64 = i64::try_from(batch.through_seq).map_err(|_| {
        invalid_input(
            "through_seq within i64",
            format!("through_seq={}", batch.through_seq),
            "harness-otel::project_session_log_batch (session-log.ts:231)",
            "keep through_seq within MAX_SAFE_INTEGER",
        )
    })?;
    let event_count_i64 = i64::try_from(batch.events.len()).map_err(|_| {
        invalid_input(
            "event_count within i64",
            format!("events_len={}", batch.events.len()),
            "harness-otel::project_session_log_batch (session-log.ts:232)",
            "keep batch.events.len() within MAX_BATCH_EVENTS",
        )
    })?;

    let mut attrs: Vec<(String, OTelEventScalar)> = Vec::new();
    upsert_attr(
        &mut attrs,
        "session.id",
        OTelEventScalar::String(batch.session_id.as_str().to_string()),
    );
    upsert_attr(
        &mut attrs,
        "session.format_version",
        OTelEventScalar::Int(format_version_i64),
    );
    if let Some(cwd) = &batch.cwd {
        upsert_attr(&mut attrs, "session.cwd", OTelEventScalar::String(cwd.clone()));
    }
    if let Some(parent_id) = &batch.parent_session_id {
        upsert_attr(
            &mut attrs,
            "session.parent_id",
            OTelEventScalar::String(parent_id.clone()),
        );
    }
    if let Some(seed_length) = batch.seed_length {
        let seed_i64 = i64::try_from(seed_length).map_err(|_| {
            invalid_input(
                "seed_length within i64",
                format!("seed_length={seed_length}"),
                "harness-otel::project_session_log_batch (session-log.ts:221)",
                "keep seed_length within MAX_SAFE_INTEGER",
            )
        })?;
        upsert_attr(&mut attrs, "session.seed_length", OTelEventScalar::Int(seed_i64));
    }
    if let Some(created_at) = batch.created_at {
        let created_i64 = i64::try_from(created_at).map_err(|_| {
            invalid_input(
                "created_at within i64",
                format!("created_at={created_at}"),
                "harness-otel::project_session_log_batch (session-log.ts:222)",
                "keep created_at within MAX_SAFE_INTEGER",
            )
        })?;
        upsert_attr(
            &mut attrs,
            "session.created_at",
            OTelEventScalar::Int(created_i64),
        );
    }
    if let Some(origin) = batch.origin {
        upsert_attr(
            &mut attrs,
            "session.origin",
            OTelEventScalar::String(origin.as_str().to_string()),
        );
    }
    if let Some(depth) = batch.delegation_depth {
        let depth_i64 = i64::try_from(depth).map_err(|_| {
            invalid_input(
                "delegation_depth within i64",
                format!("delegation_depth={depth}"),
                "harness-otel::project_session_log_batch (session-log.ts:224)",
                "keep delegation_depth within MAX_SAFE_INTEGER",
            )
        })?;
        upsert_attr(
            &mut attrs,
            "session.delegation_depth",
            OTelEventScalar::Int(depth_i64),
        );
    }
    if let Some(preset) = &batch.agent_preset {
        upsert_attr(
            &mut attrs,
            "session.agent_preset",
            OTelEventScalar::String(preset.clone()),
        );
    }
    if let Some(model_name) = &batch.model_name {
        upsert_attr(
            &mut attrs,
            "model_name",
            OTelEventScalar::String(model_name.clone()),
        );
    }
    if let Some(thinking_effort) = &batch.thinking_effort {
        upsert_attr(
            &mut attrs,
            "thinking_effort",
            OTelEventScalar::String(thinking_effort.clone()),
        );
    }
    if let Some(env) = &batch.environment {
        for (key, value) in env {
            upsert_attr(&mut attrs, key, value.to_event_scalar());
        }
    }
    upsert_attr(
        &mut attrs,
        "delivery.batch_id",
        OTelEventScalar::String(batch.batch_id.clone()),
    );
    upsert_attr(
        &mut attrs,
        "delivery.after_seq",
        OTelEventScalar::Int(batch.after_seq),
    );
    upsert_attr(
        &mut attrs,
        "delivery.through_seq",
        OTelEventScalar::Int(through_seq_i64),
    );
    upsert_attr(
        &mut attrs,
        "delivery.event_count",
        OTelEventScalar::Int(event_count_i64),
    );
    upsert_attr(
        &mut attrs,
        "delivery.purpose",
        OTelEventScalar::String(batch.purpose.clone()),
    );

    Ok(ProjectedSessionLogRecord {
        event_name: SESSION_LOG_EVENT_NAME,
        body,
        timestamp: time,
        observed_timestamp: time,
        severity,
        severity_text: severity.severity_text(),
        attributes: attrs,
    })
}

// ---------------------------------------------------------------------------
// OTelEventRecord validation & severity resolution (`event-log.ts:13-28,73-76`)
// ---------------------------------------------------------------------------

/// Attribute value accepted in [`OTelEventRecord`]: either a scalar or a
/// single-level map of scalars (`event-log.ts:27`).
///
/// Nesting deeper than one level is unrepresentable by construction
/// (`blood-guide/style.txt:36-46`). `Debug` redacts all values.
#[derive(Clone, PartialEq)]
pub enum OTelEventAttributeValue {
    /// Scalar attribute value.
    Scalar(OTelEventScalar),
    /// Single-level map of scalar attribute values.
    Map(BTreeMap<String, OTelEventScalar>),
}

impl fmt::Debug for OTelEventAttributeValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Scalar(scalar) => f.debug_tuple("Scalar").field(scalar).finish(),
            Self::Map(map) => write!(f, "Map(len={})", map.len()),
        }
    }
}

impl OTelEventAttributeValue {
    /// Convert a [`JsonValue`] into a validated [`OTelEventAttributeValue`]
    /// (`event-log.ts:14,27`).
    ///
    /// Accepts JSON string/int/finite-float/bool as [`Self::Scalar`], or a
    /// single-level JSON object whose values are scalars as [`Self::Map`].
    /// Rejects `null`, arrays, non-finite floats, and objects nested deeper
    /// than one level.
    pub fn from_json(value: &JsonValue) -> Result<Self, HarnessError> {
        let loc = "harness-otel::OTelEventAttributeValue::from_json (event-log.ts:14,27)";
        match value {
            JsonValue::String(s) => {
                let scalar = OTelEventScalar::String(s.clone());
                validate_event_scalar(&scalar, loc)?;
                Ok(Self::Scalar(scalar))
            }
            JsonValue::Int(n) => Ok(Self::Scalar(OTelEventScalar::Int(*n))),
            JsonValue::Float(v) => {
                let scalar = OTelEventScalar::Float(*v);
                validate_event_scalar(&scalar, loc)?;
                Ok(Self::Scalar(scalar))
            }
            JsonValue::Bool(b) => Ok(Self::Scalar(OTelEventScalar::Bool(*b))),
            JsonValue::Object(map) => {
                if map.len() > MAX_NESTED_ATTRIBUTES {
                    return Err(invalid_input(
                        format!("nested map len <= {MAX_NESTED_ATTRIBUTES}"),
                        format!("nested_map_len={}", map.len()),
                        loc,
                        "bound nested attribute map size within MAX_NESTED_ATTRIBUTES",
                    ));
                }
                let mut out = BTreeMap::new();
                for (k, v) in map {
                    validate_attr_key(k, loc)?;
                    let scalar = match v {
                        JsonValue::String(s) => OTelEventScalar::String(s.clone()),
                        JsonValue::Int(n) => OTelEventScalar::Int(*n),
                        JsonValue::Float(fv) => OTelEventScalar::Float(*fv),
                        JsonValue::Bool(b) => OTelEventScalar::Bool(*b),
                        JsonValue::Null | JsonValue::Array(_) | JsonValue::Object(_) => {
                            return Err(invalid_input(
                                "scalar value inside one-level attribute map",
                                format!("nested_value_kind={}", v.kind_name()),
                                loc,
                                "only string/number/boolean scalars are allowed inside nested attribute maps",
                            ));
                        }
                    };
                    validate_event_scalar(&scalar, loc)?;
                    out.insert(k.clone(), scalar);
                }
                Ok(Self::Map(out))
            }
            JsonValue::Null | JsonValue::Array(_) => Err(invalid_input(
                "scalar or one-level scalar map for event attribute",
                format!("value_kind={}", value.kind_name()),
                loc,
                "supply a string/number/boolean scalar or one-level object of scalars",
            )),
        }
    }
}

/// Ordinary analytics event record (`event-log.ts:17-28`).
///
/// `body` must be a human-readable summary — never a prompt, response,
/// credential, or file contents (`event-log.ts:20`). `Debug` redacts `body`
/// and `attributes` (lengths/counts only).
#[derive(Clone, PartialEq)]
pub struct OTelEventRecord {
    /// Product/DA-owned event name (`event-log.ts:19`).
    pub event_name: String,
    /// Human-readable summary; never a prompt, response, credential, or file contents (`event-log.ts:20`).
    pub body: String,
    /// Event occurrence time in Unix milliseconds (`0..=MAX_SAFE_INTEGER`, `event-log.ts:22`).
    pub timestamp: u64,
    /// OTel severity; `None` defaults to [`OTelSeverity::Info`] (`event-log.ts:24`).
    pub severity: Option<OTelSeverity>,
    /// Business fields selected by the caller (`event-log.ts:26-27`).
    pub attributes: Option<BTreeMap<String, OTelEventAttributeValue>>,
}

impl fmt::Debug for OTelEventRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OTelEventRecord")
            .field("event_name", &self.event_name)
            .field("body_len", &self.body.len())
            .field("timestamp", &self.timestamp)
            .field("severity", &self.severity)
            .field(
                "attributes_len",
                &self.attributes.as_ref().map(BTreeMap::len),
            )
            .finish()
    }
}

/// Validated ordinary event record with resolved `observed_timestamp`,
/// `severity`, and `severity_text` (`event-log.ts:73-76`).
///
/// `Debug` redacts `body` and `attributes` (lengths/counts only).
#[derive(Clone, PartialEq)]
pub struct ResolvedOTelEventRecord {
    /// Product/DA-owned event name.
    pub event_name: String,
    /// Validated summary body.
    pub body: String,
    /// Event occurrence time in Unix milliseconds.
    pub timestamp: u64,
    /// Caller-injected observation time in Unix milliseconds (`event-log.ts:75`).
    pub observed_timestamp: u64,
    /// Resolved severity (default [`OTelSeverity::Info`]).
    pub severity: OTelSeverity,
    /// Resolved `severityText` (`"INFO"` / `"WARN"` / `"ERROR"`).
    pub severity_text: &'static str,
    /// Validated attributes, if present.
    pub attributes: Option<BTreeMap<String, OTelEventAttributeValue>>,
}

impl fmt::Debug for ResolvedOTelEventRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ResolvedOTelEventRecord")
            .field("event_name", &self.event_name)
            .field("body_len", &self.body.len())
            .field("timestamp", &self.timestamp)
            .field("observed_timestamp", &self.observed_timestamp)
            .field("severity", &self.severity)
            .field("severity_text", &self.severity_text)
            .field(
                "attributes_len",
                &self.attributes.as_ref().map(BTreeMap::len),
            )
            .finish()
    }
}

/// Validate an [`OTelEventRecord`] against upstream schema and Bar v2 caps
/// (`event-log.ts:13-28`).
pub fn validate_event_record(record: &OTelEventRecord) -> Result<(), HarnessError> {
    if record.event_name.len() > MAX_EVENT_NAME_BYTES {
        return Err(invalid_input(
            format!("event_name <= {MAX_EVENT_NAME_BYTES} bytes"),
            format!("event_name_len={}", record.event_name.len()),
            "harness-otel::validate_event_record (event-log.ts:19)",
            "bound event_name within MAX_EVENT_NAME_BYTES",
        ));
    }
    if record.event_name.trim().is_empty() {
        return Err(invalid_input(
            "non-blank event_name",
            format!("event_name_len={}", record.event_name.len()),
            "harness-otel::validate_event_record (event-log.ts:19)",
            "supply a non-empty event_name",
        ));
    }

    if record.body.len() > MAX_EVENT_BODY_BYTES {
        return Err(invalid_input(
            format!("body <= {MAX_EVENT_BODY_BYTES} bytes"),
            format!("body_len={}", record.body.len()),
            "harness-otel::validate_event_record (event-log.ts:20)",
            "bound event body summary within MAX_EVENT_BODY_BYTES",
        ));
    }
    if record.body.trim().is_empty() {
        return Err(invalid_input(
            "non-blank event body",
            format!("body_len={}", record.body.len()),
            "harness-otel::validate_event_record (event-log.ts:20)",
            "supply a non-empty summary body (never prompts or credentials)",
        ));
    }

    validate_safe_u64(
        "timestamp",
        record.timestamp,
        "harness-otel::validate_event_record (event-log.ts:22)",
    )?;

    if let Some(attrs) = &record.attributes {
        let loc = "harness-otel::validate_event_record (event-log.ts:27)";
        if attrs.len() > MAX_EVENT_ATTRIBUTES {
            return Err(invalid_input(
                format!("attributes.len() <= {MAX_EVENT_ATTRIBUTES}"),
                format!("attributes_len={}", attrs.len()),
                loc,
                "bound top-level event attribute count within MAX_EVENT_ATTRIBUTES",
            ));
        }
        let mut total_entries: usize = 0;
        for (key, value) in attrs {
            validate_attr_key(key, loc)?;
            total_entries = total_entries.checked_add(1).ok_or_else(|| {
                invalid_input(
                    format!("total attributes <= {MAX_TOTAL_EVENT_ATTRIBUTES}"),
                    "total_attributes overflow",
                    loc,
                    "reduce total event attributes within MAX_TOTAL_EVENT_ATTRIBUTES",
                )
            })?;
            match value {
                OTelEventAttributeValue::Scalar(scalar) => {
                    validate_event_scalar(scalar, loc)?;
                }
                OTelEventAttributeValue::Map(nested) => {
                    if nested.len() > MAX_NESTED_ATTRIBUTES {
                        return Err(invalid_input(
                            format!("nested attribute map <= {MAX_NESTED_ATTRIBUTES}"),
                            format!("nested_len={}", nested.len()),
                            loc,
                            "bound nested attribute map size within MAX_NESTED_ATTRIBUTES",
                        ));
                    }
                    total_entries = total_entries.checked_add(nested.len()).ok_or_else(|| {
                        invalid_input(
                            format!("total attributes <= {MAX_TOTAL_EVENT_ATTRIBUTES}"),
                            "total_attributes overflow",
                            loc,
                            "reduce total event attributes within MAX_TOTAL_EVENT_ATTRIBUTES",
                        )
                    })?;
                    for (nk, nv) in nested {
                        validate_attr_key(nk, loc)?;
                        validate_event_scalar(nv, loc)?;
                    }
                }
            }
            if total_entries > MAX_TOTAL_EVENT_ATTRIBUTES {
                return Err(invalid_input(
                    format!("total attributes <= {MAX_TOTAL_EVENT_ATTRIBUTES}"),
                    format!("total_attributes={total_entries}"),
                    loc,
                    "reduce total event attributes within MAX_TOTAL_EVENT_ATTRIBUTES",
                ));
            }
        }
    }

    Ok(())
}

/// Validate `record` and resolve its default severity (`INFO`), `severityText`,
/// and caller-injected `observed_timestamp` (`event-log.ts:73-76`).
pub fn resolve_event_record(
    record: &OTelEventRecord,
    observed_timestamp: u64,
) -> Result<ResolvedOTelEventRecord, HarnessError> {
    validate_event_record(record)?;
    validate_safe_u64(
        "observed_timestamp",
        observed_timestamp,
        "harness-otel::resolve_event_record (event-log.ts:75)",
    )?;
    let severity = record.severity.unwrap_or(OTelSeverity::Info);
    Ok(ResolvedOTelEventRecord {
        event_name: record.event_name.clone(),
        body: record.body.clone(),
        timestamp: record.timestamp,
        observed_timestamp,
        severity,
        severity_text: severity.severity_text(),
        attributes: record.attributes.clone(),
    })
}

// ---------------------------------------------------------------------------
// Session-log queue admission & drain-batching decisions (`session-log.ts:76-104,115-132`)
// ---------------------------------------------------------------------------

/// Observable state of the byte-bounded session-log queue prior to one `onEmit`
/// admission decision (`session-log.ts:62-67,76-104`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SessionLogQueueState {
    /// Whether `stopPending()` has stopped further admissions.
    pub stopped: bool,
    /// Number of records currently queued.
    pub queued_count: u64,
    /// Sum of serialized request bytes currently queued.
    pub queued_bytes: u64,
    /// Whether an active drain/export promise is currently in flight.
    pub export_active: bool,
    /// Whether a scheduled flush timer is already armed.
    pub timer_scheduled: bool,
}

/// Action to take immediately after accepting a record into the session-log
/// queue (`session-log.ts:97-103`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PostEnqueueAction {
    /// An export drain is already active; it will pick up the queued record.
    WaitForActiveExport,
    /// Queue count reached `max_export_batch_size` or bytes reached `max_request_bytes`: flush now.
    FlushNow,
    /// Arm a flush timer for `delay_millis`.
    ScheduleTimer {
        /// Configured `scheduled_delay_millis`.
        delay_millis: u64,
    },
    /// A flush timer is already armed; keep it as-is.
    KeepExistingTimer,
}

/// Pure admission decision for `SessionLogProcessor.onEmit` (`session-log.ts:76-104`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnqueueDecision {
    /// Processor is stopped; record silently dropped (`session-log.ts:77`).
    DroppedStopped,
    /// Queue reached `max_queue_size`; record rejected (`session-log.ts:78-80`).
    RejectedQueueFull,
    /// Single record's serialized bytes exceed `max_request_bytes`; rejected
    /// without truncation (`session-log.ts:91-94`).
    RejectedExceedsLimit {
        /// Measured record bytes.
        record_bytes: u64,
        /// Configured `max_request_bytes`.
        max_request_bytes: u64,
    },
    /// Record admitted into the queue with updated counters and follow-up action.
    Accepted {
        /// Queue length after enqueue.
        new_queued_count: u64,
        /// Queue byte sum after enqueue.
        new_queued_bytes: u64,
        /// Scheduling action after enqueue.
        action: PostEnqueueAction,
    },
}

/// Evaluate the pure `SessionLogProcessor.onEmit` admission and scheduling
/// decision (`session-log.ts:76-104`).
pub fn decide_session_log_enqueue(
    state: SessionLogQueueState,
    record_bytes: u64,
    limits: &ResolvedSessionLogLimits,
) -> Result<EnqueueDecision, HarnessError> {
    limits.validate()?;

    if state.stopped {
        return Ok(EnqueueDecision::DroppedStopped);
    }
    if state.queued_count >= limits.max_queue_size {
        return Ok(EnqueueDecision::RejectedQueueFull);
    }
    if record_bytes > limits.max_request_bytes {
        return Ok(EnqueueDecision::RejectedExceedsLimit {
            record_bytes,
            max_request_bytes: limits.max_request_bytes,
        });
    }

    let new_queued_count = state.queued_count.checked_add(1).ok_or_else(|| {
        invalid_input(
            "queued_count + 1 within u64",
            format!("queued_count={}", state.queued_count),
            "harness-otel::decide_session_log_enqueue (session-log.ts:95)",
            "keep queued_count within max_queue_size",
        )
    })?;
    let new_queued_bytes = state.queued_bytes.checked_add(record_bytes).ok_or_else(|| {
        invalid_input(
            "queued_bytes + record_bytes within u64",
            "queued_bytes overflow",
            "harness-otel::decide_session_log_enqueue (session-log.ts:96)",
            "keep queued_bytes within u64",
        )
    })?;

    let action = if state.export_active {
        PostEnqueueAction::WaitForActiveExport
    } else if new_queued_count >= limits.max_export_batch_size
        || new_queued_bytes >= limits.max_request_bytes
    {
        PostEnqueueAction::FlushNow
    } else if !state.timer_scheduled {
        PostEnqueueAction::ScheduleTimer {
            delay_millis: limits.scheduled_delay_millis,
        }
    } else {
        PostEnqueueAction::KeepExistingTimer
    };

    Ok(EnqueueDecision::Accepted {
        new_queued_count,
        new_queued_bytes,
        action,
    })
}

/// Result of slicing one export batch prefix from the front of the session-log
/// queue (`session-log.ts:118-127`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DrainBatchPlan {
    /// Number of leading entries to splice (`0..=entry_bytes.len()`).
    pub count: usize,
    /// Cumulative serialized bytes of the spliced prefix (`<= limits.max_request_bytes`).
    pub bytes: u64,
}

/// Select the longest leading prefix of `entry_bytes` whose record count is
/// `<= limits.max_export_batch_size` and whose cumulative bytes are
/// `<= limits.max_request_bytes` (`session-log.ts:115-132`).
pub fn plan_session_log_drain_batch(
    entry_bytes: &[u64],
    limits: &ResolvedSessionLogLimits,
) -> Result<DrainBatchPlan, HarnessError> {
    limits.validate()?;
    if entry_bytes.len() > MAX_DRAIN_SCAN_ENTRIES {
        return Err(invalid_input(
            format!("entry_bytes.len() <= {MAX_DRAIN_SCAN_ENTRIES}"),
            format!("entry_bytes_len={}", entry_bytes.len()),
            "harness-otel::plan_session_log_drain_batch (session-log.ts:118)",
            "bound queued slice length within MAX_DRAIN_SCAN_ENTRIES",
        ));
    }

    let mut bytes: u64 = 0;
    let mut count: usize = 0;
    for &entry in entry_bytes {
        let count_u64 = u64::try_from(count).map_err(|_| {
            invalid_input(
                "count within u64",
                format!("count={count}"),
                "harness-otel::plan_session_log_drain_batch (session-log.ts:121)",
                "keep drain count within u64",
            )
        })?;
        if count_u64 == limits.max_export_batch_size {
            break;
        }
        let Some(next_bytes) = bytes.checked_add(entry) else {
            break;
        };
        if next_bytes > limits.max_request_bytes {
            break;
        }
        bytes = next_bytes;
        count = count.checked_add(1).ok_or_else(|| {
            invalid_input(
                "count + 1 within usize",
                "count overflow",
                "harness-otel::plan_session_log_drain_batch (session-log.ts:123)",
                "keep drain count within usize",
            )
        })?;
    }

    Ok(DrainBatchPlan { count, bytes })
}

// ---------------------------------------------------------------------------
// Event transport pure status & response-size checks (`event-transport.ts:34-41`)
// ---------------------------------------------------------------------------

/// Whether an HTTP status code is eligible for event-transport retry
/// (`429, 502, 503, 504`, `event-transport.ts:35`).
pub const fn is_event_transport_retryable_status(status_code: u16) -> bool {
    matches!(status_code, 429 | 502 | 503 | 504)
}

/// Whether downloaded response bytes exceed the 4 MiB OTLP response-body cap
/// (`transferred > 4 * 1024 * 1024`, `event-transport.ts:39`).
pub const fn is_event_transport_response_too_large(transferred_bytes: u64) -> bool {
    transferred_bytes > EVENT_TRANSPORT_MAX_RESPONSE_BYTES
}

/// Whether an HTTP status code is treated as an OTLP collector failure
/// (`statusCode >= 300`, `event-transport.ts:41`).
pub const fn is_event_transport_http_failure(status_code: u16) -> bool {
    status_code >= EVENT_TRANSPORT_FAILURE_STATUS_MIN
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    const VALID_UUID: &str = "550e8400-e29b-41d4-a716-446655440000";

    fn sample_event(seq: u64, time: u64) -> SessionLogBatchEvent {
        SessionLogBatchEvent {
            seq,
            time,
            envelope: JsonValue::object([
                ("type", JsonValue::String("turn/start".to_string())),
                ("seq", JsonValue::Int(i64::try_from(seq).unwrap())),
                ("time", JsonValue::Int(i64::try_from(time).unwrap())),
                (
                    "data",
                    JsonValue::object([("turn", JsonValue::Int(1))]),
                ),
            ]),
        }
    }

    fn sample_batch(events: Vec<SessionLogBatchEvent>) -> SessionLogBatch {
        let after_seq = events
            .first()
            .map(|e| i64::try_from(e.seq).unwrap() - 1)
            .unwrap_or(-1);
        let through_seq = events.last().map(|e| e.seq).unwrap_or(0);
        SessionLogBatch {
            session_id: SessionId::new("synthetic-session").unwrap(),
            format_version: 4,
            after_seq,
            through_seq,
            environment: None,
            batch_id: VALID_UUID.to_string(),
            purpose: "conversation".to_string(),
            events,
            severity: None,
            cwd: None,
            parent_session_id: None,
            seed_length: None,
            created_at: None,
            origin: None,
            delegation_depth: None,
            agent_preset: None,
            model_name: None,
            thinking_effort: None,
        }
    }

    #[test]
    fn declared_caps_is_empty() {
        assert!(declared_caps().is_empty());
    }

    #[test]
    fn shell_implementation_ten_values_round_trip() {
        let expected = [
            (ShellImplementation::GnuBash, "gnu-bash"),
            (ShellImplementation::Zsh, "zsh"),
            (ShellImplementation::Dash, "dash"),
            (ShellImplementation::BusyboxAsh, "busybox-ash"),
            (ShellImplementation::Fish, "fish"),
            (ShellImplementation::Mksh, "mksh"),
            (ShellImplementation::Pwsh5, "pwsh-5"),
            (ShellImplementation::Pwsh6, "pwsh-6"),
            (ShellImplementation::Pwsh7, "pwsh-7"),
            (ShellImplementation::Other, "other"),
        ];
        assert_eq!(ShellImplementation::ALL.len(), 10);
        for (variant, wire) in expected {
            assert_eq!(variant.as_str(), wire);
            assert_eq!(variant.to_string(), wire);
            assert_eq!(ShellImplementation::parse(wire), Some(variant));
        }
        assert_eq!(ShellImplementation::parse("sh"), None);
        assert_eq!(ShellImplementation::parse("pwsh-8"), None);
        assert_eq!(ShellImplementation::parse(""), None);
    }

    #[test]
    fn sandbox_vocabulary_round_trip() {
        assert_eq!(SandboxMode::ALL.len(), 3);
        for (v, s) in [
            (SandboxMode::ReadOnly, "read-only"),
            (SandboxMode::WorkspaceWrite, "workspace-write"),
            (SandboxMode::DangerFullAccess, "danger-full-access"),
        ] {
            assert_eq!(v.as_str(), s);
            assert_eq!(SandboxMode::parse(s), Some(v));
            assert_eq!(v.to_string(), s);
        }
        assert_eq!(SandboxMode::parse("other"), None);

        assert_eq!(SandboxRunner::ALL.len(), 4);
        for (v, s) in [
            (SandboxRunner::Bwrap, "bwrap"),
            (SandboxRunner::Landlock, "landlock"),
            (SandboxRunner::Seatbelt, "seatbelt"),
            (SandboxRunner::WindowsAcl, "windows-acl"),
        ] {
            assert_eq!(v.as_str(), s);
            assert_eq!(SandboxRunner::parse(s), Some(v));
            assert_eq!(v.to_string(), s);
        }
        assert_eq!(SandboxRunner::parse("docker"), None);

        assert_eq!(SandboxEnforcement::ALL.len(), 2);
        for (v, s) in [
            (SandboxEnforcement::Full, "full"),
            (SandboxEnforcement::Partial, "partial"),
        ] {
            assert_eq!(v.as_str(), s);
            assert_eq!(SandboxEnforcement::parse(s), Some(v));
            assert_eq!(v.to_string(), s);
        }
        assert_eq!(SandboxEnforcement::parse("none"), None);
    }

    #[test]
    fn execution_environment_snapshot_defaults_all_optional() {
        let empty = ExecutionEnvironmentSnapshot::default();
        assert_eq!(empty.shell_impl, None);
        assert_eq!(empty.shell_version, None);
        assert_eq!(empty.sandbox_mode, None);
        assert_eq!(empty.sandbox_runner, None);
        assert_eq!(empty.sandbox_enforcement, None);
    }

    #[test]
    fn implementation_from_executable_matches_upstream_cases() {
        let cases = [
            ("/bin/bash", Some(ShellImplementation::GnuBash)),
            ("/opt/homebrew/bin/bash", Some(ShellImplementation::GnuBash)),
            ("/bin/zsh", Some(ShellImplementation::Zsh)),
            ("/bin/dash", Some(ShellImplementation::Dash)),
            ("/bin/ash", Some(ShellImplementation::BusyboxAsh)),
            ("/bin/busybox", Some(ShellImplementation::BusyboxAsh)),
            ("/usr/bin/fish", Some(ShellImplementation::Fish)),
            ("/bin/mksh", Some(ShellImplementation::Mksh)),
            (
                "C:\\Program Files\\Git\\bin\\BASH.EXE",
                Some(ShellImplementation::GnuBash),
            ),
            ("C:\\Program Files\\PowerShell\\7\\pwsh.exe", None),
            ("sh", None),
            ("", None),
            ("/bin/bash/", None),
            ("bash.exe.exe", None),
            ("中文/目录/zsh.ExE", Some(ShellImplementation::Zsh)),
            ("中文", None),
        ];
        for (exe, expected) in cases {
            assert_eq!(implementation_from_executable(exe), expected, "exe={exe}");
        }
        let huge = format!("/{}", "a".repeat(MAX_PATH_BYTES));
        assert_eq!(implementation_from_executable(&huge), None);
    }

    #[test]
    fn parse_shell_probe_output_matches_upstream_and_priority() {
        let cases = [
            (
                "GNU bash, version 5.2.21(1)-release (x86_64-pc-linux-gnu)",
                Some(ShellImplementation::GnuBash),
                Some("5.2.21"),
            ),
            (
                "GNU bash, version 3.2.57(1)-release (arm-apple-darwin23)",
                Some(ShellImplementation::GnuBash),
                Some("3.2.57"),
            ),
            (
                "BusyBox v1.36.1 (2024-06-10 07:11:47 UTC) multi-call binary.",
                Some(ShellImplementation::BusyboxAsh),
                Some("1.36.1"),
            ),
            (
                "prefix text BusyBox v1.35 (embedded)",
                Some(ShellImplementation::BusyboxAsh),
                Some("1.35"),
            ),
            (
                "zsh 5.9 (x86_64-apple-darwin23.0)",
                Some(ShellImplementation::Zsh),
                Some("5.9"),
            ),
            (
                "fish, version 3.7.1",
                Some(ShellImplementation::Fish),
                Some("3.7.1"),
            ),
            (
                "mksh @(#)MIRBSD KSH R59 2020/10/31",
                Some(ShellImplementation::Mksh),
                Some("R59"),
            ),
            ("7.4.6", Some(ShellImplementation::Pwsh7), Some("7.4.6")),
            ("v7.4.6   \r\n", Some(ShellImplementation::Pwsh7), Some("7.4.6")),
            (
                "5.1.22621.4249",
                Some(ShellImplementation::Pwsh5),
                Some("5.1.22621.4249"),
            ),
            ("6.2.7", Some(ShellImplementation::Pwsh6), Some("6.2.7")),
            ("8.0.0", Some(ShellImplementation::Other), Some("8.0.0")),
            ("dash: Illegal option -", None, None),
            ("", None, None),
            ("7", None, None),
            ("1.2.3.4.5", None, None),
            ("中文输出\nemoji 😀", None, None),
        ];
        for (input, want_impl, want_ver) in cases {
            let parsed = parse_shell_probe_output(input).unwrap();
            assert_eq!(parsed.shell_impl, want_impl, "input={input:?}");
            assert_eq!(parsed.shell_version.as_deref(), want_ver, "input={input:?}");
        }

        // Priority: gnu-bash > busybox > zsh > fish > mksh > pwsh
        let combined = "7.4.6\nmksh MIRBSD KSH R59\nfish, version 3.7.1\nzsh 5.9\nBusyBox v1.36.1\nGNU bash, version 5.2.21\n";
        let p1 = parse_shell_probe_output(combined).unwrap();
        assert_eq!(p1.shell_impl, Some(ShellImplementation::GnuBash));

        let no_bash = "7.4.6\nmksh MIRBSD KSH R59\nfish, version 3.7.1\nzsh 5.9\nBusyBox v1.36.1\n";
        let p2 = parse_shell_probe_output(no_bash).unwrap();
        assert_eq!(p2.shell_impl, Some(ShellImplementation::BusyboxAsh));

        let no_bb = "7.4.6\nmksh MIRBSD KSH R59\nfish, version 3.7.1\nzsh 5.9\n";
        let p3 = parse_shell_probe_output(no_bb).unwrap();
        assert_eq!(p3.shell_impl, Some(ShellImplementation::Zsh));

        let no_zsh = "7.4.6\nmksh MIRBSD KSH R59\nfish, version 3.7.1\n";
        let p4 = parse_shell_probe_output(no_zsh).unwrap();
        assert_eq!(p4.shell_impl, Some(ShellImplementation::Fish));

        let no_fish = "7.4.6\nmksh MIRBSD KSH R59\n";
        let p5 = parse_shell_probe_output(no_fish).unwrap();
        assert_eq!(p5.shell_impl, Some(ShellImplementation::Mksh));

        // Fail-closed over byte limit
        let huge = "x".repeat(MAX_PROBE_PARSE_BYTES + 1);
        let err = parse_shell_probe_output(&huge).unwrap_err();
        assert_eq!(err.code, ErrorCode::InvalidInput);
    }

    #[test]
    fn is_absolute_executable_and_probe_argv_and_merge() {
        assert!(is_absolute_executable("/bin/bash"));
        assert!(is_absolute_executable("C:\\Windows\\pwsh.exe"));
        assert!(is_absolute_executable("c:/tools/bash.exe"));
        assert!(is_absolute_executable("\\\\server\\share\\pwsh.exe"));
        assert!(!is_absolute_executable("bash"));
        assert!(!is_absolute_executable("C:relative.exe"));
        assert!(!is_absolute_executable("\\single-leading"));
        assert!(!is_absolute_executable(""));
        assert!(!is_absolute_executable("中文/bash"));
        let huge_abs = format!("/{}", "a".repeat(MAX_PATH_BYTES));
        assert!(!is_absolute_executable(&huge_abs));

        assert_eq!(
            probe_shell_argv(ShellDialect::Bash, "/usr/bin/bash").unwrap(),
            vec!["/usr/bin/bash", "--version"]
        );
        assert_eq!(
            probe_shell_argv(ShellDialect::Pwsh, "C:\\pwsh.exe").unwrap(),
            vec![
                "C:\\pwsh.exe",
                "-NoLogo",
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                "$PSVersionTable.PSVersion.ToString()",
            ]
        );
        assert_eq!(
            probe_shell_argv(ShellDialect::Bash, "").unwrap_err().code,
            ErrorCode::InvalidInput
        );
        assert_eq!(
            probe_shell_argv(ShellDialect::Bash, &huge_abs)
                .unwrap_err()
                .code,
            ErrorCode::InvalidInput
        );

        // Nonzero exit ignores output, keeps executable classification, omits version
        let nonzero = resolve_shell_probe_result(
            "/bin/bash",
            Some(2),
            "GNU bash, version 9.9.9(1)-release\n",
            "",
        )
        .unwrap();
        assert_eq!(nonzero.shell_impl, Some(ShellImplementation::GnuBash));
        assert_eq!(nonzero.shell_version, None);

        // Signal/None exit ignores output too
        let signaled = resolve_shell_probe_result(
            "/bin/zsh",
            None,
            "GNU bash, version 9.9.9(1)-release\n",
            "",
        )
        .unwrap();
        assert_eq!(signaled.shell_impl, Some(ShellImplementation::Zsh));
        assert_eq!(signaled.shell_version, None);

        // Stderr parsed output overrides executable name
        let stderr_override =
            resolve_shell_probe_result("/bin/dash", Some(0), "", "fish, version 3.7.1\n").unwrap();
        assert_eq!(stderr_override.shell_impl, Some(ShellImplementation::Fish));
        assert_eq!(stderr_override.shell_version.as_deref(), Some("3.7.1"));

        // Unknown output and unknown name -> empty facts
        let empty =
            resolve_shell_probe_result("/opt/weird-shell", Some(0), "unknown\n", "").unwrap();
        assert_eq!(empty.shell_impl, None);
        assert_eq!(empty.shell_version, None);

        // Oversized combined output on exit 0 fails closed
        let half = "a".repeat(MAX_PROBE_PARSE_BYTES / 2 + 1);
        let err = resolve_shell_probe_result("/bin/bash", Some(0), &half, &half).unwrap_err();
        assert_eq!(err.code, ErrorCode::InvalidInput);
    }

    #[test]
    fn otel_config_defaults_and_bounds() {
        let def = resolve_otel_config(&OTelConfigInput::default()).unwrap();
        assert_eq!(def.probe_timeout_ms, 5_000);
        assert_eq!(def.probe_max_output_bytes, 4_096);
        assert_eq!(def.probe_retry_interval_ms, 30_000);

        let max_valid = resolve_otel_config(&OTelConfigInput {
            probe_timeout_ms: Some(2_147_483_647),
            probe_max_output_bytes: Some(MAX_SAFE_INTEGER),
            probe_retry_interval_ms: Some(2_147_483_647),
        })
        .unwrap();
        assert_eq!(max_valid.probe_timeout_ms, 2_147_483_647);
        assert_eq!(max_valid.probe_max_output_bytes, MAX_SAFE_INTEGER);
        assert_eq!(max_valid.probe_retry_interval_ms, 2_147_483_647);

        for bad in [
            OTelConfigInput {
                probe_timeout_ms: Some(0),
                ..Default::default()
            },
            OTelConfigInput {
                probe_timeout_ms: Some(2_147_483_648),
                ..Default::default()
            },
            OTelConfigInput {
                probe_max_output_bytes: Some(0),
                ..Default::default()
            },
            OTelConfigInput {
                probe_max_output_bytes: Some(MAX_SAFE_INTEGER + 1),
                ..Default::default()
            },
            OTelConfigInput {
                probe_retry_interval_ms: Some(0),
                ..Default::default()
            },
            OTelConfigInput {
                probe_retry_interval_ms: Some(2_147_483_648),
                ..Default::default()
            },
        ] {
            assert_eq!(
                resolve_otel_config(&bad).unwrap_err().code,
                ErrorCode::InvalidInput
            );
        }
    }

    #[test]
    fn session_log_limits_defaults_and_bounds() {
        let def = resolve_session_log_limits(&SessionLogLimitsInput::default()).unwrap();
        assert_eq!(def.max_request_bytes, SESSION_LOG_MAX_REQUEST_BYTES);
        assert_eq!(def.max_queue_size, 2_048);
        assert_eq!(def.max_export_batch_size, 512);
        assert_eq!(def.scheduled_delay_millis, 1_000);
        assert_eq!(def.export_timeout_millis, 30_000);

        // Reject invalid max_request_bytes
        for bad_req in [0, SESSION_LOG_MAX_REQUEST_BYTES + 1, u64::MAX] {
            let err = resolve_session_log_limits(&SessionLogLimitsInput {
                max_request_bytes: Some(bad_req),
                processor: None,
            })
            .unwrap_err();
            assert_eq!(err.code, ErrorCode::InvalidInput);
        }

        // Reject invalid processor fields
        for bad_proc in [
            SessionLogProcessorOptions {
                max_queue_size: Some(0),
                ..Default::default()
            },
            SessionLogProcessorOptions {
                max_queue_size: Some(2_147_483_648),
                ..Default::default()
            },
            SessionLogProcessorOptions {
                max_export_batch_size: Some(0),
                ..Default::default()
            },
            SessionLogProcessorOptions {
                max_export_batch_size: Some(2_147_483_648),
                ..Default::default()
            },
            SessionLogProcessorOptions {
                scheduled_delay_millis: Some(0),
                ..Default::default()
            },
            SessionLogProcessorOptions {
                scheduled_delay_millis: Some(2_147_483_648),
                ..Default::default()
            },
            SessionLogProcessorOptions {
                export_timeout_millis: Some(0),
                ..Default::default()
            },
            SessionLogProcessorOptions {
                export_timeout_millis: Some(2_147_483_648),
                ..Default::default()
            },
            // batch > queue (explicit)
            SessionLogProcessorOptions {
                max_queue_size: Some(1),
                max_export_batch_size: Some(2),
                ..Default::default()
            },
            // default batch 512 > explicit queue 100
            SessionLogProcessorOptions {
                max_queue_size: Some(100),
                ..Default::default()
            },
        ] {
            let err = resolve_session_log_limits(&SessionLogLimitsInput {
                max_request_bytes: None,
                processor: Some(bad_proc),
            })
            .unwrap_err();
            assert_eq!(err.code, ErrorCode::InvalidInput);
        }
    }

    #[test]
    fn session_log_batch_validation_and_projection_order() {
        let mut batch = sample_batch(vec![
            sample_event(0, 1_800_000_000_000),
            sample_event(1, 1_800_000_000_005),
        ]);
        batch.cwd = Some("/tmp/secret-cwd".to_string());
        batch.parent_session_id = Some("parent-1".to_string());
        batch.seed_length = Some(7);
        batch.created_at = Some(1_799_999_999_000);
        batch.origin = Some(SessionOrigin::Subagent);
        batch.delegation_depth = Some(2);
        batch.agent_preset = Some("coder".to_string());
        batch.model_name = Some("deepseek-reasoner".to_string());
        batch.thinking_effort = Some("high".to_string());
        batch.environment = Some(vec![
            (
                "os_name".to_string(),
                EnvironmentAttrValue::String("linux".to_string()),
            ),
            ("cpu_logical_count".to_string(), EnvironmentAttrValue::Int(8)),
        ]);

        let projected = project_session_log_batch(&batch).unwrap();
        assert_eq!(projected.event_name, "session-log");
        assert_eq!(projected.timestamp, 1_800_000_000_005);
        assert_eq!(projected.observed_timestamp, 1_800_000_000_005);
        assert_eq!(projected.severity, OTelSeverity::Info);
        assert_eq!(projected.severity_text, "INFO");
        assert!(projected.body.starts_with("{\"events\":["));
        assert!(projected.body.ends_with("]}"));

        let keys: Vec<&str> = projected.attributes.iter().map(|(k, _)| k.as_str()).collect();
        assert_eq!(
            keys,
            vec![
                "session.id",
                "session.format_version",
                "session.cwd",
                "session.parent_id",
                "session.seed_length",
                "session.created_at",
                "session.origin",
                "session.delegation_depth",
                "session.agent_preset",
                "model_name",
                "thinking_effort",
                "os_name",
                "cpu_logical_count",
                "delivery.batch_id",
                "delivery.after_seq",
                "delivery.through_seq",
                "delivery.event_count",
                "delivery.purpose",
            ]
        );
        assert_eq!(projected.attributes[13].1, OTelEventScalar::String(VALID_UUID.to_string()));
        assert_eq!(projected.attributes[14].1, OTelEventScalar::Int(-1));
        assert_eq!(projected.attributes[15].1, OTelEventScalar::Int(1));
        assert_eq!(projected.attributes[16].1, OTelEventScalar::Int(2));
        assert_eq!(
            projected.attributes[17].1,
            OTelEventScalar::String("conversation".to_string())
        );

        // Minimal batch omits all optional attributes (7 required keys only, matches upstream spec)
        let minimal = sample_batch(vec![sample_event(1025, 1_800_000_000_001)]);
        let min_proj = project_session_log_batch(&minimal).unwrap();
        let min_keys: Vec<&str> = min_proj.attributes.iter().map(|(k, _)| k.as_str()).collect();
        assert_eq!(
            min_keys,
            vec![
                "session.id",
                "session.format_version",
                "delivery.batch_id",
                "delivery.after_seq",
                "delivery.through_seq",
                "delivery.event_count",
                "delivery.purpose",
            ]
        );
        assert_eq!(min_proj.attributes[3].1, OTelEventScalar::Int(1024));
    }

    #[test]
    fn session_log_batch_validation_rejects_holes_invalid_uuid_and_overflow() {
        // Empty events
        let empty = sample_batch(vec![]);
        assert_eq!(
            validate_session_log_batch(&empty).unwrap_err().code,
            ErrorCode::InvalidInput
        );

        // Hole in seq (1, 3)
        let mut hole = sample_batch(vec![sample_event(1, 100), sample_event(3, 101)]);
        hole.after_seq = 0;
        hole.through_seq = 3;
        assert_eq!(
            validate_session_log_batch(&hole).unwrap_err().code,
            ErrorCode::SequenceMismatch
        );

        // Wrong through_seq
        let mut bad_through = sample_batch(vec![sample_event(1, 100)]);
        bad_through.through_seq = 2;
        assert_eq!(
            validate_session_log_batch(&bad_through).unwrap_err().code,
            ErrorCode::SequenceMismatch
        );

        // after_seq < -1
        let mut bad_after = sample_batch(vec![sample_event(0, 100)]);
        bad_after.after_seq = -2;
        assert_eq!(
            validate_session_log_batch(&bad_after).unwrap_err().code,
            ErrorCode::InvalidInput
        );

        // Invalid batch_id UUID
        let mut bad_uuid = sample_batch(vec![sample_event(0, 100)]);
        bad_uuid.batch_id = "not-a-uuid".to_string();
        assert_eq!(
            validate_session_log_batch(&bad_uuid).unwrap_err().code,
            ErrorCode::InvalidId
        );

        // Blank purpose
        let mut bad_purpose = sample_batch(vec![sample_event(0, 100)]);
        bad_purpose.purpose = "   ".to_string();
        assert_eq!(
            validate_session_log_batch(&bad_purpose).unwrap_err().code,
            ErrorCode::InvalidInput
        );

        // Unsafe format_version
        let mut bad_fmt = sample_batch(vec![sample_event(0, 100)]);
        bad_fmt.format_version = MAX_SAFE_INTEGER + 1;
        assert_eq!(
            validate_session_log_batch(&bad_fmt).unwrap_err().code,
            ErrorCode::InvalidInput
        );

        // Non-finite environment float
        let mut bad_env = sample_batch(vec![sample_event(0, 100)]);
        bad_env.environment = Some(vec![(
            "ratio".to_string(),
            EnvironmentAttrValue::Float(f64::NAN),
        )]);
        assert_eq!(
            validate_session_log_batch(&bad_env).unwrap_err().code,
            ErrorCode::InvalidInput
        );

        // Duplicate environment keys
        let mut dup_env = sample_batch(vec![sample_event(0, 100)]);
        dup_env.environment = Some(vec![
            ("os_name".to_string(), EnvironmentAttrValue::String("linux".to_string())),
            ("os_name".to_string(), EnvironmentAttrValue::String("macos".to_string())),
        ]);
        assert_eq!(
            validate_session_log_batch(&dup_env).unwrap_err().code,
            ErrorCode::InvalidInput
        );

        // Custom severity Error
        let mut err_batch = sample_batch(vec![sample_event(0, 100)]);
        err_batch.severity = Some(OTelSeverity::Error);
        let projected = project_session_log_batch(&err_batch).unwrap();
        assert_eq!(projected.severity, OTelSeverity::Error);
        assert_eq!(projected.severity_text, "ERROR");
    }

    #[test]
    fn event_record_validation_severity_and_nested_attributes() {
        let mut attrs = BTreeMap::new();
        attrs.insert(
            "action".to_string(),
            OTelEventAttributeValue::Scalar(OTelEventScalar::String("submit".to_string())),
        );
        let mut nested = BTreeMap::new();
        nested.insert("ok".to_string(), OTelEventScalar::Bool(true));
        nested.insert("ms".to_string(), OTelEventScalar::Int(42));
        attrs.insert("meta".to_string(), OTelEventAttributeValue::Map(nested));

        let record = OTelEventRecord {
            event_name: "ui.click".to_string(),
            body: "User clicked submit".to_string(),
            timestamp: 1_800_000_000_000,
            severity: None,
            attributes: Some(attrs),
        };
        let resolved = resolve_event_record(&record, 1_800_000_000_010).unwrap();
        assert_eq!(resolved.severity, OTelSeverity::Info);
        assert_eq!(resolved.severity_text, "INFO");
        assert_eq!(resolved.observed_timestamp, 1_800_000_000_010);

        let warn_record = OTelEventRecord {
            severity: Some(OTelSeverity::Warn),
            ..record.clone()
        };
        assert_eq!(
            resolve_event_record(&warn_record, 1_800_000_000_010)
                .unwrap()
                .severity_text,
            "WARN"
        );

        // Blank event_name / body / unsafe timestamp rejected
        let mut blank_name = record.clone();
        blank_name.event_name = " \t ".to_string();
        assert_eq!(
            validate_event_record(&blank_name).unwrap_err().code,
            ErrorCode::InvalidInput
        );

        let mut blank_body = record.clone();
        blank_body.body = "".to_string();
        assert_eq!(
            validate_event_record(&blank_body).unwrap_err().code,
            ErrorCode::InvalidInput
        );

        let mut bad_ts = record.clone();
        bad_ts.timestamp = MAX_SAFE_INTEGER + 1;
        assert_eq!(
            validate_event_record(&bad_ts).unwrap_err().code,
            ErrorCode::InvalidInput
        );

        // JSON conversion accepts scalar & 1-level map, rejects depth-2 & array & null
        assert!(OTelEventAttributeValue::from_json(&JsonValue::Bool(true)).is_ok());
        let one_level = JsonValue::object([("k", JsonValue::Int(1))]);
        assert!(OTelEventAttributeValue::from_json(&one_level).is_ok());

        let two_level = JsonValue::object([("nested", JsonValue::object([("a", JsonValue::Int(1))]))]);
        assert_eq!(
            OTelEventAttributeValue::from_json(&two_level)
                .unwrap_err()
                .code,
            ErrorCode::InvalidInput
        );
        assert_eq!(
            OTelEventAttributeValue::from_json(&JsonValue::Array(vec![JsonValue::Int(1)]))
                .unwrap_err()
                .code,
            ErrorCode::InvalidInput
        );
        assert_eq!(
            OTelEventAttributeValue::from_json(&JsonValue::Null)
                .unwrap_err()
                .code,
            ErrorCode::InvalidInput
        );
    }

    #[test]
    fn session_log_queue_enqueue_and_drain_decisions() {
        let limits = resolve_session_log_limits(&SessionLogLimitsInput {
            max_request_bytes: Some(1_000),
            processor: Some(SessionLogProcessorOptions {
                max_queue_size: Some(4),
                max_export_batch_size: Some(2),
                scheduled_delay_millis: Some(1_000),
                export_timeout_millis: Some(30_000),
            }),
        })
        .unwrap();

        // Stopped -> drop
        let stopped = SessionLogQueueState {
            stopped: true,
            ..Default::default()
        };
        assert_eq!(
            decide_session_log_enqueue(stopped, 100, &limits).unwrap(),
            EnqueueDecision::DroppedStopped
        );

        // Queue full -> reject
        let full = SessionLogQueueState {
            queued_count: 4,
            queued_bytes: 400,
            ..Default::default()
        };
        assert_eq!(
            decide_session_log_enqueue(full, 100, &limits).unwrap(),
            EnqueueDecision::RejectedQueueFull
        );

        // Single record exceeds limit -> reject without truncation
        assert_eq!(
            decide_session_log_enqueue(SessionLogQueueState::default(), 1_001, &limits).unwrap(),
            EnqueueDecision::RejectedExceedsLimit {
                record_bytes: 1_001,
                max_request_bytes: 1_000,
            }
        );

        // First small record -> schedule timer
        assert_eq!(
            decide_session_log_enqueue(SessionLogQueueState::default(), 200, &limits).unwrap(),
            EnqueueDecision::Accepted {
                new_queued_count: 1,
                new_queued_bytes: 200,
                action: PostEnqueueAction::ScheduleTimer { delay_millis: 1_000 },
            }
        );

        // Reaches batch size -> flush now
        let one_queued = SessionLogQueueState {
            queued_count: 1,
            queued_bytes: 200,
            timer_scheduled: true,
            ..Default::default()
        };
        assert_eq!(
            decide_session_log_enqueue(one_queued, 200, &limits).unwrap(),
            EnqueueDecision::Accepted {
                new_queued_count: 2,
                new_queued_bytes: 400,
                action: PostEnqueueAction::FlushNow,
            }
        );

        // Reaches byte limit with 1 record -> flush now
        assert_eq!(
            decide_session_log_enqueue(SessionLogQueueState::default(), 1_000, &limits).unwrap(),
            EnqueueDecision::Accepted {
                new_queued_count: 1,
                new_queued_bytes: 1_000,
                action: PostEnqueueAction::FlushNow,
            }
        );

        // Export already active -> wait
        let active = SessionLogQueueState {
            export_active: true,
            ..Default::default()
        };
        assert_eq!(
            decide_session_log_enqueue(active, 1_000, &limits).unwrap(),
            EnqueueDecision::Accepted {
                new_queued_count: 1,
                new_queued_bytes: 1_000,
                action: PostEnqueueAction::WaitForActiveExport,
            }
        );

        // Checked arithmetic overflow on queued_bytes
        let overflow_state = SessionLogQueueState {
            queued_count: 1,
            queued_bytes: u64::MAX,
            ..Default::default()
        };
        assert_eq!(
            decide_session_log_enqueue(overflow_state, 1, &limits)
                .unwrap_err()
                .code,
            ErrorCode::InvalidInput
        );

        // Drain prefix slicing: byte cap, count cap, empty, and overflow safety
        assert_eq!(
            plan_session_log_drain_batch(&[], &limits).unwrap(),
            DrainBatchPlan { count: 0, bytes: 0 }
        );
        assert_eq!(
            plan_session_log_drain_batch(&[600, 500, 100], &limits).unwrap(),
            DrainBatchPlan {
                count: 1,
                bytes: 600,
            }
        );
        assert_eq!(
            plan_session_log_drain_batch(&[400, 600, 100], &limits).unwrap(),
            DrainBatchPlan {
                count: 2,
                bytes: 1_000,
            }
        );
        assert_eq!(
            plan_session_log_drain_batch(&[100, 100, 100], &limits).unwrap(),
            DrainBatchPlan {
                count: 2,
                bytes: 200,
            }
        );
        assert_eq!(
            plan_session_log_drain_batch(&[u64::MAX], &limits).unwrap(),
            DrainBatchPlan { count: 0, bytes: 0 }
        );
    }

    #[test]
    fn event_transport_constants_and_predicates() {
        assert!(!EVENT_TRANSPORT_FOLLOW_REDIRECT);
        assert_eq!(EVENT_TRANSPORT_RETRY_LIMIT, 5);
        assert_eq!(EVENT_TRANSPORT_RETRY_METHOD, "POST");
        assert_eq!(EVENT_TRANSPORT_RETRY_STATUS_CODES, [429, 502, 503, 504]);
        assert_eq!(EVENT_TRANSPORT_BACKOFF_LIMIT_MS, 5_000);
        assert_eq!(EVENT_TRANSPORT_MAX_RESPONSE_BYTES, 4 * 1024 * 1024);
        assert_eq!(EVENT_TRANSPORT_FAILURE_STATUS_MIN, 300);
        assert_eq!(OTLP_HTTP_LOG_EXPORTER_COMPONENT_TYPE, "otlp_http_log_exporter");

        for code in [429, 502, 503, 504] {
            assert!(is_event_transport_retryable_status(code));
        }
        for code in [200, 302, 400, 500] {
            assert!(!is_event_transport_retryable_status(code));
        }

        assert!(!is_event_transport_response_too_large(4 * 1024 * 1024));
        assert!(is_event_transport_response_too_large(4 * 1024 * 1024 + 1));

        assert!(!is_event_transport_http_failure(200));
        assert!(!is_event_transport_http_failure(299));
        assert!(is_event_transport_http_failure(300));
        assert!(is_event_transport_http_failure(302));
        assert!(is_event_transport_http_failure(500));
    }

    #[test]
    fn debug_redacts_cwd_body_paths_and_attribute_values() {
        let secret_cwd = "/home/alice/top-secret-repo";
        let secret_exe = "/opt/private-bin/secret-bash";
        let secret_body = "DO_NOT_LEAK_BODY_TEXT";
        let secret_attr = "DO_NOT_LEAK_ATTR_VALUE";

        let probe_opts = ShellProbeOptions {
            timeout_ms: 5_000,
            max_output_bytes: 4_096,
            cwd: secret_cwd.to_string(),
        };
        let probe_opts_dbg = format!("{probe_opts:?}");
        assert!(!probe_opts_dbg.contains(secret_cwd));
        assert!(probe_opts_dbg.contains("cwd_len"));

        let prog = ShellProgram {
            dialect: ShellDialect::Bash,
            executable: secret_exe.to_string(),
        };
        let prog_dbg = format!("{prog:?}");
        assert!(!prog_dbg.contains(secret_exe));
        assert!(prog_dbg.contains("executable_len"));

        let mut batch = sample_batch(vec![sample_event(0, 100)]);
        batch.cwd = Some(secret_cwd.to_string());
        batch.environment = Some(vec![(
            "secret_env".to_string(),
            EnvironmentAttrValue::String(secret_attr.to_string()),
        )]);
        let batch_dbg = format!("{batch:?}");
        assert!(!batch_dbg.contains(secret_cwd));
        assert!(!batch_dbg.contains(secret_attr));

        let projected = project_session_log_batch(&batch).unwrap();
        let proj_dbg = format!("{projected:?}");
        assert!(!proj_dbg.contains(secret_cwd));
        assert!(!proj_dbg.contains(secret_attr));
        assert!(!proj_dbg.contains("turn/start"));
        assert!(proj_dbg.contains("body_len"));
        assert!(proj_dbg.contains("attributes_len"));

        let mut attrs = BTreeMap::new();
        attrs.insert(
            "token".to_string(),
            OTelEventAttributeValue::Scalar(OTelEventScalar::String(secret_attr.to_string())),
        );
        let event = OTelEventRecord {
            event_name: "audit.event".to_string(),
            body: secret_body.to_string(),
            timestamp: 100,
            severity: Some(OTelSeverity::Warn),
            attributes: Some(attrs),
        };
        let event_dbg = format!("{event:?}");
        assert!(!event_dbg.contains(secret_body));
        assert!(!event_dbg.contains(secret_attr));
        assert!(event_dbg.contains("body_len"));
        assert!(event_dbg.contains("attributes_len"));

        let resolved = resolve_event_record(&event, 101).unwrap();
        let res_dbg = format!("{resolved:?}");
        assert!(!res_dbg.contains(secret_body));
        assert!(!res_dbg.contains(secret_attr));

        let scalar_dbg = format!("{:?}", OTelEventScalar::String(secret_attr.to_string()));
        assert!(!scalar_dbg.contains(secret_attr));
        let env_dbg = format!("{:?}", EnvironmentAttrValue::String(secret_attr.to_string()));
        assert!(!env_dbg.contains(secret_attr));
    }

    #[test]
    fn non_ascii_and_unicode_boundaries_do_not_panic() {
        let non_ascii_batch = SessionLogBatch {
            cwd: Some("/工作区/测试😀".to_string()),
            purpose: "会话记录".to_string(),
            events: vec![SessionLogBatchEvent {
                seq: 0,
                time: 1_800_000_000_000,
                envelope: JsonValue::object([
                    ("type", JsonValue::String("user/message".to_string())),
                    ("seq", JsonValue::Int(0)),
                    ("time", JsonValue::Int(1_800_000_000_000)),
                    ("data", JsonValue::String("中文\n\"quote\"\\path 😀".to_string())),
                ]),
            }],
            ..sample_batch(vec![sample_event(0, 1_800_000_000_000)])
        };
        let proj = project_session_log_batch(&non_ascii_batch).unwrap();
        assert!(proj.body.contains("中文"));
        assert!(proj.body.contains("😀"));

        // Non-ASCII in probe output with U+2028 line separator
        let u2028_probe = "前缀\u{2028}GNU bash, version 5.2.21(1)-release\u{2029}尾";
        let res = parse_shell_probe_output(u2028_probe).unwrap();
        assert_eq!(res.shell_impl, Some(ShellImplementation::GnuBash));
        assert_eq!(res.shell_version.as_deref(), Some("5.2.21"));

        // Non-ASCII UUID rejected cleanly
        assert!(!is_valid_uuid("中文中文中文中文-0000-0000-0000-000000000000"));
    }

    #[test]
    fn probe_edge_cases_mksh_greedy_zsh_ws_pwsh_major() {
        // mksh greedy .* takes rightmost valid MIRBSD KSH R<digits> on the line
        let mksh = parse_shell_probe_output("mksh MIRBSD KSH R57 and MIRBSD KSH R59 trailing").unwrap();
        assert_eq!(mksh.shell_impl, Some(ShellImplementation::Mksh));
        assert_eq!(mksh.shell_version.as_deref(), Some("R59"));

        // mksh without digits does not match
        let mksh_bad = parse_shell_probe_output("mksh MIRBSD KSH Rx").unwrap();
        assert_eq!(mksh_bad.shell_impl, None);

        // zsh with tab whitespace
        let zsh_tab = parse_shell_probe_output("zsh\t5.9.1 (linux)").unwrap();
        assert_eq!(zsh_tab.shell_impl, Some(ShellImplementation::Zsh));
        assert_eq!(zsh_tab.shell_version.as_deref(), Some("5.9.1"));

        // pwsh 2-part version and major 50 -> other
        let pwsh_two = parse_shell_probe_output("6.2").unwrap();
        assert_eq!(pwsh_two.shell_impl, Some(ShellImplementation::Pwsh6));
        assert_eq!(pwsh_two.shell_version.as_deref(), Some("6.2"));

        let pwsh_50 = parse_shell_probe_output("50.1.0").unwrap();
        assert_eq!(pwsh_50.shell_impl, Some(ShellImplementation::Other));
        assert_eq!(pwsh_50.shell_version.as_deref(), Some("50.1.0"));
    }

    #[test]
    fn bar_v2_caps_and_structured_error_fields() {
        // SessionLogBatch caps: oversized purpose, oversized cwd, too many environment attrs,
        // non-object envelope, envelope.seq mismatch, after_seq == MAX_SAFE_INTEGER_I64
        let mut big_purpose = sample_batch(vec![sample_event(0, 100)]);
        big_purpose.purpose = "p".repeat(MAX_PURPOSE_BYTES + 1);
        let err = validate_session_log_batch(&big_purpose).unwrap_err();
        assert_eq!(err.code, ErrorCode::InvalidInput);
        assert!(!err.expected.is_empty());
        assert!(!err.found.is_empty());
        assert!(!err.location.is_empty());
        assert!(!err.fix_hint.is_empty());

        let mut big_cwd = sample_batch(vec![sample_event(0, 100)]);
        big_cwd.cwd = Some(format!("/secret/{}", "a".repeat(MAX_PATH_BYTES)));
        let cwd_err = validate_session_log_batch(&big_cwd).unwrap_err();
        assert_eq!(cwd_err.code, ErrorCode::InvalidInput);
        assert!(!cwd_err.to_string().contains("/secret/"));

        let mut too_many_env = sample_batch(vec![sample_event(0, 100)]);
        too_many_env.environment = Some(
            (0..=MAX_ENVIRONMENT_ATTRS)
                .map(|i| (format!("k{i}"), EnvironmentAttrValue::Int(i as i64)))
                .collect(),
        );
        assert_eq!(
            validate_session_log_batch(&too_many_env).unwrap_err().code,
            ErrorCode::InvalidInput
        );

        let mut bad_envelope = sample_batch(vec![SessionLogBatchEvent {
            seq: 0,
            time: 100,
            envelope: JsonValue::String("not-an-object".to_string()),
        }]);
        assert_eq!(
            validate_session_log_batch(&bad_envelope).unwrap_err().code,
            ErrorCode::InvalidInput
        );

        bad_envelope.events = vec![SessionLogBatchEvent {
            seq: 0,
            time: 100,
            envelope: JsonValue::object([("seq", JsonValue::Int(99))]),
        }];
        assert_eq!(
            validate_session_log_batch(&bad_envelope).unwrap_err().code,
            ErrorCode::SequenceMismatch
        );

        let mut max_after = sample_batch(vec![sample_event(0, 100)]);
        max_after.after_seq = MAX_SAFE_INTEGER_I64;
        assert_eq!(
            validate_session_log_batch(&max_after).unwrap_err().code,
            ErrorCode::SequenceMismatch
        );

        // Event record caps: oversized event_name, oversized body, empty key, oversized key,
        // oversized attr string, non-finite float, too many attributes, too many nested attributes
        let base_event = OTelEventRecord {
            event_name: "ev".to_string(),
            body: "summary".to_string(),
            timestamp: 100,
            severity: None,
            attributes: None,
        };
        let mut big_name = base_event.clone();
        big_name.event_name = "n".repeat(MAX_EVENT_NAME_BYTES + 1);
        assert_eq!(
            validate_event_record(&big_name).unwrap_err().code,
            ErrorCode::InvalidInput
        );

        let mut big_body = base_event.clone();
        big_body.body = "b".repeat(MAX_EVENT_BODY_BYTES + 1);
        assert_eq!(
            validate_event_record(&big_body).unwrap_err().code,
            ErrorCode::InvalidInput
        );

        let mut empty_key_attrs = BTreeMap::new();
        empty_key_attrs.insert(
            "".to_string(),
            OTelEventAttributeValue::Scalar(OTelEventScalar::Int(1)),
        );
        let mut empty_key = base_event.clone();
        empty_key.attributes = Some(empty_key_attrs);
        assert_eq!(
            validate_event_record(&empty_key).unwrap_err().code,
            ErrorCode::InvalidInput
        );

        let mut big_str_attrs = BTreeMap::new();
        big_str_attrs.insert(
            "k".to_string(),
            OTelEventAttributeValue::Scalar(OTelEventScalar::String(
                "s".repeat(MAX_ATTR_STRING_BYTES + 1),
            )),
        );
        let mut big_str = base_event.clone();
        big_str.attributes = Some(big_str_attrs);
        assert_eq!(
            validate_event_record(&big_str).unwrap_err().code,
            ErrorCode::InvalidInput
        );

        let mut nan_attrs = BTreeMap::new();
        nan_attrs.insert(
            "f".to_string(),
            OTelEventAttributeValue::Scalar(OTelEventScalar::Float(f64::INFINITY)),
        );
        let mut nan_ev = base_event.clone();
        nan_ev.attributes = Some(nan_attrs);
        assert_eq!(
            validate_event_record(&nan_ev).unwrap_err().code,
            ErrorCode::InvalidInput
        );

        let too_many_top: BTreeMap<String, OTelEventAttributeValue> = (0..=MAX_EVENT_ATTRIBUTES)
            .map(|i| {
                (
                    format!("k{i}"),
                    OTelEventAttributeValue::Scalar(OTelEventScalar::Int(i as i64)),
                )
            })
            .collect();
        let mut top_ev = base_event.clone();
        top_ev.attributes = Some(too_many_top);
        assert_eq!(
            validate_event_record(&top_ev).unwrap_err().code,
            ErrorCode::InvalidInput
        );

        let too_many_nested: BTreeMap<String, OTelEventScalar> = (0..=MAX_NESTED_ATTRIBUTES)
            .map(|i| (format!("n{i}"), OTelEventScalar::Int(i as i64)))
            .collect();
        let mut nested_outer = BTreeMap::new();
        nested_outer.insert("m".to_string(), OTelEventAttributeValue::Map(too_many_nested));
        let mut nested_ev = base_event.clone();
        nested_ev.attributes = Some(nested_outer);
        assert_eq!(
            validate_event_record(&nested_ev).unwrap_err().code,
            ErrorCode::InvalidInput
        );

        // Queue keep existing timer & mutated invalid limits rejected fail-closed
        let limits = resolve_session_log_limits(&SessionLogLimitsInput {
            max_request_bytes: Some(1_000),
            processor: Some(SessionLogProcessorOptions {
                max_queue_size: Some(10),
                max_export_batch_size: Some(5),
                scheduled_delay_millis: Some(1_000),
                export_timeout_millis: Some(30_000),
            }),
        })
        .unwrap();
        let timer_armed = SessionLogQueueState {
            queued_count: 1,
            queued_bytes: 100,
            timer_scheduled: true,
            ..Default::default()
        };
        assert_eq!(
            decide_session_log_enqueue(timer_armed, 100, &limits).unwrap(),
            EnqueueDecision::Accepted {
                new_queued_count: 2,
                new_queued_bytes: 200,
                action: PostEnqueueAction::KeepExistingTimer,
            }
        );

        let bad_limits = ResolvedSessionLogLimits {
            max_request_bytes: 0,
            ..limits
        };
        assert_eq!(
            decide_session_log_enqueue(SessionLogQueueState::default(), 10, &bad_limits)
                .unwrap_err()
                .code,
            ErrorCode::InvalidInput
        );
        assert_eq!(
            plan_session_log_drain_batch(&[10], &bad_limits)
                .unwrap_err()
                .code,
            ErrorCode::InvalidInput
        );

        // Oversized drain slice rejected fail-closed
        let huge_drain = vec![1u64; MAX_DRAIN_SCAN_ENTRIES + 1];
        assert_eq!(
            plan_session_log_drain_batch(&huge_drain, &limits)
                .unwrap_err()
                .code,
            ErrorCode::InvalidInput
        );
    }

    #[test]
    fn enum_parse_and_display_helpers_round_trip() {
        for (sev, text) in [
            (OTelSeverity::Info, "INFO"),
            (OTelSeverity::Warn, "WARN"),
            (OTelSeverity::Error, "ERROR"),
        ] {
            assert_eq!(sev.severity_text(), text);
            assert_eq!(sev.to_string(), text);
            assert_eq!(OTelSeverity::parse(text), Some(sev));
        }
        assert_eq!(OTelSeverity::parse("DEBUG"), None);

        for (origin, wire) in [
            (SessionOrigin::Subagent, "subagent"),
            (SessionOrigin::Side, "side"),
            (SessionOrigin::Rewind, "rewind"),
        ] {
            assert_eq!(origin.as_str(), wire);
            assert_eq!(origin.to_string(), wire);
            assert_eq!(SessionOrigin::parse(wire), Some(origin));
        }
        assert_eq!(SessionOrigin::parse("other"), None);

        for (dialect, wire) in [(ShellDialect::Bash, "bash"), (ShellDialect::Pwsh, "pwsh")] {
            assert_eq!(dialect.as_str(), wire);
            assert_eq!(dialect.to_string(), wire);
            assert_eq!(ShellDialect::parse(wire), Some(dialect));
        }
        assert_eq!(ShellDialect::parse("cmd"), None);
    }
}
