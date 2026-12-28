//! Stdio MCP server configuration types and fail-closed schema validation.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/mcp/mcp-client/src/config.ts:17-69` (`DEFAULT_TOOL_CALL_TIMEOUT_MS`,
//!     `DEFAULT_CLOSE_TIMEOUT_MS`, `SERVER_NAME_PATTERN`, `StdioSchema`)
//!   - `upstream/dsh/packages/mcp/mcp-client/src/index.ts:52-87` (`StdioConfig`)
//!   - `upstream/dsh/packages/mcp/mcp-client/src/connection.ts:46` (`DEFAULT_MAX_INSTRUCTION_BYTES`)
//!   - `upstream/dsh/packages/util/timeout/src/index.ts:24` (`MAX_TIMER_DELAY_MS`)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/style.txt:36-46` (validated `StdioConfig` separates unvalidated input
//!     from resolved configuration; invalid states fail closed)
//!   - `upstream/blood-guide/packages.txt:103` & `AGENTS.md` §5, §6 (environment variable values
//!     are NEVER echoed into error messages)
//! - **Own design (`own-design`)**:
//!   - Implements the `stdio` configuration subset only; `streamable-http`, `oauth`, `url`,
//!     `headers`, `expandTemplates`, `reconnect`, `toolLoading`, and `catalogDescriptionMaxLength`
//!     are explicitly rejected fail-closed and recorded as deferred in `known_differences`.
//!   - Enforces `1..=MAX_TIMER_DELAY_MS` on `tool_call_timeout_ms` as well as `startup_timeout_ms`
//!     and `close_timeout_ms` so zero/overflow timeouts cannot silently pass validation.

use std::collections::BTreeMap;
use std::fmt;
use std::path::PathBuf;

use harness_exec::MAX_TIMER_DELAY_MS;
use harness_settings::SettingValue;

use crate::error::McpError;

/// Default timeout for individual MCP requests/tool calls in milliseconds
/// (`upstream/dsh/packages/mcp/mcp-client/src/config.ts:17`).
pub const DEFAULT_TOOL_CALL_TIMEOUT_MS: u64 = 60_000;

/// Default budget for transport closure and child process cleanup in milliseconds
/// (`upstream/dsh/packages/mcp/mcp-client/src/config.ts:20`).
pub const DEFAULT_CLOSE_TIMEOUT_MS: u64 = 5_000;

/// Default maximum UTF-8 byte length of attributed server instructions
/// (`upstream/dsh/packages/mcp/mcp-client/src/connection.ts:46`).
pub const DEFAULT_MAX_INSTRUCTION_BYTES: usize = 32_768;

/// Maximum length of `serverName` enforced by [`SERVER_NAME_PATTERN`]
/// (`upstream/dsh/packages/mcp/mcp-client/src/config.ts:26`).
pub const MAX_SERVER_NAME_LEN: usize = 32;

/// Canonical regex pattern for valid `serverName`
/// (`upstream/dsh/packages/mcp/mcp-client/src/config.ts:26`).
pub const SERVER_NAME_PATTERN: &str = "^[A-Za-z0-9_-]{1,32}$";

/// Discriminated transport selector (`StdioSchema.transport` in `config.ts:54`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum McpTransportKind {
    /// Child process speaking newline-delimited JSON-RPC 2.0 over stdin/stdout.
    Stdio,
}

impl McpTransportKind {
    /// Canonical wire string matching `config.ts:54`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Stdio => "stdio",
        }
    }
}

/// Returns `true` iff `name` matches [`SERVER_NAME_PATTERN`] (`^[A-Za-z0-9_-]{1,32}$`).
pub fn is_valid_server_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_SERVER_NAME_LEN
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// Validate `server_name` against [`SERVER_NAME_PATTERN`] (`config.ts:26`, `host.ts:69-71`).
pub fn validate_server_name(server_name: &str) -> Result<(), McpError> {
    if is_valid_server_name(server_name) {
        return Ok(());
    }
    Err(McpError::config_invalid(
        format!("serverName matching {SERVER_NAME_PATTERN}"),
        format!("invalid serverName (len={})", server_name.len()),
        "harness-mcp::config::validate_server_name (upstream: packages/mcp/mcp-client/src/config.ts:26)",
        "use 1..=32 ASCII characters from [A-Za-z0-9_-]",
    ))
}

/// Unvalidated stdio server configuration input before defaults and bounds checking
/// (`upstream/dsh/packages/mcp/mcp-client/src/config.ts:29-31`, `StdioConfigInput`).
///
/// Hand-written [`fmt::Debug`] redacts `env` values (printing only entry count and key names)
/// per `AGENTS.md` §5 and M2-batch10 Advisory A1.
#[derive(Clone, PartialEq, Eq)]
pub struct StdioConfigInput {
    /// Must be `"stdio"`.
    pub transport: String,
    /// Required stable local namespace matching `^[A-Za-z0-9_-]{1,32}$`.
    pub server_name: String,
    /// Required executable name or path (never shell-interpolated).
    pub command: String,
    /// Optional command arguments (default `[]`).
    pub args: Option<Vec<String>>,
    /// Optional extra environment variables merged on top of scrubbed parent env (default `{}`).
    pub env: Option<BTreeMap<String, String>>,
    /// Optional working directory string; empty string means inherit parent cwd (default `""`).
    pub cwd: Option<String>,
    /// Optional per-call timeout in ms (default `60_000`).
    pub tool_call_timeout_ms: Option<u64>,
    /// Optional startup handshake timeout in ms (must be `1..=MAX_TIMER_DELAY_MS` when `Some`).
    pub startup_timeout_ms: Option<u64>,
    /// Optional close/cleanup budget in ms (default `5_000`, must be `1..=MAX_TIMER_DELAY_MS`).
    pub close_timeout_ms: Option<u64>,
    /// Optional cap on attributed server instruction bytes (default `32_768`, must be `>= 1`).
    pub max_instruction_bytes: Option<usize>,
}

impl StdioConfigInput {
    /// Construct minimal required stdio config input (`transport="stdio"`, `server_name`, `command`).
    pub fn new(server_name: impl Into<String>, command: impl Into<String>) -> Self {
        Self {
            transport: McpTransportKind::Stdio.as_str().to_owned(),
            server_name: server_name.into(),
            command: command.into(),
            args: None,
            env: None,
            cwd: None,
            tool_call_timeout_ms: None,
            startup_timeout_ms: None,
            close_timeout_ms: None,
            max_instruction_bytes: None,
        }
    }
}

struct RedactedEnv<'a>(&'a BTreeMap<String, String>);

impl fmt::Debug for RedactedEnv<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let keys: Vec<&str> = self.0.keys().map(String::as_str).collect();
        f.debug_struct("RedactedEnv")
            .field("count", &self.0.len())
            .field("keys", &keys)
            .finish()
    }
}

impl fmt::Debug for StdioConfigInput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let redacted_env = self.env.as_ref().map(RedactedEnv);
        f.debug_struct("StdioConfigInput")
            .field("transport", &self.transport)
            .field("server_name", &self.server_name)
            .field("command", &self.command)
            .field("args", &self.args)
            .field("env", &redacted_env)
            .field("cwd", &self.cwd)
            .field("tool_call_timeout_ms", &self.tool_call_timeout_ms)
            .field("startup_timeout_ms", &self.startup_timeout_ms)
            .field("close_timeout_ms", &self.close_timeout_ms)
            .field("max_instruction_bytes", &self.max_instruction_bytes)
            .finish()
    }
}

/// Validated, resolved stdio MCP server configuration
/// (`upstream/dsh/packages/mcp/mcp-client/src/index.ts:52-87`, `StdioConfig`).
///
/// Hand-written [`fmt::Debug`] redacts `env` values (printing only entry count and key names)
/// per `AGENTS.md` §5 and M2-batch10 Advisory A1.
#[derive(Clone, PartialEq, Eq)]
pub struct StdioConfig {
    /// Always [`McpTransportKind::Stdio`].
    pub transport: McpTransportKind,
    /// Validated `serverName` matching `^[A-Za-z0-9_-]{1,32}$`.
    pub server_name: String,
    /// Non-empty executable path or bare `PATH` name.
    pub command: String,
    /// Arguments passed directly to the child process.
    pub args: Vec<String>,
    /// Extra environment entries merged over scrubbed parent env.
    pub env: BTreeMap<String, String>,
    /// Optional working directory (`None` when config `cwd` is empty `""`).
    pub cwd: Option<PathBuf>,
    /// Per-call timeout in milliseconds (`1..=MAX_TIMER_DELAY_MS`, default `60_000`).
    pub tool_call_timeout_ms: u64,
    /// Optional startup handshake budget in milliseconds (`1..=MAX_TIMER_DELAY_MS`).
    pub startup_timeout_ms: Option<u64>,
    /// Cleanup/close timeout budget in milliseconds (`1..=MAX_TIMER_DELAY_MS`, default `5_000`).
    pub close_timeout_ms: u64,
    /// Maximum UTF-8 bytes allowed for attributed server instructions (`>= 1`, default `32_768`).
    pub max_instruction_bytes: usize,
}

impl fmt::Debug for StdioConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StdioConfig")
            .field("transport", &self.transport)
            .field("server_name", &self.server_name)
            .field("command", &self.command)
            .field("args", &self.args)
            .field("env", &RedactedEnv(&self.env))
            .field("cwd", &self.cwd)
            .field("tool_call_timeout_ms", &self.tool_call_timeout_ms)
            .field("startup_timeout_ms", &self.startup_timeout_ms)
            .field("close_timeout_ms", &self.close_timeout_ms)
            .field("max_instruction_bytes", &self.max_instruction_bytes)
            .finish()
    }
}

impl StdioConfig {
    /// Validate and resolve [`StdioConfigInput`] into a [`StdioConfig`], failing closed on any
    /// invalid or unsupported field.
    pub fn resolve(input: StdioConfigInput) -> Result<Self, McpError> {
        if input.transport != "stdio" {
            let fix_hint = if input.transport == "streamable-http" {
                "streamable-http transport is deferred in M2-021; configure transport=\"stdio\""
            } else {
                "set transport to \"stdio\""
            };
            return Err(McpError::config_invalid(
                "transport == \"stdio\"",
                format!("unsupported transport (len={})", input.transport.len()),
                "harness-mcp::config::StdioConfig::resolve (upstream: packages/mcp/mcp-client/src/config.ts:54)",
                fix_hint,
            ));
        }

        validate_server_name(&input.server_name)?;

        if input.command.is_empty() || input.command.as_bytes().contains(&0) {
            return Err(McpError::config_invalid(
                "non-empty command without NUL bytes",
                format!("invalid command (len={})", input.command.len()),
                "harness-mcp::config::StdioConfig::resolve (upstream: packages/mcp/mcp-client/src/config.ts:56)",
                "provide a non-empty executable path or bare PATH name",
            ));
        }

        let args = input.args.unwrap_or_default();
        for (idx, arg) in args.iter().enumerate() {
            if arg.as_bytes().contains(&0) {
                return Err(McpError::config_invalid(
                    "argument string without NUL bytes",
                    format!("NUL byte in args[{idx}] (len={})", arg.len()),
                    "harness-mcp::config::StdioConfig::resolve (upstream: packages/mcp/mcp-client/src/config.ts:57)",
                    "remove embedded NUL bytes from command arguments",
                ));
            }
        }

        let env = input.env.unwrap_or_default();
        for (key, value) in &env {
            if key.is_empty() || key.contains('=') || key.as_bytes().contains(&0) {
                return Err(McpError::config_invalid(
                    "non-empty env key without '=' or NUL bytes",
                    format!("invalid env key (len={})", key.len()),
                    "harness-mcp::config::StdioConfig::resolve (upstream: packages/mcp/mcp-client/src/config.ts:58)",
                    "provide valid POSIX environment variable names in config.env",
                ));
            }
            if value.as_bytes().contains(&0) {
                return Err(McpError::config_invalid(
                    "env value without NUL bytes",
                    format!("NUL byte in env value for key `{key}` (value_len={})", value.len()),
                    "harness-mcp::config::StdioConfig::resolve (upstream: packages/mcp/mcp-client/src/config.ts:58)",
                    "remove embedded NUL bytes from environment variable values",
                ));
            }
        }

        let cwd_raw = input.cwd.unwrap_or_default();
        if cwd_raw.as_bytes().contains(&0) {
            return Err(McpError::config_invalid(
                "cwd without NUL bytes",
                format!("NUL byte in cwd (len={})", cwd_raw.len()),
                "harness-mcp::config::StdioConfig::resolve (upstream: packages/mcp/mcp-client/src/config.ts:59)",
                "provide a valid directory path or empty string for default cwd",
            ));
        }
        let cwd = if cwd_raw.is_empty() {
            None
        } else {
            Some(PathBuf::from(cwd_raw))
        };

        let tool_call_timeout_ms = input
            .tool_call_timeout_ms
            .unwrap_or(DEFAULT_TOOL_CALL_TIMEOUT_MS);
        validate_timer_ms(
            "toolCallTimeoutMs",
            tool_call_timeout_ms,
            "harness-mcp::config::StdioConfig::resolve (upstream: packages/mcp/mcp-client/src/config.ts:60)",
        )?;

        if let Some(startup_ms) = input.startup_timeout_ms {
            validate_timer_ms(
                "startupTimeoutMs",
                startup_ms,
                "harness-mcp::config::StdioConfig::resolve (upstream: packages/mcp/mcp-client/src/config.ts:61)",
            )?;
        }

        let close_timeout_ms = input.close_timeout_ms.unwrap_or(DEFAULT_CLOSE_TIMEOUT_MS);
        validate_timer_ms(
            "closeTimeoutMs",
            close_timeout_ms,
            "harness-mcp::config::StdioConfig::resolve (upstream: packages/mcp/mcp-client/src/config.ts:62)",
        )?;

        let max_instruction_bytes = input
            .max_instruction_bytes
            .unwrap_or(DEFAULT_MAX_INSTRUCTION_BYTES);
        if max_instruction_bytes == 0 {
            return Err(McpError::config_invalid(
                "maxInstructionBytes >= 1",
                "maxInstructionBytes == 0",
                "harness-mcp::config::StdioConfig::resolve (upstream: packages/mcp/mcp-client/src/config.ts:65)",
                "set maxInstructionBytes to a positive integer (default 32768)",
            ));
        }

        Ok(Self {
            transport: McpTransportKind::Stdio,
            server_name: input.server_name,
            command: input.command,
            args,
            env,
            cwd,
            tool_call_timeout_ms,
            startup_timeout_ms: input.startup_timeout_ms,
            close_timeout_ms,
            max_instruction_bytes,
        })
    }

    /// Parse and validate a [`StdioConfig`] from a JSON [`SettingValue`] object (fail-closed).
    ///
    /// Rejects unknown or deferred fields (such as `oauth`, `url`, `headers`, `expandTemplates`,
    /// `reconnect`, `toolLoading`) rather than silently ignoring them.
    pub fn from_setting_value(value: &SettingValue) -> Result<Self, McpError> {
        let map = value.as_object().ok_or_else(|| {
            McpError::config_invalid(
                "JSON object matching StdioSchema",
                format!("JSON {}", value.kind_name()),
                "harness-mcp::config::StdioConfig::from_setting_value (upstream: packages/mcp/mcp-client/src/config.ts:53-69)",
                "supply a JSON object with transport, serverName, and command fields",
            )
        })?;

        const ALLOWED_KEYS: [&str; 10] = [
            "transport",
            "serverName",
            "command",
            "args",
            "env",
            "cwd",
            "toolCallTimeoutMs",
            "startupTimeoutMs",
            "closeTimeoutMs",
            "maxInstructionBytes",
        ];

        for key in map.keys() {
            if !ALLOWED_KEYS.contains(&key.as_str()) {
                let fix_hint = match key.as_str() {
                    "oauth" | "url" | "headers" => {
                        "streamable-http and oauth fields are deferred in M2-021; remove them for stdio config"
                    }
                    "expandTemplates" | "failOnStartupError" | "reconnect" | "toolLoading"
                    | "catalogDescriptionMaxLength" => {
                        "supervisor/template/on-demand config fields are deferred in M2-021; use the core stdio fields"
                    }
                    _ => "remove unrecognized configuration keys from StdioConfig",
                };
                return Err(McpError::config_invalid(
                    format!("keys within {ALLOWED_KEYS:?}"),
                    format!("unexpected config key `{key}`"),
                    "harness-mcp::config::StdioConfig::from_setting_value (upstream: packages/mcp/mcp-client/src/config.ts:53-69)",
                    fix_hint,
                ));
            }
        }

        let transport = required_string(map, "transport")?;
        let server_name = required_string(map, "serverName")?;
        let command = required_string(map, "command")?;

        let args = match map.get("args") {
            None => None,
            Some(v) => {
                let arr = v.as_array().ok_or_else(|| {
                    McpError::config_invalid(
                        "array of strings for `args`",
                        format!("JSON {}", v.kind_name()),
                        "harness-mcp::config::StdioConfig::from_setting_value (upstream: packages/mcp/mcp-client/src/config.ts:57)",
                        "set `args` to an array of strings",
                    )
                })?;
                let mut out = Vec::with_capacity(arr.len());
                for (i, item) in arr.iter().enumerate() {
                    let s = item.as_str().ok_or_else(|| {
                        McpError::config_invalid(
                            format!("string at args[{i}]"),
                            format!("JSON {}", item.kind_name()),
                            "harness-mcp::config::StdioConfig::from_setting_value (upstream: packages/mcp/mcp-client/src/config.ts:57)",
                            "ensure every entry in `args` is a JSON string",
                        )
                    })?;
                    out.push(s.to_owned());
                }
                Some(out)
            }
        };

        let env = match map.get("env") {
            None => None,
            Some(v) => {
                let obj = v.as_object().ok_or_else(|| {
                    McpError::config_invalid(
                        "object mapping string keys to string values for `env`",
                        format!("JSON {}", v.kind_name()),
                        "harness-mcp::config::StdioConfig::from_setting_value (upstream: packages/mcp/mcp-client/src/config.ts:58)",
                        "set `env` to a JSON object of string values",
                    )
                })?;
                let mut out = BTreeMap::new();
                for (k, val) in obj {
                    let s = val.as_str().ok_or_else(|| {
                        McpError::config_invalid(
                            format!("string value for env key `{k}`"),
                            format!("JSON {}", val.kind_name()),
                            "harness-mcp::config::StdioConfig::from_setting_value (upstream: packages/mcp/mcp-client/src/config.ts:58)",
                            "ensure every entry in `env` is a JSON string",
                        )
                    })?;
                    out.insert(k.clone(), s.to_owned());
                }
                Some(out)
            }
        };

        let cwd = match map.get("cwd") {
            None => None,
            Some(v) => Some(
                v.as_str()
                    .ok_or_else(|| {
                        McpError::config_invalid(
                            "string for `cwd`",
                            format!("JSON {}", v.kind_name()),
                            "harness-mcp::config::StdioConfig::from_setting_value (upstream: packages/mcp/mcp-client/src/config.ts:59)",
                            "set `cwd` to a string path or empty string",
                        )
                    })?
                    .to_owned(),
            ),
        };

        let tool_call_timeout_ms = optional_u64(map, "toolCallTimeoutMs")?;
        let startup_timeout_ms = optional_u64(map, "startupTimeoutMs")?;
        let close_timeout_ms = optional_u64(map, "closeTimeoutMs")?;
        let max_instruction_bytes = match optional_u64(map, "maxInstructionBytes")? {
            None => None,
            Some(n) => Some(usize::try_from(n).map_err(|_| {
                McpError::config_invalid(
                    "maxInstructionBytes fitting in usize",
                    format!("out-of-range integer {n}"),
                    "harness-mcp::config::StdioConfig::from_setting_value (upstream: packages/mcp/mcp-client/src/config.ts:65)",
                    "set maxInstructionBytes to a reasonable positive integer",
                )
            })?),
        };

        Self::resolve(StdioConfigInput {
            transport,
            server_name,
            command,
            args,
            env,
            cwd,
            tool_call_timeout_ms,
            startup_timeout_ms,
            close_timeout_ms,
            max_instruction_bytes,
        })
    }
}

fn validate_timer_ms(field: &str, value: u64, location: &'static str) -> Result<(), McpError> {
    if value < 1 || value > MAX_TIMER_DELAY_MS {
        return Err(McpError::config_invalid(
            format!("{field} in 1..={MAX_TIMER_DELAY_MS}"),
            format!("{field}={value}"),
            location,
            format!("set {field} between 1 and {MAX_TIMER_DELAY_MS} ms"),
        ));
    }
    Ok(())
}

fn required_string(
    map: &BTreeMap<String, SettingValue>,
    field: &str,
) -> Result<String, McpError> {
    let val = map.get(field).ok_or_else(|| {
        McpError::config_invalid(
            format!("required string field `{field}`"),
            format!("missing field `{field}`"),
            "harness-mcp::config::StdioConfig::from_setting_value (upstream: packages/mcp/mcp-client/src/config.ts:53-56)",
            format!("provide a string value for `{field}`"),
        )
    })?;
    val.as_str().map(str::to_owned).ok_or_else(|| {
        McpError::config_invalid(
            format!("string for `{field}`"),
            format!("JSON {}", val.kind_name()),
            "harness-mcp::config::StdioConfig::from_setting_value (upstream: packages/mcp/mcp-client/src/config.ts:53-56)",
            format!("set `{field}` to a JSON string"),
        )
    })
}

fn optional_u64(
    map: &BTreeMap<String, SettingValue>,
    field: &str,
) -> Result<Option<u64>, McpError> {
    let Some(val) = map.get(field) else {
        return Ok(None);
    };
    let Some(n) = val.as_i64() else {
        return Err(McpError::config_invalid(
            format!("positive integer for `{field}`"),
            format!("JSON {}", val.kind_name()),
            "harness-mcp::config::StdioConfig::from_setting_value (upstream: packages/mcp/mcp-client/src/config.ts:60-65)",
            format!("set `{field}` to a positive integer"),
        ));
    };
    if n < 0 {
        return Err(McpError::config_invalid(
            format!("positive integer for `{field}`"),
            format!("negative integer {n}"),
            "harness-mcp::config::StdioConfig::from_setting_value (upstream: packages/mcp/mcp-client/src/config.ts:60-65)",
            format!("set `{field}` to a positive integer"),
        ));
    }
    Ok(Some(n as u64))
}

#[cfg(test)]
mod tests {
    use super::*;
    use harness_types::ErrorCode;

    #[test]
    fn server_name_pattern_matches_upstream_bounds() {
        assert!(is_valid_server_name("a"));
        assert!(is_valid_server_name("mcp_server-01"));
        assert!(is_valid_server_name(&"a".repeat(32)));

        assert!(!is_valid_server_name(""));
        assert!(!is_valid_server_name(&"a".repeat(33)));
        assert!(!is_valid_server_name("bad.name"));
        assert!(!is_valid_server_name("bad/name"));
        assert!(!is_valid_server_name("bad name"));
        assert!(!is_valid_server_name("服务器"));
    }

    #[test]
    fn resolve_applies_upstream_defaults() {
        let cfg = StdioConfig::resolve(StdioConfigInput::new("demo-1", "/bin/sh")).unwrap();
        assert_eq!(cfg.transport, McpTransportKind::Stdio);
        assert_eq!(cfg.server_name, "demo-1");
        assert_eq!(cfg.command, "/bin/sh");
        assert!(cfg.args.is_empty());
        assert!(cfg.env.is_empty());
        assert_eq!(cfg.cwd, None);
        assert_eq!(cfg.tool_call_timeout_ms, 60_000);
        assert_eq!(cfg.startup_timeout_ms, None);
        assert_eq!(cfg.close_timeout_ms, 5_000);
        assert_eq!(cfg.max_instruction_bytes, 32_768);
    }

    #[test]
    fn from_setting_value_parses_valid_and_rejects_malformed_or_deferred() {
        let valid = SettingValue::from_json_str(
            r#"{"transport":"stdio","serverName":"srv_1","command":"echo","args":["hi"],"env":{"FOO":"bar"},"cwd":"/tmp","toolCallTimeoutMs":1500,"startupTimeoutMs":2000,"closeTimeoutMs":1000,"maxInstructionBytes":4096}"#,
        )
        .unwrap();
        let cfg = StdioConfig::from_setting_value(&valid).unwrap();
        assert_eq!(cfg.args, vec!["hi"]);
        assert_eq!(cfg.env.get("FOO").map(String::as_str), Some("bar"));
        assert_eq!(cfg.cwd, Some(PathBuf::from("/tmp")));
        assert_eq!(cfg.tool_call_timeout_ms, 1500);
        assert_eq!(cfg.startup_timeout_ms, Some(2000));
        assert_eq!(cfg.close_timeout_ms, 1000);
        assert_eq!(cfg.max_instruction_bytes, 4096);

        // Deferred streamable-http rejected fail-closed
        let http = SettingValue::from_json_str(
            r#"{"transport":"streamable-http","serverName":"srv_1","command":"x"}"#,
        )
        .unwrap();
        let err = StdioConfig::from_setting_value(&http).unwrap_err();
        assert_eq!(err.code, ErrorCode::InvalidInput);
        assert!(err.fix_hint.contains("deferred"));

        // Deferred oauth field rejected fail-closed
        let oauth = SettingValue::from_json_str(
            r#"{"transport":"stdio","serverName":"srv_1","command":"x","oauth":{}}"#,
        )
        .unwrap();
        let err = StdioConfig::from_setting_value(&oauth).unwrap_err();
        assert_eq!(err.code, ErrorCode::InvalidInput);
        assert!(err.found.contains("oauth"));

        // Invalid startupTimeoutMs = 0 rejected
        let bad_timeout = SettingValue::from_json_str(
            r#"{"transport":"stdio","serverName":"srv_1","command":"x","startupTimeoutMs":0}"#,
        )
        .unwrap();
        let err = StdioConfig::from_setting_value(&bad_timeout).unwrap_err();
        assert_eq!(err.code, ErrorCode::InvalidInput);

        // Env value containing NUL must NOT leak secret text into error
        let mut input = StdioConfigInput::new("srv_1", "echo");
        let mut env = BTreeMap::new();
        env.insert(
            "MY_VAR".to_owned(),
            "synthetic-marker-should-not-appear\0tail".to_owned(),
        );
        input.env = Some(env);
        let err = StdioConfig::resolve(input).unwrap_err();
        assert_eq!(err.code, ErrorCode::InvalidInput);
        assert!(!err.to_string().contains("synthetic-marker-should-not-appear"));
    }

    #[test]
    fn advisory_a1_debug_redacts_env_values_on_input_and_resolved_config() {
        let mut input = StdioConfigInput::new("srv_secret", "/bin/true");
        let mut env = BTreeMap::new();
        env.insert("API_TOKEN".to_owned(), "fake-secret-value-alpha-999".to_owned());
        env.insert("DB_PASS".to_owned(), "fake-secret-value-beta-888".to_owned());
        input.env = Some(env);

        let input_dbg = format!("{input:?}");
        let input_pretty = format!("{input:#?}");
        for rendered in [&input_dbg, &input_pretty] {
            assert!(rendered.contains("API_TOKEN"));
            assert!(rendered.contains("DB_PASS"));
            assert!(rendered.contains("count: 2") || rendered.contains("count: 2,"));
            assert!(!rendered.contains("fake-secret-value-alpha-999"));
            assert!(!rendered.contains("fake-secret-value-beta-888"));
        }

        let cfg = StdioConfig::resolve(input).expect("resolve config");
        let cfg_dbg = format!("{cfg:?}");
        let cfg_pretty = format!("{cfg:#?}");
        for rendered in [&cfg_dbg, &cfg_pretty] {
            assert!(rendered.contains("API_TOKEN"));
            assert!(rendered.contains("DB_PASS"));
            assert!(rendered.contains("count: 2") || rendered.contains("count: 2,"));
            assert!(!rendered.contains("fake-secret-value-alpha-999"));
            assert!(!rendered.contains("fake-secret-value-beta-888"));
        }
    }
}
