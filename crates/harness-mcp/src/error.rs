//! Structured MCP client errors and stable upstream error-code registries.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/mcp/mcp-client/src/diagnostic.ts:24-103` (`MCP_LOCAL_ERROR_CODES`,
//!     `McpLocalErrorCode`, `McpLocalError`, `MCP_TOOL_ERROR_CODES`, `McpToolErrorCode`,
//!     `McpToolError`, `mcpRequestError`)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/style.txt:36-46` (closed enums for machine-routable error kinds)
//!   - `upstream/blood-guide/packages.txt:103` & `AGENTS.md` §5, §6 (secrets, env values, tool
//!     arguments, and raw server payloads MUST NOT enter error diagnostics; every error carries
//!     five structured fields: `code`, `expected`, `found`, `location`, `fix_hint`)
//! - **Own design (`own-design`)**:
//!   - Unified five-field [`McpError`] wrapping [`McpErrorKind`] and mapping losslessly into
//!     workspace [`HarnessError`].
//!   - All diagnostic constructors intentionally report only structural metadata (codes, field
//!     names, JSON value kinds, byte lengths, and method names), never raw payloads or env values.

use std::fmt;

use harness_types::{ErrorCode, HarnessError};

/// Every upstream [`McpLocalErrorCode`] wire string
/// (`upstream/dsh/packages/mcp/mcp-client/src/diagnostic.ts:24-33`).
pub const MCP_LOCAL_ERROR_CODES: [&str; 8] = [
    "MCP_CONNECTION_CLOSED",
    "MCP_TIMEOUT",
    "MCP_CREDENTIALS_UNAVAILABLE",
    "MCP_CREDENTIAL_NOT_FOUND",
    "MCP_INSTRUCTIONS_TOO_LARGE",
    "MCP_TOOL_REGISTRATION_FAILED",
    "MCP_AUTHORIZATION_REQUIRED",
    "MCP_OAUTH_FAILED",
];

/// Local MCP client failure code matching DSH `McpLocalErrorCode`
/// (`upstream/dsh/packages/mcp/mcp-client/src/diagnostic.ts:24-36`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum McpLocalErrorCode {
    /// Connection closed before settlement; in-flight request outcomes are unknown.
    McpConnectionClosed,
    /// Startup, request, or cleanup deadline elapsed.
    McpTimeout,
    /// Credential templates configured without a credentials provider (deferred).
    McpCredentialsUnavailable,
    /// Referenced credential has no configured value (deferred).
    McpCredentialNotFound,
    /// Server instructions exceed `max_instruction_bytes`.
    McpInstructionsTooLarge,
    /// Duplicate or conflicting tool registration in the server namespace.
    McpToolRegistrationFailed,
    /// OAuth authorization required (deferred).
    McpAuthorizationRequired,
    /// Local OAuth step failed (deferred).
    McpOauthFailed,
}

impl McpLocalErrorCode {
    /// Exact uppercase string matching `MCP_LOCAL_ERROR_CODES`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::McpConnectionClosed => "MCP_CONNECTION_CLOSED",
            Self::McpTimeout => "MCP_TIMEOUT",
            Self::McpCredentialsUnavailable => "MCP_CREDENTIALS_UNAVAILABLE",
            Self::McpCredentialNotFound => "MCP_CREDENTIAL_NOT_FOUND",
            Self::McpInstructionsTooLarge => "MCP_INSTRUCTIONS_TOO_LARGE",
            Self::McpToolRegistrationFailed => "MCP_TOOL_REGISTRATION_FAILED",
            Self::McpAuthorizationRequired => "MCP_AUTHORIZATION_REQUIRED",
            Self::McpOauthFailed => "MCP_OAUTH_FAILED",
        }
    }

    /// Map onto the workspace [`ErrorCode`] registry.
    pub const fn to_harness_error_code(self) -> ErrorCode {
        match self {
            Self::McpConnectionClosed => ErrorCode::SessionClosed,
            Self::McpTimeout => ErrorCode::IoError,
            Self::McpCredentialsUnavailable | Self::McpAuthorizationRequired => {
                ErrorCode::CapabilityDenied
            }
            Self::McpCredentialNotFound => ErrorCode::NotFound,
            Self::McpInstructionsTooLarge | Self::McpToolRegistrationFailed => {
                ErrorCode::InvalidInput
            }
            Self::McpOauthFailed => ErrorCode::ProcessFailed,
        }
    }
}

impl fmt::Display for McpLocalErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Every upstream [`McpToolErrorCode`] wire string
/// (`upstream/dsh/packages/mcp/mcp-client/src/diagnostic.ts:62-70`).
pub const MCP_TOOL_ERROR_CODES: [&str; 7] = [
    "MCP_TOOL_ERROR",
    "MCP_UNSUPPORTED_TASK_EXECUTION",
    "MCP_INVALID_RESULT",
    "MCP_CONNECTION_CLOSED",
    "MCP_TIMEOUT",
    "MCP_SERVER_UNAVAILABLE",
    "MCP_REQUEST_FAILED",
];

/// Tool or protocol request failure code matching DSH `McpToolErrorCode`
/// (`upstream/dsh/packages/mcp/mcp-client/src/diagnostic.ts:62-73`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum McpToolErrorCode {
    /// Server answered `tools/call` with `isError: true`.
    McpToolError,
    /// Tool requires task-based execution, which this client does not support.
    McpUnsupportedTaskExecution,
    /// Malformed frame, handshake, or protocol result violating MCP schema.
    McpInvalidResult,
    /// Connection closed while request was in flight.
    McpConnectionClosed,
    /// Request exceeded its deadline.
    McpTimeout,
    /// Server is not connected or unavailable.
    McpServerUnavailable,
    /// JSON-RPC error or other transport/protocol failure.
    McpRequestFailed,
}

impl McpToolErrorCode {
    /// Exact uppercase string matching `MCP_TOOL_ERROR_CODES`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::McpToolError => "MCP_TOOL_ERROR",
            Self::McpUnsupportedTaskExecution => "MCP_UNSUPPORTED_TASK_EXECUTION",
            Self::McpInvalidResult => "MCP_INVALID_RESULT",
            Self::McpConnectionClosed => "MCP_CONNECTION_CLOSED",
            Self::McpTimeout => "MCP_TIMEOUT",
            Self::McpServerUnavailable => "MCP_SERVER_UNAVAILABLE",
            Self::McpRequestFailed => "MCP_REQUEST_FAILED",
        }
    }

    /// Map onto the workspace [`ErrorCode`] registry.
    pub const fn to_harness_error_code(self) -> ErrorCode {
        match self {
            Self::McpToolError | Self::McpRequestFailed => ErrorCode::ProcessFailed,
            Self::McpUnsupportedTaskExecution => ErrorCode::InvalidInput,
            Self::McpInvalidResult => ErrorCode::SerializationError,
            Self::McpConnectionClosed => ErrorCode::SessionClosed,
            Self::McpTimeout => ErrorCode::IoError,
            Self::McpServerUnavailable => ErrorCode::InvalidState,
        }
    }
}

impl fmt::Display for McpToolErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Discriminated failure class carried by [`McpError`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum McpErrorKind {
    /// Local lifecycle, deadline, or validation error matching `McpLocalErrorCode`.
    Local(McpLocalErrorCode),
    /// Request/tool failure matching `McpToolErrorCode`.
    Tool(McpToolErrorCode),
    /// Configuration validation failure (`config.ts` fail-closed).
    ConfigInvalid,
    /// Child process spawn or stdio transport I/O failure.
    TransportIo,
    /// Remote JSON-RPC error response with numeric `code` (raw server message omitted from errors).
    JsonRpcError { jsonrpc_code: i64 },
}

impl McpErrorKind {
    /// Stable MCP-domain error code string.
    pub const fn mcp_code(self) -> &'static str {
        match self {
            Self::Local(code) => code.as_str(),
            Self::Tool(code) => code.as_str(),
            Self::ConfigInvalid => "MCP_INVALID_CONFIG",
            Self::TransportIo => "MCP_TRANSPORT_IO",
            Self::JsonRpcError { .. } => "MCP_REQUEST_FAILED",
        }
    }

    /// Map onto the workspace [`ErrorCode`] registry.
    pub const fn to_harness_error_code(self) -> ErrorCode {
        match self {
            Self::Local(code) => code.to_harness_error_code(),
            Self::Tool(code) => code.to_harness_error_code(),
            Self::ConfigInvalid => ErrorCode::InvalidInput,
            Self::TransportIo => ErrorCode::ProcessFailed,
            Self::JsonRpcError { .. } => ErrorCode::ProcessFailed,
        }
    }
}

/// Structured, secret-free MCP client error (`AGENTS.md` §6).
///
/// Never embeds environment variable values, tool call arguments, or raw server response text;
/// only structural metadata (error codes, field names, JSON kinds, byte counts, and method names).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct McpError {
    /// Specific MCP failure classification.
    pub kind: McpErrorKind,
    /// Workspace-wide stable error code.
    pub code: ErrorCode,
    /// What invariant, schema, or protocol behavior was expected.
    pub expected: String,
    /// What structural condition was observed (redacted of payloads/secrets).
    pub found: String,
    /// Module, function, and upstream source provenance.
    pub location: String,
    /// Actionable remediation hint.
    pub fix_hint: String,
}

impl McpError {
    /// Construct a five-field structured [`McpError`].
    pub fn new(
        kind: McpErrorKind,
        expected: impl Into<String>,
        found: impl Into<String>,
        location: impl Into<String>,
        fix_hint: impl Into<String>,
    ) -> Self {
        Self {
            kind,
            code: kind.to_harness_error_code(),
            expected: expected.into(),
            found: found.into(),
            location: location.into(),
            fix_hint: fix_hint.into(),
        }
    }

    /// Convenience constructor for [`McpLocalErrorCode`] failures.
    pub fn local(
        code: McpLocalErrorCode,
        expected: impl Into<String>,
        found: impl Into<String>,
        location: impl Into<String>,
        fix_hint: impl Into<String>,
    ) -> Self {
        Self::new(McpErrorKind::Local(code), expected, found, location, fix_hint)
    }

    /// Convenience constructor for [`McpToolErrorCode`] failures.
    pub fn tool(
        code: McpToolErrorCode,
        expected: impl Into<String>,
        found: impl Into<String>,
        location: impl Into<String>,
        fix_hint: impl Into<String>,
    ) -> Self {
        Self::new(McpErrorKind::Tool(code), expected, found, location, fix_hint)
    }

    /// Convenience constructor for configuration validation failures.
    pub fn config_invalid(
        expected: impl Into<String>,
        found: impl Into<String>,
        location: impl Into<String>,
        fix_hint: impl Into<String>,
    ) -> Self {
        Self::new(McpErrorKind::ConfigInvalid, expected, found, location, fix_hint)
    }

    /// Convenience constructor for transport spawn / I/O failures.
    pub fn transport_io(
        expected: impl Into<String>,
        found: impl Into<String>,
        location: impl Into<String>,
        fix_hint: impl Into<String>,
    ) -> Self {
        Self::new(McpErrorKind::TransportIo, expected, found, location, fix_hint)
    }

    /// Convenience constructor for remote JSON-RPC error responses (never leaks server message text).
    pub fn jsonrpc_error(
        method: &str,
        jsonrpc_code: i64,
        message_len: usize,
        data_kind: Option<&'static str>,
        location: impl Into<String>,
    ) -> Self {
        let data_desc = match data_kind {
            Some(kind) => format!(", data_kind={kind}"),
            None => String::new(),
        };
        Self::new(
            McpErrorKind::JsonRpcError { jsonrpc_code },
            format!("successful JSON-RPC result for `{method}`"),
            format!(
                "MCP_REQUEST_FAILED: JSON-RPC error code {jsonrpc_code} (message_bytes={message_len}{data_desc})"
            ),
            location,
            "inspect server method support, request shape, and server-side logs",
        )
    }

    /// Return the stable MCP error code string (e.g. `"MCP_TIMEOUT"`).
    pub const fn mcp_code(&self) -> &'static str {
        self.kind.mcp_code()
    }

    /// Convert into the workspace-wide five-field [`HarnessError`].
    pub fn to_harness_error(&self) -> HarnessError {
        HarnessError::new(
            self.code,
            self.expected.clone(),
            format!("{}: {}", self.mcp_code(), self.found),
            self.location.clone(),
            self.fix_hint.clone(),
        )
    }
}

impl fmt::Display for McpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "[{} / {}] at {}: expected {}, found {} (hint: {})",
            self.mcp_code(),
            self.code,
            self.location,
            self.expected,
            self.found,
            self.fix_hint
        )
    }
}

impl std::error::Error for McpError {}

impl From<McpError> for HarnessError {
    fn from(err: McpError) -> Self {
        err.to_harness_error()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn upstream_error_code_tables_match_variants() {
        let local_variants = [
            McpLocalErrorCode::McpConnectionClosed,
            McpLocalErrorCode::McpTimeout,
            McpLocalErrorCode::McpCredentialsUnavailable,
            McpLocalErrorCode::McpCredentialNotFound,
            McpLocalErrorCode::McpInstructionsTooLarge,
            McpLocalErrorCode::McpToolRegistrationFailed,
            McpLocalErrorCode::McpAuthorizationRequired,
            McpLocalErrorCode::McpOauthFailed,
        ];
        for (variant, expected) in local_variants.iter().zip(MCP_LOCAL_ERROR_CODES.iter()) {
            assert_eq!(variant.as_str(), *expected);
        }

        let tool_variants = [
            McpToolErrorCode::McpToolError,
            McpToolErrorCode::McpUnsupportedTaskExecution,
            McpToolErrorCode::McpInvalidResult,
            McpToolErrorCode::McpConnectionClosed,
            McpToolErrorCode::McpTimeout,
            McpToolErrorCode::McpServerUnavailable,
            McpToolErrorCode::McpRequestFailed,
        ];
        for (variant, expected) in tool_variants.iter().zip(MCP_TOOL_ERROR_CODES.iter()) {
            assert_eq!(variant.as_str(), *expected);
        }
    }

    #[test]
    fn jsonrpc_error_does_not_leak_payload_and_converts_to_harness_error() {
        let err = McpError::jsonrpc_error(
            "tools/call",
            -32602,
            42,
            Some("object"),
            "harness-mcp::client::call_tool",
        );
        assert_eq!(err.mcp_code(), "MCP_REQUEST_FAILED");
        assert_eq!(err.code, ErrorCode::ProcessFailed);
        let rendered = err.to_string();
        assert!(rendered.contains("-32602"));
        assert!(rendered.contains("message_bytes=42"));
        assert!(rendered.contains("data_kind=object"));

        let he: HarnessError = err.into();
        assert_eq!(he.code, ErrorCode::ProcessFailed);
        assert!(he.found.contains("MCP_REQUEST_FAILED"));
    }
}
