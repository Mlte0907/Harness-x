//! Closed LSP error codes and structured five-field error type.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/lsp/lsp/src/index.ts:36-53,95-147`
//!     (`LspError`, `LSP_INVALID_PROVIDER`, `LSP_CONFLICT`, `LSP_UNAVAILABLE`)
//!   - `upstream/dsh/packages/lsp/lsp-stdio/src/framing.ts:62,67,75,102,106,115`
//!     (`LSP_PROTOCOL_ERROR`, `LSP_MESSAGE_TOO_LARGE`)
//!   - `upstream/dsh/packages/lsp/lsp-stdio/src/translate.ts:94,255`
//!     (`LSP_UNSUPPORTED_ENCODING`, `LSP_MALFORMED_RESPONSE`)
//!   - `upstream/dsh/packages/lsp/lsp-stdio/src/connection.ts:116,343,363,370`
//!     (`LSP_SERVER_EXITED`, `LSP_SPAWN_FAILED`, `LSP_SERVER_ERROR`)
//!   - `upstream/dsh/packages/lsp/lsp-stdio/src/instance.ts:132,149,152` &
//!     `upstream/dsh/packages/lsp/lsp-stdio/src/index.ts:254,369`
//!     (`LSP_DISPOSED`, `LSP_UNSUPPORTED_OPERATION`)
//!   - `upstream/dsh/packages/lsp/lsp-stdio/src/host.ts:94`
//!     (`LSP_FILE_OUTSIDE_WORKSPACE`)
//!   - `upstream/dsh/packages/lsp/tool-lsp/src/index.ts:187,235-245`
//!     (`LSP_WORKSPACE_REQUIRED`, config validation)
//!   - `upstream/dsh/packages/lsp/tool-lsp/src/render.ts:49-71`
//!     (`INVALID_ARGS`)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/style.txt:36-46` (closed enum making invalid codes unrepresentable)
//!   - `AGENTS.md` §6 (structured machine-readable five-field diagnostics; raw paths, source text,
//!     and hover payloads are never echoed verbatim in error messages)

use std::fmt;

/// All closed `LspErrorCode` wire strings across `lsp`, `lsp-stdio`, and `tool-lsp`.
pub const LSP_ERROR_CODES: [&str; 16] = [
    "LSP_INVALID_PROVIDER",
    "LSP_CONFLICT",
    "LSP_UNAVAILABLE",
    "LSP_DISPOSED",
    "LSP_UNSUPPORTED_OPERATION",
    "LSP_MALFORMED_RESPONSE",
    "LSP_PROTOCOL_ERROR",
    "LSP_MESSAGE_TOO_LARGE",
    "LSP_UNSUPPORTED_ENCODING",
    "LSP_SERVER_ERROR",
    "LSP_SERVER_EXITED",
    "LSP_SPAWN_FAILED",
    "LSP_FILE_OUTSIDE_WORKSPACE",
    "LSP_WORKSPACE_REQUIRED",
    "INVALID_ARGS",
    "LSP_INVALID_CONFIG",
];

/// Closed error codes raised by `harness-lsp`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LspErrorCode {
    /// Provider id, extension map, or language id failed registration validation (`lsp/src/index.ts:95-120`).
    LspInvalidProvider,
    /// Provider id or normalized extension is already reserved (`lsp/src/index.ts:98,125`).
    LspConflict,
    /// No registered provider handles the target file's final extension (`lsp/src/index.ts:147`).
    LspUnavailable,
    /// Provider or server instance has been disposed (`lsp-stdio/src/index.ts:254`).
    LspDisposed,
    /// Server lacks the requested operation or transient open/close sync (`lsp-stdio/src/instance.ts:149-152`).
    LspUnsupportedOperation,
    /// Server returned a missing or structurally invalid LSP payload (`lsp-stdio/src/translate.ts:255`).
    LspMalformedResponse,
    /// Byte stream violated LSP base-protocol framing or JSON syntax (`lsp-stdio/src/framing.ts:115`).
    LspProtocolError,
    /// Single framed message exceeded configured byte limit (`lsp-stdio/src/framing.ts:75`).
    LspMessageTooLarge,
    /// Server negotiated a non-`utf-16` position encoding (`lsp-stdio/src/translate.ts:94`).
    LspUnsupportedEncoding,
    /// Server answered a JSON-RPC request with an error object (`lsp-stdio/src/connection.ts:370`).
    LspServerError,
    /// Server process exited or closed stdin (`lsp-stdio/src/connection.ts:116,343`).
    LspServerExited,
    /// Subprocess host failed to spawn or run the language server (`lsp-stdio/src/connection.ts:363`).
    LspSpawnFailed,
    /// Queried file resolved outside the canonical workspace (`lsp-stdio/src/host.ts:94`).
    LspFileOutsideWorkspace,
    /// Model-facing `lsp` tool was invoked without a session workspace (`tool-lsp/src/index.ts:187`).
    LspWorkspaceRequired,
    /// Model-facing `lsp` tool received invalid operation, blank path, or bad coordinates (`tool-lsp/src/render.ts:49-71`).
    InvalidArgs,
    /// Plugin or decoder configuration violated bounds (`tool-lsp/src/index.ts:235-245`, `lsp-stdio/src/index.ts:199-222`).
    LspInvalidConfig,
}

impl LspErrorCode {
    /// Wire string representation.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::LspInvalidProvider => "LSP_INVALID_PROVIDER",
            Self::LspConflict => "LSP_CONFLICT",
            Self::LspUnavailable => "LSP_UNAVAILABLE",
            Self::LspDisposed => "LSP_DISPOSED",
            Self::LspUnsupportedOperation => "LSP_UNSUPPORTED_OPERATION",
            Self::LspMalformedResponse => "LSP_MALFORMED_RESPONSE",
            Self::LspProtocolError => "LSP_PROTOCOL_ERROR",
            Self::LspMessageTooLarge => "LSP_MESSAGE_TOO_LARGE",
            Self::LspUnsupportedEncoding => "LSP_UNSUPPORTED_ENCODING",
            Self::LspServerError => "LSP_SERVER_ERROR",
            Self::LspServerExited => "LSP_SERVER_EXITED",
            Self::LspSpawnFailed => "LSP_SPAWN_FAILED",
            Self::LspFileOutsideWorkspace => "LSP_FILE_OUTSIDE_WORKSPACE",
            Self::LspWorkspaceRequired => "LSP_WORKSPACE_REQUIRED",
            Self::InvalidArgs => "INVALID_ARGS",
            Self::LspInvalidConfig => "LSP_INVALID_CONFIG",
        }
    }

    /// Parse a wire error code string.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "LSP_INVALID_PROVIDER" => Some(Self::LspInvalidProvider),
            "LSP_CONFLICT" => Some(Self::LspConflict),
            "LSP_UNAVAILABLE" => Some(Self::LspUnavailable),
            "LSP_DISPOSED" => Some(Self::LspDisposed),
            "LSP_UNSUPPORTED_OPERATION" => Some(Self::LspUnsupportedOperation),
            "LSP_MALFORMED_RESPONSE" => Some(Self::LspMalformedResponse),
            "LSP_PROTOCOL_ERROR" => Some(Self::LspProtocolError),
            "LSP_MESSAGE_TOO_LARGE" => Some(Self::LspMessageTooLarge),
            "LSP_UNSUPPORTED_ENCODING" => Some(Self::LspUnsupportedEncoding),
            "LSP_SERVER_ERROR" => Some(Self::LspServerError),
            "LSP_SERVER_EXITED" => Some(Self::LspServerExited),
            "LSP_SPAWN_FAILED" => Some(Self::LspSpawnFailed),
            "LSP_FILE_OUTSIDE_WORKSPACE" => Some(Self::LspFileOutsideWorkspace),
            "LSP_WORKSPACE_REQUIRED" => Some(Self::LspWorkspaceRequired),
            "INVALID_ARGS" => Some(Self::InvalidArgs),
            "LSP_INVALID_CONFIG" => Some(Self::LspInvalidConfig),
            _ => None,
        }
    }
}

impl fmt::Display for LspErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Structured failure returned by `harness-lsp` (`AGENTS.md` §6).
///
/// Untrusted user or server payloads (file paths, URIs, source text, hover markdown, raw wire
/// headers) are never echoed verbatim in error fields.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LspError {
    /// Closed error code.
    pub code: LspErrorCode,
    /// Concise machine- and agent-friendly diagnostic message.
    pub message: String,
    /// Expected precondition or input shape.
    pub expected: String,
    /// Observed invalid state or redacted summary.
    pub found: String,
    /// Module/function location with upstream provenance.
    pub location: &'static str,
    /// Actionable remediation hint.
    pub fix_hint: &'static str,
}

impl LspError {
    /// Construct a structured LSP error.
    pub fn new(
        code: LspErrorCode,
        message: impl Into<String>,
        expected: impl Into<String>,
        found: impl Into<String>,
        location: &'static str,
        fix_hint: &'static str,
    ) -> Self {
        Self {
            code,
            message: message.into(),
            expected: expected.into(),
            found: found.into(),
            location,
            fix_hint,
        }
    }
}

impl fmt::Display for LspError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}: {} (expected {}, found {} at {}; hint: {})",
            self.code, self.message, self.expected, self.found, self.location, self.fix_hint
        )
    }
}

impl std::error::Error for LspError {}
