//! `harness-mcp` — Pure-`std` MCP stdio JSON-RPC 2.0 client core: configuration validation,
//! scrubbed child-process transport, `initialize` handshake, `ping`, `tools/list`, `tools/call`,
//! upstream-aligned tool naming & content projection, and consuming `close(self)` teardown.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/mcp/mcp-client/src/config.ts:17-69` (`DEFAULT_TOOL_CALL_TIMEOUT_MS`,
//!     `DEFAULT_CLOSE_TIMEOUT_MS`, `SERVER_NAME_PATTERN`, `StdioSchema` subset)
//!   - `upstream/dsh/packages/mcp/mcp-client/src/index.ts:52-87` (`StdioConfig`)
//!   - `upstream/dsh/packages/mcp/mcp-client/src/transport.ts:15-49` (`buildChildEnv` reusing
//!     `scrubbedParentEnv` + explicit env; stdio spawn)
//!   - `upstream/dsh/packages/mcp/mcp-client/src/deadline.ts:15-31` (`withDeadline` min 1ms clamp
//!     and `MCP_TIMEOUT`)
//!   - `upstream/dsh/packages/mcp/mcp-client/src/connection.ts:46,374-377,422-425` (`Client`
//!     name `'dsh-mcp-client'` / version `'0.0.1'`, `capabilities: {}`, `notifications/tools/list_changed`,
//!     attributed server instructions + `maxInstructionBytes` -> `MCP_INSTRUCTIONS_TOO_LARGE`)
//!   - `upstream/dsh/packages/mcp/mcp-client/src/tools.ts:112-149,176-240,360-386,593-717`
//!     (`publicToolName`, `McpToolDescriptor` / `tools/list` / `tools/call`, `projectContent`,
//!     `extractText`, `imageDiagnostic`)
//!   - `upstream/dsh/packages/mcp/mcp-client/src/diagnostic.ts:24-103` (`MCP_LOCAL_ERROR_CODES`,
//!     `McpLocalErrorCode`, `MCP_TOOL_ERROR_CODES`, `McpToolErrorCode`)
//!   - `upstream/dsh/packages/mcp/mcp-client/src/types.ts:19-24,87` (`McpCloseResult`, `serverInfo`)
//!   - `upstream/dsh/packages/mcp/mcp-client/src/generation.ts:95-118` (bounded close teardown)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/packages.txt:15-30` & `AGENTS.md` §4 Invariant #2 (external MCP tools
//!     default to `declared_caps = []` and deny-all `CapabilityGate`)
//!   - `upstream/blood-guide/effects.txt:5-23` & `AGENTS.md` §4 Invariant #3 (subprocess/pipe I/O
//!     isolated inside `harness-mcp`; `harness-core` untouched)
//!   - `upstream/blood-guide/ownership.txt:39-48` & `AGENTS.md` §4 Invariant #4 (`#[must_use]` +
//!     consuming `close(self)` on `StdioTransport` and `StdioMcpClient`, with non-blocking `Drop`
//!     fallback)
//!   - `upstream/blood-guide/style.txt:36-46` & `AGENTS.md` §6 (closed discriminated enums,
//!     five-field structured errors, zero secrets/payloads in errors)
//! - **Own design (`own-design`) & Deferred Scope (recorded in `docs/tasks/M2-batch9.yaml`)**:
//!   - Zero third-party dependencies and zero `unsafe` code: reuses `harness_settings::SettingValue`
//!     pure-`std` JSON and `harness_exec::{scrubbed_parent_env, build_child_env}`.
//!   - `initialize` proposes MCP protocol version `"2025-03-26"` directly (`own-design`); full
//!     `@modelcontextprotocol/client` `versionNegotiation: { mode: 'auto' }` fallback is deferred.
//!   - Deferred to later batches: `streamable-http` / SSE transport, OAuth / account / credential
//!     templates (`${credential:...}`), `McpClientHost` / Cordis plugin manager, `resources/*`,
//!     `probe`, `McpGeneration` reconnect supervisor & `McpStatusCell`, on-demand `McpToolLoader`,
//!     Ajv `outputSchema` validation, and durable `AttachmentStore` image admission.

#![forbid(unsafe_code)]

pub mod client;
pub mod config;
pub mod deadline;
pub mod error;
pub mod jsonrpc;
pub mod tools;
pub mod transport;

pub use client::{
    InitializeResult, NotificationCallback, ServerCapabilities, ServerInfo,
    ServerRequestDisposition, ServerRequestEvent, StdioClientOptions, StdioMcpClient,
    DEFAULT_CLIENT_NAME, DEFAULT_CLIENT_VERSION, DEFAULT_MAX_NOTIFICATION_BUFFER,
    DEFAULT_MAX_SERVER_REQUEST_BUFFER, MAX_TOOLS_LIST_PAGES, MCP_PROTOCOL_VERSION,
    NOTIFICATION_INITIALIZED, NOTIFICATION_TOOLS_LIST_CHANGED,
};
pub use config::{
    is_valid_server_name, validate_server_name, McpTransportKind, StdioConfig, StdioConfigInput,
    DEFAULT_CLOSE_TIMEOUT_MS, DEFAULT_MAX_INSTRUCTION_BYTES, DEFAULT_TOOL_CALL_TIMEOUT_MS,
    MAX_SERVER_NAME_LEN, SERVER_NAME_PATTERN,
};
pub use deadline::{clamp_deadline_ms, Deadline, MIN_DEADLINE_MS};
pub use error::{
    McpError, McpErrorKind, McpLocalErrorCode, McpToolErrorCode, MCP_LOCAL_ERROR_CODES,
    MCP_TOOL_ERROR_CODES,
};
pub use jsonrpc::{
    JsonRpcErrorObject, JsonRpcId, JsonRpcMessage, JsonRpcNotification, JsonRpcRequest,
    JsonRpcResponse, JsonRpcResponseOutcome, DEFAULT_MAX_FRAME_BYTES, JSONRPC_INTERNAL_ERROR,
    JSONRPC_INVALID_PARAMS, JSONRPC_INVALID_REQUEST, JSONRPC_METHOD_NOT_FOUND,
    JSONRPC_PARSE_ERROR, JSONRPC_VERSION,
};
pub use tools::{
    extract_text, image_unavailable_diagnostic, project_content, public_tool_name,
    McpCallToolResult, McpContentBlock, McpToolDescriptor, McpToolListPage,
    ProjectedContentBlock, HASH_LENGTH, MAX_PUBLIC_NAME_LENGTH,
};
pub use transport::{
    build_child_env, build_child_env_from, McpCloseResult, StdioTransport,
    DEFAULT_TRANSPORT_CHANNEL_CAPACITY,
};
