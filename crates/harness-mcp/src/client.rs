//! Stdio MCP JSON-RPC 2.0 client core: `initialize` handshake, `notifications/initialized`,
//! `ping`, `tools/list`, `tools/call`, monotonic request-id correlation, notification buffering,
//! server-request handling, and explicit `close(self)` teardown.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/mcp/mcp-client/src/connection.ts:374-377` (`Client` identity
//!     `{ name: 'dsh-mcp-client', version: '0.0.1' }`, `capabilities: {}`,
//!     `listChanged.tools` notification handling; `versionNegotiation: { mode: 'auto' }` noted
//!     as deferred SDK negotiation below)
//!   - `upstream/dsh/packages/mcp/mcp-client/src/connection.ts:422-425` (attributed server
//!     instructions `### MCP server: <serverName>\n\n<text>` and `maxInstructionBytes` guard ->
//!     `MCP_INSTRUCTIONS_TOO_LARGE`)
//!   - `upstream/dsh/packages/mcp/mcp-client/src/tools.ts:176-240,350-386` (`tools/list`,
//!     `tools/call`, duplicate public tool name check, `taskSupport == 'required'`)
//!   - `upstream/dsh/packages/mcp/mcp-client/src/types.ts:87` (`serverInfo: { name, version }`)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/ownership.txt:39-48` & `AGENTS.md` §4 Invariant #4 (`#[must_use]`
//!     + consuming `close(self)` on [`StdioMcpClient`])
//!   - `upstream/blood-guide/packages.txt:15-30` & `AGENTS.md` §4 Invariant #2 (listed tools carry
//!     `declared_caps = []`)
//!   - `AGENTS.md` §5, §6 (secret-free five-field errors; tool arguments and server response text
//!     never embedded into error messages)
//! - **Own design (`own-design`)**:
//!   - Sends MCP specification protocol version [`MCP_PROTOCOL_VERSION`] (`"2025-03-26"`) during
//!     `initialize`; upstream `connection.ts:375` delegates multi-version fallback negotiation to
//!     `@modelcontextprotocol/client` (`versionNegotiation: { mode: 'auto' }`), which is deferred
//!     and documented in `known_differences`.
//!   - Synchronous request-response driver over [`StdioTransport`] with monotonic `i64` request IDs
//!     (`1, 2, ...`): late responses to previously timed-out IDs are safely discarded, while
//!     unknown/mismatched response IDs fail closed immediately.
//!   - Incoming server notifications are buffered in a bounded FIFO queue (plus optional callback)
//!     and never mistaken for responses; `notifications/tools/list_changed` sets a latched dirty flag.
//!   - Incoming server requests are answered immediately without hanging: `"ping"` receives an
//!     empty JSON-RPC result `{}` (standard MCP / SDK bidirectional ping semantics), and any other
//!     unsupported server method receives JSON-RPC error `-32601` (`JSONRPC_METHOD_NOT_FOUND`).

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use harness_settings::SettingValue;

use crate::config::StdioConfig;
use crate::deadline::Deadline;
use crate::error::{McpError, McpLocalErrorCode, McpToolErrorCode};
use crate::jsonrpc::{
    JsonRpcId, JsonRpcMessage, JsonRpcNotification, JsonRpcRequest, JsonRpcResponse,
    JsonRpcResponseOutcome, DEFAULT_MAX_FRAME_BYTES, JSONRPC_METHOD_NOT_FOUND,
};
use crate::tools::{
    ensure_unique_public_names, parse_tool_list_page, McpCallToolResult, McpToolDescriptor,
    McpToolListPage,
};
use crate::transport::{McpCloseResult, StdioTransport, DEFAULT_TRANSPORT_CHANNEL_CAPACITY};

/// Client `clientInfo.name` matching `upstream/dsh/packages/mcp/mcp-client/src/connection.ts:374`.
pub const DEFAULT_CLIENT_NAME: &str = "dsh-mcp-client";

/// Client `clientInfo.version` matching `upstream/dsh/packages/mcp/mcp-client/src/connection.ts:374`.
pub const DEFAULT_CLIENT_VERSION: &str = "0.0.1";

/// Default MCP specification protocol version proposed in `initialize` (`own-design`: upstream
/// `connection.ts:375` relies on `@modelcontextprotocol/client` `versionNegotiation: { mode: 'auto' }`;
/// full multi-version fallback negotiation is deferred in `known_differences`).
pub const MCP_PROTOCOL_VERSION: &str = "2025-03-26";

/// Client-to-server notification sent immediately after a valid `initialize` result.
pub const NOTIFICATION_INITIALIZED: &str = "notifications/initialized";

/// Server-to-client notification signaling that `tools/list` should be refreshed
/// (`upstream/dsh/packages/mcp/mcp-client/src/connection.ts:376`).
pub const NOTIFICATION_TOOLS_LIST_CHANGED: &str = "notifications/tools/list_changed";

/// Default bounded FIFO capacity for buffered incoming server notifications.
pub const DEFAULT_MAX_NOTIFICATION_BUFFER: usize = 256;

/// Default bounded FIFO capacity for recorded server-to-client requests (M2-batch10 A2).
pub const DEFAULT_MAX_SERVER_REQUEST_BUFFER: usize = 256;

/// Upper bound on pages fetched by [`StdioMcpClient::list_tools`] to prevent infinite cursor loops.
pub const MAX_TOOLS_LIST_PAGES: usize = 1_000;

const MAX_TRACKED_TIMED_OUT_IDS: usize = 64;

/// Server identity reported in `initialize.result.serverInfo`
/// (`upstream/dsh/packages/mcp/mcp-client/src/types.ts:87`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerInfo {
    pub name: String,
    pub version: String,
}

/// Server capability object reported in `initialize.result.capabilities`.
#[derive(Debug, Clone, PartialEq)]
pub struct ServerCapabilities {
    raw: SettingValue,
}

impl ServerCapabilities {
    /// Wrap a validated JSON object capability map.
    pub fn from_object(raw: SettingValue) -> Result<Self, McpError> {
        if raw.as_object().is_none() {
            return Err(McpError::tool(
                McpToolErrorCode::McpInvalidResult,
                "JSON object for `initialize.result.capabilities`",
                format!("JSON {}", raw.kind_name()),
                "harness-mcp::client::ServerCapabilities::from_object",
                "ensure MCP server returns a JSON object for `capabilities`",
            ));
        }
        Ok(Self { raw })
    }

    /// Borrow the raw capabilities JSON object.
    pub fn raw(&self) -> &SettingValue {
        &self.raw
    }

    /// Whether the server advertised the `tools` capability (`tools.ts:176`).
    pub fn has_tools(&self) -> bool {
        self.raw
            .as_object()
            .and_then(|m| m.get("tools"))
            .is_some_and(|v| !matches!(v, SettingValue::Null))
    }

    /// Whether the server advertised the `resources` capability (`connection.ts:476`).
    pub fn has_resources(&self) -> bool {
        self.raw
            .as_object()
            .and_then(|m| m.get("resources"))
            .is_some_and(|v| !matches!(v, SettingValue::Null))
    }

    /// Whether the server advertised the `prompts` capability.
    pub fn has_prompts(&self) -> bool {
        self.raw
            .as_object()
            .and_then(|m| m.get("prompts"))
            .is_some_and(|v| !matches!(v, SettingValue::Null))
    }
}

/// Validated outcome of the MCP `initialize` handshake.
#[derive(Debug, Clone, PartialEq)]
pub struct InitializeResult {
    /// Negotiated protocol version returned by the server.
    pub protocol_version: String,
    /// Server identity (`name`, `version`).
    pub server_info: ServerInfo,
    /// Server-advertised capabilities object.
    pub capabilities: ServerCapabilities,
    /// Raw optional server instructions string (if provided).
    pub instructions: Option<String>,
    /// Attributed server instructions formatted as `### MCP server: <serverName>\n\n<trimmed>`
    /// (empty string when no instructions were provided; `connection.ts:422-425`).
    pub attributed_instructions: String,
}

/// How the client disposed of an incoming server-to-client JSON-RPC request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServerRequestDisposition {
    /// Answered server `"ping"` with empty JSON-RPC result `{}` (MCP / SDK bidirectional ping).
    RepliedEmptyResult,
    /// Answered unsupported method with JSON-RPC error `-32601` (`Method not found`).
    RejectedMethodNotFound,
}

/// Audit record of one incoming server-to-client JSON-RPC request (never stores raw `params`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerRequestEvent {
    pub id: JsonRpcId,
    pub method: String,
    pub disposition: ServerRequestDisposition,
}

/// Optional tuning knobs for [`StdioMcpClient::connect_with_options`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StdioClientOptions {
    /// Maximum incoming NDJSON frame size in bytes (default 4 MiB).
    pub max_frame_bytes: usize,
    /// Bounded `sync_channel` capacity for unread stdout frames (default 256, clamped to `>= 1`).
    pub transport_channel_capacity: usize,
    /// Maximum number of incoming server notifications retained in the FIFO buffer (default 256).
    pub max_notification_buffer: usize,
    /// Maximum number of handled server-to-client request audit records retained in FIFO order (default 256).
    pub max_server_request_buffer: usize,
    /// Protocol version proposed in `initialize` (default [`MCP_PROTOCOL_VERSION`]).
    pub protocol_version: String,
    /// `clientInfo.name` (default [`DEFAULT_CLIENT_NAME`]).
    pub client_name: String,
    /// `clientInfo.version` (default [`DEFAULT_CLIENT_VERSION`]).
    pub client_version: String,
}

impl Default for StdioClientOptions {
    fn default() -> Self {
        Self {
            max_frame_bytes: DEFAULT_MAX_FRAME_BYTES,
            transport_channel_capacity: DEFAULT_TRANSPORT_CHANNEL_CAPACITY,
            max_notification_buffer: DEFAULT_MAX_NOTIFICATION_BUFFER,
            max_server_request_buffer: DEFAULT_MAX_SERVER_REQUEST_BUFFER,
            protocol_version: MCP_PROTOCOL_VERSION.to_owned(),
            client_name: DEFAULT_CLIENT_NAME.to_owned(),
            client_version: DEFAULT_CLIENT_VERSION.to_owned(),
        }
    }
}

/// Callback invoked synchronously when a server notification arrives.
pub type NotificationCallback = Box<dyn FnMut(&JsonRpcNotification) + Send>;

/// Connected stdio MCP JSON-RPC 2.0 client.
///
/// Marked `#[must_use]` per Blood Invariant #4: callers must explicitly finalize with
/// [`Self::close`], which closes stdin, terminates and reaps the child process within
/// `config.close_timeout_ms`, and returns [`McpCloseResult`].
#[must_use = "StdioMcpClient owns a live child process and must be explicitly finalized with close(self)"]
pub struct StdioMcpClient {
    config: StdioConfig,
    transport: StdioTransport,
    handshake: InitializeResult,
    next_request_id: i64,
    timed_out_ids: VecDeque<i64>,
    notifications: VecDeque<JsonRpcNotification>,
    max_notification_buffer: usize,
    dropped_notifications: u64,
    tools_list_changed: bool,
    notification_handler: Option<NotificationCallback>,
    server_requests: VecDeque<ServerRequestEvent>,
    max_server_request_buffer: usize,
    dropped_server_requests: u64,
}

impl StdioMcpClient {
    /// Spawn the configured stdio MCP server, perform the `initialize` handshake +
    /// `notifications/initialized`, and return the ready client.
    ///
    /// On any handshake or validation failure, the spawned child process is closed and reaped
    /// before returning `Err`.
    pub fn connect(config: StdioConfig) -> Result<Self, McpError> {
        Self::connect_with_options(config, StdioClientOptions::default())
    }

    /// Connect with explicit [`StdioClientOptions`] (e.g., custom `max_frame_bytes`).
    pub fn connect_with_options(
        config: StdioConfig,
        options: StdioClientOptions,
    ) -> Result<Self, McpError> {
        let max_frame_bytes = options.max_frame_bytes.max(64);
        let transport = StdioTransport::spawn_with_capacity(
            &config,
            max_frame_bytes,
            options.transport_channel_capacity,
        )?;

        let mut client = Self {
            config,
            transport,
            handshake: InitializeResult {
                protocol_version: String::new(),
                server_info: ServerInfo {
                    name: String::new(),
                    version: String::new(),
                },
                capabilities: ServerCapabilities {
                    raw: SettingValue::empty_object(),
                },
                instructions: None,
                attributed_instructions: String::new(),
            },
            next_request_id: 1,
            timed_out_ids: VecDeque::new(),
            notifications: VecDeque::new(),
            max_notification_buffer: options.max_notification_buffer,
            dropped_notifications: 0,
            tools_list_changed: false,
            notification_handler: None,
            server_requests: VecDeque::new(),
            max_server_request_buffer: options.max_server_request_buffer,
            dropped_server_requests: 0,
        };

        let init_timeout_ms = client
            .config
            .startup_timeout_ms
            .unwrap_or(client.config.tool_call_timeout_ms);

        let handshake_result = client.perform_initialize(
            &options.protocol_version,
            &options.client_name,
            &options.client_version,
            init_timeout_ms,
        );

        match handshake_result {
            Ok(init) => {
                client.handshake = init;
                Ok(client)
            }
            Err(err) => {
                // Ensure failed handshake never leaves an orphaned child process behind.
                let _ = client.close();
                Err(err)
            }
        }
    }

    fn perform_initialize(
        &mut self,
        protocol_version: &str,
        client_name: &str,
        client_version: &str,
        timeout_ms: u64,
    ) -> Result<InitializeResult, McpError> {
        let location =
            "harness-mcp::client::StdioMcpClient::perform_initialize (upstream: packages/mcp/mcp-client/src/connection.ts:374-377,422-425)";
        let deadline = Deadline::from_timeout_ms(timeout_ms);

        let client_info = SettingValue::object([
            ("name", SettingValue::String(client_name.to_owned())),
            ("version", SettingValue::String(client_version.to_owned())),
        ]);
        let params = SettingValue::object([
            (
                "protocolVersion",
                SettingValue::String(protocol_version.to_owned()),
            ),
            ("capabilities", SettingValue::empty_object()),
            ("clientInfo", client_info),
        ]);

        let raw_result = self.send_request_with_deadline("initialize", Some(params), &deadline)?;
        let init = parse_initialize_result(
            &self.config.server_name,
            self.config.max_instruction_bytes,
            &raw_result,
            location,
        )?;

        // Send notifications/initialized immediately upon successful initialize result.
        let initialized_notif = JsonRpcMessage::Notification(JsonRpcNotification {
            method: NOTIFICATION_INITIALIZED.to_owned(),
            params: None,
        });
        self.transport.send(&initialized_notif)?;

        Ok(init)
    }

    /// Borrow the resolved stdio configuration.
    pub fn config(&self) -> &StdioConfig {
        &self.config
    }

    /// Borrow the validated `initialize` handshake result.
    pub fn handshake(&self) -> &InitializeResult {
        &self.handshake
    }

    /// Borrow the server identity reported in `initialize`.
    pub fn server_info(&self) -> &ServerInfo {
        &self.handshake.server_info
    }

    /// Borrow the server capabilities reported in `initialize`.
    pub fn server_capabilities(&self) -> &ServerCapabilities {
        &self.handshake.capabilities
    }

    /// Negotiated protocol version returned by the server.
    pub fn protocol_version(&self) -> &str {
        &self.handshake.protocol_version
    }

    /// Attributed server instructions (`### MCP server: <serverName>\n\n<trimmed>`, or `""`).
    pub fn instructions(&self) -> &str {
        &self.handshake.attributed_instructions
    }

    /// OS process id of the running child process.
    pub const fn child_pid(&self) -> u32 {
        self.transport.child_pid()
    }

    /// Total bytes drained from child stderr.
    pub fn stderr_bytes(&self) -> u64 {
        self.transport.stderr_bytes()
    }

    /// Last allocated monotonic JSON-RPC request ID (`0` before any request; `>= 1` after `connect`).
    pub const fn last_request_id(&self) -> i64 {
        self.next_request_id - 1
    }

    /// Install or clear a synchronous callback for incoming server notifications.
    pub fn set_notification_handler(&mut self, handler: Option<NotificationCallback>) {
        self.notification_handler = handler;
    }

    /// Inspect currently buffered server notifications (FIFO, bounded by `max_notification_buffer`).
    pub fn notifications(&self) -> &VecDeque<JsonRpcNotification> {
        &self.notifications
    }

    /// Drain all buffered server notifications in arrival order.
    pub fn drain_notifications(&mut self) -> Vec<JsonRpcNotification> {
        self.notifications.drain(..).collect()
    }

    /// Number of oldest server notifications evicted because the buffer reached capacity.
    pub const fn dropped_notification_count(&self) -> u64 {
        self.dropped_notifications
    }

    /// Returns `true` if `notifications/tools/list_changed` was received since the last check,
    /// resetting the latched flag to `false`.
    pub fn take_tools_list_changed(&mut self) -> bool {
        let changed = self.tools_list_changed;
        self.tools_list_changed = false;
        changed
    }

    /// Inspect recorded server-to-client requests handled by this client (bounded FIFO, method + disposition only).
    pub fn server_requests(&self) -> &VecDeque<ServerRequestEvent> {
        &self.server_requests
    }

    /// Drain all buffered server-to-client request audit records in arrival order.
    pub fn drain_server_requests(&mut self) -> Vec<ServerRequestEvent> {
        self.server_requests.drain(..).collect()
    }

    /// Number of oldest server-to-client request records evicted because the buffer reached capacity.
    pub const fn dropped_server_request_count(&self) -> u64 {
        self.dropped_server_requests
    }

    /// Send an MCP `ping` request and verify the server replies with a JSON object result.
    pub fn ping(&mut self, timeout_ms: Option<u64>) -> Result<(), McpError> {
        let budget = timeout_ms.unwrap_or(self.config.tool_call_timeout_ms);
        let deadline = Deadline::from_timeout_ms(budget);
        let result = self.send_request_with_deadline("ping", None, &deadline)?;
        if result.as_object().is_none() {
            return Err(McpError::tool(
                McpToolErrorCode::McpInvalidResult,
                "JSON object result for `ping`",
                format!("JSON {}", result.kind_name()),
                "harness-mcp::client::StdioMcpClient::ping",
                "ensure MCP server returns `{}` for `ping` requests",
            ));
        }
        Ok(())
    }

    /// Fetch a single page of tools via `tools/list` with optional pagination `cursor`.
    pub fn list_tools_page(
        &mut self,
        cursor: Option<&str>,
        timeout_ms: Option<u64>,
    ) -> Result<McpToolListPage, McpError> {
        let budget = timeout_ms.unwrap_or(self.config.tool_call_timeout_ms);
        let deadline = Deadline::from_timeout_ms(budget);
        let params = cursor.map(|c| {
            SettingValue::object([("cursor", SettingValue::String(c.to_owned()))])
        });
        let result = self.send_request_with_deadline("tools/list", params, &deadline)?;
        parse_tool_list_page(&self.config.server_name, &result)
    }

    /// Fetch all advertised tools via `tools/list` (following `nextCursor` pages within one shared
    /// timeout budget) and validate public tool name uniqueness (`tools.ts:176-190`).
    pub fn list_tools(&mut self, timeout_ms: Option<u64>) -> Result<Vec<McpToolDescriptor>, McpError> {
        let location =
            "harness-mcp::client::StdioMcpClient::list_tools (upstream: packages/mcp/mcp-client/src/tools.ts:176-190)";
        let budget = timeout_ms.unwrap_or(self.config.tool_call_timeout_ms);
        let deadline = Deadline::from_timeout_ms(budget);

        let mut all_tools = Vec::new();
        let mut seen_cursors: BTreeSet<String> = BTreeSet::new();
        let mut cursor: Option<String> = None;

        for page_idx in 0..MAX_TOOLS_LIST_PAGES {
            let params = cursor.as_ref().map(|c| {
                SettingValue::object([("cursor", SettingValue::String(c.clone()))])
            });
            let result = self.send_request_with_deadline("tools/list", params, &deadline)?;
            let page = parse_tool_list_page(&self.config.server_name, &result)?;
            all_tools.extend(page.tools);

            match page.next_cursor {
                None => {
                    ensure_unique_public_names(&self.config.server_name, &all_tools)?;
                    return Ok(all_tools);
                }
                Some(next) => {
                    if !seen_cursors.insert(next.clone()) {
                        return Err(McpError::tool(
                            McpToolErrorCode::McpInvalidResult,
                            "non-repeating `tools/list` pagination cursor",
                            format!("duplicate pagination cursor at page {}", page_idx + 1),
                            location,
                            "ensure the MCP server advances or clears `nextCursor` on each page",
                        ));
                    }
                    cursor = Some(next);
                }
            }
        }

        Err(McpError::tool(
            McpToolErrorCode::McpInvalidResult,
            format!("`tools/list` completing within {MAX_TOOLS_LIST_PAGES} pages"),
            format!("exceeded {MAX_TOOLS_LIST_PAGES} pagination pages"),
            location,
            "verify the MCP server terminates `tools/list` pagination",
        ))
    }

    /// Capability-gated tool listing matching `tools.ts:176-178`: returns an empty list without
    /// sending `tools/list` when the server did not advertise the `tools` capability.
    pub fn list_tools_if_advertised(
        &mut self,
        timeout_ms: Option<u64>,
    ) -> Result<Vec<McpToolDescriptor>, McpError> {
        if !self.server_capabilities().has_tools() {
            return Ok(Vec::new());
        }
        self.list_tools(timeout_ms)
    }

    /// Invoke one upstream tool by its unmodified `raw_name` via `tools/call`
    /// (`upstream/dsh/packages/mcp/mcp-client/src/tools.ts:207-210,360-386`).
    ///
    /// `arguments` must be a JSON object (`SettingValue::Object`); tool arguments are never echoed
    /// into error messages.
    pub fn call_tool(
        &mut self,
        raw_name: &str,
        arguments: SettingValue,
        timeout_ms: Option<u64>,
    ) -> Result<McpCallToolResult, McpError> {
        let location =
            "harness-mcp::client::StdioMcpClient::call_tool (upstream: packages/mcp/mcp-client/src/tools.ts:207-210,360-386)";
        if raw_name.is_empty() {
            return Err(McpError::config_invalid(
                "non-empty upstream tool `raw_name`",
                "empty `raw_name`",
                location,
                "pass the original `McpToolDescriptor::raw_name` from `list_tools`",
            ));
        }
        if arguments.as_object().is_none() {
            return Err(McpError::config_invalid(
                "JSON object for `tools/call` `arguments`",
                format!("JSON {}", arguments.kind_name()),
                location,
                "pass a SettingValue::Object for tool arguments",
            ));
        }

        let budget = timeout_ms.unwrap_or(self.config.tool_call_timeout_ms);
        let deadline = Deadline::from_timeout_ms(budget);
        let params = SettingValue::object([
            ("name", SettingValue::String(raw_name.to_owned())),
            ("arguments", arguments),
        ]);

        let raw_result = self.send_request_with_deadline("tools/call", Some(params), &deadline)?;
        McpCallToolResult::from_wire_result(raw_name, &raw_result)
    }

    /// Explicitly consume the client, closing stdin and terminating + reaping the child process
    /// within `config.close_timeout_ms` (Blood Invariant #4).
    pub fn close(self) -> McpCloseResult {
        self.transport.close()
    }

    fn allocate_request_id(&mut self) -> Result<i64, McpError> {
        let id = self.next_request_id;
        self.next_request_id = self.next_request_id.checked_add(1).ok_or_else(|| {
            McpError::local(
                McpLocalErrorCode::McpConnectionClosed,
                "monotonic request id within i64::MAX",
                "request id counter overflow",
                "harness-mcp::client::StdioMcpClient::allocate_request_id",
                "close and reconnect the MCP client to reset request IDs",
            )
        })?;
        Ok(id)
    }

    fn record_timed_out_id(&mut self, id: i64) {
        if self.timed_out_ids.len() >= MAX_TRACKED_TIMED_OUT_IDS {
            self.timed_out_ids.pop_front();
        }
        self.timed_out_ids.push_back(id);
    }

    fn take_timed_out_id(&mut self, id: i64) -> bool {
        if let Some(pos) = self.timed_out_ids.iter().position(|&x| x == id) {
            self.timed_out_ids.remove(pos);
            true
        } else {
            false
        }
    }

    fn record_notification(&mut self, notif: JsonRpcNotification) {
        if notif.method == NOTIFICATION_TOOLS_LIST_CHANGED {
            self.tools_list_changed = true;
        }
        if let Some(cb) = self.notification_handler.as_mut() {
            cb(&notif);
        }
        if self.max_notification_buffer > 0 {
            if self.notifications.len() >= self.max_notification_buffer {
                self.notifications.pop_front();
                self.dropped_notifications = self.dropped_notifications.saturating_add(1);
            }
            self.notifications.push_back(notif);
        } else {
            self.dropped_notifications = self.dropped_notifications.saturating_add(1);
        }
    }

    fn handle_server_request(&mut self, req: JsonRpcRequest) -> Result<(), McpError> {
        let (reply, disposition) = if req.method == "ping" {
            // MCP / SDK bidirectional ping support: respond with empty JSON object result.
            (
                JsonRpcResponse::ok(req.id.clone(), SettingValue::empty_object()),
                ServerRequestDisposition::RepliedEmptyResult,
            )
        } else {
            (
                JsonRpcResponse::err(
                    req.id.clone(),
                    JSONRPC_METHOD_NOT_FOUND,
                    "method not supported by client",
                ),
                ServerRequestDisposition::RejectedMethodNotFound,
            )
        };

        self.transport.send(&JsonRpcMessage::Response(reply))?;
        if self.max_server_request_buffer > 0 {
            if self.server_requests.len() >= self.max_server_request_buffer {
                self.server_requests.pop_front();
                self.dropped_server_requests = self.dropped_server_requests.saturating_add(1);
            }
            self.server_requests.push_back(ServerRequestEvent {
                id: req.id,
                method: req.method,
                disposition,
            });
        } else {
            self.dropped_server_requests = self.dropped_server_requests.saturating_add(1);
        }
        Ok(())
    }

    fn send_request_with_deadline(
        &mut self,
        method: &str,
        params: Option<SettingValue>,
        deadline: &Deadline,
    ) -> Result<SettingValue, McpError> {
        let location = "harness-mcp::client::StdioMcpClient::send_request_with_deadline";
        let req_id_num = self.allocate_request_id()?;
        let expected_id = JsonRpcId::Int(req_id_num);

        let request = JsonRpcMessage::Request(JsonRpcRequest {
            id: expected_id.clone(),
            method: method.to_owned(),
            params,
        });
        self.transport.send(&request)?;

        loop {
            let incoming = match self.transport.recv(deadline, method) {
                Ok(msg) => msg,
                Err(err) => {
                    if err.mcp_code() == "MCP_TIMEOUT" {
                        self.record_timed_out_id(req_id_num);
                    }
                    return Err(err);
                }
            };

            match incoming {
                JsonRpcMessage::Notification(notif) => {
                    self.record_notification(notif);
                }
                JsonRpcMessage::Request(server_req) => {
                    self.handle_server_request(server_req)?;
                }
                JsonRpcMessage::Response(resp) => {
                    if resp.id == expected_id {
                        return match resp.outcome {
                            JsonRpcResponseOutcome::Result(val) => Ok(val),
                            JsonRpcResponseOutcome::Error(err_obj) => Err(McpError::jsonrpc_error(
                                method,
                                err_obj.code,
                                err_obj.message.len(),
                                err_obj.data.as_ref().map(SettingValue::kind_name),
                                location,
                            )),
                        };
                    }

                    // Discard late reply to a previously timed-out request id; fail closed on any
                    // unknown or mismatched response id.
                    if let JsonRpcId::Int(other_num) = resp.id {
                        if self.take_timed_out_id(other_num) {
                            continue;
                        }
                    }

                    return Err(McpError::tool(
                        McpToolErrorCode::McpInvalidResult,
                        format!("response matching request id {}", expected_id.safe_summary()),
                        format!("response with unmatched id {}", resp.id.safe_summary()),
                        location,
                        "ensure the MCP server echoes the exact JSON-RPC request `id` on every response",
                    ));
                }
            }
        }
    }
}

fn parse_initialize_result(
    server_name: &str,
    max_instruction_bytes: usize,
    value: &SettingValue,
    location: &'static str,
) -> Result<InitializeResult, McpError> {
    let obj = value.as_object().ok_or_else(|| {
        McpError::tool(
            McpToolErrorCode::McpInvalidResult,
            "JSON object for `initialize` result",
            format!("JSON {}", value.kind_name()),
            location,
            "ensure the MCP server returns a valid InitializeResult object",
        )
    })?;

    let protocol_version = obj
        .get("protocolVersion")
        .and_then(SettingValue::as_str)
        .filter(|s| {
            !s.is_empty()
                && s.len() <= 64
                && s.bytes().all(|b| b.is_ascii_graphic())
        })
        .ok_or_else(|| {
            let found = obj.get("protocolVersion").map_or_else(
                || "missing `protocolVersion`".to_owned(),
                |v| format!("invalid `protocolVersion` (kind={})", v.kind_name()),
            );
            McpError::tool(
                McpToolErrorCode::McpInvalidResult,
                "non-empty ASCII `protocolVersion` string",
                found,
                location,
                "ensure the MCP server returns a valid `protocolVersion` string in `initialize`",
            )
        })?
        .to_owned();

    let capabilities_val = obj.get("capabilities").ok_or_else(|| {
        McpError::tool(
            McpToolErrorCode::McpInvalidResult,
            "JSON object `capabilities` in `initialize` result",
            "missing `capabilities`",
            location,
            "ensure the MCP server includes a `capabilities` object in `initialize`",
        )
    })?;
    let capabilities = ServerCapabilities::from_object(capabilities_val.clone())?;

    let server_info_obj = obj
        .get("serverInfo")
        .and_then(SettingValue::as_object)
        .ok_or_else(|| {
            let found = obj.get("serverInfo").map_or_else(
                || "missing `serverInfo`".to_owned(),
                |v| format!("JSON {} for `serverInfo`", v.kind_name()),
            );
            McpError::tool(
                McpToolErrorCode::McpInvalidResult,
                "JSON object `serverInfo` with `name` and `version`",
                found,
                location,
                "ensure the MCP server includes `serverInfo: { name, version }` in `initialize`",
            )
        })?;

    let server_info = parse_server_info(server_info_obj, location)?;

    let instructions = match obj.get("instructions") {
        None | Some(SettingValue::Null) => None,
        Some(SettingValue::String(s)) => Some(s.clone()),
        Some(other) => {
            return Err(McpError::tool(
                McpToolErrorCode::McpInvalidResult,
                "optional string `instructions` in `initialize` result",
                format!("JSON {}", other.kind_name()),
                location,
                "omit `instructions` or return a string in `initialize`",
            ));
        }
    };

    // Match upstream connection.ts:422-425 attributed instructions formatting & byte cap.
    let trimmed = instructions.as_deref().map(str::trim_end).unwrap_or("");
    let attributed_instructions = if trimmed.is_empty() {
        String::new()
    } else {
        format!("### MCP server: {server_name}\n\n{trimmed}")
    };

    if attributed_instructions.len() > max_instruction_bytes {
        return Err(McpError::local(
            McpLocalErrorCode::McpInstructionsTooLarge,
            format!("attributed server instructions <= {max_instruction_bytes} bytes"),
            format!(
                "attributed server instructions length {} exceeds max_instruction_bytes ({max_instruction_bytes})",
                attributed_instructions.len()
            ),
            location,
            "raise `maxInstructionBytes` in StdioConfig or shorten server instructions",
        ));
    }

    Ok(InitializeResult {
        protocol_version,
        server_info,
        capabilities,
        instructions,
        attributed_instructions,
    })
}

fn parse_server_info(
    obj: &BTreeMap<String, SettingValue>,
    location: &'static str,
) -> Result<ServerInfo, McpError> {
    let name = obj
        .get("name")
        .and_then(SettingValue::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            let found = obj.get("name").map_or_else(
                || "missing `serverInfo.name`".to_owned(),
                |v| format!("invalid `serverInfo.name` (kind={})", v.kind_name()),
            );
            McpError::tool(
                McpToolErrorCode::McpInvalidResult,
                "non-empty string `serverInfo.name`",
                found,
                location,
                "ensure the MCP server returns a non-empty `serverInfo.name`",
            )
        })?
        .to_owned();

    let version = obj
        .get("version")
        .and_then(SettingValue::as_str)
        .ok_or_else(|| {
            let found = obj.get("version").map_or_else(
                || "missing `serverInfo.version`".to_owned(),
                |v| format!("JSON {} for `serverInfo.version`", v.kind_name()),
            );
            McpError::tool(
                McpToolErrorCode::McpInvalidResult,
                "string `serverInfo.version`",
                found,
                location,
                "ensure the MCP server returns a string `serverInfo.version`",
            )
        })?
        .to_owned();

    Ok(ServerInfo { name, version })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_initialize_result_validates_fields_and_instruction_budget() {
        let valid = SettingValue::from_json_str(
            r#"{"protocolVersion":"2025-03-26","capabilities":{"tools":{}},"serverInfo":{"name":"mock","version":"1.2.3"},"instructions":"Hello server   "}"#,
        )
        .unwrap();
        let init = parse_initialize_result("demo", 1024, &valid, "test").unwrap();
        assert_eq!(init.protocol_version, "2025-03-26");
        assert_eq!(init.server_info.name, "mock");
        assert_eq!(init.server_info.version, "1.2.3");
        assert!(init.capabilities.has_tools());
        assert!(!init.capabilities.has_resources());
        assert_eq!(
            init.attributed_instructions,
            "### MCP server: demo\n\nHello server"
        );

        // Instructions exceeding budget fail closed with MCP_INSTRUCTIONS_TOO_LARGE
        let err = parse_initialize_result("demo", 10, &valid, "test").unwrap_err();
        assert_eq!(err.mcp_code(), "MCP_INSTRUCTIONS_TOO_LARGE");

        // Missing serverInfo fails closed
        let missing_info = SettingValue::from_json_str(
            r#"{"protocolVersion":"2025-03-26","capabilities":{}}"#,
        )
        .unwrap();
        let err = parse_initialize_result("demo", 1024, &missing_info, "test").unwrap_err();
        assert_eq!(err.mcp_code(), "MCP_INVALID_RESULT");

        // Non-object capabilities fails closed
        let bad_caps = SettingValue::from_json_str(
            r#"{"protocolVersion":"2025-03-26","capabilities":[],"serverInfo":{"name":"a","version":"1"}}"#,
        )
        .unwrap();
        let err = parse_initialize_result("demo", 1024, &bad_caps, "test").unwrap_err();
        assert_eq!(err.mcp_code(), "MCP_INVALID_RESULT");
    }
}
