//! Pure-`std` JSON-RPC 2.0 wire types and strict fail-closed NDJSON framing over `SettingValue`.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/mcp/mcp-client/src/transport.ts` & `connection.ts` (delegates
//!     stdio JSON-RPC 2.0 framing to `@modelcontextprotocol/client/stdio`)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/style.txt:36-46` (closed discriminated [`JsonRpcMessage`] and
//!     [`JsonRpcResponseOutcome`] enums making simultaneous `result`+`error` unrepresentable)
//!   - `upstream/blood-guide/packages.txt:103` & `AGENTS.md` §5, §6 (frame parsing errors NEVER
//!     echo raw wire payloads; only byte counts, field names, and JSON value kinds are reported)
//! - **Own design (`own-design`)**:
//!   - Zero third-party dependencies: reuses `harness_settings::SettingValue` pure-`std` RFC-8259
//!     JSON encoder/decoder.
//!   - Enforces a configurable maximum NDJSON line length (`DEFAULT_MAX_FRAME_BYTES = 4 MiB`) and
//!     strict JSON-RPC 2.0 structural checks (exact `"jsonrpc": "2.0"`, integer/string `id`,
//!     mutually exclusive `result` vs `error`, no `method` paired with `result`/`error`).

use std::collections::BTreeMap;
use std::fmt;

use harness_settings::SettingValue;

use crate::error::{McpError, McpToolErrorCode};

/// Exact JSON-RPC protocol version required on every frame.
pub const JSONRPC_VERSION: &str = "2.0";

/// Standard JSON-RPC 2.0 error code: Parse error (`-32700`).
pub const JSONRPC_PARSE_ERROR: i64 = -32700;
/// Standard JSON-RPC 2.0 error code: Invalid Request (`-32600`).
pub const JSONRPC_INVALID_REQUEST: i64 = -32600;
/// Standard JSON-RPC 2.0 error code: Method not found (`-32601`).
pub const JSONRPC_METHOD_NOT_FOUND: i64 = -32601;
/// Standard JSON-RPC 2.0 error code: Invalid params (`-32602`).
pub const JSONRPC_INVALID_PARAMS: i64 = -32602;
/// Standard JSON-RPC 2.0 error code: Internal error (`-32603`).
pub const JSONRPC_INTERNAL_ERROR: i64 = -32603;

/// Default maximum size of a single incoming NDJSON line in bytes (4 MiB).
pub const DEFAULT_MAX_FRAME_BYTES: usize = 4 * 1024 * 1024;

/// JSON-RPC 2.0 request/response identifier (integer or string; `null` rejected on responses).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum JsonRpcId {
    Int(i64),
    String(String),
}

impl JsonRpcId {
    /// Convert into [`SettingValue`].
    pub fn to_setting_value(&self) -> SettingValue {
        match self {
            Self::Int(n) => SettingValue::Int(*n),
            Self::String(s) => SettingValue::String(s.clone()),
        }
    }

    /// Structural description safe for diagnostics (never echoes arbitrary string id payload).
    pub fn safe_summary(&self) -> String {
        match self {
            Self::Int(n) => format!("int({n})"),
            Self::String(s) => format!("string(len={})", s.len()),
        }
    }

    fn from_setting_value(value: &SettingValue, location: &'static str) -> Result<Self, McpError> {
        match value {
            SettingValue::Int(n) => Ok(Self::Int(*n)),
            SettingValue::String(s) if !s.is_empty() => Ok(Self::String(s.clone())),
            SettingValue::String(_) => Err(McpError::tool(
                McpToolErrorCode::McpInvalidResult,
                "non-empty string or integer JSON-RPC `id`",
                "empty string `id`",
                location,
                "ensure JSON-RPC `id` is an integer or non-empty string",
            )),
            other => Err(McpError::tool(
                McpToolErrorCode::McpInvalidResult,
                "integer or non-empty string JSON-RPC `id`",
                format!("JSON {} for `id`", other.kind_name()),
                location,
                "ensure JSON-RPC `id` is an integer or non-empty string",
            )),
        }
    }
}

impl fmt::Display for JsonRpcId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Int(n) => write!(f, "{n}"),
            Self::String(s) => write!(f, "string(len={})", s.len()),
        }
    }
}

/// JSON-RPC 2.0 error object (`{ code, message, data? }`).
#[derive(Debug, Clone, PartialEq)]
pub struct JsonRpcErrorObject {
    pub code: i64,
    pub message: String,
    pub data: Option<SettingValue>,
}

impl JsonRpcErrorObject {
    /// Serialize into a JSON object [`SettingValue`].
    pub fn to_setting_value(&self) -> SettingValue {
        let mut map = BTreeMap::new();
        map.insert("code".to_owned(), SettingValue::Int(self.code));
        map.insert(
            "message".to_owned(),
            SettingValue::String(self.message.clone()),
        );
        if let Some(data) = &self.data {
            map.insert("data".to_owned(), data.clone());
        }
        SettingValue::Object(map)
    }

    fn from_setting_value(value: &SettingValue, location: &'static str) -> Result<Self, McpError> {
        let obj = value.as_object().ok_or_else(|| {
            McpError::tool(
                McpToolErrorCode::McpInvalidResult,
                "JSON object for JSON-RPC `error`",
                format!("JSON {}", value.kind_name()),
                location,
                "ensure JSON-RPC `error` is an object containing integer `code` and string `message`",
            )
        })?;

        let code = obj
            .get("code")
            .and_then(SettingValue::as_i64)
            .ok_or_else(|| {
                let found = obj
                    .get("code")
                    .map_or_else(|| "missing".to_owned(), |v| format!("JSON {}", v.kind_name()));
                McpError::tool(
                    McpToolErrorCode::McpInvalidResult,
                    "integer `error.code`",
                    format!("`error.code` is {found}"),
                    location,
                    "ensure JSON-RPC `error.code` is an integer",
                )
            })?;

        let message = obj
            .get("message")
            .and_then(SettingValue::as_str)
            .ok_or_else(|| {
                let found = obj
                    .get("message")
                    .map_or_else(|| "missing".to_owned(), |v| format!("JSON {}", v.kind_name()));
                McpError::tool(
                    McpToolErrorCode::McpInvalidResult,
                    "string `error.message`",
                    format!("`error.message` is {found}"),
                    location,
                    "ensure JSON-RPC `error.message` is a string",
                )
            })?
            .to_owned();

        let data = obj.get("data").cloned();
        Ok(Self {
            code,
            message,
            data,
        })
    }
}

/// Outgoing or incoming JSON-RPC 2.0 request (has both `id` and `method`).
#[derive(Debug, Clone, PartialEq)]
pub struct JsonRpcRequest {
    pub id: JsonRpcId,
    pub method: String,
    pub params: Option<SettingValue>,
}

/// Outgoing or incoming JSON-RPC 2.0 notification (has `method`, no `id`).
#[derive(Debug, Clone, PartialEq)]
pub struct JsonRpcNotification {
    pub method: String,
    pub params: Option<SettingValue>,
}

/// Mutually exclusive outcome of a JSON-RPC 2.0 response.
#[derive(Debug, Clone, PartialEq)]
pub enum JsonRpcResponseOutcome {
    Result(SettingValue),
    Error(JsonRpcErrorObject),
}

/// Outgoing or incoming JSON-RPC 2.0 response (has `id` and exactly one of `result`/`error`).
#[derive(Debug, Clone, PartialEq)]
pub struct JsonRpcResponse {
    pub id: JsonRpcId,
    pub outcome: JsonRpcResponseOutcome,
}

impl JsonRpcResponse {
    /// Construct a success response.
    pub fn ok(id: JsonRpcId, result: SettingValue) -> Self {
        Self {
            id,
            outcome: JsonRpcResponseOutcome::Result(result),
        }
    }

    /// Construct an error response.
    pub fn err(id: JsonRpcId, code: i64, message: impl Into<String>) -> Self {
        Self {
            id,
            outcome: JsonRpcResponseOutcome::Error(JsonRpcErrorObject {
                code,
                message: message.into(),
                data: None,
            }),
        }
    }
}

/// Closed union of every valid JSON-RPC 2.0 stdio message.
#[derive(Debug, Clone, PartialEq)]
pub enum JsonRpcMessage {
    Request(JsonRpcRequest),
    Notification(JsonRpcNotification),
    Response(JsonRpcResponse),
}

impl JsonRpcMessage {
    /// Convert this message into a [`SettingValue`] object ready for compact JSON encoding.
    pub fn to_setting_value(&self) -> SettingValue {
        let mut map = BTreeMap::new();
        map.insert(
            "jsonrpc".to_owned(),
            SettingValue::String(JSONRPC_VERSION.to_owned()),
        );
        match self {
            Self::Request(req) => {
                map.insert("id".to_owned(), req.id.to_setting_value());
                map.insert("method".to_owned(), SettingValue::String(req.method.clone()));
                if let Some(params) = &req.params {
                    map.insert("params".to_owned(), params.clone());
                }
            }
            Self::Notification(notif) => {
                map.insert(
                    "method".to_owned(),
                    SettingValue::String(notif.method.clone()),
                );
                if let Some(params) = &notif.params {
                    map.insert("params".to_owned(), params.clone());
                }
            }
            Self::Response(resp) => {
                map.insert("id".to_owned(), resp.id.to_setting_value());
                match &resp.outcome {
                    JsonRpcResponseOutcome::Result(res) => {
                        map.insert("result".to_owned(), res.clone());
                    }
                    JsonRpcResponseOutcome::Error(err) => {
                        map.insert("error".to_owned(), err.to_setting_value());
                    }
                }
            }
        }
        SettingValue::Object(map)
    }

    /// Encode this message into a single-line NDJSON frame ending with `'\n'`.
    pub fn encode_ndjson_line(&self) -> Result<String, McpError> {
        let location = "harness-mcp::jsonrpc::JsonRpcMessage::encode_ndjson_line";
        let mut encoded = self.to_setting_value().to_json_string().map_err(|_| {
            McpError::tool(
                McpToolErrorCode::McpInvalidResult,
                "JSON-serializable JSON-RPC 2.0 message (finite numbers)",
                "non-serializable message value",
                location,
                "ensure all numeric fields in JSON-RPC params/results are finite",
            )
        })?;
        if encoded.contains('\n') || encoded.contains('\r') {
            return Err(McpError::tool(
                McpToolErrorCode::McpInvalidResult,
                "single-line NDJSON without unescaped newlines",
                format!("encoded frame contained raw newline (bytes={})", encoded.len()),
                location,
                "escape newline characters inside JSON strings before stdio framing",
            ));
        }
        encoded.push('\n');
        Ok(encoded)
    }

    /// Decode and strictly validate one incoming NDJSON frame (raw UTF-8 bytes without trailing
    /// newline or with optional trailing `\r`/`\n`), enforcing `max_frame_bytes`.
    pub fn decode_ndjson_bytes(
        raw_bytes: &[u8],
        max_frame_bytes: usize,
    ) -> Result<Self, McpError> {
        let location = "harness-mcp::jsonrpc::JsonRpcMessage::decode_ndjson_bytes";
        if raw_bytes.len() > max_frame_bytes {
            return Err(McpError::tool(
                McpToolErrorCode::McpInvalidResult,
                format!("NDJSON frame <= {max_frame_bytes} bytes"),
                format!("oversized frame (bytes={})", raw_bytes.len()),
                location,
                "reduce server response size or raise max_frame_bytes if legitimately needed",
            ));
        }

        let text = std::str::from_utf8(raw_bytes).map_err(|_| {
            McpError::tool(
                McpToolErrorCode::McpInvalidResult,
                "valid UTF-8 NDJSON frame",
                format!("invalid UTF-8 bytes (len={})", raw_bytes.len()),
                location,
                "ensure the MCP server writes valid UTF-8 JSON-RPC 2.0 lines to stdout",
            )
        })?;

        let trimmed = text.trim_end_matches(&['\r', '\n'][..]);
        if trimmed.is_empty() {
            return Err(McpError::tool(
                McpToolErrorCode::McpInvalidResult,
                "non-empty JSON-RPC 2.0 object frame",
                "empty frame",
                location,
                "ensure the MCP server emits complete JSON-RPC 2.0 objects per line",
            ));
        }

        let parsed = SettingValue::from_json_str(trimmed).map_err(|_| {
            McpError::tool(
                McpToolErrorCode::McpInvalidResult,
                "valid RFC-8259 JSON frame",
                format!("non-JSON frame (bytes={})", trimmed.len()),
                location,
                "ensure the MCP server writes only JSON-RPC 2.0 frames to stdout (logs must go to stderr)",
            )
        })?;

        Self::from_setting_value(&parsed)
    }

    /// Strictly validate a parsed [`SettingValue`] as a JSON-RPC 2.0 message.
    pub fn from_setting_value(value: &SettingValue) -> Result<Self, McpError> {
        let location = "harness-mcp::jsonrpc::JsonRpcMessage::from_setting_value";
        let obj = value.as_object().ok_or_else(|| {
            McpError::tool(
                McpToolErrorCode::McpInvalidResult,
                "top-level JSON object for JSON-RPC 2.0 message",
                format!("JSON {}", value.kind_name()),
                location,
                "MCP stdio transport requires one JSON-RPC 2.0 object per line (no bare scalars or batch arrays)",
            )
        })?;

        match obj.get("jsonrpc") {
            Some(SettingValue::String(ver)) if ver == JSONRPC_VERSION => {}
            Some(other) => {
                return Err(McpError::tool(
                    McpToolErrorCode::McpInvalidResult,
                    "\"jsonrpc\": \"2.0\"",
                    format!("invalid `jsonrpc` field (kind={})", other.kind_name()),
                    location,
                    "every MCP stdio frame must specify \"jsonrpc\": \"2.0\"",
                ));
            }
            None => {
                return Err(McpError::tool(
                    McpToolErrorCode::McpInvalidResult,
                    "\"jsonrpc\": \"2.0\"",
                    "missing `jsonrpc` field",
                    location,
                    "every MCP stdio frame must include \"jsonrpc\": \"2.0\"",
                ));
            }
        }

        let has_method = obj.contains_key("method");
        let has_result = obj.contains_key("result");
        let has_error = obj.contains_key("error");
        let has_id = obj.contains_key("id");

        if has_method {
            if has_result || has_error {
                return Err(McpError::tool(
                    McpToolErrorCode::McpInvalidResult,
                    "request/notification without `result` or `error`",
                    "frame contains `method` together with `result`/`error`",
                    location,
                    "separate JSON-RPC requests/notifications from responses",
                ));
            }

            let method = obj
                .get("method")
                .and_then(SettingValue::as_str)
                .ok_or_else(|| {
                    let kind = obj
                        .get("method")
                        .map_or("missing", SettingValue::kind_name);
                    McpError::tool(
                        McpToolErrorCode::McpInvalidResult,
                        "non-empty string `method`",
                        format!("JSON {kind} for `method`"),
                        location,
                        "ensure JSON-RPC `method` is a non-empty string",
                    )
                })?;
            if method.is_empty() {
                return Err(McpError::tool(
                    McpToolErrorCode::McpInvalidResult,
                    "non-empty string `method`",
                    "empty `method` string",
                    location,
                    "provide a non-empty JSON-RPC method name",
                ));
            }

            let params = match obj.get("params") {
                None => None,
                Some(p @ (SettingValue::Object(_) | SettingValue::Array(_))) => Some(p.clone()),
                Some(other) => {
                    return Err(McpError::tool(
                        McpToolErrorCode::McpInvalidResult,
                        "object or array for optional `params`",
                        format!("JSON {} for `params`", other.kind_name()),
                        location,
                        "JSON-RPC 2.0 `params` must be a structured object or array when present",
                    ));
                }
            };

            if has_id {
                let id_val = obj.get("id").expect("checked has_id");
                let id = JsonRpcId::from_setting_value(id_val, location)?;
                Ok(Self::Request(JsonRpcRequest {
                    id,
                    method: method.to_owned(),
                    params,
                }))
            } else {
                Ok(Self::Notification(JsonRpcNotification {
                    method: method.to_owned(),
                    params,
                }))
            }
        } else {
            // Must be a JSON-RPC Response
            if !has_id {
                return Err(McpError::tool(
                    McpToolErrorCode::McpInvalidResult,
                    "JSON-RPC response with `id`",
                    "response missing `id`",
                    location,
                    "every JSON-RPC 2.0 response must echo the request `id`",
                ));
            }
            let id = JsonRpcId::from_setting_value(obj.get("id").expect("checked has_id"), location)?;

            match (has_result, has_error) {
                (true, true) => Err(McpError::tool(
                    McpToolErrorCode::McpInvalidResult,
                    "exactly one of `result` or `error`",
                    "both `result` and `error` present in response",
                    location,
                    "a JSON-RPC 2.0 response must not include both `result` and `error`",
                )),
                (false, false) => Err(McpError::tool(
                    McpToolErrorCode::McpInvalidResult,
                    "exactly one of `result` or `error`",
                    "neither `result` nor `error` present in response",
                    location,
                    "a JSON-RPC 2.0 response must include either `result` or `error`",
                )),
                (true, false) => {
                    let result = obj.get("result").expect("checked has_result").clone();
                    Ok(Self::Response(JsonRpcResponse {
                        id,
                        outcome: JsonRpcResponseOutcome::Result(result),
                    }))
                }
                (false, true) => {
                    let err_obj = JsonRpcErrorObject::from_setting_value(
                        obj.get("error").expect("checked has_error"),
                        location,
                    )?;
                    Ok(Self::Response(JsonRpcResponse {
                        id,
                        outcome: JsonRpcResponseOutcome::Error(err_obj),
                    }))
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use harness_types::ErrorCode;

    #[test]
    fn round_trip_request_notification_and_responses() {
        let req = JsonRpcMessage::Request(JsonRpcRequest {
            id: JsonRpcId::Int(7),
            method: "ping".to_owned(),
            params: Some(SettingValue::empty_object()),
        });
        let line = req.encode_ndjson_line().unwrap();
        assert!(line.ends_with('\n'));
        assert!(!line[..line.len() - 1].contains('\n'));
        assert_eq!(
            JsonRpcMessage::decode_ndjson_bytes(line.as_bytes(), DEFAULT_MAX_FRAME_BYTES).unwrap(),
            req
        );

        let notif = JsonRpcMessage::Notification(JsonRpcNotification {
            method: "notifications/initialized".to_owned(),
            params: None,
        });
        let line = notif.encode_ndjson_line().unwrap();
        assert_eq!(
            JsonRpcMessage::decode_ndjson_bytes(line.as_bytes(), DEFAULT_MAX_FRAME_BYTES).unwrap(),
            notif
        );

        let ok_resp = JsonRpcMessage::Response(JsonRpcResponse::ok(
            JsonRpcId::Int(7),
            SettingValue::empty_object(),
        ));
        let line = ok_resp.encode_ndjson_line().unwrap();
        assert_eq!(
            JsonRpcMessage::decode_ndjson_bytes(line.as_bytes(), DEFAULT_MAX_FRAME_BYTES).unwrap(),
            ok_resp
        );

        let err_resp = JsonRpcMessage::Response(JsonRpcResponse::err(
            JsonRpcId::String("srv-1".to_owned()),
            JSONRPC_METHOD_NOT_FOUND,
            "method not supported",
        ));
        let line = err_resp.encode_ndjson_line().unwrap();
        assert_eq!(
            JsonRpcMessage::decode_ndjson_bytes(line.as_bytes(), DEFAULT_MAX_FRAME_BYTES).unwrap(),
            err_resp
        );
    }

    #[test]
    fn malformed_frames_fail_closed_without_leaking_payload() {
        let cases: &[(&[u8], &str)] = &[
            (b"not-json-secret-marker-xyz", "non-JSON"),
            (b"\xff\xfe\xfd", "invalid UTF-8"),
            (b"[]", "JSON array"),
            (b"{\"id\":1,\"result\":{}}", "missing `jsonrpc`"),
            (b"{\"jsonrpc\":\"1.0\",\"id\":1,\"result\":{}}", "invalid `jsonrpc`"),
            (b"{\"jsonrpc\":\"2.0\",\"result\":{}}", "missing `id`"),
            (b"{\"jsonrpc\":\"2.0\",\"id\":null,\"result\":{}}", "JSON null"),
            (
                b"{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{},\"error\":{\"code\":-1,\"message\":\"x\"}}",
                "both `result` and `error`",
            ),
            (b"{\"jsonrpc\":\"2.0\",\"id\":1}", "neither `result` nor `error`"),
            (
                b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\",\"result\":{}}",
                "frame contains `method` together with `result`/`error`",
            ),
            (
                b"{\"jsonrpc\":\"2.0\",\"id\":1,\"error\":{\"code\":\"bad\",\"message\":\"x\"}}",
                "`error.code`",
            ),
        ];

        for (raw, expected_needle) in cases {
            let err =
                JsonRpcMessage::decode_ndjson_bytes(raw, DEFAULT_MAX_FRAME_BYTES).unwrap_err();
            assert_eq!(err.code, ErrorCode::SerializationError);
            assert_eq!(err.mcp_code(), "MCP_INVALID_RESULT");
            assert!(
                err.found.contains(expected_needle),
                "expected `{expected_needle}` in `{}`",
                err.found
            );
            assert!(!err.to_string().contains("secret-marker-xyz"));
        }

        // Oversized frame rejected
        let oversized = b"{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"a\":\"1234567890\"}}";
        let err = JsonRpcMessage::decode_ndjson_bytes(oversized, 16).unwrap_err();
        assert_eq!(err.code, ErrorCode::SerializationError);
        assert!(err.found.contains("oversized frame"));
    }
}
