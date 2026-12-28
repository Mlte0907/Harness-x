//! MCP tool naming, schema mapping, default-empty declared capabilities, and content projection.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/mcp/mcp-client/src/tools.ts:112-149` (`MAX_PUBLIC_NAME_LENGTH=64`,
//!     `INVALID_NAME_CHARS`, `HASH_LENGTH=12`, `publicToolName` with 12-hex SHA-256 suffix on
//!     lossy normalization or truncation)
//!   - `upstream/dsh/packages/mcp/mcp-client/src/tools.ts:176-240` (`tools/list` parsing,
//!     duplicate public name detection, `inputSchema`, `outputSchema`, `taskRequired`)
//!   - `upstream/dsh/packages/mcp/mcp-client/src/tools.ts:624-717` (`imageDiagnostic`,
//!     `extractText`, `projectContent`: text coalescing, image unavailable placeholder,
//!     `resource_link`, `audio`, `resource`, unknown/non-object blocks, empty fallback)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/packages.txt:15-30` & `AGENTS.md` §4 Invariant #2 (external MCP tools
//!     start with `declared_caps = []` — deny-by-default — and produce a deny-all `CapabilityGate`)
//!   - `upstream/blood-guide/style.txt:36-46` (closed discriminated [`McpContentBlock`] and
//!     [`ProjectedContentBlock`] enums)
//! - **Own design (`own-design`)**:
//!   - Pure-`std` FIPS 180-4 SHA-256 implementation (zero external crypto dependencies) matching
//!     Node `crypto.createHash('sha256')` for `public_tool_name`.
//!   - Durable `AttachmentStore` image admission and Ajv `outputSchema` validation are deferred
//!     and recorded in `known_differences`; image blocks project via the upstream default
//!     unavailable placeholder while retaining raw blocks on [`McpCallToolResult`].

use std::collections::BTreeMap;
use std::fmt::Write as _;

use harness_caps::{Cap, CapabilityGate};
use harness_settings::SettingValue;

use crate::config::validate_server_name;
use crate::error::{McpError, McpToolErrorCode};

/// Maximum length of a model-facing public MCP tool name
/// (`upstream/dsh/packages/mcp/mcp-client/src/tools.ts:115`).
pub const MAX_PUBLIC_NAME_LENGTH: usize = 64;

/// Number of lowercase SHA-256 hex chars appended when normalization or truncation is lossy
/// (`upstream/dsh/packages/mcp/mcp-client/src/tools.ts:121`).
pub const HASH_LENGTH: usize = 12;

/// Derive the deterministic model-facing public tool name `mcp__<serverName>__<rawName>`
/// (`upstream/dsh/packages/mcp/mcp-client/src/tools.ts:138-149`).
///
/// - When every character in `mcp__<serverName>__<rawName>` is in `[A-Za-z0-9_-]` and the total
///   length is `<= 64`, returns it verbatim.
/// - Otherwise replaces disallowed characters with `'_'`, truncates the prefix to
///   `64 - 12 - 1 = 51` bytes, and appends `_<12-hex-sha256(serverName + "\0" + rawName)>`.
pub fn public_tool_name(server_name: &str, raw_name: &str) -> String {
    let joined = format!("mcp__{server_name}__{raw_name}");
    let normalized: String = joined
        .chars()
        .map(|ch| {
            if ch.is_ascii_alphanumeric() || ch == '_' || ch == '-' {
                ch
            } else {
                '_'
            }
        })
        .collect();

    if normalized == joined && normalized.len() <= MAX_PUBLIC_NAME_LENGTH {
        return normalized;
    }

    let mut hash_input = Vec::with_capacity(server_name.len() + 1 + raw_name.len());
    hash_input.extend_from_slice(server_name.as_bytes());
    hash_input.push(0);
    hash_input.extend_from_slice(raw_name.as_bytes());

    let digest = sha256(&hash_input);
    let mut hash_hex = String::with_capacity(HASH_LENGTH);
    for &byte in &digest[..(HASH_LENGTH / 2)] {
        let _ = write!(hash_hex, "{byte:02x}");
    }

    let prefix_cap = MAX_PUBLIC_NAME_LENGTH - HASH_LENGTH - 1;
    let prefix = &normalized[..normalized.len().min(prefix_cap)];
    format!("{prefix}_{hash_hex}")
}

/// Validated metadata for one tool advertised by an MCP server via `tools/list`
/// (`upstream/dsh/packages/mcp/mcp-client/src/tools.ts:180-238`).
///
/// Enforces Invariant #2 (Deny-by-Default): [`Self::declared_caps`] defaults to empty (`[]`) and
/// [`Self::capability_gate`] returns a deny-all [`CapabilityGate`].
#[derive(Debug, Clone, PartialEq)]
pub struct McpToolDescriptor {
    /// Local server namespace (`config.server_name`).
    pub server_name: String,
    /// Upstream server's original tool name, preserved verbatim for `tools/call`.
    pub raw_name: String,
    /// Model-facing unique public name (`public_tool_name(&server_name, &raw_name)`).
    pub public_name: String,
    /// Model-facing tool description (empty string when omitted by server).
    pub description: String,
    /// Upstream JSON input schema, guaranteed to be [`SettingValue::Object`].
    pub input_schema: SettingValue,
    /// Optional advertised structured output schema, guaranteed to be [`SettingValue::Object`] when `Some`.
    pub output_schema: Option<SettingValue>,
    /// True when upstream tool declares `execution.taskSupport == "required"` (`tools.ts:227`).
    pub task_required: bool,
    /// Declared host capabilities required by this external tool. Defaults to `[]` (Invariant #2).
    pub declared_caps: Vec<Cap>,
}

impl McpToolDescriptor {
    /// Parse and validate one `tools/list` entry from wire JSON.
    pub fn from_wire_value(server_name: &str, value: &SettingValue) -> Result<Self, McpError> {
        validate_server_name(server_name)?;
        let location =
            "harness-mcp::tools::McpToolDescriptor::from_wire_value (upstream: packages/mcp/mcp-client/src/tools.ts:180-238)";

        let obj = value.as_object().ok_or_else(|| {
            McpError::tool(
                McpToolErrorCode::McpInvalidResult,
                "JSON object for MCP tool entry",
                format!("JSON {}", value.kind_name()),
                location,
                "ensure every item in `tools/list` result `tools` array is a JSON object",
            )
        })?;

        let raw_name = obj
            .get("name")
            .and_then(SettingValue::as_str)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                let found = obj.get("name").map_or_else(
                    || "missing".to_owned(),
                    |v| format!("JSON {} (empty or non-string)", v.kind_name()),
                );
                McpError::tool(
                    McpToolErrorCode::McpInvalidResult,
                    "non-empty string `tool.name`",
                    found,
                    location,
                    "every MCP tool must declare a non-empty string `name`",
                )
            })?
            .to_owned();

        let description = match obj.get("description") {
            None | Some(SettingValue::Null) => String::new(),
            Some(SettingValue::String(s)) => s.clone(),
            Some(other) => {
                return Err(McpError::tool(
                    McpToolErrorCode::McpInvalidResult,
                    "optional string `tool.description`",
                    format!("JSON {}", other.kind_name()),
                    location,
                    "omit `description` or supply a JSON string",
                ));
            }
        };

        let input_schema = match obj.get("inputSchema") {
            Some(schema @ SettingValue::Object(_)) => schema.clone(),
            Some(other) => {
                return Err(McpError::tool(
                    McpToolErrorCode::McpInvalidResult,
                    "JSON object for `tool.inputSchema`",
                    format!("JSON {}", other.kind_name()),
                    location,
                    "MCP tools must declare `inputSchema` as a JSON Schema object",
                ));
            }
            None => {
                return Err(McpError::tool(
                    McpToolErrorCode::McpInvalidResult,
                    "required JSON object `tool.inputSchema`",
                    "missing `inputSchema`",
                    location,
                    "include an `inputSchema` JSON object on each MCP tool",
                ));
            }
        };

        let output_schema = match obj.get("outputSchema") {
            None | Some(SettingValue::Null) => None,
            Some(schema @ SettingValue::Object(_)) => Some(schema.clone()),
            Some(other) => {
                return Err(McpError::tool(
                    McpToolErrorCode::McpInvalidResult,
                    "optional JSON object for `tool.outputSchema`",
                    format!("JSON {}", other.kind_name()),
                    location,
                    "omit `outputSchema` or provide a JSON Schema object",
                ));
            }
        };

        let task_required = obj
            .get("execution")
            .and_then(SettingValue::as_object)
            .and_then(|exec| exec.get("taskSupport"))
            .and_then(SettingValue::as_str)
            == Some("required");

        let public_name = public_tool_name(server_name, &raw_name);
        Ok(Self {
            server_name: server_name.to_owned(),
            raw_name,
            public_name,
            description,
            input_schema,
            output_schema,
            task_required,
            declared_caps: Vec::new(), // Invariant #2: deny-by-default caps = []
        })
    }

    /// Return a deny-by-default [`CapabilityGate`] (`caps = []`) scoped to this tool's public name
    /// (Invariant #2).
    pub fn capability_gate(&self) -> CapabilityGate {
        CapabilityGate::deny_all(&self.public_name)
    }
}

/// One page returned by `tools/list`.
#[derive(Debug, Clone, PartialEq)]
pub struct McpToolListPage {
    pub tools: Vec<McpToolDescriptor>,
    pub next_cursor: Option<String>,
}

/// Parsed MCP content block from a `tools/call` result
/// (`upstream/dsh/packages/mcp/mcp-client/src/tools.ts:297-304,680-711`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum McpContentBlock {
    Text {
        text: Option<String>,
    },
    Image {
        mime_type: Option<String>,
        data: Option<String>,
    },
    ResourceLink {
        name: Option<String>,
        uri: Option<String>,
    },
    Audio {
        mime_type: Option<String>,
    },
    Resource,
    /// Any unknown `type` string or non-object item in the `content` array.
    Unsupported {
        block_type: Option<String>,
        non_object: bool,
    },
}

impl McpContentBlock {
    /// Classify a raw wire JSON item from `result.content`.
    pub fn from_wire_value(value: &SettingValue) -> Self {
        let Some(obj) = value.as_object() else {
            return Self::Unsupported {
                block_type: None,
                non_object: true,
            };
        };
        let block_type = obj.get("type").and_then(SettingValue::as_str);
        match block_type {
            Some("text") => Self::Text {
                text: obj.get("text").and_then(SettingValue::as_str).map(str::to_owned),
            },
            Some("image") => Self::Image {
                mime_type: obj
                    .get("mimeType")
                    .and_then(SettingValue::as_str)
                    .map(str::to_owned),
                data: obj.get("data").and_then(SettingValue::as_str).map(str::to_owned),
            },
            Some("resource_link") => Self::ResourceLink {
                name: obj.get("name").and_then(SettingValue::as_str).map(str::to_owned),
                uri: obj.get("uri").and_then(SettingValue::as_str).map(str::to_owned),
            },
            Some("audio") => Self::Audio {
                mime_type: obj
                    .get("mimeType")
                    .and_then(SettingValue::as_str)
                    .map(str::to_owned),
            },
            Some("resource") => Self::Resource,
            other => Self::Unsupported {
                block_type: other.map(str::to_owned),
                non_object: false,
            },
        }
    }
}

/// Model-visible content block produced by [`project_content`]
/// (`upstream/dsh/packages/mcp/mcp-client/src/tools.ts:664-717`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProjectedContentBlock {
    Text(String),
}

impl ProjectedContentBlock {
    /// Borrow the projected text payload.
    pub fn as_text(&self) -> &str {
        match self {
            Self::Text(s) => s.as_str(),
        }
    }
}

/// Stable diagnostic text for an image block not admitted to durable model context
/// (`upstream/dsh/packages/mcp/mcp-client/src/tools.ts:593-596`).
pub fn image_unavailable_diagnostic(mime_type: Option<&str>, reason: &str) -> String {
    let media_type = mime_type.unwrap_or("unknown media type");
    format!(
        "[image unavailable: {media_type}; {reason}; raw image data remains available to programmatic callers]"
    )
}

/// Project ordered MCP content blocks into the core model-visible vocabulary
/// (`upstream/dsh/packages/mcp/mcp-client/src/tools.ts:664-717`).
///
/// Adjacent text-like runs are newline-coalesced; image blocks split those runs at their original
/// position (using the default unavailable placeholder because durable `AttachmentStore` admission
/// is deferred in M2-021).
pub fn project_content(
    blocks: &[McpContentBlock],
    tool_name: &str,
) -> Vec<ProjectedContentBlock> {
    let mut projected = Vec::new();
    let mut text_buf: Vec<String> = Vec::new();
    let flush_text = |buf: &mut Vec<String>, out: &mut Vec<ProjectedContentBlock>| {
        if !buf.is_empty() {
            out.push(ProjectedContentBlock::Text(buf.join("\n")));
            buf.clear();
        }
    };

    for block in blocks {
        match block {
            McpContentBlock::Text { text: Some(t) } => text_buf.push(t.clone()),
            McpContentBlock::Text { text: None } => {}
            McpContentBlock::Image { mime_type, .. } => {
                flush_text(&mut text_buf, &mut projected);
                projected.push(ProjectedContentBlock::Text(image_unavailable_diagnostic(
                    mime_type.as_deref(),
                    "this result was not admitted to durable model context",
                )));
            }
            McpContentBlock::ResourceLink {
                name: Some(name),
                uri: Some(uri),
            } => {
                text_buf.push(format!("Resource link: {name} ({uri})"));
            }
            McpContentBlock::ResourceLink { .. } => {
                text_buf.push(
                    "[resource link unavailable: the MCP block is missing its name or URI]"
                        .to_owned(),
                );
            }
            McpContentBlock::Audio { mime_type } => {
                let mt = mime_type.as_deref().unwrap_or("unknown media type");
                text_buf.push(format!(
                    "[audio result unsupported: {mt}; raw audio data remains available to programmatic callers]"
                ));
            }
            McpContentBlock::Resource => {
                text_buf.push(
                    "[embedded resource unsupported; raw resource data remains available to programmatic callers]"
                        .to_owned(),
                );
            }
            McpContentBlock::Unsupported {
                non_object: true, ..
            } => {
                text_buf.push("[unsupported MCP content block: expected an object]".to_owned());
            }
            McpContentBlock::Unsupported {
                block_type: Some(ty),
                non_object: false,
            } => {
                text_buf.push(format!("[unsupported MCP content type: {ty}]"));
            }
            McpContentBlock::Unsupported {
                block_type: None,
                non_object: false,
            } => {
                text_buf.push("[unsupported MCP content type: undefined]".to_owned());
            }
        }
    }
    flush_text(&mut text_buf, &mut projected);

    if projected.is_empty() {
        projected.push(ProjectedContentBlock::Text(format!(
            "({tool_name} returned no model-visible content)"
        )));
    }
    projected
}

/// Flatten projected MCP content blocks into a single newline-joined string
/// (`upstream/dsh/packages/mcp/mcp-client/src/tools.ts:650-656`).
pub fn extract_text(blocks: &[McpContentBlock], tool_name: &str) -> String {
    project_content(blocks, tool_name)
        .into_iter()
        .map(|b| match b {
            ProjectedContentBlock::Text(s) => s,
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// Validated outcome of one `tools/call` invocation
/// (`upstream/dsh/packages/mcp/mcp-client/src/tools.ts:104-110,364-386`).
#[derive(Debug, Clone, PartialEq)]
pub struct McpCallToolResult {
    /// Upstream raw tool name used for projection fallbacks.
    pub raw_name: String,
    /// Parsed content blocks in protocol order.
    pub content: Vec<McpContentBlock>,
    /// Canonical raw wire content values retained for programmatic callers.
    pub raw_content: Vec<SettingValue>,
    /// Optional structured output payload from `structuredContent` (preserved unvalidated; Ajv deferred).
    pub structured_content: Option<SettingValue>,
    /// True when the server reported a tool-level error (`isError: true`).
    pub is_error: bool,
}

impl McpCallToolResult {
    /// Parse and strictly validate a `tools/call` JSON-RPC result object.
    pub fn from_wire_result(raw_name: &str, value: &SettingValue) -> Result<Self, McpError> {
        let location =
            "harness-mcp::tools::McpCallToolResult::from_wire_result (upstream: packages/mcp/mcp-client/src/tools.ts:364-386)";
        let obj = value.as_object().ok_or_else(|| {
            McpError::tool(
                McpToolErrorCode::McpInvalidResult,
                "JSON object for `tools/call` result",
                format!("JSON {}", value.kind_name()),
                location,
                "ensure MCP server returns an object with `content` array from `tools/call`",
            )
        })?;

        let raw_content = obj
            .get("content")
            .and_then(SettingValue::as_array)
            .ok_or_else(|| {
                let found = obj.get("content").map_or_else(
                    || "missing `content`".to_owned(),
                    |v| format!("JSON {} for `content`", v.kind_name()),
                );
                McpError::tool(
                    McpToolErrorCode::McpInvalidResult,
                    "JSON array for `tools/call` `content`",
                    found,
                    location,
                    "ensure MCP server includes a `content` array in `tools/call` results",
                )
            })?
            .to_vec();

        let is_error = match obj.get("isError") {
            None | Some(SettingValue::Null) => false,
            Some(SettingValue::Bool(b)) => *b,
            Some(other) => {
                return Err(McpError::tool(
                    McpToolErrorCode::McpInvalidResult,
                    "optional boolean for `tools/call` `isError`",
                    format!("JSON {}", other.kind_name()),
                    location,
                    "omit `isError` or set it to a JSON boolean",
                ));
            }
        };

        let structured_content = obj.get("structuredContent").cloned();
        let content = raw_content
            .iter()
            .map(McpContentBlock::from_wire_value)
            .collect();

        Ok(Self {
            raw_name: raw_name.to_owned(),
            content,
            raw_content,
            structured_content,
            is_error,
        })
    }

    /// Project this result's content blocks into model-visible text blocks.
    pub fn project_content(&self) -> Vec<ProjectedContentBlock> {
        project_content(&self.content, &self.raw_name)
    }

    /// Extract flattened text for model-visible rendering.
    pub fn extract_text(&self) -> String {
        extract_text(&self.content, &self.raw_name)
    }

    /// Convert an `isError: true` result into a structured `MCP_TOOL_ERROR` [`McpError`] without
    /// embedding raw server response text in the error fields.
    pub fn check_tool_error(&self) -> Result<(), McpError> {
        if !self.is_error {
            return Ok(());
        }
        Err(McpError::tool(
            McpToolErrorCode::McpToolError,
            format!("non-error MCP result for tool `{}`", self.raw_name),
            format!(
                "server returned isError=true (content_blocks={})",
                self.content.len()
            ),
            "harness-mcp::tools::McpCallToolResult::check_tool_error (upstream: packages/mcp/mcp-client/src/tools.ts:375-377)",
            "inspect the returned McpCallToolResult content blocks and adjust tool arguments",
        ))
    }
}

/// Validate that a `tools/list` page has no duplicate public names (matching `tools.ts:183-187`).
pub(crate) fn parse_tool_list_page(
    server_name: &str,
    value: &SettingValue,
) -> Result<McpToolListPage, McpError> {
    let location =
        "harness-mcp::tools::parse_tool_list_page (upstream: packages/mcp/mcp-client/src/tools.ts:176-190)";
    let obj = value.as_object().ok_or_else(|| {
        McpError::tool(
            McpToolErrorCode::McpInvalidResult,
            "JSON object for `tools/list` result",
            format!("JSON {}", value.kind_name()),
            location,
            "ensure MCP server returns `{ tools: [...], nextCursor?: ... }` from `tools/list`",
        )
    })?;

    let tools_arr = obj
        .get("tools")
        .and_then(SettingValue::as_array)
        .ok_or_else(|| {
            let found = obj.get("tools").map_or_else(
                || "missing `tools`".to_owned(),
                |v| format!("JSON {} for `tools`", v.kind_name()),
            );
            McpError::tool(
                McpToolErrorCode::McpInvalidResult,
                "JSON array for `tools/list` `tools`",
                found,
                location,
                "ensure MCP server returns a `tools` array from `tools/list`",
            )
        })?;

    let mut tools = Vec::with_capacity(tools_arr.len());
    for entry in tools_arr {
        tools.push(McpToolDescriptor::from_wire_value(server_name, entry)?);
    }

    let next_cursor = match obj.get("nextCursor") {
        None | Some(SettingValue::Null) => None,
        Some(SettingValue::String(s)) if !s.is_empty() => Some(s.clone()),
        Some(SettingValue::String(_)) => None,
        Some(other) => {
            return Err(McpError::tool(
                McpToolErrorCode::McpInvalidResult,
                "optional string for `tools/list` `nextCursor`",
                format!("JSON {}", other.kind_name()),
                location,
                "omit `nextCursor` or supply a JSON string",
            ));
        }
    };

    Ok(McpToolListPage { tools, next_cursor })
}

/// Ensure all public names across one complete tool listing are unique (`tools.ts:183-187`).
pub(crate) fn ensure_unique_public_names(
    server_name: &str,
    tools: &[McpToolDescriptor],
) -> Result<(), McpError> {
    let mut seen: BTreeMap<&str, &str> = BTreeMap::new();
    for tool in tools {
        if let Some(prev_raw) = seen.insert(tool.public_name.as_str(), tool.raw_name.as_str()) {
            return Err(McpError::local(
                crate::error::McpLocalErrorCode::McpToolRegistrationFailed,
                format!("unique public tool names for server `{server_name}`"),
                format!(
                    "duplicate public tool name `{}` (raw names len={} and len={})",
                    tool.public_name,
                    prev_raw.len(),
                    tool.raw_name.len()
                ),
                "harness-mcp::tools::ensure_unique_public_names (upstream: packages/mcp/mcp-client/src/tools.ts:183-187)",
                "fix the MCP server so it does not advertise duplicate tool names",
            ));
        }
    }
    Ok(())
}

/// Pure-`std` FIPS 180-4 SHA-256 digest (`own-design`, zero external dependencies).
fn sha256(data: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];

    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = Vec::with_capacity(data.len() + 72);
    padded.extend_from_slice(data);
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in padded.chunks_exact(64) {
        let mut w = [0u32; 64];
        for (i, word) in chunk.chunks_exact(4).enumerate() {
            w[i] = u32::from_be_bytes([word[0], word[1], word[2], word[3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    let mut out = [0u8; 32];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..(i + 1) * 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use harness_types::ErrorCode;

    #[test]
    fn sha256_matches_nist_abc_vector() {
        let digest = sha256(b"abc");
        let mut hex = String::new();
        for b in digest {
            let _ = write!(hex, "{b:02x}");
        }
        assert_eq!(
            hex,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn public_tool_name_matches_upstream_clean_normalization_and_truncation() {
        // Clean case verbatim
        assert_eq!(public_tool_name("fs", "read_file"), "mcp__fs__read_file");

        // Special characters replaced + 12-hex SHA-256 suffix; distinct raw names do not collide
        let dotted = public_tool_name("srv", "a.b");
        let slashed = public_tool_name("srv", "a/b");
        let underscored = public_tool_name("srv", "a_b");
        assert_eq!(underscored, "mcp__srv__a_b");
        assert!(dotted.starts_with("mcp__srv__a_b_"));
        assert!(slashed.starts_with("mcp__srv__a_b_"));
        assert_ne!(dotted, slashed);
        assert_ne!(dotted, underscored);
        assert!(dotted.len() <= MAX_PUBLIC_NAME_LENGTH);
        assert!(dotted
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-'));

        // Overlong name (> 64 chars) truncated to 51 + '_' + 12 = 64 chars
        let long_raw = "x".repeat(80);
        let truncated = public_tool_name("my_server", &long_raw);
        assert_eq!(truncated.len(), MAX_PUBLIC_NAME_LENGTH);
        assert!(truncated.starts_with("mcp__my_server__xxx"));
        assert!(truncated
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-'));
    }

    #[test]
    fn tool_descriptor_defaults_to_empty_caps_and_requires_object_input_schema() {
        let wire = SettingValue::from_json_str(
            r#"{"name":"search.docs","description":"Search docs","inputSchema":{"type":"object","properties":{"q":{"type":"string"}}},"execution":{"taskSupport":"required"}}"#,
        )
        .unwrap();
        let desc = McpToolDescriptor::from_wire_value("docs", &wire).unwrap();
        assert_eq!(desc.raw_name, "search.docs");
        assert!(desc.public_name.starts_with("mcp__docs__search_docs_"));
        assert_eq!(desc.description, "Search docs");
        assert!(desc.input_schema.as_object().is_some());
        assert!(desc.task_required);
        assert!(desc.declared_caps.is_empty());

        // Invariant #2: deny-by-default gate denies all 10 capabilities
        let gate = desc.capability_gate();
        assert!(gate.granted_caps().is_empty());
        for cap in Cap::ALL {
            assert_eq!(gate.check(cap).unwrap_err().code, ErrorCode::CapabilityDenied);
        }

        // Non-object inputSchema fails closed
        let bad = SettingValue::from_json_str(
            r#"{"name":"broken","inputSchema":"not-an-object"}"#,
        )
        .unwrap();
        let err = McpToolDescriptor::from_wire_value("docs", &bad).unwrap_err();
        assert_eq!(err.code, ErrorCode::SerializationError);
        assert_eq!(err.mcp_code(), "MCP_INVALID_RESULT");
    }

    #[test]
    fn project_content_matches_upstream_rules() {
        let blocks = vec![
            McpContentBlock::Text {
                text: Some("line 1".to_owned()),
            },
            McpContentBlock::Text {
                text: Some("line 2".to_owned()),
            },
            McpContentBlock::Image {
                mime_type: Some("image/png".to_owned()),
                data: Some("AAAA".to_owned()),
            },
            McpContentBlock::ResourceLink {
                name: Some("readme".to_owned()),
                uri: Some("file:///README.md".to_owned()),
            },
            McpContentBlock::ResourceLink {
                name: None,
                uri: Some("file:///missing".to_owned()),
            },
            McpContentBlock::Audio {
                mime_type: Some("audio/wav".to_owned()),
            },
            McpContentBlock::Resource,
            McpContentBlock::Unsupported {
                block_type: Some("video".to_owned()),
                non_object: false,
            },
            McpContentBlock::Unsupported {
                block_type: None,
                non_object: true,
            },
        ];

        let projected = project_content(&blocks, "demo");
        assert_eq!(projected.len(), 3);
        assert_eq!(projected[0].as_text(), "line 1\nline 2");
        assert_eq!(
            projected[1].as_text(),
            "[image unavailable: image/png; this result was not admitted to durable model context; raw image data remains available to programmatic callers]"
        );
        assert_eq!(
            projected[2].as_text(),
            [
                "Resource link: readme (file:///README.md)",
                "[resource link unavailable: the MCP block is missing its name or URI]",
                "[audio result unsupported: audio/wav; raw audio data remains available to programmatic callers]",
                "[embedded resource unsupported; raw resource data remains available to programmatic callers]",
                "[unsupported MCP content type: video]",
                "[unsupported MCP content block: expected an object]",
            ]
            .join("\n")
        );

        // Empty fallback
        assert_eq!(
            extract_text(&[], "empty_tool"),
            "(empty_tool returned no model-visible content)"
        );
    }
}
