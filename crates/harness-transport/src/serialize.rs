//! Messages API JSON request body serialization (`serde_json`).
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/llm/llm-deepseek/src/serialize.ts:12-169` (`unsupported`, `toolInput`,
//!     `assistant`, `serialize`: system concatenation, developer system-update flushing, role
//!     coalescing, tool_use/tool_result pairing validation & reordering, top-level wire fields)
//!   - `upstream/dsh/packages/llm/llm-deepseek/src/wire-types.ts:1-41` (`WireInput`, `WireBlock`,
//!     `WireMessage`, `WireRequest`)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `AGENTS.md` §5, §6 (fail-closed structured rejection of unsupported content; never silently
//!     drop blocks)
//! - **Own design (`own-design`)**:
//!   - Subset covers `model`, `system`, `messages` (`text`, `tool_use`, `tool_result`), `tools`,
//!     `max_tokens`, `temperature`, `stop_sequences`, `stream = true`.
//!   - `ContentBlock::Reasoning` (and misplaced tool blocks) are explicitly rejected with
//!     `LlmFailureCode::UnsupportedContent` instead of silently dropped, because HarnessX does not
//!     yet carry native thinking replay signatures (`known_differences`).

use std::collections::HashSet;

use harness_llm::{
    extract_text_content, CompletionRequest, ContentBlock, LlmError, LlmFailureCode, Message, Role,
    ToolSpec,
};
use serde::Serialize;
use serde_json::{Map, Value};

#[derive(Debug, Clone, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum WireTextInput {
    Text { text: String },
}

#[derive(Debug, Clone, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum WireBlock {
    Text {
        text: String,
    },
    ToolUse {
        id: String,
        name: String,
        input: Value,
    },
    ToolResult {
        tool_use_id: String,
        content: Vec<WireTextInput>,
        #[serde(skip_serializing_if = "Option::is_none")]
        is_error: Option<bool>,
    },
}

#[derive(Debug, Clone, Serialize)]
struct WireMessage {
    role: &'static str,
    content: Vec<WireBlock>,
}

#[derive(Debug, Clone, Serialize)]
struct WireTool {
    name: String,
    description: String,
    input_schema: Value,
}

#[derive(Debug, Clone, Serialize)]
struct WireRequest {
    model: String,
    stream: bool,
    max_tokens: u32,
    messages: Vec<WireMessage>,
    #[serde(skip_serializing_if = "Option::is_none")]
    system: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    temperature: Option<f32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    stop_sequences: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    tools: Option<Vec<WireTool>>,
}

/// Serialize a [`CompletionRequest`] into a validated Messages API JSON payload (`stream: true`).
pub fn serialize_request(
    request: &CompletionRequest,
    default_max_tokens: u32,
) -> Result<Vec<u8>, LlmError> {
    let wire = build_wire_request(request, default_max_tokens)?;
    serde_json::to_vec(&wire).map_err(|err| {
        LlmError::new(
            LlmFailureCode::InvalidRequest,
            format!("failed to serialize Messages request JSON: {err}"),
            "harness-transport::serialize::serialize_request",
            "verify request fields contain valid JSON-serializable values",
        )
    })
}

/// Serialize a [`CompletionRequest`] into a [`serde_json::Value`] (convenient for tests/inspection).
pub fn serialize_request_value(
    request: &CompletionRequest,
    default_max_tokens: u32,
) -> Result<Value, LlmError> {
    let wire = build_wire_request(request, default_max_tokens)?;
    serde_json::to_value(&wire).map_err(|err| {
        LlmError::new(
            LlmFailureCode::InvalidRequest,
            format!("failed to serialize Messages request JSON value: {err}"),
            "harness-transport::serialize::serialize_request_value",
            "verify request fields contain valid JSON-serializable values",
        )
    })
}

fn build_wire_request(
    request: &CompletionRequest,
    default_max_tokens: u32,
) -> Result<WireRequest, LlmError> {
    request.config.validate()?;

    let mut messages: Vec<WireMessage> = Vec::new();
    let mut history_system_parts: Vec<String> = Vec::new();
    let mut system_updates: Vec<WireMessage> = Vec::new();

    for message in &request.messages {
        match message.role {
            Role::System => {
                if message
                    .content
                    .iter()
                    .any(|b| !matches!(b, ContentBlock::Text { .. }))
                {
                    return Err(unsupported(
                        "non-text system message",
                        "serialize.ts:103",
                    ));
                }
                let text = extract_text_content(&message.content, "\n\n", true);
                if !text.is_empty() {
                    history_system_parts.push(text);
                }
            }
            Role::Developer => {
                let mut content = Vec::new();
                for block in &message.content {
                    match block {
                        ContentBlock::Text { text } => {
                            if !text.is_empty() {
                                content.push(WireBlock::Text { text: text.clone() });
                            }
                        }
                        other => {
                            return Err(unsupported(
                                &format!("developer content {}", block_label(other)),
                                "serialize.ts:95",
                            ));
                        }
                    }
                }
                if !content.is_empty() {
                    system_updates.push(WireMessage {
                        role: "system",
                        content,
                    });
                }
            }
            Role::Assistant => {
                let content = serialize_assistant_blocks(message)?;
                if content.is_empty() {
                    continue;
                }
                flush_system_updates(&mut messages, &mut system_updates)?;
                append_or_push(&mut messages, "assistant", content);
            }
            Role::User => {
                let content = serialize_user_blocks(message)?;
                if content.is_empty() {
                    continue;
                }
                append_or_push(&mut messages, "user", content);
            }
            Role::Tool => {
                let content = serialize_tool_message(message)?;
                append_or_push(&mut messages, "user", content);
            }
        }
    }

    flush_system_updates(&mut messages, &mut system_updates)?;

    if messages.is_empty() {
        return Err(LlmError::new(
            LlmFailureCode::InvalidRequest,
            "DeepSeek Messages request requires at least one non-empty conversation message",
            "harness-transport::serialize::build_wire_request",
            "include at least one non-empty user or tool message in CompletionRequest.messages",
        ));
    }

    validate_and_order_tool_pairs(&mut messages)?;

    let mut all_system = Vec::new();
    if let Some(ref top_system) = request.system {
        if !top_system.is_empty() {
            all_system.push(top_system.as_str());
        }
    }
    let history_system = history_system_parts.join("\n\n");
    if !history_system.is_empty() {
        all_system.push(history_system.as_str());
    }
    let system = if all_system.is_empty() {
        None
    } else {
        Some(all_system.join("\n\n"))
    };

    let tools = if request.tools.is_empty() {
        None
    } else {
        Some(
            request
                .tools
                .iter()
                .map(serialize_tool_spec)
                .collect::<Result<Vec<_>, _>>()?,
        )
    };

    let stop_sequences = if request.config.stop.is_empty() {
        None
    } else {
        Some(request.config.stop.clone())
    };

    let max_tokens = request.config.max_tokens.unwrap_or(default_max_tokens);
    if max_tokens == 0 {
        return Err(LlmError::new(
            LlmFailureCode::InvalidConfig,
            "max_tokens must be >= 1",
            "harness-transport::serialize::build_wire_request",
            "set positive max_tokens in CallConfig or MessagesConfig",
        ));
    }

    Ok(WireRequest {
        model: request.config.model.clone(),
        stream: true,
        max_tokens,
        messages,
        system,
        temperature: request.config.temperature,
        stop_sequences,
        tools,
    })
}

fn flush_system_updates(
    messages: &mut Vec<WireMessage>,
    system_updates: &mut Vec<WireMessage>,
) -> Result<(), LlmError> {
    if system_updates.is_empty() {
        return Ok(());
    }
    if messages.last().map(|m| m.role) != Some("user") {
        return Err(unsupported(
            "system update without a preceding user or tool-result turn",
            "serialize.ts:83",
        ));
    }
    messages.append(system_updates);
    Ok(())
}

fn append_or_push(messages: &mut Vec<WireMessage>, role: &'static str, mut content: Vec<WireBlock>) {
    if let Some(prev) = messages.last_mut() {
        if prev.role == role {
            prev.content.append(&mut content);
            return;
        }
    }
    messages.push(WireMessage { role, content });
}

fn serialize_assistant_blocks(message: &Message) -> Result<Vec<WireBlock>, LlmError> {
    let mut blocks = Vec::new();
    for block in &message.content {
        match block {
            ContentBlock::Text { text } => {
                if !text.is_empty() {
                    blocks.push(WireBlock::Text { text: text.clone() });
                }
            }
            ContentBlock::ToolUse {
                id,
                name,
                arguments,
            } => {
                if name.trim().is_empty() {
                    return Err(LlmError::new(
                        LlmFailureCode::InvalidRequest,
                        "assistant tool_use block has empty tool name",
                        "harness-transport::serialize::serialize_assistant_blocks",
                        "provide a non-empty tool name for every ContentBlock::ToolUse",
                    ));
                }
                blocks.push(WireBlock::ToolUse {
                    id: id.as_str().to_owned(),
                    name: name.clone(),
                    input: parse_tool_input_object(arguments),
                });
            }
            ContentBlock::Reasoning { .. } => {
                return Err(unsupported(
                    "assistant reasoning block (thinking replay unsupported in M1.5 subset)",
                    "serialize.ts:31",
                ));
            }
            ContentBlock::ToolResult { .. } => {
                return Err(unsupported("assistant content tool_result", "serialize.ts:36"));
            }
        }
    }
    Ok(blocks)
}

fn serialize_user_blocks(message: &Message) -> Result<Vec<WireBlock>, LlmError> {
    let mut blocks = Vec::new();
    for block in &message.content {
        match block {
            ContentBlock::Text { text } => {
                if !text.is_empty() {
                    blocks.push(WireBlock::Text { text: text.clone() });
                }
            }
            ContentBlock::ToolResult {
                tool_call_id,
                content,
                is_error,
            } => {
                blocks.push(WireBlock::ToolResult {
                    tool_use_id: tool_call_id.as_str().to_owned(),
                    content: text_to_wire_inputs(content),
                    is_error: (*is_error).then_some(true),
                });
            }
            ContentBlock::Reasoning { .. } => {
                return Err(unsupported("user content reasoning", "serialize.ts:63"));
            }
            ContentBlock::ToolUse { .. } => {
                return Err(unsupported("user content tool_use", "serialize.ts:63"));
            }
        }
    }
    Ok(blocks)
}

fn serialize_tool_message(message: &Message) -> Result<Vec<WireBlock>, LlmError> {
    let mut has_tool_result = false;
    let mut has_text = false;
    for block in &message.content {
        match block {
            ContentBlock::ToolResult { .. } => has_tool_result = true,
            ContentBlock::Text { .. } => has_text = true,
            ContentBlock::Reasoning { .. } => {
                return Err(unsupported(
                    "tool-result content reasoning",
                    "serialize.ts:63",
                ));
            }
            ContentBlock::ToolUse { .. } => {
                return Err(unsupported(
                    "tool-result content tool_use",
                    "serialize.ts:63",
                ));
            }
        }
    }

    if has_tool_result {
        if has_text {
            return Err(LlmError::new(
                LlmFailureCode::InvalidRequest,
                "Role::Tool message cannot mix ToolResult and standalone Text blocks",
                "harness-transport::serialize::serialize_tool_message",
                "use Message::tool_result() or supply only Text blocks with Message.tool_call_id",
            ));
        }
        let mut out = Vec::new();
        for block in &message.content {
            if let ContentBlock::ToolResult {
                tool_call_id,
                content,
                is_error,
            } = block
            {
                let effective_error = *is_error || message.is_error;
                out.push(WireBlock::ToolResult {
                    tool_use_id: tool_call_id.as_str().to_owned(),
                    content: text_to_wire_inputs(content),
                    is_error: effective_error.then_some(true),
                });
            }
        }
        return Ok(out);
    }

    let Some(ref call_id) = message.tool_call_id else {
        return Err(LlmError::new(
            LlmFailureCode::InvalidRequest,
            "Role::Tool message is missing tool_call_id",
            "harness-transport::serialize::serialize_tool_message (upstream: packages/llm/llm-deepseek/src/serialize.ts:116)",
            "construct tool messages with Message::tool_result() or populate Message.tool_call_id",
        ));
    };

    let mut inputs = Vec::new();
    for block in &message.content {
        if let ContentBlock::Text { text } = block {
            if !text.is_empty() {
                inputs.push(WireTextInput::Text { text: text.clone() });
            }
        }
    }

    Ok(vec![WireBlock::ToolResult {
        tool_use_id: call_id.as_str().to_owned(),
        content: inputs,
        is_error: message.is_error.then_some(true),
    }])
}

fn validate_and_order_tool_pairs(messages: &mut [WireMessage]) -> Result<(), LlmError> {
    let mut pending: HashSet<String> = HashSet::new();

    for message in messages.iter_mut() {
        if message.role == "assistant" {
            if !pending.is_empty() {
                return Err(LlmError::new(
                    LlmFailureCode::InvalidRequest,
                    "DeepSeek Messages tool calls need immediate results",
                    "harness-transport::serialize::validate_and_order_tool_pairs (upstream: packages/llm/llm-deepseek/src/serialize.ts:140)",
                    "provide matching tool_result message(s) immediately after an assistant tool_use turn",
                ));
            }
            pending.clear();
            for block in &message.content {
                if let WireBlock::ToolUse { id, .. } = block {
                    if !pending.insert(id.clone()) {
                        return Err(LlmError::new(
                            LlmFailureCode::InvalidRequest,
                            format!("DeepSeek Messages duplicate tool call id `{id}`"),
                            "harness-transport::serialize::validate_and_order_tool_pairs (upstream: packages/llm/llm-deepseek/src/serialize.ts:132)",
                            "ensure every tool_use block in an assistant turn has a unique id",
                        ));
                    }
                }
            }
        } else if message.role == "user" {
            let mut results = Vec::new();
            let mut others = Vec::new();
            for block in std::mem::take(&mut message.content) {
                match block {
                    WireBlock::ToolResult {
                        ref tool_use_id, ..
                    } => {
                        if !pending.remove(tool_use_id) {
                            return Err(LlmError::new(
                                LlmFailureCode::InvalidRequest,
                                format!(
                                    "DeepSeek Messages tool result `{tool_use_id}` has no matching call"
                                ),
                                "harness-transport::serialize::validate_and_order_tool_pairs (upstream: packages/llm/llm-deepseek/src/serialize.ts:137)",
                                "only send tool_result blocks matching pending tool_use ids from the preceding assistant turn",
                            ));
                        }
                        results.push(block);
                    }
                    other => others.push(other),
                }
            }
            if !pending.is_empty() {
                return Err(LlmError::new(
                    LlmFailureCode::InvalidRequest,
                    "DeepSeek Messages tool calls need immediate results",
                    "harness-transport::serialize::validate_and_order_tool_pairs (upstream: packages/llm/llm-deepseek/src/serialize.ts:140)",
                    "supply a tool_result for every tool_use id from the preceding assistant turn",
                ));
            }
            results.append(&mut others);
            message.content = results;
        }
    }

    if !pending.is_empty() {
        return Err(LlmError::new(
            LlmFailureCode::InvalidRequest,
            "DeepSeek Messages history ends with unresolved tools",
            "harness-transport::serialize::validate_and_order_tool_pairs (upstream: packages/llm/llm-deepseek/src/serialize.ts:144)",
            "append matching tool_result message(s) before calling the model again",
        ));
    }

    Ok(())
}

/// Historical tool arguments that are not a JSON object degrade to `{}` (`serialize.ts:17-24`).
fn parse_tool_input_object(raw: &str) -> Value {
    match serde_json::from_str::<Value>(raw) {
        Ok(Value::Object(map)) => Value::Object(map),
        _ => Value::Object(Map::new()),
    }
}

fn serialize_tool_spec(spec: &ToolSpec) -> Result<WireTool, LlmError> {
    if spec.name.trim().is_empty() {
        return Err(LlmError::new(
            LlmFailureCode::InvalidRequest,
            "tool specification name must be non-empty",
            "harness-transport::serialize::serialize_tool_spec",
            "set a non-empty ToolSpec.name",
        ));
    }
    let schema: Value = serde_json::from_str(&spec.parameters_json).map_err(|err| {
        LlmError::new(
            LlmFailureCode::InvalidRequest,
            format!("tool `{}` parameters_json is invalid JSON: {err}", spec.name),
            "harness-transport::serialize::serialize_tool_spec (upstream: packages/llm/llm-deepseek/src/serialize.ts:161)",
            "provide a valid JSON Schema object string in ToolSpec.parameters_json",
        )
    })?;
    if !schema.is_object() {
        return Err(LlmError::new(
            LlmFailureCode::InvalidRequest,
            format!("tool `{}` input_schema must be a JSON object", spec.name),
            "harness-transport::serialize::serialize_tool_spec",
            "provide a JSON object schema (e.g. `{\"type\":\"object\",\"properties\":{}}`)",
        ));
    }
    Ok(WireTool {
        name: spec.name.clone(),
        description: spec.description.clone(),
        input_schema: schema,
    })
}

fn text_to_wire_inputs(text: &str) -> Vec<WireTextInput> {
    if text.is_empty() {
        Vec::new()
    } else {
        vec![WireTextInput::Text {
            text: text.to_owned(),
        }]
    }
}

fn block_label(block: &ContentBlock) -> &'static str {
    match block {
        ContentBlock::Text { .. } => "text",
        ContentBlock::Reasoning { .. } => "reasoning",
        ContentBlock::ToolUse { .. } => "tool_use",
        ContentBlock::ToolResult { .. } => "tool_result",
    }
}

fn unsupported(what: &str, upstream_ref: &str) -> LlmError {
    LlmError::new(
        LlmFailureCode::UnsupportedContent,
        format!("DeepSeek Messages cannot represent {what}"),
        format!(
            "harness-transport::serialize (upstream: packages/llm/llm-deepseek/src/{upstream_ref})"
        ),
        "remove or project unsupported content blocks before sending to MessagesProvider",
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use harness_llm::CallConfig;
    use harness_types::{MessageId, ToolCallId};

    fn mid(s: &str) -> MessageId {
        MessageId::new(s).unwrap()
    }

    fn cid(s: &str) -> ToolCallId {
        ToolCallId::new(s).unwrap()
    }

    #[test]
    fn serializes_full_supported_subset_and_reorders_tool_results() {
        let req = CompletionRequest::new(
            CallConfig::new("deepseek", "deepseek-chat")
                .with_max_tokens(1024)
                .with_temperature(0.25)
                .with_stop(["DONE", "HALT"]),
            vec![
                Message::system(mid("m0"), "history sys"),
                Message::user(mid("m1"), "read README"),
                Message::assistant(
                    mid("m2"),
                    vec![
                        ContentBlock::text("Calling tool"),
                        ContentBlock::tool_use(cid("call_1"), "fs_read", r#"{"path":"README.md"}"#),
                    ],
                    "deepseek",
                    "deepseek-chat",
                ),
                // Tool result followed by user follow-up text -> coalesced into one user turn
                // with tool_result ordered before text (`serialize.ts:141`).
                Message::user(mid("m3"), "extra user note"),
                Message::tool_result(mid("m4"), cid("call_1"), "hello world", false),
            ],
        )
        .with_system("top sys")
        .with_tools(vec![ToolSpec::new("fs_read", "Read a file")
            .with_parameters_json(
                r#"{"type":"object","properties":{"path":{"type":"string"}},"required":["path"]}"#,
            )]);

        let val = serialize_request_value(&req, 4096).unwrap();
        assert_eq!(val["model"], "deepseek-chat");
        assert_eq!(val["stream"], true);
        assert_eq!(val["max_tokens"], 1024);
        assert_eq!(val["temperature"], 0.25);
        assert_eq!(val["stop_sequences"], serde_json::json!(["DONE", "HALT"]));
        assert_eq!(val["system"], "top sys\n\nhistory sys");
        assert_eq!(val["tools"][0]["name"], "fs_read");
        assert_eq!(val["tools"][0]["input_schema"]["type"], "object");

        let msgs = val["messages"].as_array().unwrap();
        assert_eq!(msgs.len(), 3);
        assert_eq!(msgs[0]["role"], "user");
        assert_eq!(msgs[1]["role"], "assistant");
        assert_eq!(msgs[1]["content"][1]["type"], "tool_use");
        assert_eq!(msgs[1]["content"][1]["input"]["path"], "README.md");

        // Coalesced user turn has tool_result first, then text.
        assert_eq!(msgs[2]["role"], "user");
        assert_eq!(msgs[2]["content"][0]["type"], "tool_result");
        assert_eq!(msgs[2]["content"][0]["tool_use_id"], "call_1");
        assert_eq!(msgs[2]["content"][0]["content"][0]["text"], "hello world");
        assert_eq!(msgs[2]["content"][1]["type"], "text");
        assert_eq!(msgs[2]["content"][1]["text"], "extra user note");
    }

    #[test]
    fn rejects_reasoning_blocks_and_unmatched_tools_structurally() {
        let cfg = CallConfig::new("deepseek", "deepseek-chat");

        // Assistant Reasoning block -> UnsupportedContent (not silently dropped).
        let req_asst_reasoning = CompletionRequest::new(
            cfg.clone(),
            vec![
                Message::user(mid("m1"), "hi"),
                Message::assistant(
                    mid("m2"),
                    vec![ContentBlock::reasoning("secret thought"), ContentBlock::text("ok")],
                    "deepseek",
                    "deepseek-chat",
                ),
            ],
        );
        assert_eq!(
            serialize_request(&req_asst_reasoning, 1024).unwrap_err().code,
            LlmFailureCode::UnsupportedContent
        );

        // User Reasoning block -> UnsupportedContent.
        let req_user_reasoning = CompletionRequest::new(
            cfg.clone(),
            vec![Message::user_blocks(
                mid("m1"),
                vec![ContentBlock::reasoning("nope")],
            )],
        );
        assert_eq!(
            serialize_request(&req_user_reasoning, 1024).unwrap_err().code,
            LlmFailureCode::UnsupportedContent
        );

        // Unresolved tool_use at end of history -> InvalidRequest.
        let req_unresolved = CompletionRequest::new(
            cfg,
            vec![
                Message::user(mid("m1"), "go"),
                Message::assistant(
                    mid("m2"),
                    vec![ContentBlock::tool_use(cid("c1"), "sh", "{}")],
                    "deepseek",
                    "deepseek-chat",
                ),
            ],
        );
        assert_eq!(
            serialize_request(&req_unresolved, 1024).unwrap_err().code,
            LlmFailureCode::InvalidRequest
        );
    }
}
