//! Messages SSE event translator driving `harness-llm`'s `SseParser` and `Assembler`.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/llm/llm-deepseek/src/sse.ts:12-27` (`parseSse`: JSON object check,
//!     `event:` vs JSON `type` match, in-band `error` event -> `providerError`)
//!   - `upstream/dsh/packages/llm/llm-deepseek/src/translate.ts:10-197` (`translate`:
//!     `message_start`, `content_block_start`, `content_block_delta`, `content_block_stop`,
//!     `message_delta`, `message_stop`, cumulative `TokenUsage`, `stopReason`, `refusal`,
//!     `checkToolArguments`, `EMPTY_RESPONSE`, `STREAM_CLOSED`)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/effects.txt:5-23` (pure incremental state machine; zero network I/O)
//!   - `AGENTS.md` §6 (structured `LlmError` diagnostics on malformed/truncated streams)
//! - **Own design (`own-design`)**:
//!   - Feeds validated `harness_llm::SseEvent` frames into `harness_llm::Assembler` to produce
//!     `CompletionResponse` (text/tool_use/reasoning/usage/stop_reason).

use std::collections::BTreeMap;

use harness_llm::{
    Assembler, CompletionResponse, ContentBlock, LlmError, LlmFailureCode, SseEvent,
    StreamBlockKind, StreamEvent, StopReason, TokenUsage,
};
use harness_settings::SecretValue;
use harness_types::{MessageId, ToolCallId};
use serde_json::{Map, Value};

use crate::error::{classify_provider_error, ResponseIdentity};

struct WireBlock {
    dense_index: usize,
    kind: StreamBlockKind,
    text: String,
    tool_id: Option<ToolCallId>,
    tool_name: Option<String>,
    tool_initial_input: String,
    tool_json_buf: String,
    closed: bool,
}

/// Incremental Messages SSE event translator backed by [`harness_llm::Assembler`].
pub struct MessagesSseTranslator {
    assembler: Assembler,
    identity: ResponseIdentity,
    message_id: Option<MessageId>,
    started: bool,
    stopped: bool,
    blocks: BTreeMap<u64, WireBlock>,
    next_dense_index: usize,
    usage: TokenUsage,
    stop_reason: Option<StopReason>,
    refused: Option<LlmError>,
}

impl MessagesSseTranslator {
    /// Create a fresh translator attributed to `(provider, model)` with response `identity`.
    pub fn new(
        provider: impl Into<String>,
        model: impl Into<String>,
        identity: ResponseIdentity,
    ) -> Self {
        Self {
            assembler: Assembler::new(provider, model),
            identity,
            message_id: None,
            started: false,
            stopped: false,
            blocks: BTreeMap::new(),
            next_dense_index: 0,
            usage: TokenUsage::default(),
            stop_reason: None,
            refused: None,
        }
    }

    /// Returns `true` once `message_stop` has settled the stream.
    pub const fn is_stopped(&self) -> bool {
        self.stopped
    }

    /// Feed one complete [`SseEvent`] emitted by [`harness_llm::SseParser`].
    pub fn push_sse_event(
        &mut self,
        frame: &SseEvent,
        active_secret: Option<&SecretValue>,
    ) -> Result<(), LlmError> {
        let parsed: Value = serde_json::from_str(&frame.data).map_err(|_| {
            self.malformed(
                "DeepSeek Messages SSE contains invalid JSON",
                "sse.ts:17",
            )
        })?;
        let Some(obj) = parsed.as_object() else {
            return Err(self.malformed(
                "DeepSeek Messages SSE payload must be a JSON object",
                "sse.ts:20",
            ));
        };
        let Some(event_type) = obj.get("type").and_then(Value::as_str) else {
            return Err(self.malformed(
                "DeepSeek Messages SSE event missing string `type` field",
                "sse.ts:21",
            ));
        };
        if let Some(ref wire_event) = frame.event {
            if wire_event != event_type {
                return Err(self.malformed(
                    format!(
                        "DeepSeek Messages SSE event type mismatch: frame `{wire_event}` != json `{event_type}`"
                    ),
                    "sse.ts:22",
                ));
            }
        }
        if event_type == "error" {
            return Err(classify_provider_error(
                Some(&parsed),
                None,
                None,
                None,
                &self.identity,
                active_secret,
            ));
        }

        self.push_json_event(event_type, obj)
    }

    fn push_json_event(
        &mut self,
        event_type: &str,
        event: &Map<String, Value>,
    ) -> Result<(), LlmError> {
        if self.stopped {
            return Err(self.malformed("received SSE event after message_stop", "translate.ts:192"));
        }

        if event_type == "message_start" {
            if self.started {
                return Err(self.malformed("duplicate message_start", "translate.ts:137"));
            }
            let message = expect_object(event.get("message"), &self.identity, "message_start.message")?;
            if let Some(id_str) = message.get("id").and_then(Value::as_str) {
                if let Ok(mid) = MessageId::new(id_str) {
                    self.message_id = Some(mid);
                }
            }
            if let Some(raw_usage) = message.get("usage") {
                update_usage(&mut self.usage, raw_usage, &self.identity)?;
            }
            self.started = true;
            return Ok(());
        }

        if !matches!(
            event_type,
            "content_block_start"
                | "content_block_delta"
                | "content_block_stop"
                | "message_delta"
                | "message_stop"
        ) {
            // Anthropic / DeepSeek permit auxiliary events such as `ping` (`translate.ts:142-145`).
            return Ok(());
        }

        if !self.started {
            return Err(self.malformed("event precedes message_start", "translate.ts:146"));
        }

        match event_type {
            "content_block_start" => self.handle_block_start(event),
            "content_block_delta" => self.handle_block_delta(event),
            "content_block_stop" => self.handle_block_stop(event),
            "message_delta" => self.handle_message_delta(event),
            "message_stop" => self.handle_message_stop(),
            _ => unreachable!("filtered above"),
        }
    }

    fn handle_block_start(&mut self, event: &Map<String, Value>) -> Result<(), LlmError> {
        let wire_index = expect_block_index(event, &self.identity)?;
        if self.blocks.contains_key(&wire_index)
            || self.stop_reason.is_some()
            || self.refused.is_some()
        {
            return Err(self.malformed(
                "block starts after settlement or repeats an index",
                "translate.ts:149",
            ));
        }

        let content_block =
            expect_object(event.get("content_block"), &self.identity, "content_block")?;
        let block_type = content_block
            .get("type")
            .and_then(Value::as_str)
            .unwrap_or("<missing>");

        let dense_index = self.next_dense_index;
        self.next_dense_index += 1;

        match block_type {
            "text" => {
                let text = expect_string(content_block.get("text"), &self.identity)?;
                self.assembler
                    .push(StreamEvent::BlockStart {
                        index: dense_index,
                        block_kind: StreamBlockKind::Text,
                    })
                    .map_err(|e| self.identity.apply(e))?;
                if !text.is_empty() {
                    self.assembler
                        .push(StreamEvent::TextDelta {
                            index: dense_index,
                            text: text.to_owned(),
                        })
                        .map_err(|e| self.identity.apply(e))?;
                }
                self.blocks.insert(
                    wire_index,
                    WireBlock {
                        dense_index,
                        kind: StreamBlockKind::Text,
                        text: text.to_owned(),
                        tool_id: None,
                        tool_name: None,
                        tool_initial_input: String::new(),
                        tool_json_buf: String::new(),
                        closed: false,
                    },
                );
                Ok(())
            }
            "thinking" => {
                let thinking = expect_string(content_block.get("thinking"), &self.identity)?;
                if let Some(sig) = content_block.get("signature") {
                    let _ = expect_string(Some(sig), &self.identity)?;
                }
                self.assembler
                    .push(StreamEvent::BlockStart {
                        index: dense_index,
                        block_kind: StreamBlockKind::Reasoning,
                    })
                    .map_err(|e| self.identity.apply(e))?;
                if !thinking.is_empty() {
                    self.assembler
                        .push(StreamEvent::ReasoningDelta {
                            index: dense_index,
                            text: thinking.to_owned(),
                        })
                        .map_err(|e| self.identity.apply(e))?;
                }
                self.blocks.insert(
                    wire_index,
                    WireBlock {
                        dense_index,
                        kind: StreamBlockKind::Reasoning,
                        text: thinking.to_owned(),
                        tool_id: None,
                        tool_name: None,
                        tool_initial_input: String::new(),
                        tool_json_buf: String::new(),
                        closed: false,
                    },
                );
                Ok(())
            }
            "tool_use" => {
                let id_str = expect_string(content_block.get("id"), &self.identity)?;
                let name = expect_string(content_block.get("name"), &self.identity)?;
                let input_obj = expect_object(
                    content_block.get("input"),
                    &self.identity,
                    "content_block.input",
                )?;
                if id_str.is_empty() || name.is_empty() {
                    return Err(self.malformed("empty tool identity", "translate.ts:59"));
                }
                let tool_id = ToolCallId::new(id_str)
                    .map_err(|_| self.malformed("invalid tool_use id", "translate.ts:58"))?;
                let initial_input = serde_json::to_string(&Value::Object(input_obj.clone()))
                    .map_err(|_| self.malformed("failed to encode tool input", "translate.ts:58"))?;

                self.assembler
                    .push(StreamEvent::BlockStart {
                        index: dense_index,
                        block_kind: StreamBlockKind::ToolUse,
                    })
                    .map_err(|e| self.identity.apply(e))?;
                self.assembler
                    .push(StreamEvent::ToolCallDelta {
                        index: dense_index,
                        id: Some(tool_id.clone()),
                        name: Some(name.to_owned()),
                        arguments_delta: String::new(),
                    })
                    .map_err(|e| self.identity.apply(e))?;

                self.blocks.insert(
                    wire_index,
                    WireBlock {
                        dense_index,
                        kind: StreamBlockKind::ToolUse,
                        text: String::new(),
                        tool_id: Some(tool_id),
                        tool_name: Some(name.to_owned()),
                        tool_initial_input: initial_input,
                        tool_json_buf: String::new(),
                        closed: false,
                    },
                );
                Ok(())
            }
            other => Err(self.identity.apply(LlmError::new(
                LlmFailureCode::UnsupportedContent,
                format!("DeepSeek Messages does not support response block `{other}`"),
                "harness-transport::translate::handle_block_start (upstream: packages/llm/llm-deepseek/src/translate.ts:62)",
                "ensure response content blocks use supported Messages block types",
            ))),
        }
    }

    fn handle_block_delta(&mut self, event: &Map<String, Value>) -> Result<(), LlmError> {
        let wire_index = expect_block_index(event, &self.identity)?;
        let Some(block) = self.blocks.get_mut(&wire_index) else {
            return Err(self.malformed("delta without an open block", "translate.ts:160"));
        };
        if block.closed {
            return Err(self.malformed("delta for an already-closed block", "translate.ts:160"));
        }

        let delta = expect_object(event.get("delta"), &self.identity, "delta")?;
        let delta_type = delta.get("type").and_then(Value::as_str).unwrap_or("<missing>");

        match (delta_type, block.kind) {
            ("text_delta", StreamBlockKind::Text) => {
                let text = expect_string(delta.get("text"), &self.identity)?;
                block.text.push_str(text);
                self.assembler
                    .push(StreamEvent::TextDelta {
                        index: block.dense_index,
                        text: text.to_owned(),
                    })
                    .map_err(|e| self.identity.apply(e))
            }
            ("thinking_delta", StreamBlockKind::Reasoning) => {
                let text = expect_string(delta.get("thinking"), &self.identity)?;
                block.text.push_str(text);
                self.assembler
                    .push(StreamEvent::ReasoningDelta {
                        index: block.dense_index,
                        text: text.to_owned(),
                    })
                    .map_err(|e| self.identity.apply(e))
            }
            ("signature_delta", StreamBlockKind::Reasoning) => {
                let _ = expect_string(delta.get("signature"), &self.identity)?;
                Ok(())
            }
            ("input_json_delta", StreamBlockKind::ToolUse) => {
                let partial = expect_string(delta.get("partial_json"), &self.identity)?;
                block.tool_json_buf.push_str(partial);
                self.assembler
                    .push(StreamEvent::ToolCallDelta {
                        index: block.dense_index,
                        id: block.tool_id.clone(),
                        name: None,
                        arguments_delta: partial.to_owned(),
                    })
                    .map_err(|e| self.identity.apply(e))
            }
            _ => {
                let block_kind = block.kind;
                Err(self.malformed(
                    format!("unsupported delta `{delta_type}` for {block_kind:?}"),
                    "translate.ts:89",
                ))
            }
        }
    }

    fn handle_block_stop(&mut self, event: &Map<String, Value>) -> Result<(), LlmError> {
        let wire_index = expect_block_index(event, &self.identity)?;
        let Some(block) = self.blocks.get_mut(&wire_index) else {
            return Err(self.malformed("stop without an open block", "translate.ts:160"));
        };
        if block.closed {
            return Err(self.malformed("duplicate content_block_stop", "translate.ts:160"));
        }
        block.closed = true;

        let final_block = match block.kind {
            StreamBlockKind::Text => ContentBlock::text(block.text.clone()),
            StreamBlockKind::Reasoning => ContentBlock::reasoning(block.text.clone()),
            StreamBlockKind::ToolUse => {
                let args = if !block.tool_json_buf.is_empty() {
                    block.tool_json_buf.clone()
                } else {
                    block.tool_initial_input.clone()
                };
                ContentBlock::tool_use(
                    block.tool_id.clone().expect("tool_use has id"),
                    block.tool_name.clone().expect("tool_use has name"),
                    args,
                )
            }
        };

        self.assembler
            .push(StreamEvent::BlockEnd {
                index: block.dense_index,
                block: final_block,
            })
            .map_err(|e| self.identity.apply(e))
    }

    fn handle_message_delta(&mut self, event: &Map<String, Value>) -> Result<(), LlmError> {
        let delta = expect_object(event.get("delta"), &self.identity, "message_delta.delta")?;
        if let Some(raw_stop) = delta.get("stop_reason") {
            if !raw_stop.is_null() {
                match raw_stop.as_str() {
                    Some("refusal") => {
                        let explanation = delta
                            .get("stop_details")
                            .and_then(Value::as_object)
                            .and_then(|d| d.get("explanation"))
                            .and_then(Value::as_str)
                            .filter(|s| !s.is_empty());
                        let msg = match explanation {
                            Some(exp) => format!(
                                "DeepSeek refused to answer under its content safety review: {exp}"
                            ),
                            None => {
                                "DeepSeek refused to answer under its content safety review"
                                    .to_owned()
                            }
                        };
                        self.refused = Some(self.identity.apply(LlmError::new(
                            LlmFailureCode::ContentRefused,
                            msg,
                            "harness-transport::translate::handle_message_delta (upstream: packages/llm/llm-deepseek/src/translate.ts:108)",
                            "adjust prompt content or inspect refusal explanation",
                        )));
                    }
                    Some("end_turn" | "stop_sequence") => {
                        self.stop_reason = Some(StopReason::Stop);
                    }
                    Some("tool_use") => {
                        self.stop_reason = Some(StopReason::ToolCalls);
                    }
                    Some("max_tokens") => {
                        self.stop_reason = Some(StopReason::MaxTokens { max_tokens: None });
                    }
                    _ => {
                        return Err(self.malformed(
                            format!("unsupported stop reason `{raw_stop}`"),
                            "translate.ts:118",
                        ));
                    }
                }
            }
        }
        if let Some(raw_usage) = event.get("usage") {
            if !raw_usage.is_null() {
                update_usage(&mut self.usage, raw_usage, &self.identity)?;
            }
        }
        Ok(())
    }

    fn handle_message_stop(&mut self) -> Result<(), LlmError> {
        self.usage.total_tokens = Some(
            self.usage
                .billed_input_tokens()
                .saturating_add(self.usage.output_tokens),
        );
        if let Some(refusal_err) = self.refused.take() {
            return Err(refusal_err);
        }
        let Some(reason) = self.stop_reason.clone() else {
            return Err(self.malformed(
                "message_stop without settled stop_reason",
                "translate.ts:181",
            ));
        };
        if self.blocks.values().any(|b| !b.closed) {
            return Err(self.malformed(
                "message_stop with unclosed content block(s)",
                "translate.ts:181",
            ));
        }

        // Validate completed tool-call arguments are a JSON object when not truncated (`translate.ts:184-188`).
        if !matches!(reason, StopReason::MaxTokens { .. }) {
            for block in self.blocks.values() {
                if block.kind == StreamBlockKind::ToolUse {
                    let args = if !block.tool_json_buf.is_empty() {
                        block.tool_json_buf.as_str()
                    } else {
                        block.tool_initial_input.as_str()
                    };
                    let name = block.tool_name.as_deref().unwrap_or("<unknown>");
                    validate_tool_arguments(name, args, &self.identity)?;
                }
            }
        }

        self.assembler
            .push(StreamEvent::Usage(self.usage))
            .map_err(|e| self.identity.apply(e))?;
        self.assembler
            .push(StreamEvent::Done { reason })
            .map_err(|e| self.identity.apply(e))?;
        self.stopped = true;
        Ok(())
    }

    /// Finalize the stream into a [`CompletionResponse`], rejecting streams closed before
    /// `message_stop` (`translate.ts:196`).
    pub fn finish(self) -> Result<CompletionResponse, LlmError> {
        if !self.stopped {
            return Err(self.identity.apply(LlmError::new(
                LlmFailureCode::StreamClosed,
                "DeepSeek Messages stream ended before message_stop",
                "harness-transport::translate::MessagesSseTranslator::finish (upstream: packages/llm/llm-deepseek/src/translate.ts:196)",
                "retry under RetryPolicy or inspect upstream connection termination",
            )));
        }
        let message_id = self
            .message_id
            .unwrap_or_else(|| MessageId::new("msg-stream").expect("static MessageId is valid"));
        self.assembler
            .finish(message_id)
            .map_err(|e| self.identity.apply(e))
    }

    fn malformed(&self, detail: impl Into<String>, upstream_ref: &str) -> LlmError {
        self.identity.apply(LlmError::new(
            LlmFailureCode::MalformedResponse,
            format!("DeepSeek Messages stream: {}", detail.into()),
            format!(
                "harness-transport::translate (upstream: packages/llm/llm-deepseek/src/{upstream_ref})"
            ),
            "inspect SSE event sequence against Messages streaming protocol",
        ))
    }
}

fn expect_object<'a>(
    val: Option<&'a Value>,
    identity: &ResponseIdentity,
    field: &str,
) -> Result<&'a Map<String, Value>, LlmError> {
    val.and_then(Value::as_object).ok_or_else(|| {
        identity.apply(LlmError::new(
            LlmFailureCode::MalformedResponse,
            format!("DeepSeek Messages expected JSON object for `{field}`"),
            "harness-transport::translate::expect_object (upstream: packages/llm/llm-deepseek/src/replay.ts)",
            "inspect provider SSE JSON schema",
        ))
    })
}

fn expect_string<'a>(
    val: Option<&'a Value>,
    identity: &ResponseIdentity,
) -> Result<&'a str, LlmError> {
    val.and_then(Value::as_str).ok_or_else(|| {
        identity.apply(LlmError::new(
            LlmFailureCode::MalformedResponse,
            "DeepSeek Messages expected a string field",
            "harness-transport::translate::expect_string (upstream: packages/llm/llm-deepseek/src/translate.ts:22)",
            "inspect provider SSE JSON schema",
        ))
    })
}

fn expect_block_index(
    event: &Map<String, Value>,
    identity: &ResponseIdentity,
) -> Result<u64, LlmError> {
    event
        .get("index")
        .and_then(Value::as_u64)
        .ok_or_else(|| {
            identity.apply(LlmError::new(
                LlmFailureCode::MalformedResponse,
                "DeepSeek Messages stream: invalid block index",
                "harness-transport::translate::expect_block_index (upstream: packages/llm/llm-deepseek/src/translate.ts:31)",
                "ensure content_block events carry a non-negative integer index",
            ))
        })
}

fn update_usage(
    usage: &mut TokenUsage,
    raw: &Value,
    identity: &ResponseIdentity,
) -> Result<(), LlmError> {
    let fields = expect_object(Some(raw), identity, "usage")?;
    for (wire, apply) in [
        ("input_tokens", 0u8),
        ("output_tokens", 1u8),
        ("cache_read_input_tokens", 2u8),
        ("cache_creation_input_tokens", 3u8),
    ] {
        let Some(v) = fields.get(wire) else {
            continue;
        };
        let Some(n) = v.as_u64() else {
            return Err(identity.apply(LlmError::new(
                LlmFailureCode::MalformedResponse,
                format!("DeepSeek Messages stream: invalid {wire}"),
                "harness-transport::translate::update_usage (upstream: packages/llm/llm-deepseek/src/translate.ts:41)",
                "ensure usage counters are non-negative integers",
            )));
        };
        match apply {
            0 => usage.input_tokens = n,
            1 => usage.output_tokens = n,
            2 => usage.cache_read_tokens = Some(n),
            3 => usage.cache_write_tokens = Some(n),
            _ => unreachable!(),
        }
    }
    Ok(())
}

fn validate_tool_arguments(
    name: &str,
    raw: &str,
    identity: &ResponseIdentity,
) -> Result<(), LlmError> {
    match serde_json::from_str::<Value>(raw) {
        Ok(Value::Object(_)) => Ok(()),
        Ok(_) => Err(identity.apply(LlmError::new(
            LlmFailureCode::InvalidToolArguments,
            format!("Tool call \"{name}\": Tool arguments must be a JSON object"),
            "harness-transport::translate::validate_tool_arguments (upstream: packages/llm/llm-deepseek/src/translate.ts:95)",
            "retry completion or inspect tool schema",
        ))),
        Err(err) => Err(identity.apply(LlmError::new(
            LlmFailureCode::InvalidToolArguments,
            format!("Tool call \"{name}\": invalid JSON arguments ({err})"),
            "harness-transport::translate::validate_tool_arguments (upstream: packages/llm/llm-deepseek/src/translate.ts:95)",
            "retry completion or inspect malformed tool arguments",
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use harness_llm::SseParser;

    #[test]
    fn translates_text_and_tool_use_sse_stream_into_completion_response() {
        let raw_sse = concat!(
            ": keepalive\n\n",
            "event: message_start\n",
            "data: {\"type\":\"message_start\",\"message\":{\"id\":\"msg_01\",\"usage\":{\"input_tokens\":42,\"output_tokens\":1,\"cache_read_input_tokens\":10}}}\n\n",
            "event: ping\n",
            "data: {\"type\":\"ping\"}\n\n",
            "event: content_block_start\n",
            "data: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"text\",\"text\":\"Hello \"}}\n\n",
            "event: content_block_delta\n",
            "data: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"world!\"}}\n\n",
            "event: content_block_stop\n",
            "data: {\"type\":\"content_block_stop\",\"index\":0}\n\n",
            "event: content_block_start\n",
            "data: {\"type\":\"content_block_start\",\"index\":1,\"content_block\":{\"type\":\"tool_use\",\"id\":\"toolu_1\",\"name\":\"fs_read\",\"input\":{}}}\n\n",
            "event: content_block_delta\n",
            "data: {\"type\":\"content_block_delta\",\"index\":1,\"delta\":{\"type\":\"input_json_delta\",\"partial_json\":\"{\\\"path\\\":\"}}\n\n",
            "event: content_block_delta\n",
            "data: {\"type\":\"content_block_delta\",\"index\":1,\"delta\":{\"type\":\"input_json_delta\",\"partial_json\":\"\\\"a.txt\\\"}\"}}\n\n",
            "event: content_block_stop\n",
            "data: {\"type\":\"content_block_stop\",\"index\":1}\n\n",
            "event: message_delta\n",
            "data: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"tool_use\"},\"usage\":{\"output_tokens\":19}}\n\n",
            "event: message_stop\n",
            "data: {\"type\":\"message_stop\"}\n\n",
        );

        let mut parser = SseParser::new();
        let mut translator =
            MessagesSseTranslator::new("deepseek", "deepseek-chat", ResponseIdentity::default());

        // Feed fragmented byte chunks to verify streaming behavior.
        for chunk in raw_sse.as_bytes().chunks(13) {
            let frames = parser.push_bytes(chunk).unwrap();
            for frame in frames {
                translator.push_sse_event(&frame, None).unwrap();
            }
        }
        parser.finish().unwrap();
        assert!(translator.is_stopped());

        let resp = translator.finish().unwrap();
        assert_eq!(resp.message.id.as_str(), "msg_01");
        assert_eq!(resp.message.text(), "Hello world!");
        assert_eq!(resp.stop_reason, StopReason::ToolCalls);
        let tools = resp.message.tool_uses();
        assert_eq!(tools.len(), 1);
        assert_eq!(tools[0].0.as_str(), "toolu_1");
        assert_eq!(tools[0].1, "fs_read");
        assert_eq!(tools[0].2, r#"{"path":"a.txt"}"#);

        let usage = resp.usage.unwrap();
        assert_eq!(usage.input_tokens, 42);
        assert_eq!(usage.output_tokens, 19);
        assert_eq!(usage.cache_read_tokens, Some(10));
        assert_eq!(usage.total_tokens, Some(71));
    }

    #[test]
    fn in_band_error_event_and_truncated_stream_fail_with_classified_errors() {
        let err_sse = "event: error\ndata: {\"type\":\"error\",\"error\":{\"type\":\"overloaded_error\",\"message\":\"busy\"}}\n\n";
        let mut parser = SseParser::new();
        let mut translator =
            MessagesSseTranslator::new("deepseek", "deepseek-chat", ResponseIdentity::default());
        let frames = parser.push_bytes(err_sse.as_bytes()).unwrap();
        let err = translator.push_sse_event(&frames[0], None).unwrap_err();
        assert_eq!(err.code, LlmFailureCode::Server);

        // Truncated before message_stop -> StreamClosed.
        let partial_sse = "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"usage\":{\"input_tokens\":1,\"output_tokens\":0}}}\n\n";
        let mut parser2 = SseParser::new();
        let mut translator2 =
            MessagesSseTranslator::new("deepseek", "deepseek-chat", ResponseIdentity::default());
        for f in parser2.push_bytes(partial_sse.as_bytes()).unwrap() {
            translator2.push_sse_event(&f, None).unwrap();
        }
        assert_eq!(
            translator2.finish().unwrap_err().code,
            LlmFailureCode::StreamClosed
        );
    }

    #[test]
    fn handles_refusal_invalid_tool_json_max_tokens_pruning_and_unsupported_blocks() {
        // 1. Refusal stop_reason -> ContentRefused with explanation.
        let refusal_sse = concat!(
            "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"usage\":{\"input_tokens\":5,\"output_tokens\":1}}}\n\n",
            "event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"refusal\",\"stop_details\":{\"explanation\":\"policy\"}},\"usage\":{\"output_tokens\":2}}\n\n",
            "event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n",
        );
        let mut p = SseParser::new();
        let mut t = MessagesSseTranslator::new("deepseek", "deepseek-chat", ResponseIdentity::default());
        let mut last = Ok(());
        for f in p.push_bytes(refusal_sse.as_bytes()).unwrap() {
            last = t.push_sse_event(&f, None);
            if last.is_err() {
                break;
            }
        }
        let err = last.unwrap_err();
        assert_eq!(err.code, LlmFailureCode::ContentRefused);
        assert!(err.message.contains("policy"));

        // 2. Non-object tool arguments on tool_use stop -> InvalidToolArguments.
        let bad_args_sse = concat!(
            "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"usage\":{\"input_tokens\":1,\"output_tokens\":1}}}\n\n",
            "event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"tool_use\",\"id\":\"t1\",\"name\":\"sh\",\"input\":{}}}\n\n",
            "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"input_json_delta\",\"partial_json\":\"[1,2,3]\"}}\n\n",
            "event: content_block_stop\ndata: {\"type\":\"content_block_stop\",\"index\":0}\n\n",
            "event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"tool_use\"}}\n\n",
            "event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n",
        );
        let mut p2 = SseParser::new();
        let mut t2 = MessagesSseTranslator::new("deepseek", "deepseek-chat", ResponseIdentity::default());
        let mut res2 = Ok(());
        for f in p2.push_bytes(bad_args_sse.as_bytes()).unwrap() {
            res2 = t2.push_sse_event(&f, None);
            if res2.is_err() {
                break;
            }
        }
        assert_eq!(res2.unwrap_err().code, LlmFailureCode::InvalidToolArguments);

        // 3. Truncated tool JSON with max_tokens -> pruned by Assembler.
        let max_tok_sse = concat!(
            "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"usage\":{\"input_tokens\":1,\"output_tokens\":1}}}\n\n",
            "event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"text\",\"text\":\"part\"}}\n\n",
            "event: content_block_stop\ndata: {\"type\":\"content_block_stop\",\"index\":0}\n\n",
            "event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":1,\"content_block\":{\"type\":\"tool_use\",\"id\":\"t2\",\"name\":\"sh\",\"input\":{}}}\n\n",
            "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":1,\"delta\":{\"type\":\"input_json_delta\",\"partial_json\":\"{\\\"cut\\\":\"}}\n\n",
            "event: content_block_stop\ndata: {\"type\":\"content_block_stop\",\"index\":1}\n\n",
            "event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"max_tokens\"}}\n\n",
            "event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n",
        );
        let mut p3 = SseParser::new();
        let mut t3 = MessagesSseTranslator::new("deepseek", "deepseek-chat", ResponseIdentity::default());
        for f in p3.push_bytes(max_tok_sse.as_bytes()).unwrap() {
            t3.push_sse_event(&f, None).unwrap();
        }
        let resp3 = t3.finish().unwrap();
        assert_eq!(resp3.message.text(), "part");
        assert!(resp3.message.tool_uses().is_empty());
        assert!(matches!(resp3.stop_reason, StopReason::MaxTokens { .. }));

        // 4. Unsupported response block type -> UnsupportedContent.
        let unsupported_sse = concat!(
            "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"usage\":{\"input_tokens\":1,\"output_tokens\":0}}}\n\n",
            "event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"server_tool_use\"}}\n\n",
        );
        let mut p4 = SseParser::new();
        let mut t4 = MessagesSseTranslator::new("deepseek", "deepseek-chat", ResponseIdentity::default());
        let frames4 = p4.push_bytes(unsupported_sse.as_bytes()).unwrap();
        t4.push_sse_event(&frames4[0], None).unwrap();
        assert_eq!(
            t4.push_sse_event(&frames4[1], None).unwrap_err().code,
            LlmFailureCode::UnsupportedContent
        );
    }
}
