//! Streaming event vocabulary (`StreamEvent`) and strict `Assembler` converting event sequences
//! into complete `AssistantMessage` / `CompletionResponse` values.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/llm/llm/src/types.ts:452-472` (`StreamChunk`)
//!   - `upstream/dsh/packages/llm/llm/src/assistant-stream.ts:219-263` (`isTokenDelta`,
//!     `isVisibleChunk`, `chunkHasVisibleText`)
//!   - `upstream/dsh/packages/llm/llm/src/assembler.ts:36-208` (`BlockAssembler`, `interruptedBlocks`,
//!     max-tokens tool-call pruning)
//!   - `upstream/dsh/packages/llm/llm/src/error.ts:95` (`EMPTY_RESPONSE`)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/style.txt:36-46` (discriminated enums for stream events & block kinds)
//! - **Own design (`own-design`)**:
//!   - Strict out-of-order and truncated-stream validation: `Assembler` rejects post-terminal events,
//!     out-of-order block indices, deltas after `BlockEnd`, kind mismatches, unclosed explicitly
//!     started blocks, incomplete tool calls, and streams missing a terminal `Done` event with
//!     structured `LlmError` (`MalformedResponse` / `StreamClosed` / `EmptyResponse`).

use std::collections::BTreeMap;

use harness_types::{MessageId, ToolCallId};

use crate::error::{LlmError, LlmFailureCode};
use crate::message::{AssistantMessage, ContentBlock};
use crate::provider::{CompletionResponse, StopReason, TokenUsage};

/// Kind tag for an opened stream content block.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum StreamBlockKind {
    Text,
    Reasoning,
    ToolUse,
}

impl StreamBlockKind {
    fn from_block(block: &ContentBlock) -> Option<Self> {
        match block {
            ContentBlock::Text { .. } => Some(Self::Text),
            ContentBlock::Reasoning { .. } => Some(Self::Reasoning),
            ContentBlock::ToolUse { .. } => Some(Self::ToolUse),
            ContentBlock::ToolResult { .. } => None,
        }
    }
}

/// Incremental streaming event subset aligned with DSH `StreamChunk`
/// (`upstream/dsh/packages/llm/llm/src/types.ts:452-472`) & `assistant-stream.ts`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StreamEvent {
    /// Explicit start of a content block at `index`.
    BlockStart {
        index: usize,
        block_kind: StreamBlockKind,
    },
    /// Incremental visible text delta.
    TextDelta { index: usize, text: String },
    /// Incremental reasoning/thinking delta.
    ReasoningDelta { index: usize, text: String },
    /// Incremental tool-call delta (id/name may appear on the first delta; arguments concatenate).
    ToolCallDelta {
        index: usize,
        id: Option<ToolCallId>,
        name: Option<String>,
        arguments_delta: String,
    },
    /// Explicit authoritative close of a block at `index`.
    BlockEnd { index: usize, block: ContentBlock },
    /// Token accounting snapshot emitted before terminal `Done`.
    Usage(TokenUsage),
    /// Terminal completion signal carrying [`StopReason`].
    Done { reason: StopReason },
    /// Terminal in-band provider/stream error.
    Error(LlmError),
}

/// Whether one event carries the model's first output token (`assistant-stream.ts:224-234`).
pub fn is_token_delta(event: &StreamEvent) -> bool {
    match event {
        StreamEvent::TextDelta { text, .. } | StreamEvent::ReasoningDelta { text, .. } => {
            !text.is_empty()
        }
        StreamEvent::ToolCallDelta {
            name,
            arguments_delta,
            ..
        } => !arguments_delta.is_empty() || name.is_some(),
        _ => false,
    }
}

/// Whether one event contributes reader-visible transcript content (`assistant-stream.ts:244-256`).
pub fn is_visible_event(event: &StreamEvent) -> bool {
    match event {
        StreamEvent::TextDelta { text, .. } | StreamEvent::ReasoningDelta { text, .. } => {
            text.chars().any(|c| !c.is_whitespace())
        }
        StreamEvent::BlockEnd { block, .. } => match block {
            ContentBlock::Text { text } | ContentBlock::Reasoning { text } => {
                text.chars().any(|c| !c.is_whitespace())
            }
            ContentBlock::ToolUse { .. } => false,
            ContentBlock::ToolResult { .. } => true,
        },
        _ => false,
    }
}

/// Whether one event carries non-whitespace visible text (`assistant-stream.ts:263-266`).
pub fn event_has_visible_text(event: &StreamEvent) -> bool {
    match event {
        StreamEvent::TextDelta { text, .. } => text.chars().any(|c| !c.is_whitespace()),
        StreamEvent::BlockEnd {
            block: ContentBlock::Text { text },
            ..
        } => text.chars().any(|c| !c.is_whitespace()),
        _ => false,
    }
}

struct PartialBlock {
    kind: StreamBlockKind,
    explicitly_started: bool,
    text: String,
    tool_call_id: Option<ToolCallId>,
    tool_call_name: Option<String>,
    tool_call_arguments: String,
    closed: Option<ContentBlock>,
}

/// Strict incremental stream assembler mirroring DSH `BlockAssembler`
/// (`upstream/dsh/packages/llm/llm/src/assembler.ts:36-208`).
///
/// Validates stream ordering and completeness so malformed/out-of-order or truncated streams fail
/// with structured [`LlmError`] diagnostics rather than silently corrupting assistant messages.
pub struct Assembler {
    provider: String,
    model: String,
    partials: BTreeMap<usize, PartialBlock>,
    order: Vec<usize>,
    next_new_index: usize,
    usage: Option<TokenUsage>,
    terminal: Option<StopReason>,
}

impl Assembler {
    /// Create a fresh [`Assembler`] attributed to `(provider, model)`.
    pub fn new(provider: impl Into<String>, model: impl Into<String>) -> Self {
        Self {
            provider: provider.into(),
            model: model.into(),
            partials: BTreeMap::new(),
            order: Vec::new(),
            next_new_index: 0,
            usage: None,
            terminal: None,
        }
    }

    /// Feed one [`StreamEvent`] into the assembler in stream order.
    pub fn push(&mut self, event: StreamEvent) -> Result<(), LlmError> {
        if self.terminal.is_some() {
            return Err(malformed(
                "received stream event after terminal Done/Error event",
                "harness-llm::stream::Assembler::push",
                "stop pushing events after a terminal Done or Error event",
            ));
        }

        match event {
            StreamEvent::BlockStart { index, block_kind } => {
                if self.partials.contains_key(&index) {
                    return Err(malformed(
                        format!("duplicate BlockStart for already-opened block index {index}"),
                        "harness-llm::stream::Assembler::push",
                        "emit BlockStart at most once per dense block index",
                    ));
                }
                self.check_dense_new_index(index)?;
                self.order.push(index);
                self.partials.insert(
                    index,
                    PartialBlock {
                        kind: block_kind,
                        explicitly_started: true,
                        text: String::new(),
                        tool_call_id: None,
                        tool_call_name: None,
                        tool_call_arguments: String::new(),
                        closed: None,
                    },
                );
                Ok(())
            }
            StreamEvent::TextDelta { index, text } => {
                let partial = self.ensure_open(index, StreamBlockKind::Text)?;
                partial.text.push_str(&text);
                Ok(())
            }
            StreamEvent::ReasoningDelta { index, text } => {
                let partial = self.ensure_open(index, StreamBlockKind::Reasoning)?;
                partial.text.push_str(&text);
                Ok(())
            }
            StreamEvent::ToolCallDelta {
                index,
                id,
                name,
                arguments_delta,
            } => {
                let partial = self.ensure_open(index, StreamBlockKind::ToolUse)?;
                if let Some(incoming_id) = id {
                    if let Some(existing) = &partial.tool_call_id {
                        if existing != &incoming_id {
                            return Err(malformed(
                                format!(
                                    "conflicting tool_call id on block index {index}: `{existing}` vs `{incoming_id}`"
                                ),
                                "harness-llm::stream::Assembler::push",
                                "keep tool_call id consistent across deltas for the same block index",
                            ));
                        }
                    } else {
                        partial.tool_call_id = Some(incoming_id);
                    }
                }
                if let Some(incoming_name) = name {
                    if !incoming_name.is_empty() {
                        if let Some(existing) = &partial.tool_call_name {
                            if existing != &incoming_name {
                                return Err(malformed(
                                    format!(
                                        "conflicting tool_call name on block index {index}: `{existing}` vs `{incoming_name}`"
                                    ),
                                    "harness-llm::stream::Assembler::push",
                                    "keep tool name consistent across deltas for the same block index",
                                ));
                            }
                        } else {
                            partial.tool_call_name = Some(incoming_name);
                        }
                    }
                }
                partial.tool_call_arguments.push_str(&arguments_delta);
                Ok(())
            }
            StreamEvent::BlockEnd { index, block } => {
                let Some(kind) = StreamBlockKind::from_block(&block) else {
                    return Err(malformed(
                        format!("BlockEnd at index {index} carries unsupported assistant block variant"),
                        "harness-llm::stream::Assembler::push",
                        "emit only Text, Reasoning, or ToolUse blocks in assistant streams",
                    ));
                };
                if let Some(partial) = self.partials.get_mut(&index) {
                    if partial.closed.is_some() {
                        return Err(malformed(
                            format!("duplicate BlockEnd for already-closed block index {index}"),
                            "harness-llm::stream::Assembler::push",
                            "emit BlockEnd at most once per block index",
                        ));
                    }
                    if partial.kind != kind {
                        return Err(malformed(
                            format!(
                                "BlockEnd kind mismatch at index {index}: opened {:?}, closed {:?}",
                                partial.kind, kind
                            ),
                            "harness-llm::stream::Assembler::push",
                            "match BlockEnd content variant with BlockStart/delta kind",
                        ));
                    }
                    partial.closed = Some(block);
                    Ok(())
                } else {
                    self.check_dense_new_index(index)?;
                    self.order.push(index);
                    self.partials.insert(
                        index,
                        PartialBlock {
                            kind,
                            explicitly_started: false,
                            text: String::new(),
                            tool_call_id: None,
                            tool_call_name: None,
                            tool_call_arguments: String::new(),
                            closed: Some(block),
                        },
                    );
                    Ok(())
                }
            }
            StreamEvent::Usage(usage) => {
                self.usage = Some(usage);
                Ok(())
            }
            StreamEvent::Done { reason } => {
                self.terminal = Some(reason);
                Ok(())
            }
            StreamEvent::Error(err) => {
                self.terminal = Some(StopReason::Error { error: err });
                Ok(())
            }
        }
    }

    fn check_dense_new_index(&mut self, index: usize) -> Result<(), LlmError> {
        if index != self.next_new_index {
            return Err(malformed(
                format!(
                    "out-of-order block index {index}: expected next dense index {}",
                    self.next_new_index
                ),
                "harness-llm::stream::Assembler::check_dense_new_index",
                "emit stream blocks in dense zero-based order (0, 1, 2, ...)",
            ));
        }
        self.next_new_index += 1;
        Ok(())
    }

    fn ensure_open(
        &mut self,
        index: usize,
        expected_kind: StreamBlockKind,
    ) -> Result<&mut PartialBlock, LlmError> {
        if !self.partials.contains_key(&index) {
            self.check_dense_new_index(index)?;
            self.order.push(index);
            self.partials.insert(
                index,
                PartialBlock {
                    kind: expected_kind,
                    explicitly_started: false,
                    text: String::new(),
                    tool_call_id: None,
                    tool_call_name: None,
                    tool_call_arguments: String::new(),
                    closed: None,
                },
            );
        }
        let partial = self.partials.get_mut(&index).expect("inserted above");
        if partial.closed.is_some() {
            return Err(malformed(
                format!("delta arrived for already-closed block index {index}"),
                "harness-llm::stream::Assembler::ensure_open",
                "do not emit deltas for a block index after BlockEnd",
            ));
        }
        if partial.kind != expected_kind {
            return Err(malformed(
                format!(
                    "delta kind mismatch at block index {index}: block is {:?}, received {:?}",
                    partial.kind, expected_kind
                ),
                "harness-llm::stream::Assembler::ensure_open",
                "send matching delta types for each block index",
            ));
        }
        Ok(partial)
    }

    /// Usage reported so far, if any.
    pub fn usage(&self) -> Option<&TokenUsage> {
        self.usage.as_ref()
    }

    /// Terminal stop reason, if received.
    pub fn stop_reason(&self) -> Option<&StopReason> {
        self.terminal.as_ref()
    }

    /// Safe visible prefix when cancellation interrupts an unfinished stream
    /// (`upstream/dsh/packages/llm/llm/src/assembler.ts:161-171`).
    ///
    /// Keeps only non-whitespace `Text` and `Reasoning` blocks; omits tool calls so no fabricated
    /// tool result is ever required.
    pub fn interrupted_blocks(&self) -> Vec<ContentBlock> {
        let mut kept = Vec::new();
        for &index in &self.order {
            let partial = &self.partials[&index];
            let block = match &partial.closed {
                Some(b) => b.clone(),
                None => match partial.kind {
                    StreamBlockKind::Text => ContentBlock::text(partial.text.clone()),
                    StreamBlockKind::Reasoning => ContentBlock::reasoning(partial.text.clone()),
                    StreamBlockKind::ToolUse => continue,
                },
            };
            match &block {
                ContentBlock::Text { text } | ContentBlock::Reasoning { text }
                    if text.chars().any(|c| !c.is_whitespace()) =>
                {
                    kept.push(block);
                }
                _ => {}
            }
        }
        kept
    }

    /// Finalize the stream into a [`CompletionResponse`], rejecting truncated or failed streams
    /// with structured [`LlmError`] diagnostics.
    pub fn finish(self, id: MessageId) -> Result<CompletionResponse, LlmError> {
        let Some(stop_reason) = self.terminal else {
            return Err(LlmError::new(
                LlmFailureCode::StreamClosed,
                "truncated stream: ended without terminal Done or Error event",
                "harness-llm::stream::Assembler::finish (upstream: packages/llm/llm/src/assembler.ts)",
                "ensure the stream emits a terminal StreamEvent::Done before calling finish()",
            ));
        };

        match &stop_reason {
            StopReason::Error { error } | StopReason::Aborted { error } => {
                return Err(error.clone());
            }
            _ => {}
        }

        let is_max_tokens = matches!(stop_reason, StopReason::MaxTokens { .. });
        let mut blocks = Vec::with_capacity(self.order.len());

        for index in self.order {
            let partial = self.partials.get(&index).expect("order invariant");
            if let Some(closed) = &partial.closed {
                if is_max_tokens && matches!(closed, ContentBlock::ToolUse { .. }) {
                    // DSH assembler.ts:132-135: max-tokens drops tool calls that cannot execute safely.
                    continue;
                }
                blocks.push(closed.clone());
                continue;
            }

            // Explicitly started block never closed before normal Done -> truncated stream error
            // (except max-tokens where truncation is explicit).
            if partial.explicitly_started && !is_max_tokens {
                return Err(LlmError::new(
                    LlmFailureCode::StreamClosed,
                    format!(
                        "truncated stream: block index {index} ({:?}) opened by BlockStart was never closed by BlockEnd",
                        partial.kind
                    ),
                    "harness-llm::stream::Assembler::finish",
                    "emit BlockEnd for every explicitly started block before Done",
                ));
            }

            match partial.kind {
                StreamBlockKind::Text => blocks.push(ContentBlock::text(partial.text.clone())),
                StreamBlockKind::Reasoning => {
                    blocks.push(ContentBlock::reasoning(partial.text.clone()))
                }
                StreamBlockKind::ToolUse => {
                    if is_max_tokens {
                        continue;
                    }
                    let call_id = partial.tool_call_id.clone().ok_or_else(|| {
                        malformed(
                            format!("truncated tool-call block at index {index}: missing tool_call id"),
                            "harness-llm::stream::Assembler::finish",
                            "supply a non-empty ToolCallId in ToolCallDelta or BlockEnd",
                        )
                    })?;
                    let name = partial
                        .tool_call_name
                        .as_deref()
                        .filter(|s| !s.trim().is_empty())
                        .ok_or_else(|| {
                            malformed(
                                format!("truncated tool-call block at index {index}: missing tool name"),
                                "harness-llm::stream::Assembler::finish",
                                "supply a non-empty tool name in ToolCallDelta or BlockEnd",
                            )
                        })?
                        .to_owned();
                    blocks.push(ContentBlock::tool_use(
                        call_id,
                        name,
                        partial.tool_call_arguments.clone(),
                    ));
                }
            }
        }

        if blocks.is_empty() && matches!(stop_reason, StopReason::Stop) {
            return Err(LlmError::new(
                LlmFailureCode::EmptyResponse,
                "model completed normally with zero content blocks",
                "harness-llm::stream::Assembler::finish (upstream: packages/llm/llm/src/error.ts:95 EMPTY_RESPONSE)",
                "retry the completion under RetryPolicy or inspect provider response",
            ));
        }

        Ok(CompletionResponse {
            message: AssistantMessage::new(id, blocks, self.provider, self.model),
            usage: self.usage,
            stop_reason,
        })
    }
}

/// Convenience helper assembling a full iterator of [`StreamEvent`]s in one step.
pub fn assemble_events(
    provider: impl Into<String>,
    model: impl Into<String>,
    id: MessageId,
    events: impl IntoIterator<Item = StreamEvent>,
) -> Result<CompletionResponse, LlmError> {
    let mut assembler = Assembler::new(provider, model);
    for event in events {
        assembler.push(event)?;
    }
    assembler.finish(id)
}

fn malformed(message: impl Into<String>, location: &str, fix_hint: &str) -> LlmError {
    LlmError::new(LlmFailureCode::MalformedResponse, message, location, fix_hint)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn assembler_combines_text_and_tool_call_deltas_with_usage() {
        let call_id = ToolCallId::new("call-99").unwrap();
        let events = vec![
            StreamEvent::BlockStart {
                index: 0,
                block_kind: StreamBlockKind::Text,
            },
            StreamEvent::TextDelta {
                index: 0,
                text: "Let me check ".into(),
            },
            StreamEvent::TextDelta {
                index: 0,
                text: "that file.".into(),
            },
            StreamEvent::BlockEnd {
                index: 0,
                block: ContentBlock::text("Let me check that file."),
            },
            StreamEvent::ToolCallDelta {
                index: 1,
                id: Some(call_id.clone()),
                name: Some("read_file".into()),
                arguments_delta: "{\"path\":".into(),
            },
            StreamEvent::ToolCallDelta {
                index: 1,
                id: None,
                name: None,
                arguments_delta: "\"README.md\"}".into(),
            },
            StreamEvent::Usage(TokenUsage::new(120, 35)),
            StreamEvent::Done {
                reason: StopReason::ToolCalls,
            },
        ];

        assert!(is_token_delta(&events[1]));
        assert!(is_visible_event(&events[1]));
        assert!(event_has_visible_text(&events[1]));
        assert!(is_token_delta(&events[4]));
        assert!(!is_visible_event(&events[4]));

        let resp = assemble_events(
            "deepseek",
            "deepseek-chat",
            MessageId::new("asst-1").unwrap(),
            events,
        )
        .unwrap();

        assert_eq!(resp.message.text(), "Let me check that file.");
        assert_eq!(resp.stop_reason, StopReason::ToolCalls);
        assert_eq!(resp.usage, Some(TokenUsage::new(120, 35)));
        let calls = resp.message.tool_uses();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].0, &call_id);
        assert_eq!(calls[0].1, "read_file");
        assert_eq!(calls[0].2, "{\"path\":\"README.md\"}");
    }

    #[test]
    fn assembler_rejects_truncated_and_out_of_order_streams_structurally() {
        // 1. Truncated stream (missing terminal Done) -> StreamClosed.
        let mut trunc = Assembler::new("deepseek", "deepseek-chat");
        trunc
            .push(StreamEvent::TextDelta {
                index: 0,
                text: "partial".into(),
            })
            .unwrap();
        assert_eq!(trunc.interrupted_blocks().len(), 1);
        let err = trunc.finish(MessageId::new("m1").unwrap()).unwrap_err();
        assert_eq!(err.code, LlmFailureCode::StreamClosed);

        // 2. Explicitly started block never closed before Done -> StreamClosed.
        let unclosed = assemble_events(
            "deepseek",
            "deepseek-chat",
            MessageId::new("m2").unwrap(),
            vec![
                StreamEvent::BlockStart {
                    index: 0,
                    block_kind: StreamBlockKind::Text,
                },
                StreamEvent::TextDelta {
                    index: 0,
                    text: "cut".into(),
                },
                StreamEvent::Done {
                    reason: StopReason::Stop,
                },
            ],
        );
        assert_eq!(unclosed.unwrap_err().code, LlmFailureCode::StreamClosed);

        // 3. Out-of-order block index (index 2 before 0) -> MalformedResponse.
        let mut ooo = Assembler::new("deepseek", "deepseek-chat");
        let err_ooo = ooo
            .push(StreamEvent::TextDelta {
                index: 2,
                text: "jump".into(),
            })
            .unwrap_err();
        assert_eq!(err_ooo.code, LlmFailureCode::MalformedResponse);

        // 4. Delta arriving after BlockEnd -> MalformedResponse.
        let mut after_close = Assembler::new("deepseek", "deepseek-chat");
        after_close
            .push(StreamEvent::BlockEnd {
                index: 0,
                block: ContentBlock::text("done"),
            })
            .unwrap();
        let err_late = after_close
            .push(StreamEvent::TextDelta {
                index: 0,
                text: "straggler".into(),
            })
            .unwrap_err();
        assert_eq!(err_late.code, LlmFailureCode::MalformedResponse);

        // 5. Event arriving after Done -> MalformedResponse.
        let mut after_done = Assembler::new("deepseek", "deepseek-chat");
        after_done
            .push(StreamEvent::TextDelta {
                index: 0,
                text: "hi".into(),
            })
            .unwrap();
        after_done
            .push(StreamEvent::Done {
                reason: StopReason::Stop,
            })
            .unwrap();
        let err_post = after_done
            .push(StreamEvent::TextDelta {
                index: 0,
                text: "extra".into(),
            })
            .unwrap_err();
        assert_eq!(err_post.code, LlmFailureCode::MalformedResponse);
    }

    #[test]
    fn max_tokens_drops_incomplete_tool_calls_matching_dsh_assembler() {
        let resp = assemble_events(
            "deepseek",
            "deepseek-chat",
            MessageId::new("m-max").unwrap(),
            vec![
                StreamEvent::TextDelta {
                    index: 0,
                    text: "partial answer".into(),
                },
                StreamEvent::ToolCallDelta {
                    index: 1,
                    id: Some(ToolCallId::new("call-cut").unwrap()),
                    name: Some("write_file".into()),
                    arguments_delta: "{\"path\":".into(),
                },
                StreamEvent::Done {
                    reason: StopReason::MaxTokens {
                        max_tokens: Some(64),
                    },
                },
            ],
        )
        .unwrap();
        assert_eq!(resp.message.text(), "partial answer");
        assert!(resp.message.tool_uses().is_empty());
        assert!(matches!(resp.stop_reason, StopReason::MaxTokens { .. }));
    }
}
