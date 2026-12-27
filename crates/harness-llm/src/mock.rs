//! Deterministic scripted [`MockProvider`] test double (`own-design`).
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/llm/llm/src/index.ts:206-299` (`LlmAdapter` seam)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/testing.txt:23-29` (deterministic in-memory test layers, zero I/O)
//! - **Own design (`own-design`)**:
//!   - Scripted FIFO reply queue + request recorder implementing [`LlmProvider`] for deterministic
//!     `harness-llm` and `harness-core::agent_loop` unit tests.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

use harness_types::{MessageId, ToolCallId};

use crate::error::{LlmError, LlmFailureCode};
use crate::message::{AssistantMessage, ContentBlock};
use crate::provider::{CompletionRequest, CompletionResponse, LlmProvider, StopReason, TokenUsage};
use crate::stream::{assemble_events, StreamEvent};

/// Deterministic scripted [`LlmProvider`] for tests (`own-design`).
#[derive(Debug)]
pub struct MockProvider {
    provider_id: String,
    model_id: String,
    queue: Mutex<VecDeque<Result<CompletionResponse, LlmError>>>,
    requests: Mutex<Vec<CompletionRequest>>,
    next_msg_seq: AtomicU64,
}

impl MockProvider {
    /// Create an empty [`MockProvider`] for `provider_id`.
    pub fn new(provider_id: impl Into<String>) -> Self {
        Self {
            provider_id: provider_id.into(),
            model_id: "mock-model".to_owned(),
            queue: Mutex::new(VecDeque::new()),
            requests: Mutex::new(Vec::new()),
            next_msg_seq: AtomicU64::new(1),
        }
    }

    /// Override the default model identifier stamped onto helper responses.
    pub fn with_model(mut self, model_id: impl Into<String>) -> Self {
        self.model_id = model_id.into();
        self
    }

    fn next_message_id(&self) -> MessageId {
        let seq = self.next_msg_seq.fetch_add(1, Ordering::SeqCst);
        MessageId::new(format!("mock-msg-{seq}")).expect("non-empty id")
    }

    /// Enqueue a raw response or error.
    pub fn push_result(&self, item: Result<CompletionResponse, LlmError>) {
        self.queue
            .lock()
            .expect("MockProvider queue mutex poisoned")
            .push_back(item);
    }

    /// Enqueue a successful [`CompletionResponse`].
    pub fn push_response(&self, response: CompletionResponse) {
        self.push_result(Ok(response));
    }

    /// Enqueue a plain-text completion response (`StopReason::Stop`).
    pub fn push_text(&self, text: impl Into<String>) {
        let msg = AssistantMessage::new(
            self.next_message_id(),
            vec![ContentBlock::text(text)],
            self.provider_id.clone(),
            self.model_id.clone(),
        );
        self.push_response(CompletionResponse {
            message: msg,
            usage: Some(TokenUsage::new(10, 5)),
            stop_reason: StopReason::Stop,
        });
    }

    /// Enqueue a tool-calling response (`StopReason::ToolCalls`).
    pub fn push_tool_calls(
        &self,
        prefix_text: Option<&str>,
        calls: Vec<(ToolCallId, String, String)>,
    ) {
        let mut blocks = Vec::new();
        if let Some(t) = prefix_text {
            if !t.is_empty() {
                blocks.push(ContentBlock::text(t));
            }
        }
        for (id, name, args) in calls {
            blocks.push(ContentBlock::tool_use(id, name, args));
        }
        let msg = AssistantMessage::new(
            self.next_message_id(),
            blocks,
            self.provider_id.clone(),
            self.model_id.clone(),
        );
        self.push_response(CompletionResponse {
            message: msg,
            usage: Some(TokenUsage::new(12, 8)),
            stop_reason: StopReason::ToolCalls,
        });
    }

    /// Enqueue an [`LlmError`].
    pub fn push_error(&self, err: LlmError) {
        self.push_result(Err(err));
    }

    /// Assemble a sequence of [`StreamEvent`]s and enqueue the resulting response or error.
    pub fn push_stream_events(&self, events: impl IntoIterator<Item = StreamEvent>) {
        let assembled = assemble_events(
            self.provider_id.clone(),
            self.model_id.clone(),
            self.next_message_id(),
            events,
        );
        self.push_result(assembled);
    }

    /// Builder-style plain-text enqueue.
    pub fn with_text(self, text: impl Into<String>) -> Self {
        self.push_text(text);
        self
    }

    /// Builder-style tool-call enqueue.
    pub fn with_tool_calls(
        self,
        prefix_text: Option<&str>,
        calls: Vec<(ToolCallId, String, String)>,
    ) -> Self {
        self.push_tool_calls(prefix_text, calls);
        self
    }

    /// Builder-style error enqueue.
    pub fn with_error(self, err: LlmError) -> Self {
        self.push_error(err);
        self
    }

    /// Snapshot all [`CompletionRequest`]s observed by this mock in call order.
    pub fn recorded_requests(&self) -> Vec<CompletionRequest> {
        self.requests
            .lock()
            .expect("MockProvider requests mutex poisoned")
            .clone()
    }

    /// Number of remaining scripted replies in the queue.
    pub fn remaining(&self) -> usize {
        self.queue
            .lock()
            .expect("MockProvider queue mutex poisoned")
            .len()
    }
}

impl LlmProvider for MockProvider {
    fn provider_id(&self) -> &str {
        &self.provider_id
    }

    fn complete(&self, request: &CompletionRequest) -> Result<CompletionResponse, LlmError> {
        request.config.validate()?;
        self.requests
            .lock()
            .expect("MockProvider requests mutex poisoned")
            .push(request.clone());
        let next = self
            .queue
            .lock()
            .expect("MockProvider queue mutex poisoned")
            .pop_front();
        match next {
            Some(result) => result,
            None => Err(LlmError::new(
                LlmFailureCode::EmptyResponse,
                format!("MockProvider `{}` scripted reply queue exhausted", self.provider_id),
                "harness-llm::mock::MockProvider::complete",
                "enqueue enough scripted responses on MockProvider for all expected turns",
            )),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::message::Message;
    use crate::provider::CallConfig;

    #[test]
    fn mock_provider_replays_scripted_queue_records_requests_and_errors_when_exhausted() {
        let mock = MockProvider::new("mock")
            .with_text("first reply")
            .with_error(LlmError::new(
                LlmFailureCode::RateLimit,
                "429 busy",
                "test::mock",
                "retry later",
            ));

        let req = CompletionRequest::new(
            CallConfig::new("mock", "mock-model"),
            vec![Message::user(MessageId::new("u1").unwrap(), "hello")],
        );

        let r1 = mock.complete(&req).unwrap();
        assert_eq!(r1.message.text(), "first reply");
        assert_eq!(mock.remaining(), 1);

        let r2 = mock.complete(&req).unwrap_err();
        assert_eq!(r2.code, LlmFailureCode::RateLimit);
        assert_eq!(mock.remaining(), 0);

        let r3 = mock.complete(&req).unwrap_err();
        assert_eq!(r3.code, LlmFailureCode::EmptyResponse);
        assert_eq!(mock.recorded_requests().len(), 3);
    }
}
