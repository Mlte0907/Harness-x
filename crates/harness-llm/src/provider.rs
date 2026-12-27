//! Provider abstraction (`LlmProvider`), `CallConfig`, `TokenUsage`, and `StopReason`.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/llm/llm/src/call-config.ts:15-71` (`LlmCallControls`, `LlmCallConfig`,
//!     `callConfigEquals`)
//!   - `upstream/dsh/packages/llm/llm/src/types.ts:144-183,482-568` (`FinishReasonMap`, `TokenUsage`,
//!     `ToolSchema`, `GenerateOptions`)
//!   - `upstream/dsh/packages/llm/llm/src/index.ts:206-299` (`LlmAdapter`)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/effects.txt:5-23` (service trait injected via caller, zero ambient I/O)
//!   - `upstream/blood-guide/style.txt:36-46` (discriminated `StopReason` enum)
//! - **Own design (`own-design`)**:
//!   - Synchronous `LlmProvider::complete(&self, &CompletionRequest) -> Result<CompletionResponse, LlmError>`
//!     subset without async runtime or network transport (real TLS transport over `HostCaps` deferred).

use harness_types::SessionId;

use crate::error::{LlmError, LlmFailureCode};
use crate::message::{AssistantMessage, Message};
use crate::retry::ResolvedRetryPolicy;

/// Provider, model, and sampling settings for a conversation call.
///
/// Mirrors `LlmCallConfig` (`upstream/dsh/packages/llm/llm/src/call-config.ts:28-31`).
/// Never carries raw API keys or credentials (`secret-in-code-or-log`).
#[derive(Debug, Clone, PartialEq)]
pub struct CallConfig {
    /// Registered provider route identifier (e.g. `"deepseek"`, `"mock"`).
    pub provider: String,
    /// Model identifier interpreted by the provider (e.g. `"deepseek-chat"`).
    pub model: String,
    /// Optional output token ceiling.
    pub max_tokens: Option<u32>,
    /// Optional sampling temperature (non-negative finite float).
    pub temperature: Option<f32>,
    /// Optional stop sequences.
    pub stop: Vec<String>,
}

impl CallConfig {
    /// Construct a minimal [`CallConfig`] for `(provider, model)`.
    pub fn new(provider: impl Into<String>, model: impl Into<String>) -> Self {
        Self {
            provider: provider.into(),
            model: model.into(),
            max_tokens: None,
            temperature: None,
            stop: Vec::new(),
        }
    }

    /// Set output token cap.
    pub fn with_max_tokens(mut self, max_tokens: u32) -> Self {
        self.max_tokens = Some(max_tokens);
        self
    }

    /// Set sampling temperature.
    pub fn with_temperature(mut self, temperature: f32) -> Self {
        self.temperature = Some(temperature);
        self
    }

    /// Set stop sequences.
    pub fn with_stop<I, S>(mut self, stop: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.stop = stop.into_iter().map(Into::into).collect();
        self
    }

    /// Validate call configuration invariants before dispatching to a provider.
    pub fn validate(&self) -> Result<(), LlmError> {
        if self.provider.trim().is_empty() {
            return Err(LlmError::new(
                LlmFailureCode::InvalidConfig,
                "CallConfig.provider must be non-empty",
                "harness-llm::provider::CallConfig::validate",
                "set a non-empty provider route name in CallConfig",
            ));
        }
        if self.model.trim().is_empty() {
            return Err(LlmError::new(
                LlmFailureCode::InvalidConfig,
                "CallConfig.model must be non-empty",
                "harness-llm::provider::CallConfig::validate",
                "set a non-empty model id in CallConfig",
            ));
        }
        if self.max_tokens == Some(0) {
            return Err(LlmError::new(
                LlmFailureCode::InvalidConfig,
                "CallConfig.max_tokens must be positive when specified",
                "harness-llm::provider::CallConfig::validate",
                "omit max_tokens or pass a value >= 1",
            ));
        }
        if let Some(temp) = self.temperature {
            if !temp.is_finite() || temp < 0.0 {
                return Err(LlmError::new(
                    LlmFailureCode::InvalidConfig,
                    format!("CallConfig.temperature must be finite and >= 0.0, got {temp}"),
                    "harness-llm::provider::CallConfig::validate",
                    "pass a non-negative finite temperature or omit it",
                ));
            }
        }
        Ok(())
    }
}

/// Field-wise equality over [`CallConfig`], matching DSH `callConfigEquals`
/// (`upstream/dsh/packages/llm/llm/src/call-config.ts:59-71`).
pub fn call_config_equals(a: &CallConfig, b: &CallConfig) -> bool {
    let temp_eq = match (a.temperature, b.temperature) {
        (Some(x), Some(y)) => x.to_bits() == y.to_bits(),
        (None, None) => true,
        _ => false,
    };
    a.provider == b.provider
        && a.model == b.model
        && a.max_tokens == b.max_tokens
        && temp_eq
        && a.stop == b.stop
}

/// JSON-schema description of one tool exposed to the model, aligned with DSH `ToolSchema`
/// (`upstream/dsh/packages/llm/llm/src/types.ts:482-492`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolSpec {
    pub name: String,
    pub description: String,
    /// Raw JSON Schema object string (`own-design`: pure-std without serde_json).
    pub parameters_json: String,
}

impl ToolSpec {
    /// Create a [`ToolSpec`] with a default empty-object JSON Schema.
    pub fn new(name: impl Into<String>, description: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            description: description.into(),
            parameters_json: "{\"type\":\"object\",\"properties\":{}}".to_owned(),
        }
    }

    /// Override the JSON Schema string.
    pub fn with_parameters_json(mut self, schema_json: impl Into<String>) -> Self {
        self.parameters_json = schema_json.into();
        self
    }
}

/// Single fully-assembled synchronous model request, aligned with DSH `GenerateOptions`
/// (`upstream/dsh/packages/llm/llm/src/types.ts:525-568`).
#[derive(Debug, Clone, PartialEq)]
pub struct CompletionRequest {
    pub config: CallConfig,
    /// Optional one-shot system prompt text.
    pub system: Option<String>,
    /// Ordered conversation messages exactly as the provider sees them.
    pub messages: Vec<Message>,
    /// Tool declarations advertised to the model.
    pub tools: Vec<ToolSpec>,
    /// Optional session identity for routing/tracing.
    pub session_id: Option<SessionId>,
}

impl CompletionRequest {
    /// Construct a request with `config` and `messages`.
    pub fn new(config: CallConfig, messages: Vec<Message>) -> Self {
        Self {
            config,
            system: None,
            messages,
            tools: Vec::new(),
            session_id: None,
        }
    }

    /// Attach a system prompt.
    pub fn with_system(mut self, system: impl Into<String>) -> Self {
        self.system = Some(system.into());
        self
    }

    /// Attach tool schemas.
    pub fn with_tools(mut self, tools: Vec<ToolSpec>) -> Self {
        self.tools = tools;
        self
    }

    /// Attach a session id.
    pub fn with_session_id(mut self, session_id: SessionId) -> Self {
        self.session_id = Some(session_id);
        self
    }
}

/// Disjoint token accounting for one model call, aligned with DSH `TokenUsage`
/// (`upstream/dsh/packages/llm/llm/src/types.ts:169-183`).
///
/// `input_tokens` is uncached input only; billed input = `input_tokens + cache_read_tokens + cache_write_tokens`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TokenUsage {
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub total_tokens: Option<u64>,
    pub cache_read_tokens: Option<u64>,
    pub cache_write_tokens: Option<u64>,
    pub reasoning_tokens: Option<u64>,
}

/// Type alias matching M1-003 acceptance vocabulary (`Usage`).
pub type Usage = TokenUsage;

impl TokenUsage {
    /// Construct a basic `(input_tokens, output_tokens)` usage summary.
    pub const fn new(input_tokens: u64, output_tokens: u64) -> Self {
        Self {
            input_tokens,
            output_tokens,
            total_tokens: Some(input_tokens.saturating_add(output_tokens)),
            cache_read_tokens: None,
            cache_write_tokens: None,
            reasoning_tokens: None,
        }
    }

    /// Total billed input tokens (`input + cache_read + cache_write`, per `types.ts:164-166`).
    pub const fn billed_input_tokens(&self) -> u64 {
        self.input_tokens
            .saturating_add(match self.cache_read_tokens {
                Some(v) => v,
                None => 0,
            })
            .saturating_add(match self.cache_write_tokens {
                Some(v) => v,
                None => 0,
            })
    }

    /// Add another call's usage into this running total.
    pub fn accumulate(&mut self, other: &Self) {
        self.input_tokens = self.input_tokens.saturating_add(other.input_tokens);
        self.output_tokens = self.output_tokens.saturating_add(other.output_tokens);
        self.cache_read_tokens = add_opt(self.cache_read_tokens, other.cache_read_tokens);
        self.cache_write_tokens = add_opt(self.cache_write_tokens, other.cache_write_tokens);
        self.reasoning_tokens = add_opt(self.reasoning_tokens, other.reasoning_tokens);
        self.total_tokens = Some(
            self.billed_input_tokens()
                .saturating_add(self.output_tokens),
        );
    }
}

fn add_opt(a: Option<u64>, b: Option<u64>) -> Option<u64> {
    match (a, b) {
        (Some(x), Some(y)) => Some(x.saturating_add(y)),
        (Some(x), None) => Some(x),
        (None, Some(y)) => Some(y),
        (None, None) => None,
    }
}

/// Why a model response stopped, aligned with DSH `FinishReasonMap`
/// (`upstream/dsh/packages/llm/llm/src/types.ts:144-156`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StopReason {
    /// Normal completion (`'stop'`).
    Stop,
    /// Model paused to request tool invocations (`'tool-calls'`).
    ToolCalls,
    /// Output reached token ceiling (`'max-tokens'`).
    MaxTokens { max_tokens: Option<u32> },
    /// Generation aborted before completion (`'aborted'`).
    Aborted { error: LlmError },
    /// Provider or stream failure (`'error'`).
    Error { error: LlmError },
}

impl StopReason {
    /// Canonical lowercase kind string matching DSH `FinishReason['kind']`.
    pub const fn kind_str(&self) -> &'static str {
        match self {
            Self::Stop => "stop",
            Self::ToolCalls => "tool-calls",
            Self::MaxTokens { .. } => "max-tokens",
            Self::Aborted { .. } => "aborted",
            Self::Error { .. } => "error",
        }
    }
}

/// Completed synchronous response returned by [`LlmProvider::complete`] (`own-design`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompletionResponse {
    pub message: AssistantMessage,
    pub usage: Option<TokenUsage>,
    pub stop_reason: StopReason,
}

/// Provider-neutral synchronous LLM completion trait (`own-design`: synchronous `complete` subset
/// replacing DSH's async `LlmAdapter.stream` until async HostCaps transport lands in next batch).
pub trait LlmProvider: Send + Sync {
    /// Route identifier owned by this provider (e.g. `"deepseek"`, `"mock"`).
    fn provider_id(&self) -> &str;

    /// Execute one synchronous completion request.
    fn complete(&self, request: &CompletionRequest) -> Result<CompletionResponse, LlmError>;

    /// Provider-owned retry policy (defaults to DSH normal policy, matching
    /// `LlmAdapter.providerRetryPolicy` in `index.ts:224`).
    fn retry_policy(&self) -> ResolvedRetryPolicy {
        ResolvedRetryPolicy::default_normal()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn call_config_validation_and_equality() {
        let cfg = CallConfig::new("deepseek", "deepseek-chat")
            .with_max_tokens(1024)
            .with_temperature(0.2)
            .with_stop(["DONE"]);
        assert!(cfg.validate().is_ok());
        assert!(call_config_equals(&cfg, &cfg.clone()));

        let bad_temp = CallConfig::new("deepseek", "deepseek-chat").with_temperature(-0.1);
        assert_eq!(bad_temp.validate().unwrap_err().code, LlmFailureCode::InvalidConfig);

        let bad_cap = CallConfig::new("deepseek", "deepseek-chat").with_max_tokens(0);
        assert_eq!(bad_cap.validate().unwrap_err().code, LlmFailureCode::InvalidConfig);
    }

    #[test]
    fn token_usage_disjoint_billing_and_accumulate() {
        let mut total = TokenUsage::default();
        let u1 = TokenUsage {
            input_tokens: 100,
            output_tokens: 40,
            total_tokens: Some(190),
            cache_read_tokens: Some(50),
            cache_write_tokens: None,
            reasoning_tokens: Some(10),
        };
        assert_eq!(u1.billed_input_tokens(), 150);
        total.accumulate(&u1);
        total.accumulate(&TokenUsage::new(20, 10));
        assert_eq!(total.input_tokens, 120);
        assert_eq!(total.output_tokens, 50);
        assert_eq!(total.cache_read_tokens, Some(50));
        assert_eq!(total.billed_input_tokens(), 170);
        assert_eq!(total.total_tokens, Some(220));
    }
}
