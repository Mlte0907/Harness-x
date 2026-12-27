//! Tool contracts: definitions, inputs, execution outcomes, pre/post decisions, and guards.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/core/tools/src/contracts.ts:15` (`RUN_CODE_NAME`)
//!   - `upstream/dsh/packages/core/tools/src/contracts.ts:57` (`ToolDefinition`)
//!   - `upstream/dsh/packages/core/tools/src/contracts.ts:380-423` (`TOOL_ABORTED_BEFORE_DISPATCH`,
//!     `ToolErrorInfo`, `ToolFailure`, `ToolNotFoundError`)
//!   - `upstream/dsh/packages/core/tools/src/contracts.ts:456-480` (`ToolExecutionSuccess`,
//!     `ToolExecutionFailure`, `ToolExecutionResult`)
//!   - `upstream/dsh/packages/core/tools/src/contracts.ts:491-535` (`PreToolDecision`,
//!     `PostToolDecision`, `ToolGuard`, `ToolGuardDenial`)
//!   - `upstream/dsh/packages/core/tools/src/error-codes.ts:9,12,15,18` (`APPROVAL_ERROR_NAME`,
//!     `APPROVAL_REJECTED`, `APPROVAL_CANCELLED`, `APPROVAL_UNAVAILABLE`)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/packages.txt:15-30` (`declared_caps = []` default)
//!   - `upstream/blood-guide/style.txt:36-46` (discriminated enums for execution outcome & decisions)
//! - **Own design (`own-design`)**:
//!   - `ToolInput` (`Text` / `Map`) replaces JSON Schema-validated `JsonValue` in M1 batch 1
//!     (zero external dependencies, pure `std`; `schema.ts` / `json-schema.ts` deferred).
//!   - `ToolDefinition.declared_caps` carries Blood capability requirements checked against
//!     `CapabilityGate` before tool invocation (Invariant #2).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::Arc;

use harness_caps::Cap;
use harness_types::{ErrorCode, HarnessError, ToolCallId};

/// Reserved model-facing PTC program transport name
/// (`upstream/dsh/packages/core/tools/src/contracts.ts:15`).
pub const RUN_CODE_NAME: &str = "run_code";

/// Canonical error code for cancellation before a tool body was invoked
/// (`upstream/dsh/packages/core/tools/src/contracts.ts:380`).
pub const TOOL_ABORTED_BEFORE_DISPATCH: &str = "ABORTED_BEFORE_DISPATCH";

/// Error name recorded when approval cannot grant a call
/// (`upstream/dsh/packages/core/tools/src/error-codes.ts:9`).
pub const APPROVAL_ERROR_NAME: &str = "ApprovalError";

/// Approval code for a call the user rejected
/// (`upstream/dsh/packages/core/tools/src/error-codes.ts:12`).
pub const APPROVAL_REJECTED: &str = "APPROVAL_REJECTED";

/// Approval code for an approval request cancelled without a caller cancellation
/// (`upstream/dsh/packages/core/tools/src/error-codes.ts:15`).
pub const APPROVAL_CANCELLED: &str = "APPROVAL_CANCELLED";

/// Approval code for a call that needs approval when no approval channel is available
/// (`upstream/dsh/packages/core/tools/src/error-codes.ts:18`).
pub const APPROVAL_UNAVAILABLE: &str = "APPROVAL_UNAVAILABLE";

/// Explicit error taxonomy for [`crate::ToolsService::dispatch_classified`] separating
/// recoverable tool-gate interceptions from fatal audit-sink failures (`own-design`, M1-008 A3 /
/// Invariants #1 & #2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ToolDispatchError {
    /// Requested tool name is not registered (`UNKNOWN_TOOL`); already recorded to `ToolLogSink`.
    ToolNotFound(HarnessError),
    /// Caller's `CapabilityGate` denied one or more `declared_caps` (when no approval seam
    /// granted the call); already recorded to `ToolLogSink`.
    CapabilityDenied(HarnessError),
    /// Injected `ToolLogSink` or `ApprovalLogSink` failed to commit an audit event.
    /// Callers MUST abort fail-closed and NEVER feed this back as a model tool result, even when
    /// the underlying sink error happens to carry `ErrorCode::CapabilityDenied` or `NotFound`.
    AuditSinkFailed(HarnessError),
}

impl ToolDispatchError {
    /// Convert into the underlying structured [`HarnessError`].
    pub fn into_harness_error(self) -> HarnessError {
        match self {
            Self::ToolNotFound(e) | Self::CapabilityDenied(e) | Self::AuditSinkFailed(e) => e,
        }
    }

    /// Borrow the underlying structured [`HarnessError`].
    pub fn as_harness_error(&self) -> &HarnessError {
        match self {
            Self::ToolNotFound(e) | Self::CapabilityDenied(e) | Self::AuditSinkFailed(e) => e,
        }
    }
}

/// Tool invocation arguments (`own-design`: pure-std opaque string or key-value map until JSON
/// Schema validation in `schema.ts` / `json-schema.ts` is ported).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ToolInput {
    /// Opaque argument string (e.g. raw JSON payload or plain text).
    Text(String),
    /// Structured string key-value argument map (ordered deterministically via `BTreeMap`).
    Map(BTreeMap<String, String>),
}

impl ToolInput {
    /// Construct an opaque text input.
    pub fn text(raw: impl Into<String>) -> Self {
        Self::Text(raw.into())
    }

    /// Construct a deterministic structured key-value input map.
    pub fn map<I, K, V>(entries: I) -> Self
    where
        I: IntoIterator<Item = (K, V)>,
        K: Into<String>,
        V: Into<String>,
    {
        Self::Map(
            entries
                .into_iter()
                .map(|(k, v)| (k.into(), v.into()))
                .collect(),
        )
    }

    /// Borrow opaque text if this input is [`ToolInput::Text`].
    pub fn as_text(&self) -> Option<&str> {
        match self {
            Self::Text(s) => Some(s.as_str()),
            Self::Map(_) => None,
        }
    }

    /// Borrow structured key-value map if this input is [`ToolInput::Map`].
    pub fn as_map(&self) -> Option<&BTreeMap<String, String>> {
        match self {
            Self::Text(_) => None,
            Self::Map(m) => Some(m),
        }
    }

    /// Render a deterministic string representation suitable for audit logs.
    pub fn to_log_string(&self) -> String {
        match self {
            Self::Text(s) => s.clone(),
            Self::Map(m) => {
                let pairs: Vec<String> = m
                    .iter()
                    .map(|(k, v)| format!("{k}={v:?}"))
                    .collect();
                format!("{{{}}}", pairs.join(", "))
            }
        }
    }
}

impl From<String> for ToolInput {
    fn from(value: String) -> Self {
        Self::Text(value)
    }
}

impl From<&str> for ToolInput {
    fn from(value: &str) -> Self {
        Self::Text(value.to_owned())
    }
}

impl From<BTreeMap<String, String>> for ToolInput {
    fn from(value: BTreeMap<String, String>) -> Self {
        Self::Map(value)
    }
}

/// One tool invocation request passed into [`crate::ToolsService::dispatch`].
///
/// Mirrors `ToolExecutionInput` / `ToolExecution`
/// (`upstream/dsh/packages/core/tools/src/contracts.ts:242,306`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolExecutionRequest {
    /// Branded call identifier pairing call, approval, and result.
    pub call_id: ToolCallId,
    /// Name of the registered tool to invoke.
    pub tool_name: String,
    /// Opaque or structured call arguments.
    pub arguments: ToolInput,
}

impl ToolExecutionRequest {
    /// Create a new [`ToolExecutionRequest`].
    pub fn new(
        call_id: ToolCallId,
        tool_name: impl Into<String>,
        arguments: impl Into<ToolInput>,
    ) -> Self {
        Self {
            call_id,
            tool_name: tool_name.into(),
            arguments: arguments.into(),
        }
    }
}

/// Structured error metadata for a failed tool call
/// (`upstream/dsh/packages/core/tools/src/contracts.ts:384-390`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolErrorInfo {
    /// Error class/category name (e.g. `"ApprovalError"`, `"ToolGuardError"`).
    pub name: String,
    /// Stable machine-routable error code (e.g. `"UNKNOWN_TOOL"`, `"APPROVAL_UNAVAILABLE"`).
    pub code: String,
    /// Optional raw user/operator detail not embedded into model-facing text.
    pub reason: Option<String>,
}

impl ToolErrorInfo {
    /// Construct a [`ToolErrorInfo`] without optional raw reason.
    pub fn new(name: impl Into<String>, code: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            code: code.into(),
            reason: None,
        }
    }

    /// Attach optional durable detail `reason`.
    pub fn with_reason(mut self, reason: impl Into<String>) -> Self {
        self.reason = Some(reason.into());
        self
    }
}

/// Canonical failure detail (`upstream/dsh/packages/core/tools/src/contracts.ts:393-398`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolFailure {
    /// Human/model-readable failure message without the `"Error: "` envelope.
    pub message: String,
    /// Optional structured error identity used by policy and durable diagnostics.
    pub info: Option<ToolErrorInfo>,
}

impl ToolFailure {
    /// Create a failure with a message and no structured `info`.
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            info: None,
        }
    }

    /// Create a failure carrying structured [`ToolErrorInfo`].
    pub fn with_info(message: impl Into<String>, info: ToolErrorInfo) -> Self {
        Self {
            message: message.into(),
            info: Some(info),
        }
    }
}

/// Successful canonical tool execution outcome
/// (`upstream/dsh/packages/core/tools/src/contracts.ts:456-466`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolExecutionSuccess {
    /// Execution-local canonical string value (`own-design` pure-std subset of `JsonValue`).
    pub value: String,
    /// Model-facing content blocks rendered from the tool output.
    pub content: Vec<String>,
    /// Whether this successful outcome concludes the current agent turn.
    pub concludes_turn: bool,
}

impl ToolExecutionSuccess {
    /// Construct a simple text success where both `value` and single `content` block equal `text`.
    pub fn text(text: impl Into<String>) -> Self {
        let s = text.into();
        Self {
            value: s.clone(),
            content: vec![s],
            concludes_turn: false,
        }
    }

    /// Construct a success with distinct canonical `value` and model-facing `content` blocks.
    pub fn new(value: impl Into<String>, content: Vec<String>) -> Self {
        Self {
            value: value.into(),
            content,
            concludes_turn: false,
        }
    }

    /// Mark this result as concluding the current agent turn (`contracts.ts:465`).
    pub fn concluding_turn(mut self) -> Self {
        self.concludes_turn = true;
        self
    }
}

/// Failed canonical tool execution outcome; never carries a success value
/// (`upstream/dsh/packages/core/tools/src/contracts.ts:469-477`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolExecutionFailure {
    /// Canonical failure details.
    pub error: ToolFailure,
    /// Model-facing error content blocks.
    pub content: Vec<String>,
}

impl ToolExecutionFailure {
    /// Construct a failure rendering `"Error: <message>"` as its default content block.
    pub fn from_failure(error: ToolFailure) -> Self {
        let rendered = format!("Error: {}", error.message);
        Self {
            error,
            content: vec![rendered],
        }
    }
}

/// Discriminated success/failure outcome of one tool invocation
/// (`upstream/dsh/packages/core/tools/src/contracts.ts:480`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ToolExecutionResult {
    /// Tool succeeded (`isError: false`).
    Success(ToolExecutionSuccess),
    /// Tool failed or was denied/blocked by policy (`isError: true`).
    Failure(ToolExecutionFailure),
}

impl ToolExecutionResult {
    /// Returns `true` when this outcome is [`ToolExecutionResult::Failure`].
    pub const fn is_error(&self) -> bool {
        matches!(self, Self::Failure(_))
    }

    /// Returns `true` when this outcome is [`ToolExecutionResult::Success`].
    pub const fn is_success(&self) -> bool {
        matches!(self, Self::Success(_))
    }

    /// Borrow the underlying [`ToolExecutionSuccess`] if successful.
    pub fn as_success(&self) -> Option<&ToolExecutionSuccess> {
        match self {
            Self::Success(s) => Some(s),
            Self::Failure(_) => None,
        }
    }

    /// Borrow the underlying [`ToolExecutionFailure`] if failed.
    pub fn as_failure(&self) -> Option<&ToolExecutionFailure> {
        match self {
            Self::Success(_) => None,
            Self::Failure(f) => Some(f),
        }
    }

    /// Borrow the model-facing content blocks for either variant.
    pub fn content(&self) -> &[String] {
        match self {
            Self::Success(s) => &s.content,
            Self::Failure(f) => &f.content,
        }
    }
}

/// Construct a structured `HarnessError` corresponding to DSH `ToolNotFoundError` (`UNKNOWN_TOOL`,
/// `upstream/dsh/packages/core/tools/src/contracts.ts:407-423`).
pub fn tool_not_found_error(tool_name: &str, callable: &[String]) -> HarnessError {
    let found = if callable.is_empty() {
        format!("UNKNOWN_TOOL: unknown tool \"{tool_name}\"")
    } else {
        format!(
            "UNKNOWN_TOOL: unknown tool \"{tool_name}\"; registered tools: {}",
            callable.join(", ")
        )
    };
    HarnessError::new(
        ErrorCode::NotFound,
        format!("registered tool named `{tool_name}`"),
        found,
        "harness-core::tools::ToolsService::dispatch (upstream: packages/core/tools/src/contracts.ts:407 ToolNotFoundError)",
        format!("register tool `{tool_name}` via `ToolsService::register()` or invoke one of the registered tools"),
    )
}

/// Pre-dispatch policy decision (`upstream/dsh/packages/core/tools/src/contracts.ts:491-495`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PreToolDecision {
    /// Permit the call to proceed to monotonic guards and execution.
    Allow,
    /// Refuse execution and return a failure carrying `reason` and optional `info`.
    Deny {
        reason: String,
        info: Option<ToolErrorInfo>,
    },
    /// Abort before dispatch with canonical `ABORTED_BEFORE_DISPATCH` code.
    Cancel,
    /// Require explicit human approval; fails closed with `APPROVAL_UNAVAILABLE` when no approval
    /// channel is attached (`upstream/dsh/packages/core/tools/src/pipeline.ts:552`).
    Ask { reason: Option<String> },
}

impl PreToolDecision {
    /// Shorthand for `PreToolDecision::Deny` without optional `info`.
    pub fn deny(reason: impl Into<String>) -> Self {
        Self::Deny {
            reason: reason.into(),
            info: None,
        }
    }

    /// Shorthand for `PreToolDecision::Deny` with structured [`ToolErrorInfo`].
    pub fn deny_with_info(reason: impl Into<String>, info: ToolErrorInfo) -> Self {
        Self::Deny {
            reason: reason.into(),
            info: Some(info),
        }
    }

    /// Shorthand for `PreToolDecision::Ask`.
    pub fn ask(reason: impl Into<String>) -> Self {
        Self::Ask {
            reason: Some(reason.into()),
        }
    }
}

/// Post-dispatch policy decision (`upstream/dsh/packages/core/tools/src/contracts.ts:502-505`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PostToolDecision {
    /// Accept the result, optionally replacing its model-facing `content` blocks.
    Accept {
        replacement_content: Option<Vec<String>>,
    },
    /// Turn the outcome into a failure carrying corrective `feedback` and optional `info`.
    Block {
        feedback: Vec<String>,
        info: Option<ToolErrorInfo>,
    },
}

impl PostToolDecision {
    /// Accept the tool result unchanged.
    pub fn accept() -> Self {
        Self::Accept {
            replacement_content: None,
        }
    }

    /// Accept the tool result while replacing its model-facing content blocks.
    pub fn replace_content(content: Vec<String>) -> Self {
        Self::Accept {
            replacement_content: Some(content),
        }
    }

    /// Block the tool result with corrective feedback.
    pub fn block(feedback: Vec<String>, info: Option<ToolErrorInfo>) -> Self {
        Self::Block { feedback, info }
    }
}

/// Denial returned by a monotonic [`ToolGuard`]
/// (`upstream/dsh/packages/core/tools/src/contracts.ts:530-535`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolGuardDenial {
    /// Model-facing refusal reason.
    pub reason: String,
    /// Optional structured error identity persisted alongside `reason`.
    pub info: Option<ToolErrorInfo>,
}

impl ToolGuardDenial {
    /// Create a guard denial with a reason and no structured `info`.
    pub fn new(reason: impl Into<String>) -> Self {
        Self {
            reason: reason.into(),
            info: None,
        }
    }

    /// Create a guard denial carrying structured [`ToolErrorInfo`].
    pub fn with_info(reason: impl Into<String>, info: ToolErrorInfo) -> Self {
        Self {
            reason: reason.into(),
            info: Some(info),
        }
    }
}

/// Inspectable metadata snapshot for a registered [`ToolDefinition`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolMetadata {
    /// Unique tool name.
    pub name: String,
    /// Tool description exposed to callers/model.
    pub description: String,
    /// Host capabilities required to execute this tool (sorted, deduplicated; `[]` by default).
    pub declared_caps: Vec<Cap>,
}

pub(crate) type ToolHandlerFn =
    Arc<dyn Fn(&ToolExecutionRequest) -> Result<ToolExecutionSuccess, ToolFailure> + Send + Sync>;

/// Registered tool definition: name, description, Blood `declared_caps`, and execution handler.
///
/// Mirrors `ToolDefinition` (`upstream/dsh/packages/core/tools/src/contracts.ts:57`), narrowed to
/// the M1 batch-1 subset without JSON Schema (`schema.ts` / `json-schema.ts` deferred) and
/// extended with Blood `declared_caps` (`own-design`, Invariant #2).
#[derive(Clone)]
pub struct ToolDefinition {
    name: String,
    description: String,
    declared_caps: Vec<Cap>,
    handler: ToolHandlerFn,
}

impl fmt::Debug for ToolDefinition {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ToolDefinition")
            .field("name", &self.name)
            .field("description", &self.description)
            .field("declared_caps", &self.declared_caps)
            .finish()
    }
}

impl ToolDefinition {
    /// Create a [`ToolDefinition`] with default `declared_caps = []` (pure tool, no host caps).
    pub fn new<F>(
        name: impl Into<String>,
        description: impl Into<String>,
        handler: F,
    ) -> Self
    where
        F: Fn(&ToolExecutionRequest) -> Result<ToolExecutionSuccess, ToolFailure>
            + Send
            + Sync
            + 'static,
    {
        Self {
            name: name.into(),
            description: description.into(),
            declared_caps: Vec::new(),
            handler: Arc::new(handler),
        }
    }

    /// Declare host capabilities required to execute this tool (`own-design`, Invariant #2).
    ///
    /// Dispatch rejects execution with `ErrorCode::CapabilityDenied` unless the caller's
    /// `CapabilityGate` holds an approved `Grant` covering every declared capability.
    pub fn with_declared_caps(mut self, caps: impl IntoIterator<Item = Cap>) -> Self {
        let dedup: BTreeSet<Cap> = self.declared_caps.into_iter().chain(caps).collect();
        self.declared_caps = dedup.into_iter().collect();
        self
    }

    /// Tool name.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Tool description.
    pub fn description(&self) -> &str {
        &self.description
    }

    /// Host capabilities required by this tool.
    pub fn declared_caps(&self) -> &[Cap] {
        &self.declared_caps
    }

    /// Clone an inspectable [`ToolMetadata`] snapshot.
    pub fn metadata(&self) -> ToolMetadata {
        ToolMetadata {
            name: self.name.clone(),
            description: self.description.clone(),
            declared_caps: self.declared_caps.clone(),
        }
    }

    pub(crate) fn invoke(
        &self,
        request: &ToolExecutionRequest,
    ) -> Result<ToolExecutionSuccess, ToolFailure> {
        (self.handler)(request)
    }
}
