//! Subagent seam consumer-facing contracts: run ids, capacity, capabilities, start requests,
//! results, stop reasons, run handles, and provider traits.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/subagent/subagent/src/types.ts:1-319` (`SubagentCapacity`,
//!     `SubagentRunId`, `SubagentActivationSpec`, `SubagentMemberNames`,
//!     `SubagentInterruptAuthority`, `SubagentRunInfo`, `SubagentRunEndInfo`,
//!     `SubagentCapabilities`, `SubagentStartRequest`, `ResolvedSubagentStartRequest`,
//!     `SubagentStopReason`, `SubagentResult`, `SubagentRun`, `SubagentProvider`)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/style.txt:36-46` (discriminated enums for stop reasons, delivery
//!     policy, and interrupt authority)
//!   - `AGENTS.md` §5 (diagnostic capped at 4096 UTF-8 bytes without secrets/raw payloads)
//! - **Own design (`own-design`)**:
//!   - Pure-`std` synchronous traits (`SubagentProvider`, `SubagentRunHandle`) and validated
//!     non-empty `SubagentRunId` newtype; live process/async provider implementations (`acp`,
//!     `claude-code`, `codex`, `dsh-sdk`, `fork`, `spawn-in-process`) are deferred.

use std::fmt;

use harness_types::SessionId;

use crate::error::{SubagentError, SubagentErrorCode};

/// Maximum UTF-8 byte length of [`SubagentResult::diagnostic`] (`types.ts:238`).
pub const MAX_DIAGNOSTIC_BYTES: usize = 4096;

/// Identifies one subagent residency epoch across its `subagent/start` and `subagent/end` pair
/// (`types.ts:23-33`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SubagentRunId(String);

impl SubagentRunId {
    /// Construct a validated non-empty [`SubagentRunId`].
    pub fn new(id: impl Into<String>) -> Result<Self, SubagentError> {
        let s = id.into();
        if s.trim().is_empty() {
            return Err(SubagentError::new(
                SubagentErrorCode::InvalidAgentName,
                "non-empty SubagentRunId",
                "empty SubagentRunId",
                "harness-subagent::types::SubagentRunId::new (upstream: packages/subagent/subagent/src/types.ts:23-33)",
                "supply a non-empty run identifier",
            ));
        }
        Ok(Self(s))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for SubagentRunId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Current concurrency capacity of one subagent tree; observing reserves no slots (`types.ts:15-20`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SubagentCapacity {
    /// Occupied slots, including starting, resident, and stopping children; excludes the root.
    pub running: usize,
    /// Configured maximum; `running` may exceed `limit` after the limit is lowered.
    pub limit: usize,
}

/// Result delivery policy for one activation (`types.ts:53`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SubagentDeliveryPolicy {
    /// Notify the parent agent on settlement; enters the parent catalog.
    Parent,
    /// Return result only to the direct caller; external caller-delivered runs are not cataloged.
    Caller,
}

/// Model-facing names of one live tree member and its direct creator (`types.ts:74-79`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubagentMemberNames {
    /// `"lead"` for the root, slash-separated path for a named descendant, otherwise Session id.
    pub self_name: String,
    /// Direct creator's name by the same rule; `None` for the root.
    pub parent: Option<String>,
}

/// Authority under which a child control operation (interrupt / model selection) is admitted
/// (`types.ts:86-88`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SubagentInterruptAuthority {
    /// Trusted host/user operation.
    User,
    /// Exact live ancestor agent in the target's creation ancestry.
    Ancestor { agent_id: SessionId },
}

/// Observe-only identifying detail carried by `subagent/start` and `subagent/end` (`types.ts:101-114`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubagentRunInfo {
    pub run_id: SubagentRunId,
    pub provider: String,
    pub parent_session_id: SessionId,
    pub id: SessionId,
    pub local: bool,
}

/// Why a subagent run ended (`types.ts:207-222`).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum SubagentStopReason {
    Completed,
    Aborted,
    Error,
    MaxTokens,
    Refusal,
    /// Merge-extensible backend-added variant.
    Custom(String),
}

impl SubagentStopReason {
    pub fn as_str(&self) -> &str {
        match self {
            Self::Completed => "completed",
            Self::Aborted => "aborted",
            Self::Error => "error",
            Self::MaxTokens => "max-tokens",
            Self::Refusal => "refusal",
            Self::Custom(s) => s.as_str(),
        }
    }

    pub fn is_completed(&self) -> bool {
        matches!(self, Self::Completed)
    }
}

impl fmt::Display for SubagentStopReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Observe-only outcome detail carried by `subagent/end` (`types.ts:120-129`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubagentRunEndInfo {
    pub info: SubagentRunInfo,
    pub stop_reason: SubagentStopReason,
    pub last_assistant_message: Option<Vec<String>>,
}

/// Start-time options supported by a registered backend (`types.ts:137-142`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SubagentCapabilities {
    pub agent_options: bool,
    pub agent_preset: bool,
    pub depth_limit: bool,
}

/// Complete provider/model/effort route selection (`agent/types` mirror).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentModelSelection {
    pub provider: String,
    pub model: String,
    pub reasoning_effort: Option<String>,
}

/// Optional provider/model/effort/token overrides for a child (`types.ts:179-187`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SubagentAgentOptions {
    pub provider: Option<String>,
    pub model: Option<String>,
    pub reasoning_effort: Option<String>,
    pub max_tokens: Option<u64>,
    pub subagent_depth: Option<u64>,
}

/// Static provider-owned default route (`types.ts:292`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentRouteDefaults {
    pub provider: String,
    pub model: String,
}

/// One managed child activation specification (`types.ts:37-54`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubagentActivationSpec {
    pub provider: String,
    pub label: String,
    pub name: Option<String>,
    pub child_id: Option<SessionId>,
    pub delivery: SubagentDeliveryPolicy,
    pub cwd: Option<String>,
    pub agent_preset: Option<String>,
    pub prompt: Vec<String>,
    pub parent_id: SessionId,
    pub agent_options: Option<SubagentAgentOptions>,
    pub max_depth: Option<u64>,
}

/// Provider-facing start request with resolved working directory (`types.ts:195-199`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedSubagentStartRequest {
    pub cwd: String,
    pub agent_preset: Option<String>,
    pub label: Option<String>,
    pub prompt: Vec<String>,
    pub parent_id: SessionId,
    pub agent_options: Option<SubagentAgentOptions>,
    pub max_depth: Option<u64>,
}

/// Terminal outcome of a subagent run (`types.ts:227-243`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubagentResult {
    pub output: Vec<String>,
    pub diagnostic: Option<String>,
    pub stop_reason: SubagentStopReason,
}

impl SubagentResult {
    /// Create a completed result with text output blocks.
    pub fn completed(output: Vec<String>) -> Self {
        Self {
            output,
            diagnostic: None,
            stop_reason: SubagentStopReason::Completed,
        }
    }

    /// Create a non-completed result, UTF-8 safely capping `diagnostic` at [`MAX_DIAGNOSTIC_BYTES`].
    pub fn with_diagnostic(
        output: Vec<String>,
        stop_reason: SubagentStopReason,
        diagnostic: impl Into<String>,
    ) -> Self {
        let raw = diagnostic.into();
        let capped = truncate_utf8_bytes(&raw, MAX_DIAGNOSTIC_BYTES);
        Self {
            output,
            diagnostic: if capped.is_empty() {
                None
            } else {
                Some(capped)
            },
            stop_reason,
        }
    }
}

fn truncate_utf8_bytes(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_owned();
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_owned()
}

/// Backend execution handle owned by the activation manager (`types.ts:252-265`).
pub trait SubagentRunHandle: Send + Sync {
    /// Provider-minted unique child session id.
    fn id(&self) -> &SessionId;
    /// Observe the terminal result of this external execution.
    fn result(&self) -> Result<SubagentResult, SubagentError>;
    /// Idempotent cancellation & resource release.
    fn dispose(&self) -> Result<(), SubagentError>;
}

/// One registered transport for running child agents (`types.ts:274-319`).
pub trait SubagentProvider: Send + Sync {
    /// Unique registry name (e.g., `"spawn"`, `"fork"`, `"acp"`).
    fn name(&self) -> &str;
    /// Start-time capabilities supported by this backend.
    fn capabilities(&self) -> SubagentCapabilities;
    /// Whether the child inherits the parent's conversation history.
    fn inherits_parent_context(&self) -> bool;
    /// Optional static provider-owned default LLM route.
    fn agent_route_defaults(&self) -> Option<AgentRouteDefaults> {
        None
    }
    /// Whether this provider runs children as local continuable agents (`types.ts:302`).
    fn continuable(&self) -> bool {
        false
    }
    /// Whether this provider implements external `start()` (`index.ts:593`).
    fn has_start(&self) -> bool {
        !self.continuable()
    }
    /// Establish one external execution and return its owned handle (`types.ts:318`).
    fn start(
        &self,
        _request: &ResolvedSubagentStartRequest,
    ) -> Result<Box<dyn SubagentRunHandle>, SubagentError> {
        Err(SubagentError::new(
            SubagentErrorCode::UnsupportedCapability,
            "external provider implementing start()",
            format!("provider \"{}\" does not implement start()", self.name()),
            "harness-subagent::types::SubagentProvider::start (upstream: packages/subagent/subagent/src/types.ts:318)",
            "register a continuable provider or implement SubagentProvider::start",
        ))
    }
}
