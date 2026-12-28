//! Pure vocabulary types, constants, audit/pause shapes, and model-facing policy copy for
//! `harness-user-approval`.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/interaction/user-approval/src/types.ts:17-93`
//!     (`ApprovalRequestId`, `ApprovalOutcome`, `'approval/asked'`, `'approval/decided'`,
//!     `ApprovalRequestEvent`, `displayReason` never persisted in audit events)
//!   - `upstream/dsh/packages/interaction/user-approval/src/index.ts:15,43-83,118-148,183-223`
//!     (`OUTCOMES`, `APPROVAL_POLICIES`, `NEVER_SENTENCE`, `ASK_SENTENCE`, `POLICY_NOTICE_NAMES`,
//!     `'approval/policy'` with optional `source: 'delegation'`, `setApprovalPolicy` validation,
//!     `approval:policy` context section, live policy switch notice)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/style.txt:36-46` (closed enums, re-using `harness_caps::ApprovalPolicy`
//!     and `harness_caps::ApprovalOutcome`)
//!   - `AGENTS.md` §6 (manual `Debug` redacts tool names, reasons, localized display copy,
//!     notice text, request IDs, call IDs, session IDs, and pause IDs)

use std::collections::BTreeMap;
use std::fmt;

pub use harness_caps::{ApprovalOutcome, ApprovalPolicy, ApprovalRequestId};
use harness_types::{SessionId, ToolCallId};

use crate::error::{UserApprovalError, UserApprovalErrorCode};

/// Cordis service name (`index.ts:183`).
pub const SERVICE_NAME: &str = "approval";

/// Session projection key (`index.ts:91`).
pub const PROJECTION_KEY: &str = "approvalState";

/// Session projection state version (`index.ts:92`).
pub const PROJECTION_STATE_VERSION: u32 = 1;

/// Model-injected switch-notice message source kind (`index.ts:15, 222`).
pub const MESSAGE_SOURCE_KIND: &str = "user-approval";

/// Cache-safe system prompt context section name (`index.ts:198`).
pub const CONTEXT_SECTION_NAME: &str = "approval:policy";

/// Every closed [`ApprovalPolicy`] (`index.ts:72`).
pub const APPROVAL_POLICIES: [ApprovalPolicy; 2] = [ApprovalPolicy::Ask, ApprovalPolicy::Never];

/// Every closed [`ApprovalOutcome`] (`index.ts:55`).
pub const APPROVAL_OUTCOMES: [ApprovalOutcome; 4] = [
    ApprovalOutcome::AllowedOnce,
    ApprovalOutcome::Rejected,
    ApprovalOutcome::Cancelled,
    ApprovalOutcome::Unavailable,
];

/// Model-facing statement for the deterministic `'never'` policy (`index.ts:75`).
pub const NEVER_SENTENCE: &str = "Approval prompts are disabled in this session: actions that require approval are rejected automatically — do not request sandbox escalation (do not set `sandbox_permissions`).";

/// Model-facing statement for the interactive `'ask'` policy (`index.ts:77`).
pub const ASK_SENTENCE: &str = "Approval prompts are enabled in this session: operations that require approval may ask through the configured answerers; without an available answerer, the request fails closed.";

/// Model-facing policy phrase for `ApprovalPolicy::Ask` in switch notices (`index.ts:80`).
pub const POLICY_NOTICE_NAME_ASK: &str = "ask the user for approval";

/// Model-facing policy phrase for `ApprovalPolicy::Never` in switch notices (`index.ts:81`).
pub const POLICY_NOTICE_NAME_NEVER: &str = "never ask the user for approval";

/// Maximum UTF-8 byte length for `tool_name` (Bar v2 DoS cap).
pub const MAX_TOOL_NAME_BYTES: usize = 256;

/// Maximum UTF-8 byte length for `reason` or localized display text (DoS cap).
pub const MAX_REASON_BYTES: usize = 16_384;

/// Maximum locale entries in [`LocalizedDisplayReason`] (DoS cap).
pub const MAX_LOCALE_ENTRIES: usize = 64;

/// Maximum pending/tracked approval machines per [`crate::ApprovalRegistry`] (DoS cap).
pub const MAX_PENDING_REQUESTS: usize = 1_024;

/// Maximum events folded in a single `fold_approval_events` call (DoS cap).
pub const MAX_FOLD_EVENTS: usize = 100_000;

/// Maximum timeout duration in milliseconds (`2^31 - 1`, matching platform timer bound).
pub const MAX_TIMEOUT_MS: u64 = 2_147_483_647;

/// Optional origin marker on `approval/policy` events (`index.ts:45`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ApprovalPolicySource {
    /// Override seeded into a delegated child session (`"delegation"`).
    Delegation,
}

impl ApprovalPolicySource {
    /// Canonical wire string.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Delegation => "delegation",
        }
    }

    /// Parse wire string.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "delegation" => Some(Self::Delegation),
            _ => None,
        }
    }
}

/// Branded pause identifier pairing `agent/paused` with `agent/resumed` (`index.ts:304, 342`).
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AgentPauseId(String);

impl AgentPauseId {
    /// Construct a validated non-empty [`AgentPauseId`].
    pub fn new(raw: impl Into<String>) -> Result<Self, UserApprovalError> {
        let value = raw.into();
        let location = "harness-user-approval::types::AgentPauseId::new (index.ts:304)";
        if value.is_empty() {
            return Err(UserApprovalError::new(
                UserApprovalErrorCode::InvalidRequest,
                "AgentPauseId must be non-empty",
                "non-empty AgentPauseId",
                "0 bytes",
                location,
                "supply a non-empty AgentPauseId",
            ));
        }
        if value.len() > MAX_TOOL_NAME_BYTES {
            return Err(UserApprovalError::new(
                UserApprovalErrorCode::LimitExceeded,
                "AgentPauseId exceeds maximum byte length",
                format!("<= {MAX_TOOL_NAME_BYTES} bytes"),
                format!("{} bytes", value.len()),
                location,
                "bound AgentPauseId length",
            ));
        }
        Ok(Self(value))
    }

    /// Borrow underlying string.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for AgentPauseId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "AgentPauseId(<{} bytes>)", self.0.len())
    }
}

impl fmt::Display for AgentPauseId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Localized presentation reason for UI display only — NEVER persisted in `approval/asked`
/// audit events (`types.ts:72`).
#[derive(Clone, PartialEq, Eq)]
pub struct LocalizedDisplayReason {
    /// Required English fallback text.
    pub en: String,
    /// Additional BCP-47 locale translations.
    pub locales: BTreeMap<String, String>,
}

impl LocalizedDisplayReason {
    /// Construct with required English copy.
    pub fn new(en: impl Into<String>) -> Self {
        Self {
            en: en.into(),
            locales: BTreeMap::new(),
        }
    }

    /// Validate byte and entry-count bounds.
    pub fn validate(&self) -> Result<(), UserApprovalError> {
        let location = "harness-user-approval::types::LocalizedDisplayReason::validate (types.ts:72)";
        if self.en.len() > MAX_REASON_BYTES {
            return Err(UserApprovalError::new(
                UserApprovalErrorCode::LimitExceeded,
                "displayReason.en exceeds MAX_REASON_BYTES",
                format!("<= {MAX_REASON_BYTES} bytes"),
                format!("{} bytes", self.en.len()),
                location,
                "bound localized display reason length",
            ));
        }
        if self.locales.len() > MAX_LOCALE_ENTRIES {
            return Err(UserApprovalError::new(
                UserApprovalErrorCode::LimitExceeded,
                "displayReason locale map exceeds MAX_LOCALE_ENTRIES",
                format!("<= {MAX_LOCALE_ENTRIES} locales"),
                format!("{} locales", self.locales.len()),
                location,
                "reduce number of locale translations",
            ));
        }
        for (tag, copy) in &self.locales {
            if tag.is_empty() || tag.len() > 64 {
                return Err(UserApprovalError::new(
                    UserApprovalErrorCode::InvalidRequest,
                    "displayReason locale tag must be 1..=64 bytes",
                    "valid BCP-47 locale key (1..=64 bytes)",
                    format!("<{} bytes>", tag.len()),
                    location,
                    "supply a valid locale key",
                ));
            }
            if copy.len() > MAX_REASON_BYTES {
                return Err(UserApprovalError::new(
                    UserApprovalErrorCode::LimitExceeded,
                    "displayReason locale text exceeds MAX_REASON_BYTES",
                    format!("<= {MAX_REASON_BYTES} bytes"),
                    format!("{} bytes", copy.len()),
                    location,
                    "bound localized display reason length",
                ));
            }
        }
        Ok(())
    }
}

impl fmt::Debug for LocalizedDisplayReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LocalizedDisplayReason")
            .field("en_bytes", &self.en.len())
            .field("locales_len", &self.locales.len())
            .finish()
    }
}

/// Pure approval request payload matching `ApprovalRequest` / `ApprovalRequestEvent`
/// (`types.ts:62-75`, `index.ts:127-148`) with redacted `Debug`.
#[derive(Clone, PartialEq, Eq)]
pub struct ApprovalRequestInput {
    /// Tool whose operation requires a decision.
    pub tool_name: String,
    /// Exact tool call being decided, when available.
    pub call_id: Option<ToolCallId>,
    /// Human-readable reason persisted in `approval/asked`.
    pub reason: Option<String>,
    /// Localized display-only reason; NEVER persisted in `approval/asked` (`types.ts:72`).
    pub display_reason: Option<LocalizedDisplayReason>,
    /// Optional session identity.
    pub session_id: Option<SessionId>,
    /// Whether the caller's abort signal was already aborted before dispatch (`index.ts:296`).
    pub pre_aborted: bool,
    /// Optional caller-configured timeout in milliseconds (checked against `MAX_TIMEOUT_MS`).
    pub timeout_ms: Option<u64>,
}

impl ApprovalRequestInput {
    /// Create a minimal approval request for `tool_name`.
    pub fn new(tool_name: impl Into<String>) -> Self {
        Self {
            tool_name: tool_name.into(),
            call_id: None,
            reason: None,
            display_reason: None,
            session_id: None,
            pre_aborted: false,
            timeout_ms: None,
        }
    }

    /// Attach exact [`ToolCallId`].
    pub fn with_call_id(mut self, call_id: ToolCallId) -> Self {
        self.call_id = Some(call_id);
        self
    }

    /// Attach human-readable audit reason.
    pub fn with_reason(mut self, reason: impl Into<String>) -> Self {
        self.reason = Some(reason.into());
        self
    }

    /// Attach display-only localized reason (excluded from audit logs).
    pub fn with_display_reason(mut self, display_reason: LocalizedDisplayReason) -> Self {
        self.display_reason = Some(display_reason);
        self
    }

    /// Attach optional [`SessionId`].
    pub fn with_session_id(mut self, session_id: SessionId) -> Self {
        self.session_id = Some(session_id);
        self
    }

    /// Mark the request signal as already aborted prior to dispatch.
    pub fn with_pre_aborted(mut self, pre_aborted: bool) -> Self {
        self.pre_aborted = pre_aborted;
        self
    }

    /// Attach an optional timeout duration in milliseconds.
    pub fn with_timeout_ms(mut self, timeout_ms: u64) -> Self {
        self.timeout_ms = Some(timeout_ms);
        self
    }

    /// Validate all fields and Bar v2 DoS limits.
    pub fn validate(&self) -> Result<(), UserApprovalError> {
        let location = "harness-user-approval::types::ApprovalRequestInput::validate (types.ts:62)";
        if self.tool_name.trim().is_empty() {
            return Err(UserApprovalError::new(
                UserApprovalErrorCode::InvalidRequest,
                "ApprovalRequestInput.tool_name must be non-empty",
                "non-empty tool_name",
                format!("<{} bytes>", self.tool_name.len()),
                location,
                "supply the non-empty tool name requiring approval",
            ));
        }
        if self.tool_name.len() > MAX_TOOL_NAME_BYTES {
            return Err(UserApprovalError::new(
                UserApprovalErrorCode::LimitExceeded,
                "ApprovalRequestInput.tool_name exceeds MAX_TOOL_NAME_BYTES",
                format!("<= {MAX_TOOL_NAME_BYTES} bytes"),
                format!("{} bytes", self.tool_name.len()),
                location,
                "bound tool_name length",
            ));
        }
        if let Some(ref reason) = self.reason {
            if reason.len() > MAX_REASON_BYTES {
                return Err(UserApprovalError::new(
                    UserApprovalErrorCode::LimitExceeded,
                    "ApprovalRequestInput.reason exceeds MAX_REASON_BYTES",
                    format!("<= {MAX_REASON_BYTES} bytes"),
                    format!("{} bytes", reason.len()),
                    location,
                    "bound reason length",
                ));
            }
        }
        if let Some(ref display) = self.display_reason {
            display.validate()?;
        }
        if let Some(ms) = self.timeout_ms {
            if ms < 1 || ms > MAX_TIMEOUT_MS {
                return Err(UserApprovalError::new(
                    UserApprovalErrorCode::InvalidTimeout,
                    "approval timeout_ms must fit 1..=MAX_TIMEOUT_MS",
                    format!("integer in 1..={MAX_TIMEOUT_MS}"),
                    format!("{ms}"),
                    location,
                    "supply a positive timeout_ms <= 2_147_483_647 or omit timeout_ms",
                ));
            }
        }
        Ok(())
    }
}

impl fmt::Debug for ApprovalRequestInput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ApprovalRequestInput")
            .field("tool_name_bytes", &self.tool_name.len())
            .field(
                "call_id_bytes",
                &self.call_id.as_ref().map(|c| c.as_str().len()),
            )
            .field("reason_bytes", &self.reason.as_ref().map(String::len))
            .field("display_reason", &self.display_reason)
            .field(
                "session_id_bytes",
                &self.session_id.as_ref().map(|s| s.as_str().len()),
            )
            .field("pre_aborted", &self.pre_aborted)
            .field("timeout_ms", &self.timeout_ms)
            .finish()
    }
}

/// Log-only audit event emitted in strict 1:1 `Asked`/`Decided` pairs (`types.ts:35-59`).
///
/// Redacts `id`, `tool_name`, `call_id`, and `reason` in `Debug`. Never carries `display_reason`.
#[derive(Clone, PartialEq, Eq)]
pub enum ApprovalAuditEvent {
    /// Mirrors `'approval/asked'` (`types.ts:43-48`).
    Asked {
        /// Service-issued pairing id.
        id: ApprovalRequestId,
        /// Tool name.
        tool_name: String,
        /// Optional exact tool call id.
        call_id: Option<ToolCallId>,
        /// Optional human-readable reason (absent when omitted on request).
        reason: Option<String>,
    },
    /// Mirrors `'approval/decided'` (`types.ts:54-57`); emitted at most once per `Asked`.
    Decided {
        /// Pairing id matching the prior `Asked`.
        id: ApprovalRequestId,
        /// Closed final approval outcome.
        outcome: ApprovalOutcome,
    },
}

impl ApprovalAuditEvent {
    /// Borrow pairing [`ApprovalRequestId`].
    pub fn id(&self) -> &ApprovalRequestId {
        match self {
            Self::Asked { id, .. } | Self::Decided { id, .. } => id,
        }
    }

    /// Canonical DSH event type name (`"approval/asked"` | `"approval/decided"`).
    pub const fn event_type(&self) -> &'static str {
        match self {
            Self::Asked { .. } => "approval/asked",
            Self::Decided { .. } => "approval/decided",
        }
    }

    /// Convert to [`harness_caps::ApprovalAuditEvent`] for interop with the M1 caps sink seam.
    pub fn to_caps_audit_event(&self) -> harness_caps::ApprovalAuditEvent {
        match self {
            Self::Asked {
                id,
                tool_name,
                call_id,
                reason,
            } => harness_caps::ApprovalAuditEvent::Asked {
                id: id.clone(),
                tool_name: tool_name.clone(),
                call_id: call_id.clone(),
                reason: reason.clone(),
            },
            Self::Decided { id, outcome } => harness_caps::ApprovalAuditEvent::Decided {
                id: id.clone(),
                outcome: *outcome,
            },
        }
    }
}

impl fmt::Debug for ApprovalAuditEvent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Asked {
                id,
                tool_name,
                call_id,
                reason,
            } => f
                .debug_struct("ApprovalAuditEvent::Asked")
                .field("id_bytes", &id.as_str().len())
                .field("tool_name_bytes", &tool_name.len())
                .field("call_id_bytes", &call_id.as_ref().map(|c| c.as_str().len()))
                .field("reason_bytes", &reason.as_ref().map(String::len))
                .finish(),
            Self::Decided { id, outcome } => f
                .debug_struct("ApprovalAuditEvent::Decided")
                .field("id_bytes", &id.as_str().len())
                .field("outcome", outcome)
                .finish(),
        }
    }
}

/// Agent pause lifecycle events paired around interactive answerer waits (`index.ts:304-345`).
#[derive(Clone, PartialEq, Eq)]
pub enum AgentPauseEvent {
    /// Emitted before consulting answerers (`'agent/paused'`).
    Paused {
        /// Pairing pause id.
        id: AgentPauseId,
    },
    /// Emitted once in `finally` when the wait completes or cancels (`'agent/resumed'`).
    Resumed {
        /// Pairing pause id.
        id: AgentPauseId,
        /// `true` when the wait ended via abort/cancellation or timeout.
        cancelled: bool,
    },
}

impl fmt::Debug for AgentPauseEvent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Paused { id } => f
                .debug_struct("AgentPauseEvent::Paused")
                .field("id", id)
                .finish(),
            Self::Resumed { id, cancelled } => f
                .debug_struct("AgentPauseEvent::Resumed")
                .field("id", id)
                .field("cancelled", cancelled)
                .finish(),
        }
    }
}

/// Validate a raw wire policy string before mutating the session log (`setApprovalPolicy`,
/// `index.ts:118-122`).
pub fn validate_policy_str(raw: &str) -> Result<ApprovalPolicy, UserApprovalError> {
    raw.parse::<ApprovalPolicy>().map_err(|_| {
        UserApprovalError::new(
            UserApprovalErrorCode::InvalidPolicy,
            "approval policy must be one of \"ask\" or \"never\"",
            "\"ask\" or \"never\"",
            format!("<{} bytes>", raw.len()),
            "harness-user-approval::types::validate_policy_str (index.ts:118)",
            "supply \"ask\" or \"never\"",
        )
    })
}

/// Normalize an untrusted answerer outcome string against the closed 4-value vocabulary
/// (`index.ts:55, 320`).
///
/// Returns `(outcome, was_valid)`. Any rogue string fails closed to
/// `(ApprovalOutcome::Unavailable, false)`.
pub fn normalize_outcome_str(raw: &str) -> (ApprovalOutcome, bool) {
    match raw.parse::<ApprovalOutcome>() {
        Ok(outcome) => (outcome, true),
        Err(_) => (ApprovalOutcome::Unavailable, false),
    }
}

/// Model-facing policy phrase used in live policy-switch notices (`POLICY_NOTICE_NAMES`,
/// `index.ts:79-82`).
pub const fn policy_notice_name(policy: ApprovalPolicy) -> &'static str {
    match policy {
        ApprovalPolicy::Ask => POLICY_NOTICE_NAME_ASK,
        ApprovalPolicy::Never => POLICY_NOTICE_NAME_NEVER,
    }
}

/// Render the cache-safe `approval:policy` runtime-context string (`index.ts:197-205`).
///
/// Returns `""` when no live session/agent is present (bare `assemble()`).
pub const fn render_policy_context(policy: Option<ApprovalPolicy>) -> &'static str {
    match policy {
        None => "",
        Some(ApprovalPolicy::Never) => NEVER_SENTENCE,
        Some(ApprovalPolicy::Ask) => ASK_SENTENCE,
    }
}

/// Format the model-facing user message queued on live policy transitions (`index.ts:220`).
pub fn format_policy_switch_notice(previous: ApprovalPolicy, next: ApprovalPolicy) -> String {
    format!(
        "The user changed the approval policy from \"{}\" to \"{}\".",
        policy_notice_name(previous),
        policy_notice_name(next),
    )
}
