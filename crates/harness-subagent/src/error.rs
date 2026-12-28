//! Structured machine-readable errors for the subagent seam, manager, and control tools.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/subagent/subagent/src/error.ts:1-103` (`SubagentErrorCode`,
//!     `SubagentError`)
//!   - `upstream/dsh/packages/subagent/subagent/src/child-agent.ts:39-44` (`SubagentDepthError`)
//!   - `upstream/dsh/packages/subagent/tool-subagent-control/src/wait-agent.ts:10-16`
//!     (`AgentWaitError`, `WAIT_INVALID_TIMEOUT`, `WAIT_UNAVAILABLE`)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/effects.txt:5-23` & `upstream/blood-guide/traps.txt:1-15`
//!   - `AGENTS.md` §5, §6 (five-field structured error; no secret material in any field)

use std::fmt;

use harness_types::{ErrorCode, HarnessError};

/// Every machine-routable subagent failure code (`error.ts:13-85` + `wait-agent.ts:11`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SubagentErrorCode {
    UnsupportedCapability,
    DuplicateProvider,
    NoProvider,
    ProviderChanged,
    PresetUnavailable,
    PresetSelectionDisabled,
    PresetNotAllowed,
    ModelSelectionDisabled,
    InvalidModelSelectionSettings,
    ModelRouteNotAllowed,
    ModelUnavailable,
    LlmProviderNotFound,
    ModelDoesNotSupportImages,
    DepthExceeded,
    InvalidDepth,
    InvalidCwd,
    WorkingDirectoryUnavailable,
    ExecHostsUnavailable,
    ExecHostCwdUnsupported,
    Unauthorized,
    ActivationLimitReached,
    ActivationClosing,
    ActivationTeardownFailed,
    DuplicateChild,
    Draining,
    Cancelled,
    NotResumable,
    NotContinuable,
    ContinuationUnavailable,
    PersistenceUnavailable,
    PersistenceUnconfirmed,
    InvalidAgentName,
    DuplicateAgentName,
    AgentNameNotFound,
    SubagentControlQueryUnavailable,
    SubagentControlProjectionsUnavailable,
    SubagentControlSessionStoreUnavailable,
    WaitInvalidTimeout,
    WaitUnavailable,
}

impl SubagentErrorCode {
    /// Stable uppercase DSH wire code string (`error.ts:13-85`, `wait-agent.ts:11`).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::UnsupportedCapability => "UNSUPPORTED_CAPABILITY",
            Self::DuplicateProvider => "DUPLICATE_PROVIDER",
            Self::NoProvider => "NO_PROVIDER",
            Self::ProviderChanged => "PROVIDER_CHANGED",
            Self::PresetUnavailable => "PRESET_UNAVAILABLE",
            Self::PresetSelectionDisabled => "PRESET_SELECTION_DISABLED",
            Self::PresetNotAllowed => "PRESET_NOT_ALLOWED",
            Self::ModelSelectionDisabled => "MODEL_SELECTION_DISABLED",
            Self::InvalidModelSelectionSettings => "INVALID_MODEL_SELECTION_SETTINGS",
            Self::ModelRouteNotAllowed => "MODEL_ROUTE_NOT_ALLOWED",
            Self::ModelUnavailable => "MODEL_UNAVAILABLE",
            Self::LlmProviderNotFound => "LLM_PROVIDER_NOT_FOUND",
            Self::ModelDoesNotSupportImages => "MODEL_DOES_NOT_SUPPORT_IMAGES",
            Self::DepthExceeded => "DEPTH_EXCEEDED",
            Self::InvalidDepth => "INVALID_DEPTH",
            Self::InvalidCwd => "INVALID_CWD",
            Self::WorkingDirectoryUnavailable => "WORKING_DIRECTORY_UNAVAILABLE",
            Self::ExecHostsUnavailable => "EXEC_HOSTS_UNAVAILABLE",
            Self::ExecHostCwdUnsupported => "EXEC_HOST_CWD_UNSUPPORTED",
            Self::Unauthorized => "UNAUTHORIZED",
            Self::ActivationLimitReached => "ACTIVATION_LIMIT_REACHED",
            Self::ActivationClosing => "ACTIVATION_CLOSING",
            Self::ActivationTeardownFailed => "ACTIVATION_TEARDOWN_FAILED",
            Self::DuplicateChild => "DUPLICATE_CHILD",
            Self::Draining => "DRAINING",
            Self::Cancelled => "CANCELLED",
            Self::NotResumable => "NOT_RESUMABLE",
            Self::NotContinuable => "NOT_CONTINUABLE",
            Self::ContinuationUnavailable => "CONTINUATION_UNAVAILABLE",
            Self::PersistenceUnavailable => "PERSISTENCE_UNAVAILABLE",
            Self::PersistenceUnconfirmed => "PERSISTENCE_UNCONFIRMED",
            Self::InvalidAgentName => "INVALID_AGENT_NAME",
            Self::DuplicateAgentName => "DUPLICATE_AGENT_NAME",
            Self::AgentNameNotFound => "AGENT_NAME_NOT_FOUND",
            Self::SubagentControlQueryUnavailable => "SUBAGENT_CONTROL_QUERY_UNAVAILABLE",
            Self::SubagentControlProjectionsUnavailable => {
                "SUBAGENT_CONTROL_PROJECTIONS_UNAVAILABLE"
            }
            Self::SubagentControlSessionStoreUnavailable => {
                "SUBAGENT_CONTROL_SESSION_STORE_UNAVAILABLE"
            }
            Self::WaitInvalidTimeout => "WAIT_INVALID_TIMEOUT",
            Self::WaitUnavailable => "WAIT_UNAVAILABLE",
        }
    }

    /// Map onto the workspace-level [`ErrorCode`] taxonomy.
    pub const fn to_harness_code(self) -> ErrorCode {
        match self {
            Self::NoProvider | Self::AgentNameNotFound | Self::LlmProviderNotFound => {
                ErrorCode::NotFound
            }
            Self::Unauthorized => ErrorCode::CapabilityDenied,
            Self::InvalidCwd => ErrorCode::InvalidPath,
            Self::InvalidAgentName
            | Self::InvalidDepth
            | Self::InvalidModelSelectionSettings
            | Self::PresetSelectionDisabled
            | Self::PresetNotAllowed
            | Self::ModelSelectionDisabled
            | Self::ModelRouteNotAllowed
            | Self::ModelDoesNotSupportImages
            | Self::WaitInvalidTimeout
            | Self::UnsupportedCapability
            | Self::ExecHostCwdUnsupported => ErrorCode::InvalidInput,
            Self::DuplicateProvider
            | Self::ProviderChanged
            | Self::PresetUnavailable
            | Self::ModelUnavailable
            | Self::DepthExceeded
            | Self::WorkingDirectoryUnavailable
            | Self::ExecHostsUnavailable
            | Self::ActivationLimitReached
            | Self::ActivationClosing
            | Self::ActivationTeardownFailed
            | Self::DuplicateChild
            | Self::Draining
            | Self::Cancelled
            | Self::NotResumable
            | Self::NotContinuable
            | Self::ContinuationUnavailable
            | Self::PersistenceUnavailable
            | Self::PersistenceUnconfirmed
            | Self::DuplicateAgentName
            | Self::SubagentControlQueryUnavailable
            | Self::SubagentControlProjectionsUnavailable
            | Self::SubagentControlSessionStoreUnavailable
            | Self::WaitUnavailable => ErrorCode::InvalidState,
        }
    }
}

impl fmt::Display for SubagentErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Five-field structured error for the subagent domain (`AGENTS.md` §6).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubagentError {
    pub code: SubagentErrorCode,
    pub expected: String,
    pub found: String,
    pub location: String,
    pub fix_hint: String,
}

impl SubagentError {
    /// Construct a structured [`SubagentError`] with all five diagnostic fields.
    pub fn new(
        code: SubagentErrorCode,
        expected: impl Into<String>,
        found: impl Into<String>,
        location: impl Into<String>,
        fix_hint: impl Into<String>,
    ) -> Self {
        Self {
            code,
            expected: expected.into(),
            found: found.into(),
            location: location.into(),
            fix_hint: fix_hint.into(),
        }
    }

    /// Construct a structured `DEPTH_EXCEEDED` error (`child-agent.ts:39-44`).
    pub fn depth_exceeded(attempted_depth: u64, max_depth: u64, location: impl Into<String>) -> Self {
        Self::new(
            SubagentErrorCode::DepthExceeded,
            format!("child delegation depth <= {max_depth}"),
            format!("subagent depth {attempted_depth} exceeds maxDepth {max_depth}"),
            location,
            "carry out the work directly or raise maxDepth at a higher level",
        )
    }

    /// Stable uppercase DSH error code string.
    pub const fn as_str(&self) -> &'static str {
        self.code.as_str()
    }

    /// Convert to workspace [`HarnessError`], preserving the exact DSH code prefix in `found`.
    pub fn to_harness_error(&self) -> HarnessError {
        HarnessError::new(
            self.code.to_harness_code(),
            self.expected.clone(),
            format!("{}: {}", self.code.as_str(), self.found),
            self.location.clone(),
            self.fix_hint.clone(),
        )
    }
}

impl fmt::Display for SubagentError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "[{}] at {}: expected {}, found {} (hint: {})",
            self.code, self.location, self.expected, self.found, self.fix_hint
        )
    }
}

impl std::error::Error for SubagentError {}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    #[test]
    fn subagent_error_codes_are_unique_and_structured() {
        let codes = [
            SubagentErrorCode::UnsupportedCapability,
            SubagentErrorCode::DuplicateProvider,
            SubagentErrorCode::NoProvider,
            SubagentErrorCode::ProviderChanged,
            SubagentErrorCode::PresetUnavailable,
            SubagentErrorCode::PresetSelectionDisabled,
            SubagentErrorCode::PresetNotAllowed,
            SubagentErrorCode::ModelSelectionDisabled,
            SubagentErrorCode::InvalidModelSelectionSettings,
            SubagentErrorCode::ModelRouteNotAllowed,
            SubagentErrorCode::ModelUnavailable,
            SubagentErrorCode::LlmProviderNotFound,
            SubagentErrorCode::ModelDoesNotSupportImages,
            SubagentErrorCode::DepthExceeded,
            SubagentErrorCode::InvalidDepth,
            SubagentErrorCode::InvalidCwd,
            SubagentErrorCode::WorkingDirectoryUnavailable,
            SubagentErrorCode::ExecHostsUnavailable,
            SubagentErrorCode::ExecHostCwdUnsupported,
            SubagentErrorCode::Unauthorized,
            SubagentErrorCode::ActivationLimitReached,
            SubagentErrorCode::ActivationClosing,
            SubagentErrorCode::ActivationTeardownFailed,
            SubagentErrorCode::DuplicateChild,
            SubagentErrorCode::Draining,
            SubagentErrorCode::Cancelled,
            SubagentErrorCode::NotResumable,
            SubagentErrorCode::NotContinuable,
            SubagentErrorCode::ContinuationUnavailable,
            SubagentErrorCode::PersistenceUnavailable,
            SubagentErrorCode::PersistenceUnconfirmed,
            SubagentErrorCode::InvalidAgentName,
            SubagentErrorCode::DuplicateAgentName,
            SubagentErrorCode::AgentNameNotFound,
            SubagentErrorCode::SubagentControlQueryUnavailable,
            SubagentErrorCode::SubagentControlProjectionsUnavailable,
            SubagentErrorCode::SubagentControlSessionStoreUnavailable,
            SubagentErrorCode::WaitInvalidTimeout,
            SubagentErrorCode::WaitUnavailable,
        ];
        let mut seen = BTreeSet::new();
        for c in codes {
            assert!(seen.insert(c.as_str()), "duplicate code: {c}");
        }
        let err = SubagentError::depth_exceeded(2, 1, "harness-subagent::depth::resolve_child_depth");
        assert_eq!(err.as_str(), "DEPTH_EXCEEDED");
        let rendered = err.to_string();
        assert!(rendered.contains("DEPTH_EXCEEDED"));
        assert!(rendered.contains("maxDepth 1"));
    }
}
