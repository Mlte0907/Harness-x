//! Subagent control request validation and stable remote-error rejection mapping.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/subagent/subagent/src/control-types.ts:68-147` (`SubagentDelivery`,
//!     `SubagentPromptRequest`, `SubagentPromptReceipt`, `SubagentInterruptReceipt`,
//!     `SubagentSelectModelRequest`, `SubagentSelectModelReceipt`, remote error codes)
//!   - `upstream/dsh/packages/subagent/subagent/src/control.ts:1-168` (`validateControlRequest`,
//!     `rejectPrompt`, `rejectModelSelection`)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/style.txt:36-46` (closed [`ControlRejectionCode`] enum)
//!   - `AGENTS.md` §5, §6 (never leaks internal provider details or secrets across remote control
//!     boundary; persistence uncertainty takes precedence over cancellation)

use harness_types::{MessageId, SessionId};

use crate::error::{SubagentError, SubagentErrorCode};
use crate::types::AgentModelSelection;

/// One agent inbox destination for a continuation message (`control-types.ts:68`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SubagentDelivery {
    Queue,
    Steer,
}

impl SubagentDelivery {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "queue" => Some(Self::Queue),
            "steer" => Some(Self::Steer),
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Queue => "queue",
            Self::Steer => "steer",
        }
    }
}

/// One human message addressed to a continuable subagent (`control-types.ts:71-85`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubagentPromptRequest {
    pub request_id: String,
    pub child_session_id: String,
    pub delivery: SubagentDelivery,
    pub content: Vec<String>,
    pub client_time_zone: Option<String>,
}

/// Inbox identity returned once continuation accepts one prompt (`control-types.ts:88-90`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubagentPromptReceipt {
    pub message_id: MessageId,
}

/// Acknowledgement that one interrupt request was admitted (`control-types.ts:93-95`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SubagentInterruptReceipt {
    pub accepted: bool,
}

/// Complete human-selected model choice for a continuable child (`control-types.ts:98-104`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubagentSelectModelRequest {
    pub child_session_id: String,
    pub provider: String,
    pub model: String,
    pub reasoning_effort: Option<String>,
}

/// Choice returned after child persistence confirmation (`control-types.ts:107-109`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubagentSelectModelReceipt {
    pub selected: AgentModelSelection,
}

/// Stable remote control rejection codes (`control-types.ts:122-146`, `control.ts:40-167`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ControlRejectionCode {
    GatewayBadRequest,
    GatewayCancelled,
    GatewayInternal,
    InvalidTimeZone,
    NotResumable,
    Unauthorized,
    AttachmentInvalid,
    DeliveryUnavailable,
    ModelUnavailable,
    ModelSelectionUnavailable,
    ModelSelectionUnconfirmed,
}

impl ControlRejectionCode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::GatewayBadRequest => "gateway/bad-request",
            Self::GatewayCancelled => "gateway/cancelled",
            Self::GatewayInternal => "gateway/internal",
            Self::InvalidTimeZone => "subagent/invalid-time-zone",
            Self::NotResumable => "subagent/not-resumable",
            Self::Unauthorized => "subagent/unauthorized",
            Self::AttachmentInvalid => "subagent/attachment-invalid",
            Self::DeliveryUnavailable => "subagent/delivery-unavailable",
            Self::ModelUnavailable => "subagent/model-unavailable",
            Self::ModelSelectionUnavailable => "subagent/model-selection-unavailable",
            Self::ModelSelectionUnconfirmed => "subagent/model-selection-unconfirmed",
        }
    }
}

/// Structured remote control rejection returned without exposing provider internals.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ControlRejection {
    pub code: ControlRejectionCode,
    pub child_session_id: Option<SessionId>,
    pub expected: String,
    pub found: String,
    pub location: String,
    pub fix_hint: String,
}

/// Validate a `subagent.prompt` payload (`control.ts:14-42`).
pub fn validate_prompt_request(req: &SubagentPromptRequest) -> Result<SessionId, ControlRejection> {
    let location =
        "harness-subagent::control::validate_prompt_request (upstream: packages/subagent/subagent/src/control.ts:15-42)";
    if req.child_session_id.is_empty() {
        return Err(ControlRejection {
            code: ControlRejectionCode::GatewayBadRequest,
            child_session_id: None,
            expected: "non-empty childSessionId for subagent.prompt".to_owned(),
            found: "empty childSessionId".to_owned(),
            location: location.to_owned(),
            fix_hint: "pass a valid child SessionId".to_owned(),
        });
    }
    SessionId::new(req.child_session_id.clone()).map_err(|_| ControlRejection {
        code: ControlRejectionCode::GatewayBadRequest,
        child_session_id: None,
        expected: "valid non-empty childSessionId".to_owned(),
        found: "whitespace-only childSessionId".to_owned(),
        location: location.to_owned(),
        fix_hint: "pass a valid non-empty child SessionId".to_owned(),
    })
}

/// Validate a `subagent.interrupt` payload (`control.ts:19-21, 35-42`).
pub fn validate_interrupt_request(child_session_id: &str) -> Result<SessionId, ControlRejection> {
    let location =
        "harness-subagent::control::validate_interrupt_request (upstream: packages/subagent/subagent/src/control.ts:19-42)";
    if child_session_id.is_empty() {
        return Err(ControlRejection {
            code: ControlRejectionCode::GatewayBadRequest,
            child_session_id: None,
            expected: "non-empty childSessionId for subagent.interrupt".to_owned(),
            found: "empty childSessionId".to_owned(),
            location: location.to_owned(),
            fix_hint: "pass a valid child SessionId".to_owned(),
        });
    }
    SessionId::new(child_session_id.to_owned()).map_err(|_| ControlRejection {
        code: ControlRejectionCode::GatewayBadRequest,
        child_session_id: None,
        expected: "valid non-empty childSessionId".to_owned(),
        found: "whitespace-only childSessionId".to_owned(),
        location: location.to_owned(),
        fix_hint: "pass a valid child SessionId".to_owned(),
    })
}

/// Validate a `subagent.selectModel` payload (`control.ts:22-27, 35-42`).
pub fn validate_select_model_request(
    req: &SubagentSelectModelRequest,
) -> Result<(SessionId, AgentModelSelection), ControlRejection> {
    let location =
        "harness-subagent::control::validate_select_model_request (upstream: packages/subagent/subagent/src/control.ts:22-42)";
    if req.child_session_id.is_empty()
        || req.provider.is_empty()
        || req.model.is_empty()
        || req.reasoning_effort.as_deref() == Some("")
    {
        return Err(ControlRejection {
            code: ControlRejectionCode::GatewayBadRequest,
            child_session_id: None,
            expected: "non-empty childSessionId, provider, model, and optional non-empty reasoningEffort".to_owned(),
            found: "invalid payload for subagent.selectModel".to_owned(),
            location: location.to_owned(),
            fix_hint: "provide non-empty childSessionId, provider, and model (omit reasoningEffort instead of passing empty string)".to_owned(),
        });
    }
    let id = SessionId::new(req.child_session_id.clone()).map_err(|_| ControlRejection {
        code: ControlRejectionCode::GatewayBadRequest,
        child_session_id: None,
        expected: "valid non-empty childSessionId".to_owned(),
        found: "invalid childSessionId".to_owned(),
        location: location.to_owned(),
        fix_hint: "pass a valid non-empty child SessionId".to_owned(),
    })?;
    Ok((
        id,
        AgentModelSelection {
            provider: req.provider.clone(),
            model: req.model.clone(),
            reasoning_effort: req.reasoning_effort.clone(),
        },
    ))
}

/// Map a continuation prompt error to a safe remote rejection without leaking provider internals
/// (`control.ts:57-105`).
pub fn map_prompt_error(
    err: &SubagentError,
    child_session_id: SessionId,
    aborted: bool,
) -> ControlRejection {
    let location =
        "harness-subagent::control::map_prompt_error (upstream: packages/subagent/subagent/src/control.ts:57-105)";
    if aborted || err.code == SubagentErrorCode::Cancelled {
        return ControlRejection {
            code: ControlRejectionCode::GatewayCancelled,
            child_session_id: None,
            expected: "active non-cancelled prompt request".to_owned(),
            found: "subagent prompt was cancelled".to_owned(),
            location: location.to_owned(),
            fix_hint: "retry prompt if still needed".to_owned(),
        };
    }
    match err.code {
        SubagentErrorCode::ModelDoesNotSupportImages => ControlRejection {
            code: ControlRejectionCode::AttachmentInvalid,
            child_session_id: Some(child_session_id),
            expected: "image-capable child model".to_owned(),
            found: err.found.clone(),
            location: location.to_owned(),
            fix_hint: "switch to an image-capable model or remove image parts".to_owned(),
        },
        SubagentErrorCode::NotResumable => ControlRejection {
            code: ControlRejectionCode::NotResumable,
            child_session_id: Some(child_session_id),
            expected: "resumable continuable child".to_owned(),
            found: "subagent cannot be resumed".to_owned(),
            location: location.to_owned(),
            fix_hint: "start a new continuable subagent instead".to_owned(),
        },
        SubagentErrorCode::Unauthorized => ControlRejection {
            code: ControlRejectionCode::Unauthorized,
            child_session_id: Some(child_session_id),
            expected: "verified member of active subagent tree".to_owned(),
            found: "subagent membership in the active tree could not be verified".to_owned(),
            location: location.to_owned(),
            fix_hint: "verify caller authority and active tree root".to_owned(),
        },
        SubagentErrorCode::Draining
        | SubagentErrorCode::ActivationClosing
        | SubagentErrorCode::ActivationLimitReached
        | SubagentErrorCode::ContinuationUnavailable
        | SubagentErrorCode::PersistenceUnavailable => ControlRejection {
            code: ControlRejectionCode::DeliveryUnavailable,
            child_session_id: Some(child_session_id),
            expected: "available subagent inbox and tree capacity".to_owned(),
            found: "subagent follow-up is temporarily unavailable".to_owned(),
            location: location.to_owned(),
            fix_hint: "retry after capacity frees or runtime resumes".to_owned(),
        },
        _ => ControlRejection {
            code: ControlRejectionCode::GatewayInternal,
            child_session_id: None,
            expected: "successful subagent prompt admission".to_owned(),
            found: "subagent prompt failed".to_owned(),
            location: location.to_owned(),
            fix_hint: "inspect host logs for internal subagent error".to_owned(),
        },
    }
}

/// Map a model-selection error while giving `PERSISTENCE_UNCONFIRMED` precedence over cancellation
/// (`control.ts:119-168`).
pub fn map_model_selection_error(
    err: &SubagentError,
    child_session_id: SessionId,
    aborted: bool,
) -> ControlRejection {
    let location =
        "harness-subagent::control::map_model_selection_error (upstream: packages/subagent/subagent/src/control.ts:119-168)";
    // Persistence uncertainty takes precedence over cancellation (`control.ts:120-127`).
    if err.code == SubagentErrorCode::PersistenceUnconfirmed {
        return ControlRejection {
            code: ControlRejectionCode::ModelSelectionUnconfirmed,
            child_session_id: Some(child_session_id),
            expected: "confirmed durable model selection".to_owned(),
            found: "child model choice may have changed, but persistence is unconfirmed".to_owned(),
            location: location.to_owned(),
            fix_hint: "reload child state before deciding whether to retry".to_owned(),
        };
    }
    if aborted || err.code == SubagentErrorCode::Cancelled {
        return ControlRejection {
            code: ControlRejectionCode::GatewayCancelled,
            child_session_id: None,
            expected: "non-cancelled model selection".to_owned(),
            found: "subagent model selection was cancelled".to_owned(),
            location: location.to_owned(),
            fix_hint: "retry model selection if still desired".to_owned(),
        };
    }
    match err.code {
        SubagentErrorCode::ModelUnavailable => ControlRejection {
            code: ControlRejectionCode::ModelUnavailable,
            child_session_id: Some(child_session_id),
            expected: "available provider/model route".to_owned(),
            found: "selected subagent model is unavailable".to_owned(),
            location: location.to_owned(),
            fix_hint: "choose another listed model or retry".to_owned(),
        },
        SubagentErrorCode::Unauthorized => ControlRejection {
            code: ControlRejectionCode::Unauthorized,
            child_session_id: Some(child_session_id),
            expected: "authorized user or creation ancestor".to_owned(),
            found: "subagent model selection is not authorized".to_owned(),
            location: location.to_owned(),
            fix_hint: "select models only on authorized descendants".to_owned(),
        },
        SubagentErrorCode::NotResumable
        | SubagentErrorCode::UnsupportedCapability
        | SubagentErrorCode::NotContinuable => ControlRejection {
            code: ControlRejectionCode::NotResumable,
            child_session_id: Some(child_session_id),
            expected: "continuable child supporting model selection".to_owned(),
            found: "subagent does not support model selection".to_owned(),
            location: location.to_owned(),
            fix_hint: "select models only on continuable local children".to_owned(),
        },
        SubagentErrorCode::Draining
        | SubagentErrorCode::ActivationClosing
        | SubagentErrorCode::ContinuationUnavailable
        | SubagentErrorCode::PersistenceUnavailable => ControlRejection {
            code: ControlRejectionCode::ModelSelectionUnavailable,
            child_session_id: Some(child_session_id),
            expected: "available subagent continuation runtime".to_owned(),
            found: "subagent model selection is temporarily unavailable".to_owned(),
            location: location.to_owned(),
            fix_hint: "retry once runtime is available".to_owned(),
        },
        _ => ControlRejection {
            code: ControlRejectionCode::GatewayInternal,
            child_session_id: None,
            expected: "successful model selection".to_owned(),
            found: "subagent model selection failed".to_owned(),
            location: location.to_owned(),
            fix_hint: "inspect host logs for internal subagent error".to_owned(),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn control_validation_and_error_mapping_preserve_upstream_precedence() {
        let child_id = SessionId::new("child-1").unwrap();

        assert_eq!(
            validate_interrupt_request("").unwrap_err().code,
            ControlRejectionCode::GatewayBadRequest
        );
        assert!(validate_interrupt_request("child-1").is_ok());

        let bad_sel = SubagentSelectModelRequest {
            child_session_id: "child-1".to_owned(),
            provider: "deepseek".to_owned(),
            model: "deepseek-chat".to_owned(),
            reasoning_effort: Some(String::new()),
        };
        assert_eq!(
            validate_select_model_request(&bad_sel).unwrap_err().code,
            ControlRejectionCode::GatewayBadRequest
        );

        // PERSISTENCE_UNCONFIRMED takes precedence even when aborted=true
        let unconfirmed = SubagentError::new(
            SubagentErrorCode::PersistenceUnconfirmed,
            "durable flush",
            "flush unconfirmed",
            "test",
            "reload",
        );
        let mapped = map_model_selection_error(&unconfirmed, child_id.clone(), true);
        assert_eq!(mapped.code, ControlRejectionCode::ModelSelectionUnconfirmed);

        // Capacity exhaustion maps to delivery-unavailable for prompts
        let cap_err = SubagentError::new(
            SubagentErrorCode::ActivationLimitReached,
            "capacity",
            "full",
            "test",
            "wait",
        );
        assert_eq!(
            map_prompt_error(&cap_err, child_id, false).code,
            ControlRejectionCode::DeliveryUnavailable
        );
    }
}
