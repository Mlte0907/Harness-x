//! Pure `approvalState` session projection fold and policy-switch planning.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/interaction/user-approval/src/index.ts:84-110,211-223,273-286`
//!     (`ApprovalState`, `approvalStateDefinition`, `setPolicy`, `effectivePolicy`, `overrideOf`)
//!   - Tests mirrored:
//!     - `upstream/dsh/packages/interaction/user-approval/tests/approval.spec.ts:355-510`
//!     - `upstream/dsh/packages/interaction/user-approval/tests/projection.spec.ts:45-120`
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/traps.txt:19-28` (bounded fold count cap, zero panics)
//!   - `AGENTS.md` §6 (manual `Debug` redacts notice text)

use std::fmt;

use harness_caps::ApprovalPolicy;

use crate::error::{UserApprovalError, UserApprovalErrorCode};
use crate::types::{
    format_policy_switch_notice, ApprovalPolicySource, MAX_FOLD_EVENTS, MESSAGE_SOURCE_KIND,
};

/// Folded `approvalState` projection payload (`index.ts:84-88`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ApprovalProjectionState {
    /// Latest durable `approval/policy` override, or `None` before any override.
    pub policy: Option<ApprovalPolicy>,
    /// Whether a turn is currently open (`turn/start` without matching `turn/end`).
    pub turn_open: bool,
}

impl ApprovalProjectionState {
    /// Empty initial state (`index.ts:97`).
    pub const fn init() -> Self {
        Self {
            policy: None,
            turn_open: false,
        }
    }

    /// Session policy override without applying the configured default (`overrideOf`, `index.ts:283`).
    pub const fn override_policy(self) -> Option<ApprovalPolicy> {
        self.policy
    }

    /// Effective session policy: projected override, else configured default, else `Ask`
    /// (`effectivePolicy`, `index.ts:273-275`).
    pub const fn effective_policy(self, configured_default: Option<ApprovalPolicy>) -> ApprovalPolicy {
        match self.policy {
            Some(p) => p,
            None => match configured_default {
                Some(d) => d,
                None => ApprovalPolicy::Ask,
            },
        }
    }
}

/// Session events relevant to the `approvalState` projection (`index.ts:98-109`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApprovalProjectionEvent {
    /// `'approval/policy'` override (`index.ts:43-47`).
    ApprovalPolicy {
        /// New approval policy.
        policy: ApprovalPolicy,
        /// Optional delegation origin marker.
        source: Option<ApprovalPolicySource>,
    },
    /// `'turn/start'` (`index.ts:102`).
    TurnStart,
    /// `'turn/end'` (`index.ts:104`).
    TurnEnd,
    /// Any unrelated session event (`index.ts:106`).
    Other,
}

/// Apply one session event to [`ApprovalProjectionState`] (`index.ts:98-109`).
///
/// Returns `(next_state, changed)` matching DSH's reference-equality change gate (duplicate
/// identical policy, nested `turn/start`, or already-closed `turn/end` returns `changed = false`).
pub const fn apply_approval_event(
    state: ApprovalProjectionState,
    event: ApprovalProjectionEvent,
) -> (ApprovalProjectionState, bool) {
    match event {
        ApprovalProjectionEvent::ApprovalPolicy { policy, .. } => match state.policy {
            Some(existing) if existing as u8 == policy as u8 => (state, false),
            _ => (
                ApprovalProjectionState {
                    policy: Some(policy),
                    turn_open: state.turn_open,
                },
                true,
            ),
        },
        ApprovalProjectionEvent::TurnStart => {
            if state.turn_open {
                (state, false)
            } else {
                (
                    ApprovalProjectionState {
                        policy: state.policy,
                        turn_open: true,
                    },
                    true,
                )
            }
        }
        ApprovalProjectionEvent::TurnEnd => {
            if state.turn_open {
                (
                    ApprovalProjectionState {
                        policy: state.policy,
                        turn_open: false,
                    },
                    true,
                )
            } else {
                (state, false)
            }
        }
        ApprovalProjectionEvent::Other => (state, false),
    }
}

/// Fold a bounded slice of session events into [`ApprovalProjectionState`].
pub fn fold_approval_events(
    events: &[ApprovalProjectionEvent],
) -> Result<ApprovalProjectionState, UserApprovalError> {
    let location = "harness-user-approval::projection::fold_approval_events (index.ts:98)";
    if events.len() > MAX_FOLD_EVENTS {
        return Err(UserApprovalError::new(
            UserApprovalErrorCode::LimitExceeded,
            "approval event fold exceeds MAX_FOLD_EVENTS",
            format!("<= {MAX_FOLD_EVENTS} events"),
            format!("{} events", events.len()),
            location,
            "use incremental checkpoints instead of folding unbounded event slices",
        ));
    }
    let mut state = ApprovalProjectionState::init();
    for &ev in events {
        let (next, _) = apply_approval_event(state, ev);
        state = next;
    }
    Ok(state)
}

/// Pure output of planning a live `approval.setPolicy(agent, policy)` switch (`index.ts:211-223`).
#[derive(Clone, PartialEq, Eq)]
pub struct PolicySwitchPlan {
    /// Previously effective policy.
    pub previous: ApprovalPolicy,
    /// Newly effective policy.
    pub next: ApprovalPolicy,
    /// Resulting folded projection state.
    pub resulting_state: ApprovalProjectionState,
    /// Message source kind (`"user-approval"`).
    pub message_source_kind: &'static str,
    /// Model-facing user message text queued for the next step.
    pub notice_text: String,
}

impl fmt::Debug for PolicySwitchPlan {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PolicySwitchPlan")
            .field("previous", &self.previous)
            .field("next", &self.next)
            .field("resulting_state", &self.resulting_state)
            .field("message_source_kind", &self.message_source_kind)
            .field("notice_text_bytes", &self.notice_text.len())
            .finish()
    }
}

/// Plan a live `approval.setPolicy` transition (`index.ts:211-223`).
///
/// Returns `None` when `next == effective_policy(state, configured_default)` (no-op: appends no
/// event and injects no notice). Otherwise returns the planned `approval/policy` transition and
/// model-facing notice text.
pub fn plan_set_policy(
    state: ApprovalProjectionState,
    configured_default: Option<ApprovalPolicy>,
    next: ApprovalPolicy,
) -> Option<PolicySwitchPlan> {
    let previous = state.effective_policy(configured_default);
    if previous == next {
        return None;
    }
    let (resulting_state, _) = apply_approval_event(
        state,
        ApprovalProjectionEvent::ApprovalPolicy {
            policy: next,
            source: None,
        },
    );
    Some(PolicySwitchPlan {
        previous,
        next,
        resulting_state,
        message_source_kind: MESSAGE_SOURCE_KIND,
        notice_text: format_policy_switch_notice(previous, next),
    })
}
