//! Pure action-card kind registry, stopping guard, skill switch, and `act`/`dismiss` decision logic.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/interaction/action-cards/src/index.ts:41-67,140-360`
//!     (`isPluginStopping`, `ActionCardKind`, `skillProvider` switch, `register`, `retired`,
//!     `record`, `act`, `reconciled`, `dismiss`, `perform`)
//!   - Tests mirrored:
//!     - `upstream/dsh/packages/interaction/action-cards/tests/act.spec.ts:1-168`
//!     - `upstream/dsh/packages/interaction/action-cards/tests/skills.spec.ts:1-41`
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/style.txt:36-46` (closed enums `FiberState`, `PreActDecision`,
//!     `DismissOutcome`, `PerformGate`)
//!   - `upstream/blood-guide/traps.txt:19-28` (bounded ancestor chain scan `MAX_FIBER_CHAIN_DEPTH`
//!     failing closed on deep/cyclic chains; zero panics)

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use crate::error::{ActionCardError, ActionCardErrorCode};
use crate::projection::ActionCardStatusMeta;
use crate::types::{
    ActionCardDecision, ActionCardFields, ActionCardId, ActionCardProposal, ActionCardResult,
    ActionCardVerb, ActionCardView, DISMISSED_PHASE, DISMISS_VERB, MAX_ACTION_NAME_BYTES,
    MAX_FIBER_CHAIN_DEPTH, MAX_KINDS, MAX_PHASE_BYTES, REFUSAL_ACCESS_DENIED, REFUSAL_CLOSING,
    REFUSAL_NOT_LIVE_ROOT, REFUSAL_READ_ONLY, REFUSAL_UNAVAILABLE, REFUSAL_UNKNOWN,
};

/// Cordis fiber lifecycle state subset inspected by [`is_plugin_stopping`] (`index.ts:42-59`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FiberState {
    /// Fiber is live.
    Active,
    /// Fiber is unloading (`FiberState.UNLOADING`).
    Unloading,
}

/// One fiber link in the ancestor chain passed to [`is_plugin_stopping`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FiberNode {
    /// Fiber uid (`None` when disposed, `index.ts:43, 56`).
    pub uid: Option<u64>,
    /// Current fiber state.
    pub state: FiberState,
}

/// Whether a plugin must refuse new work (`index.ts:54-59`).
///
/// Inspects the fiber chain from owner to root. Fails closed (returns `true`) if any fiber has
/// `uid == None`, `state == FiberState::Unloading`, or if the chain exceeds
/// [`MAX_FIBER_CHAIN_DEPTH`]; otherwise returns `draining`.
pub fn is_plugin_stopping(ancestor_chain: &[FiberNode], draining: bool) -> bool {
    if ancestor_chain.len() > MAX_FIBER_CHAIN_DEPTH {
        return true;
    }
    for node in ancestor_chain {
        if node.uid.is_none() || node.state == FiberState::Unloading {
            return true;
        }
    }
    draining
}

/// Pure user switch deciding whether a kind's skill is listed in catalogs (`index.ts:202`).
pub const fn should_list_card_skill(enabled: bool) -> bool {
    enabled
}

/// Pure metadata for one registered action kind (`index.ts:74-114`).
#[derive(Clone, PartialEq, Eq)]
pub struct ActionCardKindSpec {
    /// Value of the card's `action` field.
    pub action: String,
    /// User action verbs besides `dismiss` with their shared policy checks.
    pub verbs: BTreeMap<String, ActionCardVerb>,
    /// Recorded phases that still allow dismissal (`index.ts:81`).
    pub open_phases: Vec<String>,
    /// Optional status-notice guidance sentence.
    pub status_guidance: Option<String>,
    /// Optional status-notice `data` field allowlist.
    pub status_fields: Option<Vec<String>>,
}

impl fmt::Debug for ActionCardKindSpec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ActionCardKindSpec")
            .field("action", &self.action)
            .field("verbs_len", &self.verbs.len())
            .field("open_phases_len", &self.open_phases.len())
            .field(
                "status_guidance_bytes",
                &self.status_guidance.as_ref().map(String::len),
            )
            .field(
                "status_fields_len",
                &self.status_fields.as_ref().map(Vec::len),
            )
            .finish()
    }
}

/// Pure registry of active and retired action kinds (`index.ts:141-149, 212-252`).
#[derive(Clone, Default)]
pub struct ActionCardKindRegistry {
    kinds: BTreeMap<String, ActionCardKindSpec>,
    retired: BTreeSet<String>,
}

impl fmt::Debug for ActionCardKindRegistry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ActionCardKindRegistry")
            .field("active_kinds", &self.kinds.len())
            .field("retired_kinds", &self.retired.len())
            .finish()
    }
}

impl ActionCardKindRegistry {
    /// Create an empty kind registry.
    pub fn new() -> Self {
        Self::default()
    }

    /// Register one action kind, rejecting duplicates and invalid names (`index.ts:230-237`).
    pub fn register(&mut self, spec: ActionCardKindSpec) -> Result<(), ActionCardError> {
        let location = "harness-action-cards::decision::ActionCardKindRegistry::register (index.ts:230)";
        if spec.action.is_empty() || spec.action.len() > MAX_ACTION_NAME_BYTES {
            return Err(ActionCardError::new(
                ActionCardErrorCode::InvalidActionName,
                "Action kind name must be non-empty and bounded.",
                format!("1..={MAX_ACTION_NAME_BYTES} bytes"),
                format!("{} bytes", spec.action.len()),
                location,
                "supply a bounded non-empty action kind name",
            ));
        }
        for verb in spec.verbs.keys() {
            if verb.is_empty() || verb.len() > MAX_ACTION_NAME_BYTES {
                return Err(ActionCardError::new(
                    ActionCardErrorCode::InvalidVerb,
                    "Action verb name must be non-empty and bounded.",
                    format!("1..={MAX_ACTION_NAME_BYTES} bytes"),
                    format!("{} bytes", verb.len()),
                    location,
                    "supply bounded non-empty verb names",
                ));
            }
        }
        for phase in &spec.open_phases {
            if phase.is_empty() || phase.len() > MAX_PHASE_BYTES {
                return Err(ActionCardError::new(
                    ActionCardErrorCode::InvalidPhase,
                    "Open phase name must be non-empty and bounded.",
                    format!("1..={MAX_PHASE_BYTES} bytes"),
                    format!("{} bytes", phase.len()),
                    location,
                    "supply bounded non-empty open phase names",
                ));
            }
        }
        if self.kinds.contains_key(&spec.action) {
            return Err(ActionCardError::new(
                ActionCardErrorCode::DuplicateKind,
                "Action kind is already registered.",
                "unregistered action kind",
                "duplicate active kind",
                location,
                "unregister the existing kind before registering another for the same action",
            ));
        }
        if self.kinds.len() >= MAX_KINDS {
            return Err(ActionCardError::new(
                ActionCardErrorCode::LimitExceeded,
                "Active action kind registry reached MAX_KINDS.",
                format!("< {MAX_KINDS} active kinds"),
                format!("{} active kinds", self.kinds.len()),
                location,
                "unregister unused action kinds",
            ));
        }
        self.kinds.insert(spec.action.clone(), spec);
        Ok(())
    }

    /// Unregister an action kind and record it as retired so its unload drain can still record
    /// in-flight outcomes (`index.ts:233-236`).
    pub fn unregister(&mut self, action: &str) -> bool {
        if self.kinds.remove(action).is_some() {
            self.retired.insert(action.to_owned());
            true
        } else {
            false
        }
    }

    /// Look up an active registered kind.
    pub fn get(&self, action: &str) -> Option<&ActionCardKindSpec> {
        self.kinds.get(action)
    }

    /// Whether `action` is currently registered or previously registered (retired) and therefore
    /// permitted to record decisions (`index.ts:247-249`).
    pub fn can_record(&self, action: &str) -> bool {
        self.kinds.contains_key(action) || self.retired.contains(action)
    }

    /// Validate that `decision` may be recorded (`index.ts:246-251`).
    pub fn validate_record(&self, decision: &ActionCardDecision) -> Result<(), ActionCardError> {
        let location = "harness-action-cards::decision::ActionCardKindRegistry::validate_record (index.ts:246)";
        if decision.phase.is_empty() || decision.phase.len() > MAX_PHASE_BYTES {
            return Err(ActionCardError::new(
                ActionCardErrorCode::InvalidPhase,
                "Decision phase must be non-empty and bounded.",
                format!("1..={MAX_PHASE_BYTES} bytes"),
                format!("{} bytes", decision.phase.len()),
                location,
                "provide a bounded non-empty decision phase",
            ));
        }
        if !self.can_record(&decision.action) {
            return Err(ActionCardError::new(
                ActionCardErrorCode::UnregisteredAction,
                "Cannot record a decision for an unregistered action.",
                "active or retired registered action kind",
                "unregistered action kind",
                location,
                "register the action kind before recording decisions",
            ));
        }
        Ok(())
    }

    /// Export status-notice metadata map for [`crate::projection::build_status_notice`].
    pub fn status_meta_map(&self) -> BTreeMap<String, ActionCardStatusMeta> {
        self.kinds
            .iter()
            .map(|(action, spec)| {
                (
                    action.clone(),
                    ActionCardStatusMeta {
                        status_guidance: spec.status_guidance.clone(),
                        status_fields: spec.status_fields.clone(),
                    },
                )
            })
            .collect()
    }
}

/// Result of shared pre-action checks (`index.ts:275-286`).
#[derive(Debug, Clone, PartialEq)]
pub enum PreActDecision {
    /// Action refused immediately before coalescing/reconciliation.
    Refused(ActionCardResult),
    /// Proceed to dismissal flow (works even when the kind is no longer registered).
    Dismiss {
        /// Proposal being dismissed.
        proposal: ActionCardProposal,
        /// Whether the card's kind is currently active.
        kind_active: bool,
    },
    /// Proceed to kind-owned verb flow with the verb's shared policy.
    Perform {
        /// Proposal being acted upon.
        proposal: ActionCardProposal,
        /// Verb policy flags.
        policy: ActionCardVerb,
    },
}

/// Run the shared pre-action checks in exact upstream order (`index.ts:275-286`).
pub fn check_pre_act(
    registry: &ActionCardKindRegistry,
    view: &ActionCardView,
    card_id: &ActionCardId,
    verb: &str,
    is_stopping: bool,
    is_live_root: bool,
    allows_global_remote_access: bool,
) -> PreActDecision {
    if is_stopping {
        return PreActDecision::Refused(ActionCardResult::refused(REFUSAL_CLOSING));
    }
    if !is_live_root {
        return PreActDecision::Refused(ActionCardResult::refused(REFUSAL_NOT_LIVE_ROOT));
    }
    let Some(proposal) = view.proposals.get(card_id.as_str()) else {
        return PreActDecision::Refused(ActionCardResult::refused(REFUSAL_UNKNOWN));
    };
    let kind = registry.get(&proposal.action);
    if verb == DISMISS_VERB {
        return PreActDecision::Dismiss {
            proposal: proposal.clone(),
            kind_active: kind.is_some(),
        };
    }
    let Some(kind) = kind else {
        return PreActDecision::Refused(ActionCardResult::refused(REFUSAL_UNAVAILABLE));
    };
    let Some(&policy) = kind.verbs.get(verb) else {
        return PreActDecision::Refused(ActionCardResult::refused(REFUSAL_UNAVAILABLE));
    };
    if policy.global && !allows_global_remote_access {
        return PreActDecision::Refused(ActionCardResult::refused(REFUSAL_ACCESS_DENIED));
    }
    PreActDecision::Perform {
        proposal: proposal.clone(),
        policy,
    }
}

/// Outcome of the pure dismissal decision (`index.ts:313-326`).
#[derive(Debug, Clone, PartialEq)]
pub enum DismissOutcome {
    /// Refused because reconciliation failed or the root closed during reconciliation.
    Refused(ActionCardResult),
    /// Card is already dismissed or in a non-open phase; settle with existing decision (no append).
    AlreadySettled(ActionCardDecision),
    /// Record this newly built dismissed decision and settle with it.
    RecordAndSettle(ActionCardDecision),
}

/// Decide the dismissal outcome after optional kind reconciliation (`index.ts:302-326`).
///
/// `dismissal_data` is only preserved when `kind` is active AND `details_valid` is true
/// (`index.ts:218-221`, `act.spec.ts:54-68, 151-167`).
#[allow(clippy::too_many_arguments)]
pub fn decide_dismiss(
    view: &ActionCardView,
    kind: Option<&ActionCardKindSpec>,
    proposal: &ActionCardProposal,
    details_valid: bool,
    reconcile_ok: bool,
    still_live_root: bool,
    dismissal_data: Option<ActionCardFields>,
) -> DismissOutcome {
    if kind.is_some() {
        if !reconcile_ok {
            return DismissOutcome::Refused(ActionCardResult::refused(REFUSAL_UNAVAILABLE));
        }
        if !still_live_root {
            return DismissOutcome::Refused(ActionCardResult::refused(REFUSAL_NOT_LIVE_ROOT));
        }
    }
    if let Some(decision) = view.decisions.get(proposal.card_id.as_str()) {
        let is_open = kind.is_some_and(|k| k.open_phases.iter().any(|p| p == &decision.phase));
        if decision.phase == DISMISSED_PHASE || !is_open {
            return DismissOutcome::AlreadySettled(decision.clone());
        }
    }
    let data = if kind.is_some() && details_valid {
        dismissal_data
    } else {
        None
    };
    DismissOutcome::RecordAndSettle(ActionCardDecision {
        card_id: proposal.card_id.clone(),
        action: proposal.action.clone(),
        phase: DISMISSED_PHASE.to_owned(),
        data,
    })
}

/// Gate result for a kind-owned non-dismiss verb (`index.ts:328-337`).
#[derive(Debug, Clone, PartialEq)]
pub enum PerformGate {
    /// Refused (reconciliation failed, root closed, read-only sandbox, or invalid details).
    Refused(ActionCardResult),
    /// Card was already dismissed; settle immediately without invoking the kind.
    AlreadyDismissed(ActionCardDecision),
    /// All shared checks passed; invoke the kind's verb handler.
    InvokeKind,
}

/// Decide whether a kind-owned verb may proceed after reconciliation (`index.ts:226-229, 328-337`).
pub fn decide_perform(
    view: &ActionCardView,
    policy: ActionCardVerb,
    proposal: &ActionCardProposal,
    details_valid: bool,
    reconcile_ok: bool,
    still_live_root: bool,
    sandbox_read_only: bool,
) -> PerformGate {
    if !reconcile_ok {
        return PerformGate::Refused(ActionCardResult::refused(REFUSAL_UNAVAILABLE));
    }
    if !still_live_root {
        return PerformGate::Refused(ActionCardResult::refused(REFUSAL_NOT_LIVE_ROOT));
    }
    if let Some(decision) = view.decisions.get(proposal.card_id.as_str()) {
        if decision.phase == DISMISSED_PHASE {
            return PerformGate::AlreadyDismissed(decision.clone());
        }
    }
    if policy.writes && sandbox_read_only {
        return PerformGate::Refused(ActionCardResult::refused(REFUSAL_READ_ONLY));
    }
    if !details_valid {
        return PerformGate::Refused(ActionCardResult::refused(REFUSAL_UNAVAILABLE));
    }
    PerformGate::InvokeKind
}
