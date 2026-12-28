//! Fail-closed approval request state machine (Pending / Settled / TimedOut / Cancelled) with
//! strict terminal-state rejection of late decisions and bounded request registry.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/interaction/user-approval/src/index.ts:240-346`
//!     (`request`, `decide`: turn-enclosure precondition, `approval/asked` + single
//!     `approval/decided` 1:1 audit pair, pre-abort & `'never'` policy short-circuit without
//!     pausing agent, `agent/paused` / `agent/resumed`, rogue outcome normalization, throwing
//!     answerer containment, mid-wait abort discarding late answers/rejections)
//!   - Tests mirrored:
//!     - `upstream/dsh/packages/interaction/user-approval/tests/approval.spec.ts:50-589`
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/style.txt:36-46` (closed state & settlement reason enums)
//!   - `upstream/blood-guide/effects.txt:5-23` (caller-injected `now_ms: u64` clock, zero direct
//!     I/O or ambient randomness)
//!   - `upstream/blood-guide/traps.txt:19-28` (checked deadline addition, `MAX_PENDING_REQUESTS`
//!     DoS cap, zero panics)
//!   - `docs/tasks/M2-batch23.yaml` A3 (terminal states strictly reject late decisions/ticks/aborts)

use std::collections::BTreeMap;
use std::fmt;

use harness_caps::{ApprovalOutcome, ApprovalPolicy, ApprovalRequestId};

use crate::error::{UserApprovalError, UserApprovalErrorCode};
use crate::projection::ApprovalProjectionState;
use crate::types::{
    normalize_outcome_str, AgentPauseEvent, AgentPauseId, ApprovalAuditEvent, ApprovalRequestInput,
    MAX_PENDING_REQUESTS,
};

/// Exact reason why an [`ApprovalDecisionMachine`] reached its terminal [`ApprovalOutcome`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SettlementReason {
    /// Answerer returned a valid closed [`ApprovalOutcome`].
    Answered,
    /// Session effective policy was `ApprovalPolicy::Never` (settled `Rejected` before dispatch).
    PolicyNever,
    /// No answerer claimed the request (fail-closed `Unavailable`).
    NoAnswerer,
    /// An answerer threw/errored synchronously or asynchronously (fail-closed `Unavailable`).
    AnswererError,
    /// An answerer returned a rogue non-vocabulary outcome string (normalized to `Unavailable`).
    InvalidAnswererOutcome,
    /// Caller's signal was already aborted prior to dispatch (settled `Cancelled`, no pause).
    AbortedBeforeDispatch,
    /// Caller's signal aborted synchronously while handling `agent/paused` (`Cancelled` + resumed).
    AbortedDuringPause,
    /// Caller's signal aborted mid-wait; late answers/rejections are rejected (`Cancelled`).
    AbortedMidWait,
    /// Configured deadline elapsed on the injected clock (`Unavailable`, fail-closed).
    TimedOut,
}

/// Lifecycle state of one approval request.
#[derive(Clone, PartialEq, Eq)]
pub enum ApprovalRequestStatus {
    /// Request was audited as `approval/asked`, agent was paused, and answerer chain is pending.
    Pending {
        /// Caller-injected start timestamp in milliseconds.
        started_at_ms: u64,
        /// Optional deadline timestamp (`started_at_ms + timeout_ms`, checked).
        deadline_ms: Option<u64>,
        /// Pairing id of the emitted `agent/paused` event.
        pause_id: AgentPauseId,
    },
    /// Terminal state: `approval/decided` has been emitted exactly once; every subsequent
    /// decision, error, abort, or tick is strictly rejected (`AlreadySettled`).
    Settled {
        /// Final closed outcome (`AllowedOnce` is the only grant).
        outcome: ApprovalOutcome,
        /// Structured reason explaining how settlement occurred.
        reason: SettlementReason,
    },
}

impl fmt::Debug for ApprovalRequestStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Pending {
                started_at_ms,
                deadline_ms,
                pause_id,
            } => f
                .debug_struct("ApprovalRequestStatus::Pending")
                .field("started_at_ms", started_at_ms)
                .field("deadline_ms", deadline_ms)
                .field("pause_id", pause_id)
                .finish(),
            Self::Settled { outcome, reason } => f
                .debug_struct("ApprovalRequestStatus::Settled")
                .field("outcome", outcome)
                .field("reason", reason)
                .finish(),
        }
    }
}

/// Events produced by a state transition on [`ApprovalDecisionMachine`].
#[derive(Clone, PartialEq, Eq)]
pub struct ApprovalTransition {
    /// Final outcome if this transition settled the machine (`None` while still `Pending`).
    pub outcome: Option<ApprovalOutcome>,
    /// Audit events to commit to the session log in order (`Asked`, and/or `Decided`).
    pub audit_events: Vec<ApprovalAuditEvent>,
    /// Agent pause/resume events to emit in order.
    pub pause_events: Vec<AgentPauseEvent>,
}

impl fmt::Debug for ApprovalTransition {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ApprovalTransition")
            .field("outcome", &self.outcome)
            .field("audit_events_len", &self.audit_events.len())
            .field("pause_events_len", &self.pause_events.len())
            .finish()
    }
}

/// Pure fail-closed state machine for a single approval request (`index.ts:240-346`).
///
/// Guarantees:
/// - Refuses requests outside an open turn before emitting any `approval/asked`.
/// - Emits `approval/asked` without `display_reason`, and at most one matching `approval/decided`.
/// - Pre-aborted requests (`Cancelled`) and `ApprovalPolicy::Never` (`Rejected`) settle
///   immediately without emitting `agent/paused`.
/// - Once terminal (`Settled`), every late `decide`, `decide_raw`, `on_answerer_error`,
///   `on_no_answerer`, `abort`, `on_paused_aborted`, or `tick` returns `Err(AlreadySettled)`.
/// - `is_granted()` returns `true` ONLY for `Settled { outcome: ApprovalOutcome::AllowedOnce }`.
#[derive(Clone, PartialEq, Eq)]
pub struct ApprovalDecisionMachine {
    id: ApprovalRequestId,
    status: ApprovalRequestStatus,
}

impl fmt::Debug for ApprovalDecisionMachine {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ApprovalDecisionMachine")
            .field("id_bytes", &self.id.as_str().len())
            .field("status", &self.status)
            .finish()
    }
}

impl ApprovalDecisionMachine {
    /// Begin a new approval request (`index.ts:240-306`).
    pub fn begin(
        id: ApprovalRequestId,
        req: &ApprovalRequestInput,
        projection: ApprovalProjectionState,
        configured_default: Option<ApprovalPolicy>,
        now_ms: u64,
        pause_id: AgentPauseId,
    ) -> Result<(Self, ApprovalTransition), UserApprovalError> {
        let location =
            "harness-user-approval::machine::ApprovalDecisionMachine::begin (index.ts:241)";
        if !projection.turn_open {
            return Err(UserApprovalError::new(
                UserApprovalErrorCode::OutsideOpenTurn,
                "approval.request() outside an open turn: the approval/asked + approval/decided audit pair must be turn-enclosed",
                "turn_open == true",
                "turn_open == false",
                location,
                "request approval only inside an open turn (after turn/start and before turn/end)",
            ));
        }
        req.validate()?;

        let deadline_ms = match req.timeout_ms {
            Some(ms) => Some(now_ms.checked_add(ms).ok_or_else(|| {
                UserApprovalError::new(
                    UserApprovalErrorCode::InvalidTimeout,
                    "approval deadline overflowed u64",
                    "now_ms + timeout_ms <= u64::MAX",
                    "checked_add overflow",
                    location,
                    "supply a smaller timeout_ms or valid clock timestamp",
                )
            })?),
            None => None,
        };

        // `display_reason` is intentionally omitted from audit events (`types.ts:72`).
        let asked = ApprovalAuditEvent::Asked {
            id: id.clone(),
            tool_name: req.tool_name.clone(),
            call_id: req.call_id.clone(),
            reason: req.reason.clone(),
        };

        // Pre-aborted signal settles `Cancelled` before policy or answerers, without pausing
        // (`index.ts:296`, `approval.spec.ts:582`).
        if req.pre_aborted {
            let decided = ApprovalAuditEvent::Decided {
                id: id.clone(),
                outcome: ApprovalOutcome::Cancelled,
            };
            let machine = Self {
                id,
                status: ApprovalRequestStatus::Settled {
                    outcome: ApprovalOutcome::Cancelled,
                    reason: SettlementReason::AbortedBeforeDispatch,
                },
            };
            return Ok((
                machine,
                ApprovalTransition {
                    outcome: Some(ApprovalOutcome::Cancelled),
                    audit_events: vec![asked, decided],
                    pause_events: Vec::new(),
                },
            ));
        }

        // Policy `Never` settles `Rejected` deterministically before any answerer or pause
        // (`index.ts:302`, `approval.spec.ts:403-436, 583`).
        if projection.effective_policy(configured_default) == ApprovalPolicy::Never {
            let decided = ApprovalAuditEvent::Decided {
                id: id.clone(),
                outcome: ApprovalOutcome::Rejected,
            };
            let machine = Self {
                id,
                status: ApprovalRequestStatus::Settled {
                    outcome: ApprovalOutcome::Rejected,
                    reason: SettlementReason::PolicyNever,
                },
            };
            return Ok((
                machine,
                ApprovalTransition {
                    outcome: Some(ApprovalOutcome::Rejected),
                    audit_events: vec![asked, decided],
                    pause_events: Vec::new(),
                },
            ));
        }

        let paused = AgentPauseEvent::Paused {
            id: pause_id.clone(),
        };
        let machine = Self {
            id,
            status: ApprovalRequestStatus::Pending {
                started_at_ms: now_ms,
                deadline_ms,
                pause_id,
            },
        };
        Ok((
            machine,
            ApprovalTransition {
                outcome: None,
                audit_events: vec![asked],
                pause_events: vec![paused],
            },
        ))
    }

    /// Borrow request id.
    pub fn id(&self) -> &ApprovalRequestId {
        &self.id
    }

    /// Borrow current lifecycle status.
    pub fn status(&self) -> &ApprovalRequestStatus {
        &self.status
    }

    /// Whether the machine has reached its terminal `Settled` state.
    pub const fn is_terminal(&self) -> bool {
        matches!(self.status, ApprovalRequestStatus::Settled { .. })
    }

    /// Final outcome when settled, or `None` while still pending.
    pub const fn outcome(&self) -> Option<ApprovalOutcome> {
        match self.status {
            ApprovalRequestStatus::Settled { outcome, .. } => Some(outcome),
            ApprovalRequestStatus::Pending { .. } => None,
        }
    }

    /// Strict fail-closed grant check: `true` ONLY for `Settled { outcome: AllowedOnce }`.
    pub const fn is_granted(&self) -> bool {
        matches!(
            self.status,
            ApprovalRequestStatus::Settled {
                outcome: ApprovalOutcome::AllowedOnce,
                ..
            }
        )
    }

    /// Handle synchronous abort triggered while notifying `agent/paused` (`index.ts:308`).
    pub fn on_paused_aborted(&mut self) -> Result<ApprovalTransition, UserApprovalError> {
        self.settle(
            ApprovalOutcome::Cancelled,
            SettlementReason::AbortedDuringPause,
            true,
            "harness-user-approval::machine::ApprovalDecisionMachine::on_paused_aborted (index.ts:308)",
        )
    }

    /// Apply a closed [`ApprovalOutcome`] from an answerer (`index.ts:313-324`).
    ///
    /// Rejects late decisions with [`UserApprovalErrorCode::AlreadySettled`].
    pub fn decide(
        &mut self,
        outcome: ApprovalOutcome,
    ) -> Result<ApprovalTransition, UserApprovalError> {
        self.settle(
            outcome,
            SettlementReason::Answered,
            false,
            "harness-user-approval::machine::ApprovalDecisionMachine::decide (index.ts:320)",
        )
    }

    /// Apply an untrusted raw outcome string from an answerer, normalizing non-vocabulary values
    /// fail-closed to [`ApprovalOutcome::Unavailable`] (`index.ts:55, 320`).
    ///
    /// Rejects late decisions with [`UserApprovalErrorCode::AlreadySettled`].
    pub fn decide_raw(&mut self, raw_outcome: &str) -> Result<ApprovalTransition, UserApprovalError> {
        let (outcome, valid) = normalize_outcome_str(raw_outcome);
        let reason = if valid {
            SettlementReason::Answered
        } else {
            SettlementReason::InvalidAnswererOutcome
        };
        self.settle(
            outcome,
            reason,
            false,
            "harness-user-approval::machine::ApprovalDecisionMachine::decide_raw (index.ts:320)",
        )
    }

    /// Contain an answerer throw/error as fail-closed [`ApprovalOutcome::Unavailable`] (`index.ts:323`).
    ///
    /// Rejects late errors after settlement with [`UserApprovalErrorCode::AlreadySettled`].
    pub fn on_answerer_error(&mut self) -> Result<ApprovalTransition, UserApprovalError> {
        self.settle(
            ApprovalOutcome::Unavailable,
            SettlementReason::AnswererError,
            false,
            "harness-user-approval::machine::ApprovalDecisionMachine::on_answerer_error (index.ts:323)",
        )
    }

    /// Settle fail-closed [`ApprovalOutcome::Unavailable`] when no answerer claimed the request
    /// (`index.ts:316`).
    pub fn on_no_answerer(&mut self) -> Result<ApprovalTransition, UserApprovalError> {
        self.settle(
            ApprovalOutcome::Unavailable,
            SettlementReason::NoAnswerer,
            false,
            "harness-user-approval::machine::ApprovalDecisionMachine::on_no_answerer (index.ts:316)",
        )
    }

    /// Abort a pending wait mid-flight, settling `Cancelled` and emitting `agent/resumed` with
    /// `cancelled: true` (`index.ts:327-345`).
    ///
    /// Rejects if already settled (`AlreadySettled`).
    pub fn abort(&mut self) -> Result<ApprovalTransition, UserApprovalError> {
        self.settle(
            ApprovalOutcome::Cancelled,
            SettlementReason::AbortedMidWait,
            true,
            "harness-user-approval::machine::ApprovalDecisionMachine::abort (index.ts:327)",
        )
    }

    /// Advance the injected clock to `now_ms`.
    ///
    /// - If `Pending` and `deadline_ms <= Some(now_ms)`, settles fail-closed `Unavailable`
    ///   (`SettlementReason::TimedOut`) and returns `Ok(Some(transition))`.
    /// - If `Pending` and before deadline (or untimed), returns `Ok(None)`.
    /// - If already terminal, returns `Err(AlreadySettled)`.
    pub fn tick(&mut self, now_ms: u64) -> Result<Option<ApprovalTransition>, UserApprovalError> {
        let location = "harness-user-approval::machine::ApprovalDecisionMachine::tick";
        match self.status {
            ApprovalRequestStatus::Pending {
                deadline_ms: Some(deadline),
                ..
            } if now_ms >= deadline => self
                .settle(
                    ApprovalOutcome::Unavailable,
                    SettlementReason::TimedOut,
                    true,
                    location,
                )
                .map(Some),
            ApprovalRequestStatus::Pending { .. } => Ok(None),
            ApprovalRequestStatus::Settled { .. } => Err(self.already_settled_err(location)),
        }
    }

    fn settle(
        &mut self,
        outcome: ApprovalOutcome,
        reason: SettlementReason,
        resumed_cancelled: bool,
        location: &'static str,
    ) -> Result<ApprovalTransition, UserApprovalError> {
        let pause_id = match &self.status {
            ApprovalRequestStatus::Pending { pause_id, .. } => pause_id.clone(),
            ApprovalRequestStatus::Settled { .. } => {
                return Err(self.already_settled_err(location));
            }
        };
        self.status = ApprovalRequestStatus::Settled { outcome, reason };
        Ok(ApprovalTransition {
            outcome: Some(outcome),
            audit_events: vec![ApprovalAuditEvent::Decided {
                id: self.id.clone(),
                outcome,
            }],
            pause_events: vec![AgentPauseEvent::Resumed {
                id: pause_id,
                cancelled: resumed_cancelled,
            }],
        })
    }

    fn already_settled_err(&self, location: &'static str) -> UserApprovalError {
        UserApprovalError::new(
            UserApprovalErrorCode::AlreadySettled,
            "approval request is already settled; late decision rejected",
            "Pending approval request",
            "Settled terminal approval request",
            location,
            "discard late decisions after an approval request reaches a terminal state",
        )
    }
}

/// Bounded pure-`std` approval request registry with deterministic monotonic ID generation
/// (zero ambient randomness/clock, `MAX_PENDING_REQUESTS` DoS cap).
#[derive(Clone, Default)]
pub struct ApprovalRegistry {
    next_request_seq: u64,
    next_pause_seq: u64,
    machines: BTreeMap<ApprovalRequestId, ApprovalDecisionMachine>,
}

impl fmt::Debug for ApprovalRegistry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ApprovalRegistry")
            .field("next_request_seq", &self.next_request_seq)
            .field("next_pause_seq", &self.next_pause_seq)
            .field("machines_len", &self.machines.len())
            .finish()
    }
}

impl ApprovalRegistry {
    /// Create an empty registry.
    pub fn new() -> Self {
        Self::default()
    }

    /// Number of currently pending (non-terminal) approval requests.
    pub fn pending_count(&self) -> usize {
        self.machines
            .values()
            .filter(|m| !m.is_terminal())
            .count()
    }

    /// Total tracked machines (pending + retained terminal records).
    pub fn len(&self) -> usize {
        self.machines.len()
    }

    /// Whether no requests are tracked.
    pub fn is_empty(&self) -> bool {
        self.machines.is_empty()
    }

    /// Borrow a tracked machine by id.
    pub fn get(&self, id: &ApprovalRequestId) -> Option<&ApprovalDecisionMachine> {
        self.machines.get(id)
    }

    /// Begin a new approval request, minting deterministic monotonic request/pause IDs.
    pub fn begin_request(
        &mut self,
        req: &ApprovalRequestInput,
        projection: ApprovalProjectionState,
        configured_default: Option<ApprovalPolicy>,
        now_ms: u64,
    ) -> Result<(ApprovalRequestId, ApprovalTransition), UserApprovalError> {
        let location = "harness-user-approval::machine::ApprovalRegistry::begin_request";
        if self.machines.len() >= MAX_PENDING_REQUESTS {
            return Err(UserApprovalError::new(
                UserApprovalErrorCode::LimitExceeded,
                "ApprovalRegistry reached MAX_PENDING_REQUESTS",
                format!("< {MAX_PENDING_REQUESTS} tracked requests"),
                format!("{} tracked requests", self.machines.len()),
                location,
                "prune settled requests before creating more",
            ));
        }
        let next_req = self.next_request_seq.checked_add(1).ok_or_else(|| {
            UserApprovalError::new(
                UserApprovalErrorCode::LimitExceeded,
                "approval request sequence overflowed u64",
                "request seq < u64::MAX",
                "u64 overflow",
                location,
                "reset or rotate approval registry",
            )
        })?;
        let next_pause = self.next_pause_seq.checked_add(1).ok_or_else(|| {
            UserApprovalError::new(
                UserApprovalErrorCode::LimitExceeded,
                "approval pause sequence overflowed u64",
                "pause seq < u64::MAX",
                "u64 overflow",
                location,
                "reset or rotate approval registry",
            )
        })?;

        let req_id = ApprovalRequestId::new(format!("approval-req-{next_req}")).map_err(|_| {
            UserApprovalError::new(
                UserApprovalErrorCode::InvalidRequest,
                "failed to construct ApprovalRequestId",
                "non-empty ApprovalRequestId",
                "invalid id",
                location,
                "supply valid id prefix",
            )
        })?;
        let pause_id = AgentPauseId::new(format!("approval-pause-{next_pause}"))?;

        let (machine, transition) = ApprovalDecisionMachine::begin(
            req_id.clone(),
            req,
            projection,
            configured_default,
            now_ms,
            pause_id,
        )?;
        self.next_request_seq = next_req;
        self.next_pause_seq = next_pause;
        self.machines.insert(req_id.clone(), machine);
        Ok((req_id, transition))
    }

    /// Submit a decision for `id`, rejecting unknown or already-settled requests.
    pub fn decide(
        &mut self,
        id: &ApprovalRequestId,
        outcome: ApprovalOutcome,
    ) -> Result<ApprovalTransition, UserApprovalError> {
        self.get_mut_or_err(id)?.decide(outcome)
    }

    /// Submit a raw outcome string for `id`, normalizing rogue strings fail-closed.
    pub fn decide_raw(
        &mut self,
        id: &ApprovalRequestId,
        raw_outcome: &str,
    ) -> Result<ApprovalTransition, UserApprovalError> {
        self.get_mut_or_err(id)?.decide_raw(raw_outcome)
    }

    /// Abort a pending request by `id`.
    pub fn abort(&mut self, id: &ApprovalRequestId) -> Result<ApprovalTransition, UserApprovalError> {
        self.get_mut_or_err(id)?.abort()
    }

    /// Tick all currently pending timed requests at `now_ms`, settling expired ones fail-closed.
    pub fn tick_all(&mut self, now_ms: u64) -> Vec<(ApprovalRequestId, ApprovalTransition)> {
        let mut expired = Vec::new();
        for (id, machine) in &mut self.machines {
            if !machine.is_terminal() {
                if let Ok(Some(tr)) = machine.tick(now_ms) {
                    expired.push((id.clone(), tr));
                }
            }
        }
        expired
    }

    /// Remove settled terminal entries to free capacity, returning how many were pruned.
    pub fn prune_settled(&mut self) -> usize {
        let before = self.machines.len();
        self.machines.retain(|_, m| !m.is_terminal());
        before.saturating_sub(self.machines.len())
    }

    fn get_mut_or_err(
        &mut self,
        id: &ApprovalRequestId,
    ) -> Result<&mut ApprovalDecisionMachine, UserApprovalError> {
        self.machines.get_mut(id).ok_or_else(|| {
            UserApprovalError::new(
                UserApprovalErrorCode::UnknownRequest,
                "unknown approval request id",
                "registered ApprovalRequestId",
                format!("unknown id (<{} bytes>)", id.as_str().len()),
                "harness-user-approval::machine::ApprovalRegistry::get_mut_or_err",
                "pass an id returned by ApprovalRegistry::begin_request",
            )
        })
    }
}
