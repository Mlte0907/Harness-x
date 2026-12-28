//! Pure deterministic foreground timed-wait claim state machine (clock injected by caller).
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/interaction/user-questions/src/timed-wait.ts:1-83`
//!     (`TimedQuestionWait`, `schedule`, `attach`, `close`)
//!   - Tests mirrored: `upstream/dsh/packages/interaction/user-questions/tests/timed-wait.spec.ts:1-108`
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/effects.txt:5-23` & `AGENTS.md` §4 Invariant #3 (zero `SystemTime` /
//!     timer I/O; monotonic timestamp `now_ms: u64` is caller-injected)
//!   - `upstream/blood-guide/style.txt:36-46` (closed `TimedWaitCloseReason`, nominal `ClaimId`)
//!   - `upstream/blood-guide/traps.txt:19-28` (checked arithmetic, `MAX_CLAIMS_PER_WAIT` cap,
//!     zero panics)

use std::collections::BTreeSet;

use crate::error::{UserQuestionError, UserQuestionErrorCode};
use crate::types::MAX_CLAIMS_PER_WAIT;
use crate::validation::validate_timeout_ms;

/// Monotonic handle identifying one Client claim on a [`TimedQuestionWait`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ClaimId(u64);

impl ClaimId {
    /// Numeric claim identifier.
    pub const fn as_u64(self) -> u64 {
        self.0
    }
}

/// Terminal close reason for a [`TimedQuestionWait`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TimedWaitCloseReason {
    /// Unattended wait reached `deadline_ms` (`ASK_TIMED_OUT`).
    TimedOut,
    /// Calling Turn's parent signal aborted (`timed-wait.ts:29`).
    ParentAborted,
    /// Closed explicitly by caller (answered, failed, or service disposed).
    ClosedByCaller,
}

/// One live foreground timed wait, counted by the Host only while no answer UI holds it
/// (`timed-wait.ts:4-83`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TimedQuestionWait {
    deadline_ms: u64,
    claims: BTreeSet<ClaimId>,
    next_claim_seq: u64,
    closed: Option<TimedWaitCloseReason>,
}

impl TimedQuestionWait {
    /// Create a foreground wait starting at `now_ms` for `timeout_ms` (`timed-wait.ts:15-22`).
    ///
    /// If `parent_aborted` is already true, the wait begins closed with `ParentAborted` and
    /// schedules no timer (`timed-wait.spec.ts:91-96`).
    pub fn new(
        now_ms: u64,
        timeout_ms: u64,
        parent_aborted: bool,
    ) -> Result<Self, UserQuestionError> {
        validate_timeout_ms(timeout_ms)?;
        let deadline_ms = now_ms.checked_add(timeout_ms).ok_or_else(|| {
            UserQuestionError::new(
                UserQuestionErrorCode::LimitExceeded,
                "Timed wait deadline overflowed u64.",
                "now_ms + timeout_ms <= u64::MAX",
                "u64 overflow",
                "harness-user-questions::timed_wait::TimedQuestionWait::new (timed-wait.ts:15)",
                "use a smaller timestamp or timeout_ms",
            )
        })?;
        Ok(Self {
            deadline_ms,
            claims: BTreeSet::new(),
            next_claim_seq: 0,
            closed: parent_aborted.then_some(TimedWaitCloseReason::ParentAborted),
        })
    }

    /// Host-clock deadline used while no Client holds the wait.
    pub const fn deadline_ms(&self) -> u64 {
        self.deadline_ms
    }

    /// Whether the wait has terminated.
    pub const fn is_closed(&self) -> bool {
        self.closed.is_some()
    }

    /// Terminal close reason, if closed.
    pub const fn close_reason(&self) -> Option<TimedWaitCloseReason> {
        self.closed
    }

    /// Number of active Client UI claims holding the wait open.
    pub fn claim_count(&self) -> usize {
        self.claims.len()
    }

    /// Delay in milliseconds until the Host timer should fire, or `None` when closed or claimed
    /// (`timed-wait.ts:31-36`).
    pub fn next_timer_delay_ms(&self, now_ms: u64) -> Option<u64> {
        if self.closed.is_some() || !self.claims.is_empty() {
            return None;
        }
        Some(self.deadline_ms.saturating_sub(now_ms))
    }

    /// Advance host clock evaluation; expires an unattended wait when `now_ms >= deadline_ms`.
    ///
    /// Returns `true` if this tick closed the wait as `TimedOut`.
    pub fn tick(&mut self, now_ms: u64) -> bool {
        if self.closed.is_none() && self.claims.is_empty() && now_ms >= self.deadline_ms {
            self.closed = Some(TimedWaitCloseReason::TimedOut);
            true
        } else {
            false
        }
    }

    /// Attach one Client UI claim (`timed-wait.ts:43-67`).
    ///
    /// Returns `Ok(None)` when `stream_aborted`, the wait is already closed, or the wait is
    /// unclaimed and already past `deadline_ms` (which also closes it as `TimedOut`).
    /// Otherwise records the claim and returns `Ok(Some((claim_id, remaining_ms)))`.
    pub fn attach(
        &mut self,
        now_ms: u64,
        stream_aborted: bool,
    ) -> Result<Option<(ClaimId, u64)>, UserQuestionError> {
        let location = "harness-user-questions::timed_wait::TimedQuestionWait::attach (timed-wait.ts:43)";
        if stream_aborted || self.closed.is_some() {
            return Ok(None);
        }
        if self.claims.is_empty() && now_ms >= self.deadline_ms {
            self.closed = Some(TimedWaitCloseReason::TimedOut);
            return Ok(None);
        }
        if self.claims.len() >= MAX_CLAIMS_PER_WAIT {
            return Err(UserQuestionError::new(
                UserQuestionErrorCode::LimitExceeded,
                "Foreground wait reached MAX_CLAIMS_PER_WAIT.",
                format!("< {MAX_CLAIMS_PER_WAIT} concurrent claims"),
                format!("{} claims", self.claims.len()),
                location,
                "release closed client claims before attaching new ones",
            ));
        }
        let next_seq = self.next_claim_seq.checked_add(1).ok_or_else(|| {
            UserQuestionError::new(
                UserQuestionErrorCode::LimitExceeded,
                "Foreground wait claim counter overflowed u64.",
                "claim_seq < u64::MAX",
                "u64::MAX",
                location,
                "create a new TimedQuestionWait",
            )
        })?;
        self.next_claim_seq = next_seq;
        let id = ClaimId(next_seq);
        self.claims.insert(id);
        Ok(Some((id, self.deadline_ms.saturating_sub(now_ms))))
    }

    /// Release one Client claim (idempotent) and return the rescheduled Host timer delay
    /// (`timed-wait.ts:50-56`).
    ///
    /// When the last claim leaves after `deadline_ms`, returns `Some(0)` so the host fires
    /// immediate expiry (`timed-wait.spec.ts:30-45`).
    pub fn release(&mut self, claim_id: ClaimId, now_ms: u64) -> Option<u64> {
        self.claims.remove(&claim_id);
        self.next_timer_delay_ms(now_ms)
    }

    /// Notify that the calling Turn's parent signal aborted (`timed-wait.ts:29`).
    pub fn on_parent_aborted(&mut self) {
        if self.closed.is_none() {
            self.closed = Some(TimedWaitCloseReason::ParentAborted);
            self.claims.clear();
        }
    }

    /// Explicitly close the wait and release all claims (`timed-wait.ts:73-82`).
    pub fn close(&mut self) {
        if self.closed.is_none() {
            self.closed = Some(TimedWaitCloseReason::ClosedByCaller);
            self.claims.clear();
        }
    }
}
