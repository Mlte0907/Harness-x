//! Pure deterministic blocking question deadline state machine (clock injected by caller).
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/interaction/user-questions/src/question-deadline.ts:1-62`
//!     (`QuestionDeadline`, `checkExpiry`, `hold`, `watch`, `close`)
//!   - Tests mirrored: `upstream/dsh/packages/interaction/user-questions/tests/question-deadline.spec.ts:1-51`
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/effects.txt:5-23` & `AGENTS.md` §4 Invariant #3 (zero `SystemTime` /
//!     timer I/O; monotonic timestamp `now_ms: u64` is caller-injected)
//!   - `upstream/blood-guide/style.txt:36-46` (closed enums `DeadlineState`, `DeadlineCloseReason`)
//!   - `upstream/blood-guide/traps.txt:19-28` (checked deadline addition, saturating remaining math)

use crate::error::{UserQuestionError, UserQuestionErrorCode};
use crate::types::QuestionTimeoutEvent;
use crate::validation::validate_timeout_ms;

/// Why a [`QuestionDeadline`] ended (`question-deadline.ts:55-60`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DeadlineCloseReason {
    /// Deadline reached `expires_at_ms` while unheld.
    Expired,
    /// Explicitly closed by caller (answered, aborted, or service disposed).
    ClosedByCaller,
}

/// Lifecycle state of a blocking [`QuestionDeadline`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DeadlineState {
    /// Active countdown toward `expires_at_ms`.
    Open,
    /// Expiry permanently disabled via `hold`; still open until answered/closed.
    Held,
    /// Terminal closed state.
    Closed(DeadlineCloseReason),
}

/// Pure Host deadline for one blocking user question (`question-deadline.ts:6-62`).
///
/// Observing it never pauses the timer; holding permanently disables expiry without ending
/// the question.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuestionDeadline {
    expires_at_ms: u64,
    state: DeadlineState,
}

impl QuestionDeadline {
    /// Start a new deadline at caller-supplied `now_ms` with validated positive `timeout_ms`
    /// (`question-deadline.ts:15-18`).
    pub fn new(now_ms: u64, timeout_ms: u64) -> Result<Self, UserQuestionError> {
        validate_timeout_ms(timeout_ms)?;
        let expires_at_ms = now_ms.checked_add(timeout_ms).ok_or_else(|| {
            UserQuestionError::new(
                UserQuestionErrorCode::LimitExceeded,
                "Deadline timestamp overflowed u64.",
                "now_ms + timeout_ms <= u64::MAX",
                "u64 overflow",
                "harness-user-questions::deadline::QuestionDeadline::new (question-deadline.ts:16)",
                "use a smaller timestamp or timeout_ms",
            )
        })?;
        Ok(Self {
            expires_at_ms,
            state: DeadlineState::Open,
        })
    }

    /// Host-clock expiration timestamp in milliseconds.
    pub const fn expires_at_ms(&self) -> u64 {
        self.expires_at_ms
    }

    /// Current lifecycle state.
    pub const fn state(&self) -> DeadlineState {
        self.state
    }

    /// Whether the deadline has terminated (expired or closed).
    pub const fn is_closed(&self) -> bool {
        matches!(self.state, DeadlineState::Closed(_))
    }

    /// Check the deadline even when the host timer callback was delayed (`question-deadline.ts:21-23`).
    ///
    /// Returns `true` if this check transitioned the deadline to `Closed(Expired)`.
    pub fn check_expiry(&mut self, now_ms: u64) -> bool {
        if self.state == DeadlineState::Open && now_ms >= self.expires_at_ms {
            self.state = DeadlineState::Closed(DeadlineCloseReason::Expired);
            true
        } else {
            false
        }
    }

    /// Permanently disable expiry for a live request (`question-deadline.ts:29-35`).
    ///
    /// Checks expiry first so a hold arriving at or after `expires_at_ms` is refused even before
    /// a host timer fires (`question-deadline.spec.ts:43-49`). Idempotent while `Held`.
    pub fn hold(&mut self, now_ms: u64) -> bool {
        self.check_expiry(now_ms);
        match self.state {
            DeadlineState::Closed(_) => false,
            DeadlineState::Open => {
                self.state = DeadlineState::Held;
                true
            }
            DeadlineState::Held => true,
        }
    }

    /// Compute the initial snapshot frame for a `watchTimeout` observer (`question-deadline.ts:42-52`).
    ///
    /// Returns `None` if `observer_aborted` or the deadline is already expired/closed.
    pub fn watch_snapshot(
        &mut self,
        now_ms: u64,
        observer_aborted: bool,
    ) -> Option<QuestionTimeoutEvent> {
        self.check_expiry(now_ms);
        if observer_aborted || self.is_closed() {
            return None;
        }
        match self.state {
            DeadlineState::Open => Some(QuestionTimeoutEvent::RemainingMs(
                self.expires_at_ms.saturating_sub(now_ms),
            )),
            DeadlineState::Held => Some(QuestionTimeoutEvent::Held),
            DeadlineState::Closed(_) => None,
        }
    }

    /// Next host timer delay in milliseconds, or `None` when held or closed.
    pub const fn next_timer_delay_ms(&self, now_ms: u64) -> Option<u64> {
        match self.state {
            DeadlineState::Open => Some(self.expires_at_ms.saturating_sub(now_ms)),
            DeadlineState::Held | DeadlineState::Closed(_) => None,
        }
    }

    /// End the request and its observers (`question-deadline.ts:58-61`).
    pub fn close(&mut self) {
        if !self.is_closed() {
            self.state = DeadlineState::Closed(DeadlineCloseReason::ClosedByCaller);
        }
    }
}
