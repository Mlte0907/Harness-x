//! Agent loop inbox subset: `next-turn` and `next-step` queues with duplicate-ID guard and
//! busy-safe thread-safe handle.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/core/agent/src/types.ts:40-46` (`InboxTarget`, `InboxState`)
//!   - `upstream/dsh/packages/core/agent-loop/src/inbox.ts:46-260` (`spliceQueue` duplicate-id
//!     rejection, `clear()` clearing `next-step` before `next-turn`, `claim()` draining all
//!     `next-step` plus one `next-turn`)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/style.txt:36-46` (discriminated `InboxTarget` enum)
//!   - `docs/blood-design.md` §2 (zero ambient I/O)
//! - **Own design (`own-design`)**:
//!   - In-memory `AgentInbox` + cloneable `InboxHandle` (`Arc<Mutex<AgentInbox>>`) so user
//!     follow-ups and steering messages can enqueue while the loop is busy without blocking or
//!     dropping (durable `agent/inbox/spliced` session projection deferred; see `known_differences`).

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

use harness_llm::{Message, Role};
use harness_types::{ErrorCode, HarnessError, MessageId};

/// Target queue for pending agent input, aligned with DSH `InboxTarget`
/// (`upstream/dsh/packages/core/agent/src/types.ts:40`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum InboxTarget {
    /// Queued for its own upcoming turn (`'next-turn'`).
    NextTurn,
    /// Queued for the nearest step boundary inside an active or new turn (`'next-step'`).
    NextStep,
}

/// Pending-message inbox holding `next_turn` and `next_step` FIFO queues.
///
/// Mirrors core queue semantics of `ReactLoopInbox`
/// (`upstream/dsh/packages/core/agent-loop/src/inbox.ts:144-260`).
#[derive(Debug, Default, Clone)]
pub struct AgentInbox {
    next_turn: VecDeque<Message>,
    next_step: VecDeque<Message>,
}

impl AgentInbox {
    /// Create an empty [`AgentInbox`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Whether either queue holds pending messages (`inbox.ts:187-190`).
    pub fn has_pending(&self) -> bool {
        !self.next_turn.is_empty() || !self.next_step.is_empty()
    }

    /// Total number of queued messages across both targets.
    pub fn len(&self) -> usize {
        self.next_turn.len() + self.next_step.len()
    }

    /// Returns `true` when both queues are empty.
    pub fn is_empty(&self) -> bool {
        !self.has_pending()
    }

    /// Snapshot pending `next-turn` messages in FIFO order.
    pub fn next_turn(&self) -> Vec<Message> {
        self.next_turn.iter().cloned().collect()
    }

    /// Snapshot pending `next-step` messages in FIFO order.
    pub fn next_step(&self) -> Vec<Message> {
        self.next_step.iter().cloned().collect()
    }

    /// Append one user message to `target`, rejecting duplicate pending `MessageId`s
    /// (`inbox.ts:53-55`).
    pub fn append(&mut self, target: InboxTarget, message: Message) -> Result<(), HarnessError> {
        self.validate_insert(&message)?;
        match target {
            InboxTarget::NextTurn => self.next_turn.push_back(message),
            InboxTarget::NextStep => self.next_step.push_back(message),
        }
        Ok(())
    }

    /// Prepend one user message to the head of `target`.
    pub fn prepend(&mut self, target: InboxTarget, message: Message) -> Result<(), HarnessError> {
        self.validate_insert(&message)?;
        match target {
            InboxTarget::NextTurn => self.next_turn.push_front(message),
            InboxTarget::NextStep => self.next_step.push_front(message),
        }
        Ok(())
    }

    /// Convenience for queuing a follow-up turn (`InboxTarget::NextTurn`).
    pub fn followup(&mut self, message: Message) -> Result<(), HarnessError> {
        self.append(InboxTarget::NextTurn, message)
    }

    /// Convenience for queuing steering for the next step (`InboxTarget::NextStep`).
    pub fn steer(&mut self, message: Message) -> Result<(), HarnessError> {
        self.append(InboxTarget::NextStep, message)
    }

    /// Remove one pending message by `MessageId` from either queue (`inbox.ts:244-249`).
    pub fn remove(&mut self, id: &MessageId) -> bool {
        if let Some(pos) = self.next_step.iter().position(|m| &m.id == id) {
            self.next_step.remove(pos);
            return true;
        }
        if let Some(pos) = self.next_turn.iter().position(|m| &m.id == id) {
            self.next_turn.remove(pos);
            return true;
        }
        false
    }

    /// Clear all pending input, draining `next-step` before `next-turn` (`inbox.ts:192-196`).
    pub fn clear(&mut self) -> Vec<Message> {
        let mut removed = Vec::with_capacity(self.len());
        removed.extend(self.next_step.drain(..));
        removed.extend(self.next_turn.drain(..));
        removed
    }

    /// Claim the batch for a step boundary (`inbox.ts:206-210`):
    /// drains ALL `next-step` messages, and when `target == InboxTarget::NextTurn` also pops the
    /// front `next-turn` message (if any).
    pub fn claim(&mut self, target: InboxTarget) -> Vec<Message> {
        let mut claimed: Vec<Message> = self.next_step.drain(..).collect();
        if target == InboxTarget::NextTurn {
            if let Some(msg) = self.next_turn.pop_front() {
                claimed.push(msg);
            }
        }
        claimed
    }

    fn validate_insert(&self, message: &Message) -> Result<(), HarnessError> {
        if message.role != Role::User {
            return Err(HarnessError::new(
                ErrorCode::InvalidInput,
                "user-role message for AgentInbox",
                format!("role={}", message.role),
                "harness-core::agent_loop::inbox::AgentInbox::validate_insert",
                "construct inbox entries via `Message::user(...)` or `Message::user_blocks(...)`",
            ));
        }
        let dup = self.next_turn.iter().any(|m| m.id == message.id)
            || self.next_step.iter().any(|m| m.id == message.id);
        if dup {
            return Err(HarnessError::new(
                ErrorCode::InvalidInput,
                format!("unique pending MessageId `{}`", message.id),
                format!("message \"{}\" is already pending in inbox", message.id),
                "harness-core::agent_loop::inbox::AgentInbox::validate_insert (upstream: packages/core/agent-loop/src/inbox.ts:53)",
                "assign a fresh MessageId for each queued message",
            ));
        }
        Ok(())
    }
}

/// Thread-safe, cloneable handle to an [`AgentInbox`] allowing callers, hooks, or tools to queue
/// messages while the agent loop is busy (`own-design`).
#[derive(Debug, Clone, Default)]
pub struct InboxHandle {
    inner: Arc<Mutex<AgentInbox>>,
}

impl InboxHandle {
    /// Create a fresh empty [`InboxHandle`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Queue a message onto `target`.
    pub fn enqueue(&self, target: InboxTarget, message: Message) -> Result<(), HarnessError> {
        self.inner
            .lock()
            .expect("InboxHandle mutex poisoned")
            .append(target, message)
    }

    /// Queue a follow-up message for the next turn.
    pub fn followup(&self, message: Message) -> Result<(), HarnessError> {
        self.enqueue(InboxTarget::NextTurn, message)
    }

    /// Queue a steering message for the next step.
    pub fn steer(&self, message: Message) -> Result<(), HarnessError> {
        self.enqueue(InboxTarget::NextStep, message)
    }

    /// Prepend a message to `target`.
    pub fn prepend(&self, target: InboxTarget, message: Message) -> Result<(), HarnessError> {
        self.inner
            .lock()
            .expect("InboxHandle mutex poisoned")
            .prepend(target, message)
    }

    /// Remove a pending message by id.
    pub fn remove(&self, id: &MessageId) -> bool {
        self.inner
            .lock()
            .expect("InboxHandle mutex poisoned")
            .remove(id)
    }

    /// Clear all pending input.
    pub fn clear(&self) -> Vec<Message> {
        self.inner
            .lock()
            .expect("InboxHandle mutex poisoned")
            .clear()
    }

    /// Claim the next batch for `target`.
    pub fn claim(&self, target: InboxTarget) -> Vec<Message> {
        self.inner
            .lock()
            .expect("InboxHandle mutex poisoned")
            .claim(target)
    }

    /// Whether any messages remain pending.
    pub fn has_pending(&self) -> bool {
        self.inner
            .lock()
            .expect("InboxHandle mutex poisoned")
            .has_pending()
    }

    /// Total queued messages.
    pub fn len(&self) -> usize {
        self.inner
            .lock()
            .expect("InboxHandle mutex poisoned")
            .len()
    }

    /// Returns `true` when empty.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Snapshot pending `next-turn` messages.
    pub fn next_turn(&self) -> Vec<Message> {
        self.inner
            .lock()
            .expect("InboxHandle mutex poisoned")
            .next_turn()
    }

    /// Snapshot pending `next-step` messages.
    pub fn next_step(&self) -> Vec<Message> {
        self.inner
            .lock()
            .expect("InboxHandle mutex poisoned")
            .next_step()
    }
}
