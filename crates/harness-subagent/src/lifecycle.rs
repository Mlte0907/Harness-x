//! Subagent activation lifecycle state machine, contained lifecycle notifications,
//! consumed-work stop-reason mapping, and linear capacity slots.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/subagent/subagent/src/lifecycle.ts:1-115` (`LifecycleEmitter`,
//!     `createLifecycleEmitter`, `epochStopReason`)
//!   - `upstream/dsh/packages/subagent/subagent/src/activation.ts:15-100` (`ActivationPool`,
//!     `ActivationBase`)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/style.txt:36-46` (closed [`ActivationState`] enum with fail-closed
//!     transition checks making illegal lifecycle transitions unrepresentable)
//!   - `upstream/blood-guide/ownership.txt:42-48` & `AGENTS.md` §4 Invariant #4 (`#[must_use]`
//!     [`CapacitySlot`] with consuming `release(self)`)
//!   - `AGENTS.md` §4 Invariant #1 (append-only [`LifecycleLog`] recording every published edge)

use std::sync::{Arc, Mutex};

use crate::error::{SubagentError, SubagentErrorCode};
use crate::types::{SubagentRunEndInfo, SubagentRunInfo, SubagentStopReason};

/// Explicit residency lifecycle states of one managed activation (`own-design` formalizing
/// `manager.ts` & `activation.ts` closing/accepted/rollback phases).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ActivationState {
    /// Materialization admitted; not yet accepted/running.
    Starting,
    /// Published and running (accepting follow-up if local).
    Running,
    /// Closing transaction entered; admission rejected, cleanup in progress.
    Stopping,
    /// Terminal: resources released, capacity slot returned, `subagent/end` emitted.
    Settled,
    /// Terminal: startup rolled back before acceptance, resources released, capacity slot returned.
    RolledBack,
}

impl ActivationState {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Starting => "starting",
            Self::Running => "running",
            Self::Stopping => "stopping",
            Self::Settled => "settled",
            Self::RolledBack => "rolled_back",
        }
    }

    pub const fn is_terminal(self) -> bool {
        matches!(self, Self::Settled | Self::RolledBack)
    }

    /// Validate and advance the lifecycle state machine fail-closed.
    ///
    /// Legal transitions:
    /// - `Starting -> Running` (published and accepted)
    /// - `Starting -> Stopping` (cancelled/disposed during startup)
    /// - `Starting -> RolledBack` (unpublished startup rollback)
    /// - `Running -> Stopping` (settlement or explicit disposal begins)
    /// - `Stopping -> Settled` (teardown and resource release completed)
    pub fn transition(self, next: Self) -> Result<Self, SubagentError> {
        let valid = matches!(
            (self, next),
            (Self::Starting, Self::Running)
                | (Self::Starting, Self::Stopping)
                | (Self::Starting, Self::RolledBack)
                | (Self::Running, Self::Stopping)
                | (Self::Stopping, Self::Settled)
        );
        if valid {
            Ok(next)
        } else {
            Err(SubagentError::new(
                SubagentErrorCode::ActivationClosing,
                format!("legal lifecycle transition from `{}`", self.as_str()),
                format!(
                    "illegal activation lifecycle transition `{}` -> `{}`",
                    self.as_str(),
                    next.as_str()
                ),
                "harness-subagent::lifecycle::ActivationState::transition",
                "follow Starting -> Running -> Stopping -> Settled (or Starting -> RolledBack)",
            ))
        }
    }
}

/// Accounting turn-end kind consumed by [`epoch_stop_reason`] (`lifecycle.ts:82-107`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConsumedTurnEndKind {
    Completed,
    MaxTokens,
    Aborted,
    Interrupted,
    Error,
    Blocked,
    Unknown(String),
}

/// Map an epoch's consumed-work accounting onto its terminal [`SubagentStopReason`]
/// (`upstream/dsh/packages/subagent/subagent/src/lifecycle.ts:82-107`).
pub fn epoch_stop_reason(
    end_kind: Option<&ConsumedTurnEndKind>,
    dropped_unrun: bool,
) -> SubagentStopReason {
    match end_kind {
        Some(ConsumedTurnEndKind::MaxTokens) => SubagentStopReason::MaxTokens,
        Some(ConsumedTurnEndKind::Aborted | ConsumedTurnEndKind::Interrupted) => {
            SubagentStopReason::Aborted
        }
        Some(ConsumedTurnEndKind::Error) => SubagentStopReason::Error,
        Some(ConsumedTurnEndKind::Blocked) => SubagentStopReason::Refusal,
        None | Some(ConsumedTurnEndKind::Completed) => {
            if dropped_unrun {
                SubagentStopReason::Aborted
            } else {
                SubagentStopReason::Completed
            }
        }
        Some(ConsumedTurnEndKind::Unknown(_)) => SubagentStopReason::Error,
    }
}

/// Append-only lifecycle event emitted by the subagent runtime (`index.ts:116-148`, `lifecycle.ts:22-26`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SubagentLifecycleEvent {
    ProviderAdded { name: String },
    ProviderRemoved { name: String },
    Start(SubagentRunInfo),
    End(SubagentRunEndInfo),
}

type LifecycleListener = Arc<dyn Fn(&SubagentLifecycleEvent) + Send + Sync>;

/// Append-only lifecycle audit log with per-listener panic containment (`lifecycle.ts:38-61`).
#[derive(Default)]
pub struct LifecycleLog {
    events: Mutex<Vec<SubagentLifecycleEvent>>,
    listeners: Mutex<Vec<LifecycleListener>>,
    warnings: Mutex<Vec<String>>,
}

impl std::fmt::Debug for LifecycleLog {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let count = self.events.lock().map(|e| e.len()).unwrap_or(0);
        let warn_count = self.warnings.lock().map(|w| w.len()).unwrap_or(0);
        f.debug_struct("LifecycleLog")
            .field("event_count", &count)
            .field("warning_count", &warn_count)
            .finish()
    }
}

impl LifecycleLog {
    pub fn new() -> Self {
        Self::default()
    }

    /// Subscribe an observer; panics inside the listener are contained and recorded as warnings.
    pub fn subscribe<F>(&self, listener: F)
    where
        F: Fn(&SubagentLifecycleEvent) + Send + Sync + 'static,
    {
        if let Ok(mut list) = self.listeners.lock() {
            list.push(Arc::new(listener));
        }
    }

    /// Append one lifecycle event and dispatch to all listeners with independent containment.
    pub fn emit(&self, event: SubagentLifecycleEvent) {
        if let Ok(mut log) = self.events.lock() {
            log.push(event.clone());
        }
        let snapshot: Vec<LifecycleListener> = self
            .listeners
            .lock()
            .map(|l| l.clone())
            .unwrap_or_default();
        for listener in snapshot {
            let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                listener(&event);
            }));
            if outcome.is_err() {
                if let Ok(mut w) = self.warnings.lock() {
                    w.push("subagent lifecycle listener panicked (contained)".to_owned());
                }
            }
        }
    }

    /// Snapshot all recorded lifecycle events in append order.
    pub fn events(&self) -> Vec<SubagentLifecycleEvent> {
        self.events.lock().map(|e| e.clone()).unwrap_or_default()
    }

    /// Snapshot listener containment warnings.
    pub fn warnings(&self) -> Vec<String> {
        self.warnings.lock().map(|w| w.clone()).unwrap_or_default()
    }
}

/// One reserved concurrency capacity slot (`activation.ts:15-39`).
///
/// Must be explicitly released via [`CapacitySlot::release`] (Invariant #4); [`Drop`] releases
/// as a panic-unwind safety net.
#[must_use = "explicitly call `.release()` when the activation settles or rolls back"]
#[derive(Debug)]
pub struct CapacitySlot {
    id: u64,
    slots: Arc<Mutex<std::collections::BTreeSet<u64>>>,
    released: bool,
}

impl CapacitySlot {
    /// Explicitly consume this slot and return capacity to its pool.
    pub fn release(mut self) {
        self.release_inner();
    }

    fn release_inner(&mut self) {
        if self.released {
            return;
        }
        self.released = true;
        if let Ok(mut set) = self.slots.lock() {
            set.remove(&self.id);
        }
    }
}

impl Drop for CapacitySlot {
    fn drop(&mut self) {
        self.release_inner();
    }
}

/// Process-local capacity pool shared by every member of one subagent tree (`activation.ts:15-39`).
#[derive(Debug, Default, Clone)]
pub struct CapacityPool {
    next_id: Arc<Mutex<u64>>,
    slots: Arc<Mutex<std::collections::BTreeSet<u64>>>,
}

impl CapacityPool {
    pub fn new() -> Self {
        Self::default()
    }

    /// Current occupied slot count (`activation.ts:19-21`).
    pub fn running(&self) -> usize {
        self.slots.lock().map(|s| s.len()).unwrap_or(0)
    }

    /// Reserve one capacity slot or fail closed with `ACTIVATION_LIMIT_REACHED` (`activation.ts:28-38`).
    pub fn reserve(&self, capacity: usize) -> Result<CapacitySlot, SubagentError> {
        let location =
            "harness-subagent::lifecycle::CapacityPool::reserve (upstream: packages/subagent/subagent/src/activation.ts:28-38)";
        let mut set = self.slots.lock().map_err(|_| {
            SubagentError::new(
                SubagentErrorCode::ContinuationUnavailable,
                "unpoisoned capacity pool lock",
                "capacity pool lock poisoned",
                location,
                "recreate the subagent manager",
            )
        })?;
        if set.len() >= capacity {
            return Err(SubagentError::new(
                SubagentErrorCode::ActivationLimitReached,
                format!("running subagents < active child limit {capacity}"),
                format!("subagent limit reached (running={}, limit={capacity})", set.len()),
                location,
                "wait for an existing child to finish or complete this work with the current agents",
            ));
        }
        let mut next = self.next_id.lock().map_err(|_| {
            SubagentError::new(
                SubagentErrorCode::ContinuationUnavailable,
                "unpoisoned slot counter lock",
                "slot counter lock poisoned",
                location,
                "recreate the subagent manager",
            )
        })?;
        *next = next.wrapping_add(1);
        let id = *next;
        set.insert(id);
        Ok(CapacitySlot {
            id,
            slots: Arc::clone(&self.slots),
            released: false,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[test]
    fn activation_state_machine_rejects_illegal_transitions_fail_closed() {
        let s = ActivationState::Starting;
        let running = s.transition(ActivationState::Running).unwrap();
        let stopping = running.transition(ActivationState::Stopping).unwrap();
        let settled = stopping.transition(ActivationState::Settled).unwrap();
        assert!(settled.is_terminal());

        // Illegal transitions fail closed
        assert_eq!(
            ActivationState::Starting
                .transition(ActivationState::Settled)
                .unwrap_err()
                .code,
            SubagentErrorCode::ActivationClosing
        );
        assert_eq!(
            settled.transition(ActivationState::Running).unwrap_err().code,
            SubagentErrorCode::ActivationClosing
        );
        assert_eq!(
            ActivationState::RolledBack
                .transition(ActivationState::Stopping)
                .unwrap_err()
                .code,
            SubagentErrorCode::ActivationClosing
        );
        assert_eq!(
            ActivationState::Stopping
                .transition(ActivationState::Running)
                .unwrap_err()
                .code,
            SubagentErrorCode::ActivationClosing
        );

        // Legal rollback from Starting
        let rb = ActivationState::Starting
            .transition(ActivationState::RolledBack)
            .unwrap();
        assert!(rb.is_terminal());
    }

    #[test]
    fn epoch_stop_reason_and_contained_lifecycle_listeners() {
        assert_eq!(epoch_stop_reason(None, false), SubagentStopReason::Completed);
        assert_eq!(epoch_stop_reason(None, true), SubagentStopReason::Aborted);
        assert_eq!(
            epoch_stop_reason(Some(&ConsumedTurnEndKind::Error), true),
            SubagentStopReason::Error
        );
        assert_eq!(
            epoch_stop_reason(Some(&ConsumedTurnEndKind::Blocked), false),
            SubagentStopReason::Refusal
        );
        assert_eq!(
            epoch_stop_reason(Some(&ConsumedTurnEndKind::MaxTokens), false),
            SubagentStopReason::MaxTokens
        );
        assert_eq!(
            epoch_stop_reason(Some(&ConsumedTurnEndKind::Unknown("custom".to_owned())), false),
            SubagentStopReason::Error
        );

        let log = LifecycleLog::new();
        let seen = Arc::new(AtomicUsize::new(0));
        log.subscribe(|_| panic!("boom"));
        let seen_clone = Arc::clone(&seen);
        log.subscribe(move |_| {
            seen_clone.fetch_add(1, Ordering::SeqCst);
        });
        log.emit(SubagentLifecycleEvent::ProviderAdded {
            name: "mock".to_owned(),
        });
        assert_eq!(seen.load(Ordering::SeqCst), 1);
        assert_eq!(log.events().len(), 1);
        assert_eq!(log.warnings().len(), 1);
    }

    #[test]
    fn capacity_pool_enforces_limit_and_explicit_release() {
        let pool = CapacityPool::new();
        let s1 = pool.reserve(2).unwrap();
        let s2 = pool.reserve(2).unwrap();
        assert_eq!(pool.running(), 2);
        assert_eq!(
            pool.reserve(2).unwrap_err().code,
            SubagentErrorCode::ActivationLimitReached
        );
        s1.release();
        assert_eq!(pool.running(), 1);
        let s3 = pool.reserve(2).unwrap();
        s2.release();
        s3.release();
        assert_eq!(pool.running(), 0);
    }
}
