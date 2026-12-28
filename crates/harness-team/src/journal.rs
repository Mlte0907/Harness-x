//! Append-only per-Lead Team journal with explicit consuming transactions and durability hooks.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/team/agent-team/src/journal.ts:1-76` (`TeamJournal`, `state`,
//!     `transact`, `appendAndFlush`)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `AGENTS.md` §4 Invariant #1 (append-only event log as single source of truth; incremental
//!     projection always matches full replay)
//!   - `upstream/blood-guide/ownership.txt:42-48` & `AGENTS.md` §4 Invariant #4 (`#[must_use]`
//!     [`TeamTransaction`] with consuming `commit(self)` / `abort(self)`)

use std::sync::Arc;

use harness_types::SessionId;

use crate::error::{TeamError, TeamErrorCode};
use crate::projection::{
    apply_projection_event, empty_team_state, replay_team_events, team_projection_view,
    TeamProjectionState,
};
use crate::types::{TeamEvent, TeamId, TeamProjection, TeamTaskSnapshot, TEAM_EVENT_VERSION};

/// Injected durability flush barrier (`journal.ts:62-75`, pure/mockable without direct I/O).
pub trait TeamDurabilityHook: Send + Sync {
    /// Flush pending events for `root_id`. Returns `Ok(true)` when a durability listener confirmed
    /// persistence, `Ok(false)` when no listener participated, or `Err(reason)` on flush failure.
    fn flush(&self, root_id: &SessionId) -> Result<bool, String>;
}

/// Default in-memory durability hook that always confirms persistence.
#[derive(Debug, Default)]
pub struct InMemoryDurability;

impl TeamDurabilityHook for InMemoryDurability {
    fn flush(&self, _root_id: &SessionId) -> Result<bool, String> {
        Ok(true)
    }
}

/// Staged mutation inside a [`TeamTransaction`].
#[derive(Debug, Clone)]
enum StagedOp {
    Mode(bool),
    Task(TeamTaskSnapshot),
}

/// Explicit consuming transaction over a [`TeamJournal`] (Invariant #4).
///
/// Must be finalized with [`TeamTransaction::commit`] or rolled back with [`TeamTransaction::abort`].
#[must_use = "explicitly call `.commit()` or `.abort()` on TeamTransaction"]
pub struct TeamTransaction<'a> {
    journal: &'a mut TeamJournal,
    staged: Vec<StagedOp>,
}

impl<'a> TeamTransaction<'a> {
    /// Inspect the current validated state before staging mutations.
    pub fn state(&self) -> Result<&TeamProjectionState, TeamError> {
        self.journal.state()
    }

    /// Stage a `team/mode` toggle.
    pub fn stage_mode(&mut self, enabled: bool) {
        self.staged.push(StagedOp::Mode(enabled));
    }

    /// Stage a `team/task` snapshot append.
    pub fn stage_task(&mut self, task: TeamTaskSnapshot) {
        self.staged.push(StagedOp::Task(task));
    }

    /// Explicitly commit all staged events to the append-only journal and flush once (`journal.ts:62-75`).
    ///
    /// All staged operations are validated for sequence overflow before any mutation, appended
    /// together as a single batch, and flushed once. If durability flush fails or is unconfirmed,
    /// `TEAM_TASK_PERSISTENCE_UNCONFIRMED` is returned and the entire batch (never a partial subset
    /// of staged operations) remains visible in the in-memory journal/projection, matching DSH
    /// append-before-flush semantics (`journal.ts:62-75`).
    pub fn commit(mut self) -> Result<(), TeamError> {
        let ops = std::mem::take(&mut self.staged);
        if ops.is_empty() {
            return Ok(());
        }
        self.journal.commit_batch(ops)
    }

    /// Explicitly abort this transaction without appending any events.
    pub fn abort(mut self) {
        self.staged.clear();
    }
}

/// Append-only per-Lead Team journal owning event history and incremental projection (`journal.ts:15-76`).
pub struct TeamJournal {
    root_id: SessionId,
    inherited_event_count: u64,
    next_seq: u64,
    events: Vec<TeamEvent>,
    projection: TeamProjectionState,
    durability: Arc<dyn TeamDurabilityHook>,
}

impl std::fmt::Debug for TeamJournal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TeamJournal")
            .field("root_id", &self.root_id)
            .field("event_count", &self.events.len())
            .field("enabled", &self.projection.enabled)
            .field("task_count", &self.projection.tasks.len())
            .field("has_failure", &self.projection.failure.is_some())
            .finish()
    }
}

impl TeamJournal {
    /// Create a fresh append-only journal for `root_id` with default in-memory durability.
    pub fn new(root_id: SessionId) -> Self {
        Self::with_durability(root_id, 0, Arc::new(InMemoryDurability))
    }

    /// Create a journal with explicit `inherited_event_count` and custom [`TeamDurabilityHook`].
    pub fn with_durability(
        root_id: SessionId,
        inherited_event_count: u64,
        durability: Arc<dyn TeamDurabilityHook>,
    ) -> Self {
        let projection = empty_team_state(&root_id, inherited_event_count);
        Self {
            root_id,
            inherited_event_count,
            next_seq: inherited_event_count,
            events: Vec::new(),
            projection,
            durability,
        }
    }

    /// Root Session identity owning this journal.
    pub fn root_id(&self) -> &SessionId {
        &self.root_id
    }

    /// Begin an explicit consuming [`TeamTransaction`].
    pub fn begin_transaction(&mut self) -> TeamTransaction<'_> {
        TeamTransaction {
            journal: self,
            staged: Vec::new(),
        }
    }

    /// Read authoritative Team state or fail closed with `TEAM_STATE_CORRUPT` (`journal.ts:32-36`).
    pub fn state(&self) -> Result<&TeamProjectionState, TeamError> {
        if let Some(ref failure) = self.projection.failure {
            return Err(TeamError::new(
                TeamErrorCode::TeamStateCorrupt,
                "valid Team projection state",
                failure.clone(),
                "harness-team::journal::TeamJournal::state (upstream: packages/team/agent-team/src/journal.ts:32-36)",
                "inspect the Lead Session log for malformed or non-contiguous Team events",
            ));
        }
        Ok(&self.projection)
    }

    /// Raw projection state (including any latched `failure`).
    pub fn raw_projection_state(&self) -> &TeamProjectionState {
        &self.projection
    }

    /// Durable client projection view (`projection.ts:185-197`).
    pub fn projection_view(&self) -> TeamProjection {
        team_projection_view(&self.projection)
    }

    /// Borrow the complete append-only event log.
    pub fn events(&self) -> &[TeamEvent] {
        &self.events
    }

    /// Reconstruct [`TeamProjectionState`] from scratch by replaying all logged events.
    pub fn replay(&self) -> TeamProjectionState {
        replay_team_events(&self.root_id, self.inherited_event_count, &self.events)
    }

    /// Append a `team/mode` event (if changed) and flush (`agent-team/src/index.ts:115-116`).
    pub fn append_and_flush_mode(&mut self, enabled: bool) -> Result<(), TeamError> {
        self.commit_batch(vec![StagedOp::Mode(enabled)])
    }

    /// Append one task snapshot and flush (`journal.ts:62-75`).
    ///
    /// Matches upstream semantics: the event is appended before flush so if durability fails,
    /// `TEAM_TASK_PERSISTENCE_UNCONFIRMED` signals callers to re-read before retrying.
    pub fn append_and_flush_task(&mut self, task: TeamTaskSnapshot) -> Result<(), TeamError> {
        self.commit_batch(vec![StagedOp::Task(task)])
    }

    fn commit_batch(&mut self, ops: Vec<StagedOp>) -> Result<(), TeamError> {
        // Pre-compute how many events will actually be emitted and verify checked_add overflow
        // before mutating either `events` or `projection` (fail-closed, zero partial state).
        let mut simulated_enabled = self.projection.enabled == Some(true);
        let mut events_needed: u64 = 0;
        for op in &ops {
            match op {
                StagedOp::Mode(enabled) => {
                    if simulated_enabled != *enabled {
                        events_needed = events_needed.checked_add(1).ok_or_else(seq_overflow_err)?;
                        simulated_enabled = *enabled;
                    }
                }
                StagedOp::Task(_) => {
                    events_needed = events_needed.checked_add(1).ok_or_else(seq_overflow_err)?;
                }
            }
        }
        if self.next_seq.checked_add(events_needed).is_none() {
            return Err(seq_overflow_err());
        }

        let mut last_task_meta: Option<(String, u64)> = None;
        for op in ops {
            match op {
                StagedOp::Mode(enabled) => {
                    let currently_enabled = self.projection.enabled == Some(true);
                    if currently_enabled != enabled {
                        let seq = self.next_seq;
                        self.next_seq = self.next_seq.checked_add(1).ok_or_else(seq_overflow_err)?;
                        let event = TeamEvent::Mode { seq, enabled };
                        self.projection = apply_projection_event(&self.projection, &event);
                        self.events.push(event);
                    }
                }
                StagedOp::Task(task) => {
                    last_task_meta = Some((task.id.as_str().to_owned(), task.revision));
                    let seq = self.next_seq;
                    self.next_seq = self.next_seq.checked_add(1).ok_or_else(seq_overflow_err)?;
                    let event = TeamEvent::Task {
                        seq,
                        version: TEAM_EVENT_VERSION,
                        team_id: TeamId::from_session(&self.root_id),
                        task,
                    };
                    self.projection = apply_projection_event(&self.projection, &event);
                    self.events.push(event);
                }
            }
        }
        self.flush_or_unconfirmed(
            last_task_meta
                .as_ref()
                .map(|(id, rev)| (id.as_str(), *rev)),
        )
    }

    /// Append a raw historical/external event directly (for replay & corruption testing).
    pub fn append_raw_event(&mut self, event: TeamEvent) {
        if event.seq() >= self.next_seq {
            self.next_seq = event.seq().saturating_add(1);
        }
        self.projection = apply_projection_event(&self.projection, &event);
        self.events.push(event);
    }

    fn flush_or_unconfirmed(&self, task_meta: Option<(&str, u64)>) -> Result<(), TeamError> {
        let location =
            "harness-team::journal::TeamJournal::append_and_flush (upstream: packages/team/agent-team/src/journal.ts:62-75)";
        match self.durability.flush(&self.root_id) {
            Ok(true) => Ok(()),
            Ok(false) => Err(TeamError::new(
                TeamErrorCode::TeamTaskPersistenceUnconfirmed,
                "session durability listener participating in flush",
                match task_meta {
                    Some((id, rev)) => format!(
                        "task \"{id}\" revision {rev} is visible, but persistence was not confirmed (no durability listener)"
                    ),
                    None => "team mode change is visible, but persistence was not confirmed (no durability listener)".to_owned(),
                },
                location,
                "read current task state before retrying",
            )),
            Err(reason) => Err(TeamError::new(
                TeamErrorCode::TeamTaskPersistenceUnconfirmed,
                "successful durability flush",
                match task_meta {
                    Some((id, rev)) => format!(
                        "task \"{id}\" revision {rev} is visible, but flush failed: {reason}"
                    ),
                    None => format!("team mode flush failed: {reason}"),
                },
                location,
                "read current task state before retrying",
            )),
        }
    }
}

fn seq_overflow_err() -> TeamError {
    TeamError::new(
        TeamErrorCode::TeamStateCorrupt,
        "journal sequence number within u64::MAX",
        "TeamJournal next_seq overflowed u64::MAX",
        "harness-team::journal::TeamJournal::commit_batch",
        "start a fresh Team session log before sequence space is exhausted",
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{TeamTaskId, TeamTaskStatus};

    struct FailingDurability;

    impl TeamDurabilityHook for FailingDurability {
        fn flush(&self, _root_id: &SessionId) -> Result<bool, String> {
            Ok(false)
        }
    }

    #[test]
    fn journal_transaction_commit_abort_replay_and_unconfirmed_flush() {
        let root = SessionId::new("lead-1").unwrap();
        let mut journal = TeamJournal::new(root.clone());

        // Aborted transaction appends nothing
        {
            let mut tx = journal.begin_transaction();
            tx.stage_mode(true);
            tx.abort();
        }
        assert!(journal.events().is_empty());

        // Committed transaction updates incremental projection identically to full replay
        let task = TeamTaskSnapshot {
            id: TeamTaskId::new("task-1").unwrap(),
            revision: 1,
            subject: "build".to_owned(),
            description: "compile crate".to_owned(),
            status: TeamTaskStatus::Pending,
            owner_id: None,
            owner_name: None,
            blocked_by: Vec::new(),
            write_scopes: vec!["crates/harness-team".to_owned()],
        };
        {
            let mut tx = journal.begin_transaction();
            tx.stage_mode(true);
            tx.stage_task(task.clone());
            tx.commit().unwrap();
        }
        assert_eq!(journal.events().len(), 2);
        assert_eq!(journal.raw_projection_state(), &journal.replay());

        // Failing durability hook reports TEAM_TASK_PERSISTENCE_UNCONFIRMED while preserving log visibility
        let mut flaky = TeamJournal::with_durability(root, 0, Arc::new(FailingDurability));
        let err = flaky.append_and_flush_task(task).unwrap_err();
        assert_eq!(err.code, TeamErrorCode::TeamTaskPersistenceUnconfirmed);
        assert_eq!(flaky.events().len(), 1);
        assert_eq!(flaky.raw_projection_state(), &flaky.replay());
    }

    struct CountingDurability {
        flushes: std::sync::atomic::AtomicUsize,
        result: Result<bool, String>,
    }

    impl TeamDurabilityHook for CountingDurability {
        fn flush(&self, _root_id: &SessionId) -> Result<bool, String> {
            self.flushes
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            self.result.clone()
        }
    }

    #[test]
    fn a3_multi_staged_tx_flushes_once_and_no_partial_visibility_on_flush_failure() {
        let root = SessionId::new("lead-a3").unwrap();
        let ok_hook = Arc::new(CountingDurability {
            flushes: std::sync::atomic::AtomicUsize::new(0),
            result: Ok(true),
        });
        let mut journal = TeamJournal::with_durability(root.clone(), 0, Arc::clone(&ok_hook) as Arc<dyn TeamDurabilityHook>);
        let task1 = TeamTaskSnapshot {
            id: TeamTaskId::new("task-1").unwrap(),
            revision: 1,
            subject: "one".to_owned(),
            description: "first".to_owned(),
            status: TeamTaskStatus::Pending,
            owner_id: None,
            owner_name: None,
            blocked_by: Vec::new(),
            write_scopes: Vec::new(),
        };
        let task2 = TeamTaskSnapshot {
            id: TeamTaskId::new("task-2").unwrap(),
            revision: 1,
            subject: "two".to_owned(),
            description: "second".to_owned(),
            status: TeamTaskStatus::Pending,
            owner_id: None,
            owner_name: None,
            blocked_by: Vec::new(),
            write_scopes: Vec::new(),
        };
        {
            let mut tx = journal.begin_transaction();
            tx.stage_mode(true);
            tx.stage_task(task1.clone());
            tx.stage_task(task2.clone());
            tx.commit().unwrap();
        }
        // Multiple staged ops must flush exactly once
        assert_eq!(
            ok_hook.flushes.load(std::sync::atomic::Ordering::SeqCst),
            1
        );
        assert_eq!(journal.events().len(), 3);
        assert_eq!(journal.raw_projection_state(), &journal.replay());

        // On flush failure, still flushes once and appends the full batch together (never partial)
        let fail_hook = Arc::new(CountingDurability {
            flushes: std::sync::atomic::AtomicUsize::new(0),
            result: Err("disk full".to_owned()),
        });
        let mut fail_journal = TeamJournal::with_durability(
            root,
            0,
            Arc::clone(&fail_hook) as Arc<dyn TeamDurabilityHook>,
        );
        let err = {
            let mut tx = fail_journal.begin_transaction();
            tx.stage_mode(true);
            tx.stage_task(task1);
            tx.commit().unwrap_err()
        };
        assert_eq!(err.code, TeamErrorCode::TeamTaskPersistenceUnconfirmed);
        assert_eq!(
            fail_hook.flushes.load(std::sync::atomic::Ordering::SeqCst),
            1
        );
        assert_eq!(fail_journal.events().len(), 2);
        assert_eq!(fail_journal.raw_projection_state(), &fail_journal.replay());
    }

    #[test]
    fn a3_next_seq_overflow_fails_closed_without_mutating_journal() {
        let root = SessionId::new("lead-seq-max").unwrap();
        let mut journal =
            TeamJournal::with_durability(root, u64::MAX, Arc::new(InMemoryDurability));
        let task = TeamTaskSnapshot {
            id: TeamTaskId::new("task-1").unwrap(),
            revision: 1,
            subject: "overflow".to_owned(),
            description: "should fail closed".to_owned(),
            status: TeamTaskStatus::Pending,
            owner_id: None,
            owner_name: None,
            blocked_by: Vec::new(),
            write_scopes: Vec::new(),
        };
        let err = {
            let mut tx = journal.begin_transaction();
            tx.stage_mode(true);
            tx.stage_task(task);
            tx.commit().unwrap_err()
        };
        assert_eq!(err.code, TeamErrorCode::TeamStateCorrupt);
        assert!(err.found.contains("overflowed u64::MAX"));
        assert!(journal.events().is_empty());
    }
}
