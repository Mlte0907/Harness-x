//! Typestate `ActiveSession` requiring explicit consumption via `finish(self)` or `abort(self)`.
//!
//! Provenance:
//! - Blood: `upstream/blood-guide/ownership.txt:39-45` (`linear` types must be explicitly consumed
//!   once; `linear_not_consumed`).
//! - Blood: `upstream/blood-guide/style.txt:36-46` (make illegal states unrepresentable).
//! - Docs: `docs/blood-design.md` §4 & `AGENTS.md` §4 Invariant #4 (Explicit Resource Consumption).
//! - Own design (`own-design`): Rust Typestate wrapper `ActiveSession<L, C>` with `#[must_use]`,
//!   consuming `finish(self)` / `abort(self)` returning `ClosedSession<L>` (which exposes no write
//!   methods), and a `Drop` `debug_assert!` catching silent drops during debug/test runs.

use harness_caps::{ApprovalOutcome, ClockCap};
use harness_types::{ErrorCode, HarnessError, MessageId, SessionId, ToolCallId};

use crate::event::SessionEvent;
use crate::log::AppendOnlyLog;

/// How a session was explicitly terminated.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionTermination {
    /// Terminated normally via [`ActiveSession::finish`].
    Finished,
    /// Terminated abnormally via [`ActiveSession::abort`].
    Aborted,
}

/// Finalized session returned by [`ActiveSession::finish`] or [`ActiveSession::abort`].
///
/// Exposes read/replay access to the committed log and intentionally provides **no** append
/// methods, preventing writes after termination at compile time.
#[derive(Debug)]
pub struct ClosedSession<L> {
    session_id: SessionId,
    log: L,
    termination: SessionTermination,
}

impl<L> ClosedSession<L> {
    /// Identifier of the finalized session.
    pub fn session_id(&self) -> &SessionId {
        &self.session_id
    }

    /// Whether the session ended via `finish` or `abort`.
    pub const fn termination(&self) -> SessionTermination {
        self.termination
    }

    /// Borrow the underlying append-only log for read-only inspection or replay.
    pub fn log(&self) -> &L {
        &self.log
    }
}

impl<L: AppendOnlyLog> ClosedSession<L> {
    /// Read-only replay of all committed events in ascending `seq` order.
    ///
    /// Own design (`own-design`): Exposes only read-only replay and omits reclaiming ownership
    /// (`into_log`) so a finalized session never hands back a mutable log handle for writes.
    pub fn replay(&self) -> Result<Vec<SessionEvent>, HarnessError> {
        self.log.replay()
    }
}

/// Active session Typestate enforcing explicit consumption via `finish(self)` or `abort(self)`.
///
/// Dropping an `ActiveSession` without calling `finish` or `abort` triggers a `debug_assert!`
/// failure in debug/test builds (Invariant #4).
#[must_use = "ActiveSession must be explicitly finalized with finish() or abort()"]
#[derive(Debug)]
pub struct ActiveSession<L: AppendOnlyLog, C: ClockCap> {
    session_id: SessionId,
    log: Option<L>,
    clock: C,
    closed: bool,
}

impl<L: AppendOnlyLog, C: ClockCap> ActiveSession<L, C> {
    /// Start a new session on an empty log (`next_seq == 0`), immediately recording
    /// `SessionEvent::SessionStarted` at `seq = 0`.
    ///
    /// Rejects any non-empty log (`next_seq != 0`) with [`ErrorCode::SequenceMismatch`].
    pub fn start(session_id: SessionId, mut log: L, clock: C) -> Result<Self, HarnessError> {
        let seq = log.next_seq()?;
        if seq != 0 {
            return Err(HarnessError::new(
                ErrorCode::SequenceMismatch,
                "empty log with next_seq == 0 when starting a new session",
                format!("next_seq == {seq}"),
                "harness-log::session::ActiveSession::start",
                "pass an empty AppendOnlyLog (next_seq == 0) to ActiveSession::start",
            ));
        }
        let timestamp_ms = clock.now_ms()?;
        log.append(SessionEvent::SessionStarted {
            seq: 0,
            timestamp_ms,
            session_id: session_id.clone(),
        })?;
        Ok(Self {
            session_id,
            log: Some(log),
            clock,
            closed: false,
        })
    }

    /// Identifier of this active session.
    pub fn session_id(&self) -> &SessionId {
        &self.session_id
    }

    /// Borrow the underlying append-only log.
    pub fn log(&self) -> &L {
        self.log
            .as_ref()
            .expect("ActiveSession always holds its log while active")
    }

    /// Record a model-visible message in the append-only log before it enters model context.
    pub fn append_message(
        &mut self,
        message_id: MessageId,
        role: impl Into<String>,
        content: impl Into<String>,
    ) -> Result<u64, HarnessError> {
        let timestamp_ms = self.clock.now_ms()?;
        let log = self.active_log_mut()?;
        let seq = log.next_seq()?;
        log.append(SessionEvent::MessageAppended {
            seq,
            timestamp_ms,
            message_id,
            role: role.into(),
            content: content.into(),
        })?;
        Ok(seq)
    }

    /// Record a tool invocation in the append-only log.
    pub fn record_tool_call(
        &mut self,
        call_id: ToolCallId,
        tool_name: impl Into<String>,
        arguments: impl Into<String>,
    ) -> Result<u64, HarnessError> {
        let timestamp_ms = self.clock.now_ms()?;
        let log = self.active_log_mut()?;
        let seq = log.next_seq()?;
        log.append(SessionEvent::ToolCallRecorded {
            seq,
            timestamp_ms,
            call_id,
            tool_name: tool_name.into(),
            arguments: arguments.into(),
        })?;
        Ok(seq)
    }

    /// Record an approval outcome in the append-only log.
    pub fn record_approval(
        &mut self,
        call_id: Option<ToolCallId>,
        tool_name: impl Into<String>,
        outcome: ApprovalOutcome,
        reason: Option<String>,
    ) -> Result<u64, HarnessError> {
        let timestamp_ms = self.clock.now_ms()?;
        let log = self.active_log_mut()?;
        let seq = log.next_seq()?;
        log.append(SessionEvent::ApprovalRecorded {
            seq,
            timestamp_ms,
            call_id,
            tool_name: tool_name.into(),
            outcome,
            reason,
        })?;
        Ok(seq)
    }

    /// Explicitly finalize this session, appending `SessionEvent::SessionClosed`.
    pub fn finish(mut self) -> Result<ClosedSession<L>, HarnessError> {
        self.closed = true;
        let mut log = self
            .log
            .take()
            .expect("ActiveSession always holds its log before finish");
        let seq = log.next_seq()?;
        let timestamp_ms = self.clock.now_ms()?;
        log.append(SessionEvent::SessionClosed {
            seq,
            timestamp_ms,
            session_id: self.session_id.clone(),
        })?;
        Ok(ClosedSession {
            session_id: self.session_id.clone(),
            log,
            termination: SessionTermination::Finished,
        })
    }

    /// Explicitly abort this session with a reason, appending `SessionEvent::SessionAborted`.
    pub fn abort(mut self, reason: impl Into<String>) -> Result<ClosedSession<L>, HarnessError> {
        self.closed = true;
        let mut log = self
            .log
            .take()
            .expect("ActiveSession always holds its log before abort");
        let seq = log.next_seq()?;
        let timestamp_ms = self.clock.now_ms()?;
        log.append(SessionEvent::SessionAborted {
            seq,
            timestamp_ms,
            session_id: self.session_id.clone(),
            reason: reason.into(),
        })?;
        Ok(ClosedSession {
            session_id: self.session_id.clone(),
            log,
            termination: SessionTermination::Aborted,
        })
    }

    fn active_log_mut(&mut self) -> Result<&mut L, HarnessError> {
        self.log.as_mut().ok_or_else(|| {
            HarnessError::new(
                ErrorCode::SessionClosed,
                "active session with live log",
                "session already finalized",
                "harness-log::session::ActiveSession::active_log_mut",
                "do not append events after finish() or abort()",
            )
        })
    }
}

impl<L: AppendOnlyLog, C: ClockCap> Drop for ActiveSession<L, C> {
    fn drop(&mut self) {
        if !std::thread::panicking() {
            debug_assert!(
                self.closed,
                "ActiveSession `{}` dropped without calling finish() or abort()",
                self.session_id
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use harness_caps::SimHost;
    use harness_types::SafePath;

    use crate::log::{JsonlLog, MemoryLog};

    #[test]
    fn active_session_finish_records_monotonic_sequence_and_replays() {
        let sim = SimHost::new(10_000);
        let sid = SessionId::new("sess-alpha").unwrap();
        let mut session = ActiveSession::start(sid.clone(), MemoryLog::new(), &sim).unwrap();

        sim.advance_ms(50);
        let s1 = session
            .append_message(MessageId::new("m1").unwrap(), "user", "hi")
            .unwrap();
        assert_eq!(s1, 1);

        sim.advance_ms(50);
        let cid = ToolCallId::new("c1").unwrap();
        let s2 = session
            .record_tool_call(cid.clone(), "fs_read", r#"{"path":"README.md"}"#)
            .unwrap();
        assert_eq!(s2, 2);

        sim.advance_ms(25);
        let s3 = session
            .record_approval(
                Some(cid),
                "fs_read",
                ApprovalOutcome::AllowedOnce,
                Some("workspace read".into()),
            )
            .unwrap();
        assert_eq!(s3, 3);

        sim.advance_ms(25);
        let closed = session.finish().unwrap();
        assert_eq!(closed.session_id(), &sid);
        assert_eq!(closed.termination(), SessionTermination::Finished);

        let events = closed.replay().unwrap();
        assert_eq!(events.len(), 5);
        for (i, ev) in events.iter().enumerate() {
            assert_eq!(ev.seq(), i as u64);
        }
        assert_eq!(events[0].timestamp_ms(), 10_000);
        assert_eq!(events[4].timestamp_ms(), 10_150);
        assert!(matches!(events[4], SessionEvent::SessionClosed { .. }));
    }

    #[test]
    fn active_session_abort_over_jsonl_persists_deterministic_replay() {
        let sim = SimHost::new(20_000);
        let path = SafePath::new("logs/aborted.jsonl").unwrap();
        let log = JsonlLog::open(&sim, path.clone()).unwrap();
        let sid = SessionId::new("sess-beta").unwrap();

        let mut session = ActiveSession::start(sid.clone(), log, &sim).unwrap();
        sim.advance_ms(100);
        session
            .append_message(MessageId::new("m1").unwrap(), "user", "stop")
            .unwrap();
        sim.advance_ms(100);
        let closed = session.abort("user cancelled").unwrap();
        assert_eq!(closed.termination(), SessionTermination::Aborted);

        // Cold replay from SimHost JSONL matches the ClosedSession read-only replay view identically.
        let cold = JsonlLog::open(&sim, path).unwrap();
        let replayed = cold.replay().unwrap();
        assert_eq!(replayed, closed.replay().unwrap());
        assert_eq!(replayed.len(), 3);
        assert!(matches!(
            &replayed[2],
            SessionEvent::SessionAborted { reason, .. } if reason == "user cancelled"
        ));
    }

    #[test]
    fn active_session_start_rejects_non_empty_log_with_sequence_mismatch() {
        let sim = SimHost::new(1_000);
        let sid = SessionId::new("sess-existing").unwrap();

        let mut non_empty = MemoryLog::new();
        non_empty
            .append(SessionEvent::SessionStarted {
                seq: 0,
                timestamp_ms: 900,
                session_id: sid.clone(),
            })
            .unwrap();
        let err = ActiveSession::start(sid.clone(), non_empty, &sim).unwrap_err();
        assert_eq!(err.code, ErrorCode::SequenceMismatch);

        // Also verify persisted non-empty JsonlLog cannot be restarted via ActiveSession::start.
        let path = SafePath::new("logs/already-started.jsonl").unwrap();
        let first_log = JsonlLog::open(&sim, path.clone()).unwrap();
        let first_session = ActiveSession::start(sid.clone(), first_log, &sim).unwrap();
        let _closed = first_session.finish().unwrap();

        let reopened = JsonlLog::open(&sim, path.clone()).unwrap();
        let err2 = ActiveSession::start(sid, reopened, &sim).unwrap_err();
        assert_eq!(err2.code, ErrorCode::SequenceMismatch);
        // Log remained unmodified (only SessionStarted + SessionClosed from the first session).
        assert_eq!(JsonlLog::open(&sim, path).unwrap().replay().unwrap().len(), 2);
    }

    #[test]
    fn closed_session_exposes_only_read_only_replay_view() {
        let sim = SimHost::new(5_000);
        let sid = SessionId::new("sess-readonly").unwrap();
        let session = ActiveSession::start(sid.clone(), MemoryLog::new(), &sim).unwrap();
        let closed = session.finish().unwrap();

        // ClosedSession only exposes shared read-only inspection (`replay`, `log`, `session_id`,
        // `termination`) and cannot hand back a mutable log for post-close writes.
        let first = closed.replay().unwrap();
        let via_log_ref = closed.log().replay().unwrap();
        assert_eq!(first, via_log_ref);
        assert_eq!(first.len(), 2);
        assert_eq!(closed.session_id(), &sid);
        assert_eq!(closed.termination(), SessionTermination::Finished);
    }

    #[test]
    fn active_session_start_under_clock_denied_host_returns_capability_denied() {
        let sim = SimHost::deny_all(123);
        let sid = SessionId::new("sess-no-clock").unwrap();
        let err = ActiveSession::start(sid, MemoryLog::new(), &sim).unwrap_err();
        assert_eq!(err.code, ErrorCode::CapabilityDenied);
    }

    #[test]
    #[should_panic(expected = "dropped without calling finish() or abort()")]
    fn dropping_unclosed_active_session_triggers_debug_assert() {
        let sim = SimHost::new(0);
        let _leaked = ActiveSession::start(
            SessionId::new("sess-leaked").unwrap(),
            MemoryLog::new(),
            &sim,
        )
        .unwrap();
    }

    #[test]
    fn jsonl_session_under_deny_all_sim_host_returns_capability_denied() {
        let sim = SimHost::deny_all(0);
        let path = SafePath::new("logs/denied.jsonl").unwrap();
        let err = JsonlLog::open(&sim, path).unwrap_err();
        assert_eq!(err.code, ErrorCode::CapabilityDenied);
    }
}
