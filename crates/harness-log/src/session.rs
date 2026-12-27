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

    /// Borrow the underlying append-only log for inspection or replay.
    pub fn log(&self) -> &L {
        &self.log
    }

    /// Consume the closed session handle and reclaim the underlying log.
    pub fn into_log(self) -> L {
        self.log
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
    /// Start a new session, immediately recording `SessionEvent::SessionStarted` in `log`.
    pub fn start(session_id: SessionId, mut log: L, clock: C) -> Result<Self, HarnessError> {
        let seq = log.next_seq()?;
        let timestamp_ms = clock.now_ms();
        log.append(SessionEvent::SessionStarted {
            seq,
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
        let timestamp_ms = self.clock.now_ms();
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
        let timestamp_ms = self.clock.now_ms();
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
        let timestamp_ms = self.clock.now_ms();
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
        let timestamp_ms = self.clock.now_ms();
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
        let timestamp_ms = self.clock.now_ms();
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

        let events = closed.log().replay().unwrap();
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

        // Cold replay from SimHost JSONL matches the in-memory session events identically.
        let cold = JsonlLog::open(&sim, path).unwrap();
        let replayed = cold.replay().unwrap();
        assert_eq!(replayed, closed.into_log().replay().unwrap());
        assert_eq!(replayed.len(), 3);
        assert!(matches!(
            &replayed[2],
            SessionEvent::SessionAborted { reason, .. } if reason == "user cancelled"
        ));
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
