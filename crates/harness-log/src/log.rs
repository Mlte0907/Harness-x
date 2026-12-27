//! `AppendOnlyLog` trait, in-memory `MemoryLog`, and `FsCap`-backed `JsonlLog`.
//!
//! Provenance:
//! - DSH: `upstream/dsh/packages/core/session/src/session.ts` (`seq = log.length` contiguity
//!   contract, append-only event log, replay/readEvents).
//! - DSH: `upstream/dsh/packages/session/session-persistence-jsonl/src/format.ts` (one JSON record
//!   per line, strict refusal of corrupt or unknown required event types).
//! - Blood: `upstream/blood-guide/effects.txt` (`needs { std.sys.Fs }` — `JsonlLog` depends solely
//!   on `FsCap`, zero direct `std::fs` in core).
//! - Own design (`own-design`): `AppendOnlyLog` trait intentionally omits all update/delete/clear
//!   methods to enforce Invariant #1 (Model-Visible Means Logged, append-only source of truth).

use harness_caps::FsCap;
use harness_types::{ErrorCode, HarnessError, SafePath};

use crate::event::SessionEvent;

/// Append-only Session event log trait (Invariant #1).
///
/// Deliberately exposes **no** `update`, `delete`, `truncate`, or `clear` operations.
pub trait AppendOnlyLog {
    /// Append one event whose `seq` MUST equal `self.next_seq()?`.
    fn append(&mut self, event: SessionEvent) -> Result<(), HarnessError>;

    /// Replay every committed event in contiguous ascending `seq` order (`0..len`).
    fn replay(&self) -> Result<Vec<SessionEvent>, HarnessError>;

    /// Next expected contiguous sequence number (`0` for an empty log).
    fn next_seq(&self) -> Result<u64, HarnessError>;
}

/// In-memory append-only log storing committed [`SessionEvent`] records.
#[derive(Debug, Default, Clone)]
pub struct MemoryLog {
    events: Vec<SessionEvent>,
}

impl MemoryLog {
    /// Create an empty in-memory append-only log.
    pub fn new() -> Self {
        Self { events: Vec::new() }
    }

    /// Number of committed events currently in the log.
    pub fn len(&self) -> usize {
        self.events.len()
    }

    /// Returns `true` if no events have been appended yet.
    pub fn is_empty(&self) -> bool {
        self.events.is_empty()
    }
}

impl AppendOnlyLog for MemoryLog {
    fn append(&mut self, event: SessionEvent) -> Result<(), HarnessError> {
        let expected = self.events.len() as u64;
        let found = event.seq();
        if found != expected {
            return Err(HarnessError::new(
                ErrorCode::SequenceMismatch,
                format!("contiguous monotonic seq == {expected}"),
                format!("seq == {found}"),
                "harness-log::log::MemoryLog::append",
                format!("assign seq = {expected} from AppendOnlyLog::next_seq()"),
            ));
        }
        self.events.push(event);
        Ok(())
    }

    fn replay(&self) -> Result<Vec<SessionEvent>, HarnessError> {
        Ok(self.events.clone())
    }

    fn next_seq(&self) -> Result<u64, HarnessError> {
        Ok(self.events.len() as u64)
    }
}

/// JSONL append-only log written exclusively through an injected [`FsCap`].
///
/// Contains **zero** direct `std::fs` calls (Invariant #3), allowing identical execution on both
/// `SimHost` and real filesystem adapters.
#[derive(Debug)]
pub struct JsonlLog<F: FsCap> {
    fs: F,
    path: SafePath,
    next_seq: u64,
}

impl<F: FsCap> JsonlLog<F> {
    /// Open (or prepare for creation) an append-only JSONL log at `path` via `fs`.
    ///
    /// If `path` already exists, validates every committed line and contiguous `seq` ordering
    /// before accepting new appends.
    pub fn open(fs: F, path: SafePath) -> Result<Self, HarnessError> {
        let existing = read_and_validate_jsonl(&fs, &path)?;
        let next_seq = existing.len() as u64;
        Ok(Self { fs, path, next_seq })
    }

    /// Relative path of this JSONL log file.
    pub fn path(&self) -> &SafePath {
        &self.path
    }

    /// Borrow the underlying [`FsCap`] capability handle.
    pub fn fs(&self) -> &F {
        &self.fs
    }
}

impl<F: FsCap> AppendOnlyLog for JsonlLog<F> {
    fn append(&mut self, event: SessionEvent) -> Result<(), HarnessError> {
        let expected = self.next_seq;
        let found = event.seq();
        if found != expected {
            return Err(HarnessError::new(
                ErrorCode::SequenceMismatch,
                format!("contiguous monotonic seq == {expected}"),
                format!("seq == {found}"),
                "harness-log::log::JsonlLog::append",
                format!("assign seq = {expected} from AppendOnlyLog::next_seq()"),
            ));
        }
        let line = event.to_json_line();
        self.fs.append_line(&self.path, &line)?;
        self.next_seq += 1;
        Ok(())
    }

    fn replay(&self) -> Result<Vec<SessionEvent>, HarnessError> {
        read_and_validate_jsonl(&self.fs, &self.path)
    }

    fn next_seq(&self) -> Result<u64, HarnessError> {
        Ok(self.next_seq)
    }
}

fn read_and_validate_jsonl<F: FsCap>(
    fs: &F,
    path: &SafePath,
) -> Result<Vec<SessionEvent>, HarnessError> {
    if !fs.exists(path)? {
        return Ok(Vec::new());
    }
    let raw = fs.read_to_string(path)?;
    let mut events = Vec::new();
    for (idx, line) in raw.lines().enumerate() {
        if line.is_empty() {
            continue;
        }
        let event = SessionEvent::from_json_line(line).map_err(|mut err| {
            err.location = format!("{} (path `{}`, line {})", err.location, path, idx + 1);
            err
        })?;
        let expected_seq = events.len() as u64;
        if event.seq() != expected_seq {
            return Err(HarnessError::new(
                ErrorCode::SequenceMismatch,
                format!("contiguous seq == {expected_seq} on line {}", idx + 1),
                format!("seq == {}", event.seq()),
                format!("harness-log::log::JsonlLog::replay ({path}:{})", idx + 1),
                "inspect the JSONL log for truncated, reordered, or duplicate sequence numbers",
            ));
        }
        events.push(event);
    }
    Ok(events)
}

#[cfg(test)]
mod tests {
    use super::*;
    use harness_caps::{ApprovalOutcome, SimHost};
    use harness_types::{MessageId, SessionId, ToolCallId};

    fn run_append_only_contract<L: AppendOnlyLog>(log: &mut L) {
        assert_eq!(log.next_seq().unwrap(), 0);
        assert!(log.replay().unwrap().is_empty());

        let s_id = SessionId::new("sess-contract").unwrap();
        let m_id = MessageId::new("msg-1").unwrap();
        let c_id = ToolCallId::new("call-1").unwrap();

        // Reject out-of-order seq before anything is written.
        let bad_start = SessionEvent::SessionStarted {
            seq: 1,
            timestamp_ms: 10,
            session_id: s_id.clone(),
        };
        assert_eq!(log.append(bad_start).unwrap_err().code, ErrorCode::SequenceMismatch);
        assert_eq!(log.next_seq().unwrap(), 0);

        let e0 = SessionEvent::SessionStarted {
            seq: 0,
            timestamp_ms: 100,
            session_id: s_id.clone(),
        };
        let e1 = SessionEvent::MessageAppended {
            seq: 1,
            timestamp_ms: 110,
            message_id: m_id,
            role: "user".into(),
            content: "hello\nworld".into(),
        };
        let e2 = SessionEvent::ToolCallRecorded {
            seq: 2,
            timestamp_ms: 120,
            call_id: c_id.clone(),
            tool_name: "read".into(),
            arguments: r#"{"file":"a.rs"}"#.into(),
        };
        let e3 = SessionEvent::ApprovalRecorded {
            seq: 3,
            timestamp_ms: 130,
            call_id: Some(c_id),
            tool_name: "read".into(),
            outcome: ApprovalOutcome::AllowedOnce,
            reason: Some("confirmed".into()),
        };
        let e4 = SessionEvent::SessionClosed {
            seq: 4,
            timestamp_ms: 140,
            session_id: s_id.clone(),
        };

        for ev in [&e0, &e1, &e2, &e3, &e4] {
            log.append(ev.clone()).unwrap();
        }
        assert_eq!(log.next_seq().unwrap(), 5);

        // Reject duplicate / non-monotonic seq after appends.
        let dup = SessionEvent::SessionClosed {
            seq: 4,
            timestamp_ms: 150,
            session_id: s_id,
        };
        assert_eq!(log.append(dup).unwrap_err().code, ErrorCode::SequenceMismatch);

        // Replay returns exact sequence in ascending seq order.
        let replayed = log.replay().unwrap();
        assert_eq!(replayed, vec![e0, e1, e2, e3, e4]);
    }

    #[test]
    fn memory_log_satisfies_append_only_contract() {
        let mut log = MemoryLog::new();
        run_append_only_contract(&mut log);
        assert_eq!(log.len(), 5);
        assert!(!log.is_empty());
    }

    #[test]
    fn jsonl_log_over_sim_host_round_trips_and_reopens() {
        let sim = SimHost::new(1_000);
        let path = SafePath::new("sessions/s1.jsonl").unwrap();
        {
            let mut log = JsonlLog::open(&sim, path.clone()).unwrap();
            run_append_only_contract(&mut log);
        }
        // Reopening from persisted JSONL preserves next_seq and full replay.
        let reopened = JsonlLog::open(&sim, path).unwrap();
        assert_eq!(reopened.next_seq().unwrap(), 5);
        let events = reopened.replay().unwrap();
        assert_eq!(events.len(), 5);
        assert_eq!(events[0].seq(), 0);
        assert_eq!(events[4].seq(), 4);
    }

    #[test]
    fn jsonl_log_rejects_corrupted_sequence_on_open() {
        let sim = SimHost::new(0);
        let path = SafePath::new("sessions/corrupt.jsonl").unwrap();
        let bad_event = SessionEvent::SessionStarted {
            seq: 2,
            timestamp_ms: 10,
            session_id: SessionId::new("s1").unwrap(),
        };
        sim.append_line(&path, &bad_event.to_json_line()).unwrap();
        let err = JsonlLog::open(&sim, path).unwrap_err();
        assert_eq!(err.code, ErrorCode::SequenceMismatch);
    }

    /// Test-only direct OS temporary-directory `FsCap` adapter for dual-run contract testing
    /// (`AGENTS.md` §8: run the same SessionLog contract suite on SimHost and real temp dir).
    /// Direct `std::fs` is strictly confined to `#[cfg(test)]`.
    struct TestTempDirFs {
        root: std::path::PathBuf,
    }

    impl TestTempDirFs {
        fn new(tag: &str) -> Self {
            let unique = format!(
                "harnessx-test-{}-{}-{}",
                tag,
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            );
            let root = std::env::temp_dir().join(unique);
            std::fs::create_dir_all(&root).unwrap();
            Self { root }
        }
    }

    impl Drop for TestTempDirFs {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.root);
        }
    }

    impl FsCap for TestTempDirFs {
        fn read_bytes(&self, path: &SafePath) -> Result<Vec<u8>, HarnessError> {
            std::fs::read(self.root.join(path.as_path())).map_err(|e| {
                HarnessError::new(
                    ErrorCode::IoError,
                    format!("readable file `{path}`"),
                    e.to_string(),
                    "TestTempDirFs::read_bytes",
                    "check file exists",
                )
            })
        }

        fn write_bytes(&self, path: &SafePath, data: &[u8]) -> Result<(), HarnessError> {
            let full = self.root.join(path.as_path());
            if let Some(parent) = full.parent() {
                std::fs::create_dir_all(parent).unwrap();
            }
            std::fs::write(full, data).map_err(|e| {
                HarnessError::new(
                    ErrorCode::IoError,
                    format!("writable file `{path}`"),
                    e.to_string(),
                    "TestTempDirFs::write_bytes",
                    "check permissions",
                )
            })
        }

        fn append_line(&self, path: &SafePath, line: &str) -> Result<(), HarnessError> {
            use std::io::Write as _;
            let full = self.root.join(path.as_path());
            if let Some(parent) = full.parent() {
                std::fs::create_dir_all(parent).unwrap();
            }
            let mut file = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(full)
                .map_err(|e| {
                    HarnessError::new(
                        ErrorCode::IoError,
                        format!("appendable file `{path}`"),
                        e.to_string(),
                        "TestTempDirFs::append_line",
                        "check permissions",
                    )
                })?;
            writeln!(file, "{line}").map_err(|e| {
                HarnessError::new(
                    ErrorCode::IoError,
                    format!("writable line in `{path}`"),
                    e.to_string(),
                    "TestTempDirFs::append_line",
                    "check disk space",
                )
            })
        }

        fn exists(&self, path: &SafePath) -> Result<bool, HarnessError> {
            Ok(self.root.join(path.as_path()).exists())
        }

        fn list_dir(&self, _prefix: Option<&SafePath>) -> Result<Vec<SafePath>, HarnessError> {
            Ok(Vec::new())
        }
    }

    #[test]
    fn jsonl_log_dual_run_matches_between_sim_host_and_real_temp_dir() {
        let sim = SimHost::new(1_000);
        let temp_fs = TestTempDirFs::new("jsonl-dual-run");
        let path = SafePath::new("sessions/dual.jsonl").unwrap();

        let mut sim_log = JsonlLog::open(&sim, path.clone()).unwrap();
        let mut real_log = JsonlLog::open(&temp_fs, path.clone()).unwrap();

        run_append_only_contract(&mut sim_log);
        run_append_only_contract(&mut real_log);

        assert_eq!(sim_log.replay().unwrap(), real_log.replay().unwrap());
        assert_eq!(
            sim.read_to_string(&path).unwrap(),
            temp_fs.read_to_string(&path).unwrap()
        );
    }
}
