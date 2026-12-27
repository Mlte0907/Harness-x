//! Append-only `SessionEvent` enum with contiguous monotonic `seq` and Unix epoch `timestamp_ms`.
//!
//! Provenance:
//! - DSH: `upstream/dsh/packages/core/session/src/types.ts` (`SessionEvent`, `seq`, `time`,
//!   `tool/call`, `user/message`, `assistant/message`) and
//!   `upstream/dsh/packages/interaction/user-approval/src/types.ts` (`approval/asked`, `approval/decided`).
//! - Own design (`own-design`): M0 6-variant closed enum specified by task card M0-004.

use harness_caps::ApprovalOutcome;
use harness_types::{HarnessError, MessageId, SessionId, ToolCallId};

use crate::codec;

/// One immutable event committed to an [`crate::AppendOnlyLog`].
///
/// Every variant carries a contiguous monotonic sequence number `seq` (starting at `0`)
/// and a Unix epoch millisecond `timestamp_ms` sourced from `ClockCap`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionEvent {
    /// Marks the opening of a session.
    SessionStarted {
        seq: u64,
        timestamp_ms: u64,
        session_id: SessionId,
    },
    /// Records a model-visible message appended to the conversation log.
    MessageAppended {
        seq: u64,
        timestamp_ms: u64,
        message_id: MessageId,
        role: String,
        content: String,
    },
    /// Records one tool invocation requested during a session (DSH `tool/call`).
    ToolCallRecorded {
        seq: u64,
        timestamp_ms: u64,
        call_id: ToolCallId,
        tool_name: String,
        arguments: String,
    },
    /// Records an approval decision for a tool action (DSH `approval/asked` + `approval/decided`).
    ApprovalRecorded {
        seq: u64,
        timestamp_ms: u64,
        call_id: Option<ToolCallId>,
        tool_name: String,
        outcome: ApprovalOutcome,
        reason: Option<String>,
    },
    /// Marks normal explicit termination via `ActiveSession::finish`.
    SessionClosed {
        seq: u64,
        timestamp_ms: u64,
        session_id: SessionId,
    },
    /// Marks explicit abnormal termination via `ActiveSession::abort`.
    SessionAborted {
        seq: u64,
        timestamp_ms: u64,
        session_id: SessionId,
        reason: String,
    },
}

impl SessionEvent {
    /// Return the event's monotonic sequence number.
    pub const fn seq(&self) -> u64 {
        match self {
            Self::SessionStarted { seq, .. }
            | Self::MessageAppended { seq, .. }
            | Self::ToolCallRecorded { seq, .. }
            | Self::ApprovalRecorded { seq, .. }
            | Self::SessionClosed { seq, .. }
            | Self::SessionAborted { seq, .. } => *seq,
        }
    }

    /// Return the event's Unix epoch millisecond timestamp.
    pub const fn timestamp_ms(&self) -> u64 {
        match self {
            Self::SessionStarted { timestamp_ms, .. }
            | Self::MessageAppended { timestamp_ms, .. }
            | Self::ToolCallRecorded { timestamp_ms, .. }
            | Self::ApprovalRecorded { timestamp_ms, .. }
            | Self::SessionClosed { timestamp_ms, .. }
            | Self::SessionAborted { timestamp_ms, .. } => *timestamp_ms,
        }
    }

    /// Canonical event type discriminator written to the JSONL `type` field.
    pub const fn event_type(&self) -> &'static str {
        match self {
            Self::SessionStarted { .. } => "session/started",
            Self::MessageAppended { .. } => "message/appended",
            Self::ToolCallRecorded { .. } => "tool/call",
            Self::ApprovalRecorded { .. } => "approval/recorded",
            Self::SessionClosed { .. } => "session/closed",
            Self::SessionAborted { .. } => "session/aborted",
        }
    }

    /// Encode this event as a single-line RFC-8259 JSON object (no trailing newline).
    pub fn to_json_line(&self) -> String {
        codec::encode_event(self)
    }

    /// Decode one JSONL line into a validated [`SessionEvent`].
    pub fn from_json_line(line: &str) -> Result<Self, HarnessError> {
        codec::decode_event(line)
    }
}
