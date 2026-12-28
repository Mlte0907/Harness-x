//! Structured machine-readable errors for the Schedule domain.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/schedule/schedule/src/types.ts:206-277` (`ScheduleToolError`,
//!     `ScheduleInputErrorCode`, `ScheduleNotFoundResult`, `ScheduleConflictResult`)
//!   - `upstream/dsh/packages/schedule/schedule/src/domain.ts:53-88` (`ScheduleLogError`,
//!     `ScheduleInputError`)
//!   - `upstream/dsh/packages/schedule/schedule/src/source-types.ts:10-18` (`SourceErrorCode`)
//!   - `upstream/dsh/packages/schedule/schedule/src/source-error.ts:1-13` (`SourceError`)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/effects.txt:5-23` & `AGENTS.md` §6 (five-field structured error)

use std::fmt;

use harness_types::{ErrorCode, HarnessError};

/// Public and durable error codes for the Schedule domain.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ScheduleErrorCode {
    InvalidPrompt,
    InvalidSelector,
    InvalidRule,
    InvalidTimeZone,
    NotFuture,
    TimeOutOfRange,
    FrequencyTooHigh,
    SubagentSession,
    InternalError,
    CorruptScheduleLog,
    ScheduleNotFound,
    ScheduleConflict,
    ScheduleExecutionPending,
    DeliveryCursorNotFound,
    // SourceErrorCode (`source-types.ts:11-18`)
    SourceClosed,
    SourceDisposalFailed,
    SourceInputTooLarge,
    SourceTaskReceiverUnavailable,
    SourceTaskUnavailable,
    SourceTaskBusy,
    SourceTaskInactive,
}

impl ScheduleErrorCode {
    /// Exact DSH Schedule error code string.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InvalidPrompt => "invalid_prompt",
            Self::InvalidSelector => "invalid_selector",
            Self::InvalidRule => "invalid_rule",
            Self::InvalidTimeZone => "invalid_time_zone",
            Self::NotFuture => "not_future",
            Self::TimeOutOfRange => "time_out_of_range",
            Self::FrequencyTooHigh => "frequency_too_high",
            Self::SubagentSession => "subagent_session",
            Self::InternalError => "internal_error",
            Self::CorruptScheduleLog => "corrupt_schedule_log",
            Self::ScheduleNotFound => "schedule_not_found",
            Self::ScheduleConflict => "schedule_conflict",
            Self::ScheduleExecutionPending => "schedule_execution_pending",
            Self::DeliveryCursorNotFound => "delivery_cursor_not_found",
            Self::SourceClosed => "SOURCE_CLOSED",
            Self::SourceDisposalFailed => "SOURCE_DISPOSAL_FAILED",
            Self::SourceInputTooLarge => "SOURCE_INPUT_TOO_LARGE",
            Self::SourceTaskReceiverUnavailable => "SOURCE_TASK_RECEIVER_UNAVAILABLE",
            Self::SourceTaskUnavailable => "SOURCE_TASK_UNAVAILABLE",
            Self::SourceTaskBusy => "SOURCE_TASK_BUSY",
            Self::SourceTaskInactive => "SOURCE_TASK_INACTIVE",
        }
    }

    /// Map onto workspace [`ErrorCode`].
    pub const fn to_harness_code(self) -> ErrorCode {
        match self {
            Self::ScheduleNotFound | Self::DeliveryCursorNotFound | Self::SourceTaskUnavailable => {
                ErrorCode::NotFound
            }
            Self::SubagentSession => ErrorCode::CapabilityDenied,
            Self::CorruptScheduleLog => ErrorCode::CorruptLog,
            Self::InvalidPrompt
            | Self::InvalidSelector
            | Self::InvalidRule
            | Self::InvalidTimeZone
            | Self::NotFuture
            | Self::TimeOutOfRange
            | Self::FrequencyTooHigh
            | Self::SourceInputTooLarge => ErrorCode::InvalidInput,
            Self::InternalError
            | Self::ScheduleConflict
            | Self::ScheduleExecutionPending
            | Self::SourceClosed
            | Self::SourceDisposalFailed
            | Self::SourceTaskReceiverUnavailable
            | Self::SourceTaskBusy
            | Self::SourceTaskInactive => ErrorCode::InvalidState,
        }
    }
}

impl fmt::Display for ScheduleErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Five-field structured error for Schedule (`AGENTS.md` §6).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScheduleError {
    pub code: ScheduleErrorCode,
    pub expected: String,
    pub found: String,
    pub location: String,
    pub fix_hint: String,
}

impl ScheduleError {
    pub fn new(
        code: ScheduleErrorCode,
        expected: impl Into<String>,
        found: impl Into<String>,
        location: impl Into<String>,
        fix_hint: impl Into<String>,
    ) -> Self {
        Self {
            code,
            expected: expected.into(),
            found: found.into(),
            location: location.into(),
            fix_hint: fix_hint.into(),
        }
    }

    pub const fn as_str(&self) -> &'static str {
        self.code.as_str()
    }

    pub fn to_harness_error(&self) -> HarnessError {
        HarnessError::new(
            self.code.to_harness_code(),
            self.expected.clone(),
            format!("{}: {}", self.code.as_str(), self.found),
            self.location.clone(),
            self.fix_hint.clone(),
        )
    }
}

impl fmt::Display for ScheduleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "[{}] at {}: expected {}, found {} (hint: {})",
            self.code, self.location, self.expected, self.found, self.fix_hint
        )
    }
}

impl std::error::Error for ScheduleError {}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    #[test]
    fn schedule_error_codes_are_unique_and_structured() {
        let all = [
            ScheduleErrorCode::InvalidPrompt,
            ScheduleErrorCode::InvalidSelector,
            ScheduleErrorCode::InvalidRule,
            ScheduleErrorCode::InvalidTimeZone,
            ScheduleErrorCode::NotFuture,
            ScheduleErrorCode::TimeOutOfRange,
            ScheduleErrorCode::FrequencyTooHigh,
            ScheduleErrorCode::SubagentSession,
            ScheduleErrorCode::InternalError,
            ScheduleErrorCode::CorruptScheduleLog,
            ScheduleErrorCode::ScheduleNotFound,
            ScheduleErrorCode::ScheduleConflict,
            ScheduleErrorCode::ScheduleExecutionPending,
            ScheduleErrorCode::DeliveryCursorNotFound,
            ScheduleErrorCode::SourceClosed,
            ScheduleErrorCode::SourceDisposalFailed,
            ScheduleErrorCode::SourceInputTooLarge,
            ScheduleErrorCode::SourceTaskReceiverUnavailable,
            ScheduleErrorCode::SourceTaskUnavailable,
            ScheduleErrorCode::SourceTaskBusy,
            ScheduleErrorCode::SourceTaskInactive,
        ];
        let mut seen = BTreeSet::new();
        for c in all {
            assert!(seen.insert(c.as_str()), "duplicate code: {c}");
        }
    }
}
