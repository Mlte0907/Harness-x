//! Compaction seam vocabulary: branded identities, checkpoint message source,
//! `compaction/*` session event payloads, and `CompactionResult`.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/compaction/compaction/src/brand.ts:4-13` (`CompactionId`)
//!   - `upstream/dsh/packages/compaction/compaction/src/checkpoint.ts:13-41`
//!     (`COMPACT_CHECKPOINT_MARKER`, `compactCheckpointSource`, `isCompactCheckpointSource`)
//!   - `upstream/dsh/packages/compaction/compaction/src/types.ts:17-141`
//!     (`CompactionCheckpointSource`, `compaction/start|summary|end|prune`, `CompactionResult`)
//!   - `upstream/dsh/packages/compaction/compaction/src/index.ts:24-33`
//!     (`CompactionTrigger`, `ManualCompactionErrorCode`)
//!   - `upstream/dsh/packages/core/session/src/types.ts:34-48` (`SessionSeq`)
//!   - `upstream/dsh/packages/interaction/commands/src/brand.ts:22-31` (`CommandId`)
//!   - `upstream/dsh/packages/compaction/compaction-basic/src/types.ts:75-82` (`ToolResultLimits`)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/style.txt:36-46` (discriminated enums make illegal states
//!     unrepresentable: `CompactionSummaryCallOrigin` enforces `rawOutput` whenever
//!     `llmStreamCall: true`)
//!   - `upstream/blood-guide/effects.txt:5-23` & `AGENTS.md` §4 Invariant #3 (pure types/functions,
//!     zero I/O)
//!   - `AGENTS.md` §6 (structured five-field `HarnessError` without echoing message content)
//! - **Own design (`own-design`)**:
//!   - `CompactionId` and `CommandId` validate non-empty strings at construction like
//!     `harness-types` branded IDs (DSH TS brands are compile-time-only).
//!   - `SessionSeq` is a minimal `u64` newtype bridging `harness-log::SessionEvent::seq() -> u64`
//!     until a dedicated session surface crate exists.
//!   - `MessageSource` is a minimal pure seam enum bridging DSH `MessageSourceMap` because
//!     `harness-llm::Message` does not yet carry a `source` field.

use std::fmt;
use std::str::FromStr;

use harness_llm::{ContentBlock, TokenUsage};
use harness_types::{ErrorCode, HarnessError};

/// Canonical `kind` discriminator for persisted compaction checkpoint messages.
///
/// Mirrors `COMPACT_CHECKPOINT_MARKER.kind` (`compaction/src/checkpoint.ts:13`).
pub const COMPACT_CHECKPOINT_KIND: &str = "compact-checkpoint";

macro_rules! define_context_id {
    (
        $(#[$meta:meta])*
        pub struct $name:ident;
        location = $loc:literal;
    ) => {
        $(#[$meta])*
        #[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct $name(String);

        impl $name {
            /// Construct a validated branded identifier, rejecting empty strings.
            pub fn new(raw: impl Into<String>) -> Result<Self, HarnessError> {
                let value = raw.into();
                if value.is_empty() {
                    return Err(HarnessError::new(
                        ErrorCode::InvalidId,
                        concat!("non-empty ", stringify!($name)),
                        "empty string",
                        $loc,
                        concat!("provide a non-empty string for ", stringify!($name)),
                    ));
                }
                Ok(Self(value))
            }

            /// Borrow the underlying identifier string.
            pub fn as_str(&self) -> &str {
                &self.0
            }

            /// Consume the wrapper and return the owned `String`.
            pub fn into_inner(self) -> String {
                self.0
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.0)
            }
        }

        impl AsRef<str> for $name {
            fn as_ref(&self) -> &str {
                &self.0
            }
        }

        impl FromStr for $name {
            type Err = HarnessError;

            fn from_str(s: &str) -> Result<Self, Self::Err> {
                Self::new(s)
            }
        }

        impl TryFrom<String> for $name {
            type Error = HarnessError;

            fn try_from(value: String) -> Result<Self, Self::Error> {
                Self::new(value)
            }
        }

        impl TryFrom<&str> for $name {
            type Error = HarnessError;

            fn try_from(value: &str) -> Result<Self, Self::Error> {
                Self::new(value)
            }
        }
    };
}

define_context_id! {
    /// Stable identity shared by one compact `start`/`summary`/`checkpoint`/`end` transaction.
    ///
    /// Mirrors `CompactionId` (`upstream/dsh/packages/compaction/compaction/src/brand.ts:4-13`).
    pub struct CompactionId;
    location = "harness-context::seam::CompactionId::new (upstream: packages/compaction/compaction/src/brand.ts:4-13)";
}

define_context_id! {
    /// Minimal seam newtype for one initiating command execution identity.
    ///
    /// Mirrors `CommandId` (`upstream/dsh/packages/interaction/commands/src/brand.ts:22-31`,
    /// imported by `compaction/src/types.ts:10` and `compaction/src/checkpoint.ts:9`).
    pub struct CommandId;
    location = "harness-context::seam::CommandId::new (upstream: packages/interaction/commands/src/brand.ts:22-31)";
}

/// Sequence number of one existing event in a Session log.
///
/// Mirrors `SessionSeq` (`upstream/dsh/packages/core/session/src/types.ts:34-48`) and aligns
/// numerically with `harness_log::SessionEvent::seq() -> u64`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SessionSeq(u64);

impl SessionSeq {
    /// Wrap a non-negative session sequence number.
    pub const fn new(value: u64) -> Self {
        Self(value)
    }

    /// Return the underlying `u64` sequence value.
    pub const fn value(self) -> u64 {
        self.0
    }
}

impl fmt::Display for SessionSeq {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl From<u64> for SessionSeq {
    fn from(value: u64) -> Self {
        Self(value)
    }
}

impl From<SessionSeq> for u64 {
    fn from(seq: SessionSeq) -> Self {
        seq.0
    }
}

/// Surface-boundary pair of the first (`start`) and last (`end`) shadowed surface nodes.
///
/// Mirrors `shadowedRange: { start: SessionSeq; end: SessionSeq }`
/// (`upstream/dsh/packages/compaction/compaction/src/types.ts:48,104,127-135`).
/// Note: this is a surface-position span, not a numeric seq interval — after an earlier
/// replacement lands a high-seq checkpoint at an older position, `start > end` is valid.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ShadowedRange {
    pub start: SessionSeq,
    pub end: SessionSeq,
}

impl ShadowedRange {
    /// Construct a [`ShadowedRange`] from inclusive surface-position boundaries.
    pub const fn new(start: SessionSeq, end: SessionSeq) -> Self {
        Self { start, end }
    }
}

/// Character budgets for cutting long tool arguments or results, counted in Unicode code points.
///
/// Mirrors `ToolResultLimits` (`compaction/src/types.ts:56`, `compaction-basic/src/types.ts:75-82`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ToolResultLimits {
    /// Text length above which the middle is cut (positive integer).
    pub threshold_chars: usize,
    /// Leading Unicode code points retained (non-negative integer).
    pub head_chars: usize,
    /// Trailing Unicode code points retained (non-negative integer).
    pub tail_chars: usize,
}

/// Message source carried by a concrete compaction checkpoint.
///
/// Mirrors `CompactionCheckpointSource` (`compaction/src/types.ts:17-21`).
/// `kind` is fixed to [`COMPACT_CHECKPOINT_KIND`] (`"compact-checkpoint"`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompactionCheckpointSource {
    kind: &'static str,
    pub compaction_id: CompactionId,
    pub source_command_id: Option<CommandId>,
}

impl CompactionCheckpointSource {
    /// Return the backend-independent checkpoint marker (`"compact-checkpoint"`).
    pub const fn kind(&self) -> &'static str {
        self.kind
    }
}

/// Minimal pure seam representation of DSH `MessageSource` (`llm/src/message.ts:132-160`).
///
/// `own-design`: Bridges `compaction/src/checkpoint.ts:38-40` and
/// `compaction-basic/src/recent-messages.ts:11-20` until `harness-llm::Message` gains a
/// first-class `MessageSource` field.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MessageSource {
    /// Persisted compaction checkpoint (`kind: 'compact-checkpoint'`).
    CompactCheckpoint(CompactionCheckpointSource),
    /// Any other producer-declared source kind (e.g. `"user"`, `"model"`, `"tool"`, `"im"`).
    Other { kind: String },
}

impl MessageSource {
    /// Construct a plain `"user"` dialogue message source.
    pub fn user() -> Self {
        Self::Other {
            kind: "user".to_owned(),
        }
    }

    /// Construct a `"model"` message source.
    pub fn model() -> Self {
        Self::Other {
            kind: "model".to_owned(),
        }
    }

    /// Construct a `"tool"` message source.
    pub fn tool() -> Self {
        Self::Other {
            kind: "tool".to_owned(),
        }
    }

    /// Construct a `"system-prompt"` message source.
    pub fn system_prompt() -> Self {
        Self::Other {
            kind: "system-prompt".to_owned(),
        }
    }

    /// Construct an arbitrary non-checkpoint message source kind.
    ///
    /// Rejects `"compact-checkpoint"` so checkpoint sources always carry a valid
    /// [`CompactionCheckpointSource`] via [`MessageSource::CompactCheckpoint`].
    pub fn other(kind: impl Into<String>) -> Result<Self, HarnessError> {
        let kind = kind.into();
        if kind.is_empty() {
            return Err(HarnessError::new(
                ErrorCode::InvalidInput,
                "non-empty message source kind",
                "empty string",
                "harness-context::seam::MessageSource::other",
                "supply a non-empty MessageSource kind string",
            ));
        }
        if kind == COMPACT_CHECKPOINT_KIND {
            return Err(HarnessError::new(
                ErrorCode::InvalidInput,
                "non-checkpoint kind for MessageSource::other",
                "compact-checkpoint",
                "harness-context::seam::MessageSource::other (upstream: packages/compaction/compaction/src/checkpoint.ts:24-40)",
                "use MessageSource::CompactCheckpoint(compact_checkpoint_source(...)) instead",
            ));
        }
        Ok(Self::Other { kind })
    }

    /// Return the canonical `kind` discriminator string.
    pub fn kind(&self) -> &str {
        match self {
            Self::CompactCheckpoint(src) => src.kind(),
            Self::Other { kind } => kind.as_str(),
        }
    }
}

impl From<CompactionCheckpointSource> for MessageSource {
    fn from(source: CompactionCheckpointSource) -> Self {
        Self::CompactCheckpoint(source)
    }
}

/// Create a checkpoint source correlated with one compaction transaction.
///
/// Mirrors `compactCheckpointSource` (`upstream/dsh/packages/compaction/compaction/src/checkpoint.ts:24-33`).
pub fn compact_checkpoint_source(
    compaction_id: CompactionId,
    source_command_id: Option<CommandId>,
) -> CompactionCheckpointSource {
    CompactionCheckpointSource {
        kind: COMPACT_CHECKPOINT_KIND,
        compaction_id,
        source_command_id,
    }
}

/// Test whether a persisted message source identifies a compaction checkpoint.
///
/// Mirrors `isCompactCheckpointSource` (`upstream/dsh/packages/compaction/compaction/src/checkpoint.ts:39-41`).
pub fn is_compact_checkpoint_source(source: &MessageSource) -> bool {
    source.kind() == COMPACT_CHECKPOINT_KIND
}

/// Narrow a [`MessageSource`] to its [`CompactionCheckpointSource`] when it is a checkpoint.
///
/// Rust counterpart to the TypeScript type-guard narrowing of `isCompactCheckpointSource`.
pub fn as_compact_checkpoint_source(source: &MessageSource) -> Option<&CompactionCheckpointSource> {
    match source {
        MessageSource::CompactCheckpoint(checkpoint) => Some(checkpoint),
        MessageSource::Other { .. } => None,
    }
}

/// Payload of log-only `compaction/start` session event.
///
/// Mirrors `SessionEventMap['compaction/start']` (`compaction/src/types.ts:36`).
/// `turn = Some(n)` is enclosed by open turn `n`; `turn = None` is a standalone manual transaction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompactionStartEvent {
    pub compaction_id: CompactionId,
    pub source_command_id: Option<CommandId>,
    pub turn: Option<u64>,
}

/// Discriminated union expressing `rawOutput` + `llmStreamCall` on `compaction/summary`.
///
/// Mirrors the intersection union in `SessionEventMap['compaction/summary']`
/// (`upstream/dsh/packages/compaction/compaction/src/types.ts:72-84`):
/// - `LlmStreamCall`: `llmStreamCall: true` with mandatory `rawOutput: ContentBlock[]`.
/// - `Unmarked`: `llmStreamCall` absent (`never`) with optional `rawOutput?: ContentBlock[]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CompactionSummaryCallOrigin {
    /// Exactly one call through `ctx.llm.stream()` with mandatory complete provider output.
    LlmStreamCall { raw_output: Vec<ContentBlock> },
    /// Unmarked template, remote, or other summarizer; raw output is optional.
    Unmarked {
        raw_output: Option<Vec<ContentBlock>>,
    },
}

impl CompactionSummaryCallOrigin {
    /// Returns `true` when this summary came from `ctx.llm.stream()` (`llmStreamCall: true`).
    pub const fn is_llm_stream_call(&self) -> bool {
        matches!(self, Self::LlmStreamCall { .. })
    }

    /// Borrow complete provider output blocks when recorded.
    pub fn raw_output(&self) -> Option<&[ContentBlock]> {
        match self {
            Self::LlmStreamCall { raw_output } => Some(raw_output.as_slice()),
            Self::Unmarked { raw_output } => raw_output.as_deref(),
        }
    }
}

/// Payload of log-only `compaction/summary` session event.
///
/// Mirrors `SessionEventMap['compaction/summary']` (`compaction/src/types.ts:45-85`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompactionSummaryEvent {
    pub compaction_id: CompactionId,
    pub source_command_id: Option<CommandId>,
    pub summary: Vec<ContentBlock>,
    pub shadowed_range: ShadowedRange,
    pub shadowed_seqs: Vec<SessionSeq>,
    /// Members of `shadowed_seqs` omitted from the summary request; `None` when all were sent.
    pub omitted_seqs: Option<Vec<SessionSeq>>,
    /// Budgets used when long tool results were shortened in the summary request; `None` otherwise.
    pub tool_result_limits: Option<ToolResultLimits>,
    pub shadowed_token_count: u64,
    pub provider: String,
    pub model: String,
    pub max_tokens: Option<u64>,
    pub usage: Option<TokenUsage>,
    pub call_origin: CompactionSummaryCallOrigin,
}

/// Payload of log-only `compaction/end` session event.
///
/// Mirrors `SessionEventMap['compaction/end']` (`compaction/src/types.ts:90`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompactionEndEvent {
    pub compaction_id: CompactionId,
    pub source_command_id: Option<CommandId>,
    pub turn: Option<u64>,
    pub error: Option<String>,
}

/// Payload of log-only `compaction/prune` shadow-price session event.
///
/// Mirrors `SessionEventMap['compaction/prune']` (`compaction/src/types.ts:102-110`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompactionPruneEvent {
    pub shadowed_range: ShadowedRange,
    pub shadowed_seqs: Vec<SessionSeq>,
    pub shadowed_token_count: u64,
}

/// Closed enum over the four `compaction/*` log-only session events (`compaction/src/types.ts:29-111`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CompactionEvent {
    Start(CompactionStartEvent),
    Summary(CompactionSummaryEvent),
    End(CompactionEndEvent),
    Prune(CompactionPruneEvent),
}

impl CompactionEvent {
    /// Canonical DSH event type string (`compaction/start|summary|end|prune`).
    pub const fn event_type(&self) -> &'static str {
        match self {
            Self::Start(_) => "compaction/start",
            Self::Summary(_) => "compaction/summary",
            Self::End(_) => "compaction/end",
            Self::Prune(_) => "compaction/prune",
        }
    }
}

/// Result of a successful compaction operation.
///
/// Mirrors `CompactionResult` (`upstream/dsh/packages/compaction/compaction/src/types.ts:115-141`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompactionResult {
    pub compaction_id: CompactionId,
    pub source_command_id: Option<CommandId>,
    pub start_seq: SessionSeq,
    pub summary_seq: SessionSeq,
    pub end_seq: SessionSeq,
    pub summary: Vec<ContentBlock>,
    pub shadowed_range: ShadowedRange,
    pub shadowed_seqs: Vec<SessionSeq>,
    pub shadowed_token_count: u64,
}

/// Why automatic policy is asking a backend to consider compaction.
///
/// Mirrors `CompactionTrigger` (`upstream/dsh/packages/compaction/compaction/src/index.ts:24`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CompactionTrigger {
    Pressure,
    ContextOverflow,
}

impl CompactionTrigger {
    /// Canonical wire string matching DSH `CompactionTrigger`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pressure => "pressure",
            Self::ContextOverflow => "context-overflow",
        }
    }
}

impl fmt::Display for CompactionTrigger {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Expected failure classes for an explicit idle-session compaction request.
///
/// Mirrors `ManualCompactionErrorCode` (`upstream/dsh/packages/compaction/compaction/src/index.ts:27-33`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ManualCompactionErrorCode {
    Busy,
    Cancelled,
    Changed,
    Summary,
    Commit,
    Persistence,
}

impl ManualCompactionErrorCode {
    /// Canonical wire string matching DSH `ManualCompactionErrorCode`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Busy => "busy",
            Self::Cancelled => "cancelled",
            Self::Changed => "changed",
            Self::Summary => "summary",
            Self::Commit => "commit",
            Self::Persistence => "persistence",
        }
    }
}

impl fmt::Display for ManualCompactionErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compaction_and_command_ids_reject_empty_and_roundtrip() {
        let cid = CompactionId::new("cmp-001").unwrap();
        assert_eq!(cid.as_str(), "cmp-001");
        assert_eq!(cid.to_string(), "cmp-001");
        assert_eq!("cmp-001".parse::<CompactionId>().unwrap(), cid);
        assert_eq!(cid.into_inner(), "cmp-001");

        let err = CompactionId::new("").unwrap_err();
        assert_eq!(err.code, ErrorCode::InvalidId);
        assert!(err.location.contains("CompactionId"));

        let cmd = CommandId::new("cmd-7").unwrap();
        assert_eq!(cmd.as_str(), "cmd-7");
        assert_eq!(CommandId::new("").unwrap_err().code, ErrorCode::InvalidId);
    }

    #[test]
    fn checkpoint_source_constructor_and_predicate_match_upstream() {
        let cid = CompactionId::new("cmp-42").unwrap();
        let cmd = CommandId::new("cmd-9").unwrap();

        let src = compact_checkpoint_source(cid.clone(), Some(cmd.clone()));
        assert_eq!(src.kind(), COMPACT_CHECKPOINT_KIND);
        assert_eq!(src.compaction_id, cid);
        assert_eq!(src.source_command_id, Some(cmd));

        let msg_src = MessageSource::from(src.clone());
        assert!(is_compact_checkpoint_source(&msg_src));
        assert_eq!(as_compact_checkpoint_source(&msg_src), Some(&src));

        let user_src = MessageSource::user();
        assert!(!is_compact_checkpoint_source(&user_src));
        assert_eq!(as_compact_checkpoint_source(&user_src), None);

        let err = MessageSource::other("compact-checkpoint").unwrap_err();
        assert_eq!(err.code, ErrorCode::InvalidInput);
    }

    #[test]
    fn compaction_events_and_call_origin_discriminated_union() {
        let cid = CompactionId::new("cmp-1").unwrap();
        let start = CompactionEvent::Start(CompactionStartEvent {
            compaction_id: cid.clone(),
            source_command_id: None,
            turn: Some(3),
        });
        assert_eq!(start.event_type(), "compaction/start");

        let llm_origin = CompactionSummaryCallOrigin::LlmStreamCall {
            raw_output: vec![ContentBlock::text("raw")],
        };
        assert!(llm_origin.is_llm_stream_call());
        assert_eq!(llm_origin.raw_output().unwrap().len(), 1);

        let unmarked_origin = CompactionSummaryCallOrigin::Unmarked { raw_output: None };
        assert!(!unmarked_origin.is_llm_stream_call());
        assert!(unmarked_origin.raw_output().is_none());

        let summary = CompactionEvent::Summary(CompactionSummaryEvent {
            compaction_id: cid.clone(),
            source_command_id: None,
            summary: vec![ContentBlock::text("summary")],
            shadowed_range: ShadowedRange::new(SessionSeq::new(10), SessionSeq::new(4)),
            shadowed_seqs: vec![SessionSeq::new(10), SessionSeq::new(4)],
            omitted_seqs: Some(vec![SessionSeq::new(10)]),
            tool_result_limits: Some(ToolResultLimits {
                threshold_chars: 2048,
                head_chars: 1536,
                tail_chars: 448,
            }),
            shadowed_token_count: 500,
            provider: "deepseek".to_owned(),
            model: "deepseek-chat".to_owned(),
            max_tokens: Some(4096),
            usage: Some(TokenUsage {
                input_tokens: 400,
                output_tokens: 120,
                ..TokenUsage::default()
            }),
            call_origin: llm_origin,
        });
        assert_eq!(summary.event_type(), "compaction/summary");

        let end = CompactionEvent::End(CompactionEndEvent {
            compaction_id: cid,
            source_command_id: None,
            turn: None,
            error: Some("cancelled".to_owned()),
        });
        assert_eq!(end.event_type(), "compaction/end");

        let prune = CompactionEvent::Prune(CompactionPruneEvent {
            shadowed_range: ShadowedRange::new(SessionSeq::new(2), SessionSeq::new(2)),
            shadowed_seqs: vec![SessionSeq::new(2)],
            shadowed_token_count: 90,
        });
        assert_eq!(prune.event_type(), "compaction/prune");

        let result = CompactionResult {
            compaction_id: CompactionId::new("cmp-2").unwrap(),
            source_command_id: Some(CommandId::new("cmd-2").unwrap()),
            start_seq: SessionSeq::new(11),
            summary_seq: SessionSeq::new(12),
            end_seq: SessionSeq::new(14),
            summary: vec![ContentBlock::text("compact")],
            shadowed_range: ShadowedRange::new(SessionSeq::new(1), SessionSeq::new(10)),
            shadowed_seqs: vec![SessionSeq::new(1), SessionSeq::new(10)],
            shadowed_token_count: 1000,
        };
        assert_eq!(result.start_seq.value(), 11);
        assert_eq!(CompactionTrigger::Pressure.as_str(), "pressure");
        assert_eq!(
            CompactionTrigger::ContextOverflow.as_str(),
            "context-overflow"
        );
        assert_eq!(ManualCompactionErrorCode::Busy.as_str(), "busy");
        assert_eq!(ManualCompactionErrorCode::Persistence.as_str(), "persistence");
    }
}
