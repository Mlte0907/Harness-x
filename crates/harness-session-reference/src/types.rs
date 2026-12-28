//! Public session-reference request, candidate, projection, and durable source records.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/context/session-reference/src/types.ts:1-88`
//!     (`SessionReferenceSource`, `SessionReferenceInput`, `SessionReferenceCandidate`,
//!     `SessionReferenceMentionCandidate`, `ReferencedConversationItem`)
//!   - `upstream/dsh/packages/context/session-reference/src/projection.ts:20-38`
//!     (`ReferencedSessionData`, `ReferenceRetentionStats`)
//!   - `upstream/dsh/packages/context/session-reference/src/index.ts:60,97,109,154-177,249-260`
//!     (`LABEL_KEYS`, `inject`, service name, pre-step direct message shapes, candidate records)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/style.txt:36-46` (closed enums `ConversationRole`,
//!     `MessageContentBlock`, `UserMessageSourceKind`, `SurfaceEvent`, `DirectMessageBlock`)
//!   - `AGENTS.md` §6 (manual `Debug` implementations redact session IDs, labels, working
//!     directories, mentions, and conversation text to byte lengths)

use std::fmt;

/// Stable Cordis service name (`index.ts:109`).
pub const SERVICE_NAME: &str = "sessionReferenceResolver";

/// Services injected by the live `SessionReferenceResolver` (`index.ts:97`).
pub const INJECT_SERVICES: [&str; 3] = ["sessionQuery", "sessions", "sessionProjections"];

/// Projection keys read for candidate discovery labels (`index.ts:60`).
pub const LABEL_KEYS: [&str; 2] = ["title", "subagent"];

/// Durable `MessageSource` kind discriminator (`types.ts:13`).
pub const SOURCE_KIND: &str = "session-reference";

/// Durable `MessageSource` context form (`types.ts:15`).
pub const SOURCE_FORM: &str = "recall";

/// Durable `MessageSource` schema version (`types.ts:16`).
pub const SOURCE_VERSION: u32 = 1;

/// One source session selected by a host (`types.ts:40-45`).
#[derive(Clone, PartialEq, Eq)]
pub struct SessionReferenceInput {
    /// Opaque source session identity.
    pub session_id: String,
    /// Optional user-facing mention label.
    pub label: Option<String>,
}

impl fmt::Debug for SessionReferenceInput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionReferenceInput")
            .field("session_id_bytes", &self.session_id.len())
            .field("label_bytes", &self.label.as_ref().map(String::len))
            .finish()
    }
}

/// Deduplicated and label-defaulted session reference (`index.ts:375-402`).
#[derive(Clone, PartialEq, Eq)]
pub struct NormalizedSessionReference {
    /// Opaque source session identity.
    pub session_id: String,
    /// Non-optional display label (defaults to `session_id`).
    pub label: String,
}

impl fmt::Debug for NormalizedSessionReference {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NormalizedSessionReference")
            .field("session_id_bytes", &self.session_id.len())
            .field("label_bytes", &self.label.len())
            .finish()
    }
}

/// Per-reference snapshot facts recorded inside [`SessionReferenceSource`] (`types.ts:17-30`).
#[derive(Clone, PartialEq, Eq)]
pub struct SessionReferenceSourceEntry {
    /// Source session ID.
    pub session_id: String,
    /// Display label recorded with the snapshot.
    pub label: String,
    /// Source session format generation (`None` identifies version 0).
    pub captured_format_version: Option<u32>,
    /// Last event sequence captured, if any.
    pub captured_through_seq: Option<u64>,
    /// Whether the captured surface contained a compaction checkpoint.
    pub compacted: bool,
    /// Count of projected messages before retention.
    pub original_messages: usize,
    /// Count of projected messages retained in the preview.
    pub retained_messages: usize,
    /// Count of whole messages dropped to fit the budget.
    pub omitted_messages: usize,
    /// Total UTF-8 text bytes omitted (dropped messages + truncated tails/middles).
    pub omitted_bytes: usize,
    /// Whether any message or byte was omitted.
    pub truncated: bool,
    /// Zero-based position in the normalized reference list.
    pub input_index: usize,
}

impl fmt::Debug for SessionReferenceSourceEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionReferenceSourceEntry")
            .field("session_id_bytes", &self.session_id.len())
            .field("label_bytes", &self.label.len())
            .field("captured_format_version", &self.captured_format_version)
            .field("captured_through_seq", &self.captured_through_seq)
            .field("compacted", &self.compacted)
            .field("original_messages", &self.original_messages)
            .field("retained_messages", &self.retained_messages)
            .field("omitted_messages", &self.omitted_messages)
            .field("omitted_bytes", &self.omitted_bytes)
            .field("truncated", &self.truncated)
            .field("input_index", &self.input_index)
            .finish()
    }
}

/// Durable source metadata for prepared cross-session context (`types.ts:12-31`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionReferenceSource {
    /// Always `"session-reference"`.
    pub kind: &'static str,
    /// Always `"recall"`.
    pub form: &'static str,
    /// Always `1`.
    pub version: u32,
    /// Per-reference capture facts in input order.
    pub references: Vec<SessionReferenceSourceEntry>,
}

/// One host-facing candidate from exact session metadata (`types.ts:48-65`).
#[derive(Clone, PartialEq, Eq)]
pub struct SessionReferenceCandidate {
    /// Opaque source session identity.
    pub session_id: String,
    /// Latest log-backed title, falling back to `session_id`.
    pub label: String,
    /// Display and canonical-mention text, preferring a subagent's creation label over `label`.
    pub display_title: Option<String>,
    /// Source session working directory, when recorded.
    pub cwd: Option<String>,
    /// True when `cwd` is recorded and equals the requesting agent's working directory.
    pub same_workspace: bool,
    /// Source session creation time in Unix epoch milliseconds.
    pub created_at: i64,
}

impl fmt::Debug for SessionReferenceCandidate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionReferenceCandidate")
            .field("session_id_bytes", &self.session_id.len())
            .field("label_bytes", &self.label.len())
            .field(
                "display_title_bytes",
                &self.display_title.as_ref().map(String::len),
            )
            .field("cwd_bytes", &self.cwd.as_ref().map(String::len))
            .field("same_workspace", &self.same_workspace)
            .field("created_at", &self.created_at)
            .finish()
    }
}

/// One discovery candidate carrying its canonical prompt mention (`types.ts:68-71`).
#[derive(Clone, PartialEq, Eq)]
pub struct SessionReferenceMentionCandidate {
    /// Underlying candidate metadata.
    pub candidate: SessionReferenceCandidate,
    /// Canonical `@[label](dsh-session:…)` mention serialized into the prompt draft.
    pub mention: String,
}

impl fmt::Debug for SessionReferenceMentionCandidate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionReferenceMentionCandidate")
            .field("candidate", &self.candidate)
            .field("mention_bytes", &self.mention.len())
            .finish()
    }
}

/// Original message role for projected conversation items (`types.ts:84`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ConversationRole {
    /// User turn or compaction checkpoint.
    User,
    /// Assistant reply.
    Assistant,
}

impl ConversationRole {
    /// Wire role string (`"user"` or `"assistant"`).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::User => "user",
            Self::Assistant => "assistant",
        }
    }
}

/// Text-only projected conversation item (`types.ts:82-87`).
#[derive(Clone, PartialEq, Eq)]
pub struct ReferencedConversationItem {
    /// Original message role.
    pub role: ConversationRole,
    /// Visible text retained from that message.
    pub text: String,
}

impl fmt::Debug for ReferencedConversationItem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReferencedConversationItem")
            .field("role", &self.role)
            .field("text_bytes", &self.text.len())
            .finish()
    }
}

/// Snapshot data serialized inside the untrusted `<referenced-sessions>` envelope
/// (`projection.ts:21-27`).
#[derive(Clone, PartialEq, Eq)]
pub struct ReferencedSessionData {
    /// Source session ID.
    pub session_id: String,
    /// Host-provided display label serialized with the source.
    pub label: String,
    /// Source session working directory (`None` serializes as JSON `null`).
    pub cwd: Option<String>,
    /// Last event sequence captured (`None` serializes as JSON `null`).
    pub captured_through_seq: Option<u64>,
    /// Retained conversation items.
    pub conversation: Vec<ReferencedConversationItem>,
}

impl fmt::Debug for ReferencedSessionData {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReferencedSessionData")
            .field("session_id_bytes", &self.session_id.len())
            .field("label_bytes", &self.label.len())
            .field("cwd_bytes", &self.cwd.as_ref().map(String::len))
            .field("captured_through_seq", &self.captured_through_seq)
            .field("conversation_len", &self.conversation.len())
            .finish()
    }
}

/// Retention facts stored beside the durable context (`projection.ts:30-37`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReferenceRetentionStats {
    /// True if any projected item originated from a compaction checkpoint.
    pub compacted: bool,
    /// Count of projected messages before retention.
    pub original_messages: usize,
    /// Count of projected messages kept in the preview.
    pub retained_messages: usize,
    /// Count of whole messages dropped.
    pub omitted_messages: usize,
    /// Total UTF-8 text bytes omitted (dropped messages + truncated text).
    pub omitted_bytes: usize,
    /// True when `omitted_messages > 0 || omitted_bytes > 0`.
    pub truncated: bool,
}

/// Caller-injected content block inside a surface message (`projection.ts:48,53`).
#[derive(Clone, PartialEq, Eq)]
pub enum MessageContentBlock {
    /// Visible text block.
    Text(String),
    /// Non-text block (reasoning, tool-call, tool-removal, etc.) excluded from projection.
    Other,
}

impl fmt::Debug for MessageContentBlock {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Text(t) => write!(f, "MessageContentBlock::Text(<{} bytes>)", t.len()),
            Self::Other => f.write_str("MessageContentBlock::Other"),
        }
    }
}

/// Classification of a `user/message` source (`projection.ts:45-47`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum UserMessageSourceKind {
    /// Direct user message (`source.kind === 'user'`).
    User,
    /// Compaction summary checkpoint (`isCompactCheckpointSource(source)`).
    CompactCheckpoint,
    /// Any other injected/plugin/workspace/nested-reference user message (excluded).
    Other,
}

/// Closed surface event variants observed during projection (`projection.ts:43-65`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SurfaceEvent {
    /// `user/message` surface event.
    UserMessage {
        /// Message source classification.
        source: UserMessageSourceKind,
        /// Message content blocks.
        content: Vec<MessageContentBlock>,
    },
    /// `assistant/message` surface event.
    AssistantMessage {
        /// Message content blocks.
        content: Vec<MessageContentBlock>,
    },
    /// `developer/message` (always excluded).
    DeveloperMessage,
    /// `system/message` (always excluded).
    SystemMessage,
    /// `tool/result` (always excluded).
    ToolResult,
}

/// Caller-injected current-surface observation of one source session (`projection.ts:41,81-89`).
#[derive(Clone, PartialEq, Eq)]
pub struct SessionSurfaceSnapshot {
    /// Source session ID.
    pub session_id: String,
    /// Source session working directory, if recorded.
    pub cwd: Option<String>,
    /// Source session format generation (`snapshot.session.version`).
    pub format_version: u32,
    /// Last event sequence captured on the surface.
    pub captured_through_seq: Option<u64>,
    /// Surface events in order.
    pub events: Vec<SurfaceEvent>,
}

impl fmt::Debug for SessionSurfaceSnapshot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionSurfaceSnapshot")
            .field("session_id_bytes", &self.session_id.len())
            .field("cwd_bytes", &self.cwd.as_ref().map(String::len))
            .field("format_version", &self.format_version)
            .field("captured_through_seq", &self.captured_through_seq)
            .field("events_len", &self.events.len())
            .finish()
    }
}

/// Caller-injected session record and projected labels for pure candidate discovery
/// (`index.ts:81-93, 211-260`).
#[derive(Clone, PartialEq, Eq)]
pub struct CandidateRecord {
    /// Source session ID.
    pub session_id: String,
    /// Source session working directory, if recorded.
    pub cwd: Option<String>,
    /// Source session creation time in Unix epoch milliseconds.
    pub created_at: i64,
    /// Projected session title, if available.
    pub title: Option<String>,
    /// Projected subagent creation label, if available.
    pub subagent_label: Option<String>,
}

impl fmt::Debug for CandidateRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CandidateRecord")
            .field("session_id_bytes", &self.session_id.len())
            .field("cwd_bytes", &self.cwd.as_ref().map(String::len))
            .field("created_at", &self.created_at)
            .field("title_bytes", &self.title.as_ref().map(String::len))
            .field(
                "subagent_label_bytes",
                &self.subagent_label.as_ref().map(String::len),
            )
            .finish()
    }
}

/// Content block in a direct user message entering pre-step mention extraction (`index.ts:154-177`).
#[derive(Clone, PartialEq, Eq)]
pub enum DirectMessageBlock {
    /// Plain text block scanned for `@[label](dsh-session:…)` and bare `dsh-session:…` URIs.
    Text(String),
    /// Non-text block preserved verbatim without inspection.
    NonText {
        /// Opaque block kind tag (e.g. `"reasoning"`).
        kind: String,
    },
}

impl fmt::Debug for DirectMessageBlock {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Text(t) => write!(f, "DirectMessageBlock::Text(<{} bytes>)", t.len()),
            Self::NonText { kind } => f
                .debug_struct("DirectMessageBlock::NonText")
                .field("kind", kind)
                .finish(),
        }
    }
}

/// Result of extracting references from one direct message's content blocks (`index.ts:154-177`).
#[derive(Clone, PartialEq, Eq)]
pub struct ParsedDirectMessage {
    /// Content blocks with mentions replaced by readable `@label` spans.
    pub content: Vec<DirectMessageBlock>,
    /// Extracted references in first-appearance order, before deduplication.
    pub references: Vec<SessionReferenceInput>,
}

impl fmt::Debug for ParsedDirectMessage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ParsedDirectMessage")
            .field("content_len", &self.content.len())
            .field("references_len", &self.references.len())
            .finish()
    }
}
