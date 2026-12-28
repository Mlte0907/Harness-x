//! `harness-feedback` — Pure-`std` DeepSeek feedback pure logic:
//! session-level feedback category taxonomy & record normalization
//! (`command-feedback`), plus per-message feedback item validation,
//! UTF-8 byte-budgeted note checking, projection folding, and CAS put/delete
//! decisions (`message-feedback`).
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/feedback/command-feedback/src/categories.ts:7-16`
//!     (`FEEDBACK_CATEGORIES` fixed presentation order)
//!   - `upstream/dsh/packages/feedback/command-feedback/src/types.ts:13-69`
//!     (`FeedbackCategory`, `FeedbackRecord`, `SessionFeedbackRecordRequest`,
//!     `SessionFeedbackSessionNotFound`)
//!   - `upstream/dsh/packages/feedback/command-feedback/src/index.ts:27-30,45-68,105-113`
//!     (`recordFeedback` trim/blank-absent normalization, `/feedback` command
//!     blank-text rejection & usage hint)
//!   - `upstream/dsh/packages/feedback/message-feedback/src/types.ts:14-174`
//!     (`MessageFeedbackVersion`, `MessageFeedbackRating`, `MessageFeedbackItem`,
//!     `MessageFeedbackPut`, `MessageFeedbackDelete`, `MessageFeedbackPutRequest`,
//!     `MessageFeedbackDeleteRequest`, failure codes `target-not-found`,
//!     `version-conflict`, `note-blank`, `note-too-large`)
//!   - `upstream/dsh/packages/feedback/message-feedback/src/message-feedback-projection.ts:21-97`
//!     (`messageFeedback` v1 projection key/version, item validation
//!     `note.trim().length > 0`, UUID version, `updatedAt >= createdAt`,
//!     owner filtering, first-insertion item order, in-place put replacement,
//!     delete removal, accepted append-surface assistant message targets)
//!   - `upstream/dsh/packages/feedback/message-feedback/src/index.ts:39-42,91-94,108-111,124-194,242-254`
//!     (`Config.maxNoteBytes` positive integer validation, `resolveNote` using
//!     UTF-8 `Buffer.byteLength`, `put` target/version/no-op/material decisions
//!     with `createdAt` preservation and `updatedAt = max(now, prev.updatedAt)`,
//!     `delete` absent-idempotent and version-conflict decisions)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/packages.txt:27-30` & `AGENTS.md` §4 Invariant #2
//!     (`declared_caps() -> vec![]`)
//!   - `upstream/blood-guide/effects.txt:5-23` & Invariant #3 (pure `std`,
//!     zero direct FS/Net/Clock/Random IO; timestamps and UUID versions are
//!     caller-injected)
//!   - `upstream/blood-guide/style.txt:36-46` (discriminated enums for
//!     categories, ratings, projection events, put/delete decisions, and
//!     business failures)
//!   - `upstream/blood-guide/traps.txt:19-28` (Bar v2 caps [`MAX_ITEMS`],
//!     [`MAX_TARGETS`], [`MAX_PROJECTION_EVENTS`], [`MAX_FEEDBACK_TEXT_BYTES`],
//!     [`MAX_NOTE_INPUT_BYTES`]; checked timestamps <= [`MAX_SAFE_INTEGER`];
//!     zero panics; structured five-field error per `AGENTS.md` §6)
//!   - Feedback text and message notes never enter `Debug` (byte lengths only)
//!     or error fields.
//! - **UTF-8 vs UTF-16 note-budget note** (`docs/tasks/M2-batch27.yaml` batch26 A2):
//!   - Note length is measured strictly in UTF-8 bytes (`str::len()`), matching
//!     upstream `Buffer.byteLength(note, 'utf8')` (`message-feedback/src/index.ts:245`),
//!     never UTF-16 code units.
//! - **Known differences** (`docs/tasks/M2-batch27.yaml`):
//!   - Cordis service registration, Typert Remote RPC, `/feedback` command
//!     registration, session-store lookup/activation, and durability flush
//!     barriers are deferred to the host batch.
//!   - Projection fold enforces Bar v2 caps [`MAX_ITEMS`] and [`MAX_TARGETS`]
//!     (and [`MAX_PROJECTION_EVENTS`] for slice folds) instead of growing
//!     unboundedly (batch26 A1 disposition).
//!   - `MessageFeedbackVersion` validates 36-byte ASCII 8-4-4-4-12 hex UUIDs
//!     (case-insensitive), matching `anonymous-user-id`; upstream Zod `z.uuid()`
//!     additionally restricts version/variant nibbles.
//!   - JS `String.prototype.trim` and Rust `str::trim` differ on a few rare
//!     Unicode whitespace code points. For notes exceeding
//!     [`MAX_NOTE_INPUT_BYTES`], `resolve_note` fails closed with
//!     `note-too-large` without scanning for blankness (Bar v2).

#![forbid(unsafe_code)]

use std::fmt;

use harness_caps::Cap;
use harness_types::{ErrorCode, HarnessError, MessageId, SessionId};

/// Command-feedback plugin name (`command-feedback/src/index.ts:27`).
pub const COMMAND_FEEDBACK_PLUGIN_NAME: &str = "command-feedback";
/// Command-feedback definition id (`command-feedback/src/index.ts:106`).
pub const COMMAND_FEEDBACK_DEFINITION_ID: &str = "@deepseek-ai/dsh-command-feedback";
/// Slash command name (`command-feedback/src/index.ts:107`).
pub const FEEDBACK_COMMAND_NAME: &str = "feedback";
/// Command usage string (`command-feedback/src/index.ts:30`).
pub const FEEDBACK_COMMAND_USAGE: &str = "Usage: /feedback <text>";
/// Session-level feedback event type (`command-feedback/src/types.ts:39`).
pub const FEEDBACK_RECORD_EVENT_TYPE: &str = "feedback/record";

/// Message-feedback projection key (`message-feedback-projection.ts:53`).
pub const MESSAGE_FEEDBACK_PROJECTION_KEY: &str = "messageFeedback";
/// Message-feedback projection state version (`message-feedback-projection.ts:54`).
pub const MESSAGE_FEEDBACK_STATE_VERSION: u32 = 1;
/// Message-feedback put event type (`message-feedback/src/types.ts:57`).
pub const MESSAGE_FEEDBACK_PUT_EVENT_TYPE: &str = "feedback/message-put";
/// Message-feedback delete event type (`message-feedback/src/types.ts:59`).
pub const MESSAGE_FEEDBACK_DELETE_EVENT_TYPE: &str = "feedback/message-delete";

/// Exact ASCII byte length of a 8-4-4-4-12 UUID string.
pub const UUID_LEN: usize = 36;
/// IEEE-754 `Number.MAX_SAFE_INTEGER` (`2^53 - 1`, `message-feedback-projection.ts:21`).
pub const MAX_SAFE_INTEGER: u64 = (1u64 << 53) - 1;

/// Bar v2 cap on UTF-8 bytes accepted in one session-level feedback record text.
pub const MAX_FEEDBACK_TEXT_BYTES: usize = 1_048_576;
/// Bar v2 cap on UTF-8 bytes configured for `max_note_bytes` or scanned in one note.
pub const MAX_NOTE_INPUT_BYTES: usize = 1_048_576;
/// Bar v2 cap on feedback items retained in one projection state (batch26 A1).
pub const MAX_ITEMS: usize = 10_000;
/// Bar v2 cap on ratable assistant message targets in one projection state (batch26 A1).
pub const MAX_TARGETS: usize = 100_000;
/// Bar v2 cap on events folded in one slice-fold call.
pub const MAX_PROJECTION_EVENTS: usize = 200_000;

/// Zero host capabilities: pure logic declares none (Invariant #2).
pub fn declared_caps() -> Vec<Cap> {
    Vec::new()
}

/// Closed machine-routable error codes for structural/invariant failures.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FeedbackErrorCode {
    /// Configuration limit was zero or exceeded Bar v2 cap (`message-feedback/src/index.ts:108-110`).
    InvalidConfig,
    /// Input exceeded a Bar v2 byte or event-count limit.
    InputTooLarge,
    /// Projection item or target collection reached its Bar v2 capacity cap.
    CapacityExceeded,
    /// UUID string did not match 8-4-4-4-12 hex syntax (`message-feedback-projection.ts:27`).
    InvalidUuid,
    /// Feedback item failed schema validation (blank note, invalid timestamp,
    /// or `updatedAt < createdAt`, `message-feedback-projection.ts:22-30`).
    InvalidItem,
    /// Timestamp exceeded `Number.MAX_SAFE_INTEGER` (`message-feedback-projection.ts:21`).
    InvalidTimestamp,
    /// Request session id did not match the projection state owner.
    OwnerMismatch,
    /// `/feedback` command received empty or whitespace-only text (`command-feedback/src/index.ts:60-62`).
    FeedbackTextRequired,
}

impl FeedbackErrorCode {
    /// Stable uppercase wire string.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InvalidConfig => "INVALID_CONFIG",
            Self::InputTooLarge => "INPUT_TOO_LARGE",
            Self::CapacityExceeded => "CAPACITY_EXCEEDED",
            Self::InvalidUuid => "INVALID_UUID",
            Self::InvalidItem => "INVALID_ITEM",
            Self::InvalidTimestamp => "INVALID_TIMESTAMP",
            Self::OwnerMismatch => "OWNER_MISMATCH",
            Self::FeedbackTextRequired => "FEEDBACK_TEXT_REQUIRED",
        }
    }

    /// Parse a wire error code string.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "INVALID_CONFIG" => Some(Self::InvalidConfig),
            "INPUT_TOO_LARGE" => Some(Self::InputTooLarge),
            "CAPACITY_EXCEEDED" => Some(Self::CapacityExceeded),
            "INVALID_UUID" => Some(Self::InvalidUuid),
            "INVALID_ITEM" => Some(Self::InvalidItem),
            "INVALID_TIMESTAMP" => Some(Self::InvalidTimestamp),
            "OWNER_MISMATCH" => Some(Self::OwnerMismatch),
            "FEEDBACK_TEXT_REQUIRED" => Some(Self::FeedbackTextRequired),
            _ => None,
        }
    }

    const fn fix_hint(self) -> &'static str {
        match self {
            Self::InvalidConfig => "set max_note_bytes in 1..=MAX_NOTE_INPUT_BYTES",
            Self::InputTooLarge => "bound feedback input within the documented Bar v2 cap",
            Self::CapacityExceeded => "enforce projection item/target limits or compact session",
            Self::InvalidUuid => "supply a 36-byte ASCII 8-4-4-4-12 hex UUID version token",
            Self::InvalidItem => "ensure note is non-blank, version is UUID, and updated_at >= created_at",
            Self::InvalidTimestamp => "supply epoch-millisecond timestamp <= Number.MAX_SAFE_INTEGER",
            Self::OwnerMismatch => "pass the projection state owned by request.session_id",
            Self::FeedbackTextRequired => "Feedback text is required. Usage: /feedback <text>",
        }
    }
}

/// Structured five-field error (`AGENTS.md` §6); never carries feedback text
/// or note prose.
#[derive(Clone, PartialEq, Eq)]
pub struct FeedbackError {
    /// Machine-routable failure class.
    pub code: FeedbackErrorCode,
    /// Redacted summary message.
    pub message: String,
    /// Expected precondition.
    pub expected: String,
    /// Observed failure summary (counts/lengths only).
    pub found: String,
    /// Provenance location.
    pub location: &'static str,
    /// Remediation hint.
    pub fix_hint: &'static str,
}

impl FeedbackError {
    fn new(
        code: FeedbackErrorCode,
        expected: impl Into<String>,
        found: impl Into<String>,
        location: &'static str,
    ) -> Self {
        Self {
            code,
            message: code.as_str().to_string(),
            expected: expected.into(),
            found: found.into(),
            location,
            fix_hint: code.fix_hint(),
        }
    }

    /// Convert into a workspace-standard [`HarnessError`].
    pub fn into_harness_error(self) -> HarnessError {
        let code = match self.code {
            FeedbackErrorCode::InvalidUuid => ErrorCode::InvalidId,
            FeedbackErrorCode::OwnerMismatch => ErrorCode::InvalidState,
            FeedbackErrorCode::InvalidItem => ErrorCode::CorruptLog,
            _ => ErrorCode::InvalidInput,
        };
        HarnessError::new(code, self.expected, self.found, self.location, self.fix_hint)
    }
}

impl fmt::Debug for FeedbackError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FeedbackError")
            .field("code", &self.code)
            .field("expected", &self.expected)
            .field("found", &self.found)
            .field("location", &self.location)
            .finish()
    }
}

impl fmt::Display for FeedbackError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}: expected {}, found {}",
            self.code.as_str(),
            self.expected,
            self.found
        )
    }
}

impl std::error::Error for FeedbackError {}

// ---------------------------------------------------------------------------
// Shared category taxonomy & session-level feedback (`command-feedback`)
// ---------------------------------------------------------------------------

/// Fixed feedback category taxonomy (`command-feedback/src/types.ts:13-20`,
/// `categories.ts:7-16`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FeedbackCategory {
    /// `'task-result'`
    TaskResult,
    /// `'instruction-following'`
    InstructionFollowing,
    /// `'product-interaction'`
    ProductInteraction,
    /// `'service-stability'`
    ServiceStability,
    /// `'resource-cost'`
    ResourceCost,
    /// `'security-privacy-permission'`
    SecurityPrivacyPermission,
    /// `'other'`
    Other,
}

/// Every feedback category in exact upstream presentation order
/// (`command-feedback/src/categories.ts:7-16`).
pub const FEEDBACK_CATEGORIES: [FeedbackCategory; 7] = [
    FeedbackCategory::TaskResult,
    FeedbackCategory::InstructionFollowing,
    FeedbackCategory::ProductInteraction,
    FeedbackCategory::ServiceStability,
    FeedbackCategory::ResourceCost,
    FeedbackCategory::SecurityPrivacyPermission,
    FeedbackCategory::Other,
];

impl FeedbackCategory {
    /// Stable durable wire vocabulary string (`command-feedback/src/categories.ts:7-16`).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::TaskResult => "task-result",
            Self::InstructionFollowing => "instruction-following",
            Self::ProductInteraction => "product-interaction",
            Self::ServiceStability => "service-stability",
            Self::ResourceCost => "resource-cost",
            Self::SecurityPrivacyPermission => "security-privacy-permission",
            Self::Other => "other",
        }
    }

    /// Parse one wire category string; returns `None` for unknown values.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "task-result" => Some(Self::TaskResult),
            "instruction-following" => Some(Self::InstructionFollowing),
            "product-interaction" => Some(Self::ProductInteraction),
            "service-stability" => Some(Self::ServiceStability),
            "resource-cost" => Some(Self::ResourceCost),
            "security-privacy-permission" => Some(Self::SecurityPrivacyPermission),
            "other" => Some(Self::Other),
            _ => None,
        }
    }
}

impl fmt::Display for FeedbackCategory {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One normalized Session-level `feedback/record` payload
/// (`command-feedback/src/types.ts:27-32`, `index.ts:45-51`).
///
/// Both members are optional: an entry with neither still records that the
/// human asked for the Session to be reviewed. `Debug` redacts `text` (byte
/// length only).
#[derive(Clone, PartialEq, Eq, Default)]
pub struct FeedbackRecord {
    /// Trimmed free-text remark; never empty/blank when `Some`.
    pub text: Option<String>,
    /// Optional category.
    pub category: Option<FeedbackCategory>,
}

impl fmt::Debug for FeedbackRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FeedbackRecord")
            .field("text_len", &self.text.as_ref().map(String::len))
            .field("category", &self.category)
            .finish()
    }
}

/// Normalize one session-level feedback record (`command-feedback/src/index.ts:45-51`):
/// trims surrounding whitespace and records blank text as `None` (absent).
/// An entry with neither `text` nor `category` is valid.
pub fn normalize_feedback_record(
    text: Option<&str>,
    category: Option<FeedbackCategory>,
) -> Result<FeedbackRecord, FeedbackError> {
    let normalized_text = match text {
        None => None,
        Some(raw) => {
            if raw.len() > MAX_FEEDBACK_TEXT_BYTES {
                return Err(FeedbackError::new(
                    FeedbackErrorCode::InputTooLarge,
                    format!("feedback text <= {MAX_FEEDBACK_TEXT_BYTES} UTF-8 bytes"),
                    format!("text_bytes={}", raw.len()),
                    "harness-feedback::normalize_feedback_record (command-feedback/src/index.ts:46)",
                ));
            }
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                None
            } else {
                Some(trimmed.to_string())
            }
        }
    };
    Ok(FeedbackRecord {
        text: normalized_text,
        category,
    })
}

/// Validate `/feedback <text>` raw command input (`command-feedback/src/index.ts:60-63`):
/// rejects empty/whitespace-only input; otherwise normalizes via
/// [`normalize_feedback_record`].
pub fn validate_feedback_command_input(raw_input: &str) -> Result<FeedbackRecord, FeedbackError> {
    if raw_input.len() > MAX_FEEDBACK_TEXT_BYTES {
        return Err(FeedbackError::new(
            FeedbackErrorCode::InputTooLarge,
            format!("feedback text <= {MAX_FEEDBACK_TEXT_BYTES} UTF-8 bytes"),
            format!("text_bytes={}", raw_input.len()),
            "harness-feedback::validate_feedback_command_input (command-feedback/src/index.ts:60)",
        ));
    }
    let record = normalize_feedback_record(Some(raw_input), None)?;
    if record.text.is_none() {
        return Err(FeedbackError::new(
            FeedbackErrorCode::FeedbackTextRequired,
            "non-blank feedback text",
            "blank input",
            "harness-feedback::validate_feedback_command_input (command-feedback/src/index.ts:60-62)",
        ));
    }
    Ok(record)
}

/// Request payload for `sessionFeedback.record` (`command-feedback/src/types.ts:44-51`).
/// `Debug` redacts `text` (byte length only).
#[derive(Clone, PartialEq, Eq)]
pub struct SessionFeedbackRecordRequest {
    /// Live Session the remark describes.
    pub session_id: SessionId,
    /// Optional raw remark; blank text normalizes to absent.
    pub text: Option<String>,
    /// Optional category.
    pub category: Option<FeedbackCategory>,
}

impl SessionFeedbackRecordRequest {
    /// Normalize this request into its durable `feedback/record` payload.
    pub fn normalize_record(&self) -> Result<FeedbackRecord, FeedbackError> {
        normalize_feedback_record(self.text.as_deref(), self.category)
    }
}

impl fmt::Debug for SessionFeedbackRecordRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionFeedbackRecordRequest")
            .field("session_id", &self.session_id)
            .field("text_len", &self.text.as_ref().map(String::len))
            .field("category", &self.category)
            .finish()
    }
}

/// Failure when no live Session carries the requested id
/// (`command-feedback/src/types.ts:60-63`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionFeedbackSessionNotFound {
    /// Target Session id that was not live.
    pub session_id: SessionId,
}

impl SessionFeedbackSessionNotFound {
    /// Stable wire error code (`command-feedback/src/types.ts:61`).
    pub const CODE: &'static str = "session-not-found";
}

// ---------------------------------------------------------------------------
// Per-message feedback vocabulary (`message-feedback/src/types.ts`)
// ---------------------------------------------------------------------------

/// Validate an exact 8-4-4-4-12 ASCII hex UUID (case-insensitive).
pub fn is_valid_uuid(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    if bytes.len() != UUID_LEN {
        return false;
    }
    for (idx, &b) in bytes.iter().enumerate() {
        let is_hyphen_pos = matches!(idx, 8 | 13 | 18 | 23);
        if is_hyphen_pos {
            if b != b'-' {
                return false;
            }
        } else if !b.is_ascii_hexdigit() {
            return false;
        }
    }
    true
}

/// Opaque compare-and-set version token for one message-feedback revision
/// (`message-feedback/src/types.ts:14`, `message-feedback-projection.ts:27`).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct MessageFeedbackVersion(String);

impl MessageFeedbackVersion {
    /// Construct a validated UUID version token.
    pub fn parse(raw: &str) -> Result<Self, FeedbackError> {
        if !is_valid_uuid(raw) {
            return Err(FeedbackError::new(
                FeedbackErrorCode::InvalidUuid,
                "36-byte ASCII UUID (8-4-4-4-12 hex)",
                format!("len={}", raw.len()),
                "harness-feedback::MessageFeedbackVersion::parse (message-feedback-projection.ts:27)",
            ));
        }
        Ok(Self(raw.to_string()))
    }

    /// Borrow the underlying version string.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Consume the wrapper and return the owned string.
    pub fn into_inner(self) -> String {
        self.0
    }
}

impl fmt::Display for MessageFeedbackVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Overall judgment of one assistant message (`message-feedback/src/types.ts:17`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MessageFeedbackRating {
    /// `'positive'`
    Positive,
    /// `'negative'`
    Negative,
}

impl MessageFeedbackRating {
    /// Stable wire string (`message-feedback/src/types.ts:17`).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Positive => "positive",
            Self::Negative => "negative",
        }
    }

    /// Parse one wire rating string.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "positive" => Some(Self::Positive),
            "negative" => Some(Self::Negative),
            _ => None,
        }
    }
}

impl fmt::Display for MessageFeedbackRating {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Required deployment policy for optional notes
/// (`message-feedback/src/index.ts:39-42,91-94,108-111`).
///
/// `max_note_bytes` is strictly a UTF-8 byte limit (matching upstream
/// `Buffer.byteLength(note, 'utf8')`, `index.ts:245`), not UTF-16 code units.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MessageFeedbackConfig {
    /// Maximum UTF-8 byte length accepted for one note (`1..=MAX_NOTE_INPUT_BYTES`).
    pub max_note_bytes: usize,
}

impl MessageFeedbackConfig {
    /// Validate configuration bounds (`message-feedback/src/index.ts:108-110`).
    pub fn validate(self) -> Result<Self, FeedbackError> {
        if self.max_note_bytes == 0 {
            return Err(FeedbackError::new(
                FeedbackErrorCode::InvalidConfig,
                "max_note_bytes >= 1",
                "max_note_bytes=0",
                "harness-feedback::MessageFeedbackConfig::validate (message-feedback/src/index.ts:108)",
            ));
        }
        if self.max_note_bytes > MAX_NOTE_INPUT_BYTES {
            return Err(FeedbackError::new(
                FeedbackErrorCode::InvalidConfig,
                format!("max_note_bytes <= {MAX_NOTE_INPUT_BYTES}"),
                format!("max_note_bytes={}", self.max_note_bytes),
                "harness-feedback::MessageFeedbackConfig::validate (message-feedback/src/index.ts:108)",
            ));
        }
        Ok(self)
    }
}

/// One current feedback item and its opaque mutation token
/// (`message-feedback/src/types.ts:20-35`).
///
/// `Debug` redacts `note` (reporting only UTF-8 byte length).
#[derive(Clone, PartialEq, Eq)]
pub struct MessageFeedbackItem {
    /// Stable identity of the assistant message inside the owning Session.
    pub message_id: MessageId,
    /// Overall positive or negative judgment.
    pub rating: MessageFeedbackRating,
    /// Optional explanation, preserved verbatim after validation.
    pub note: Option<String>,
    /// Optional category.
    pub category: Option<FeedbackCategory>,
    /// Equality-only CAS token replaced on every material create/update.
    pub version: MessageFeedbackVersion,
    /// Host-assigned creation time in Unix epoch milliseconds (`<= MAX_SAFE_INTEGER`).
    pub created_at: u64,
    /// Host-assigned time of the most recent material update (`>= created_at`).
    pub updated_at: u64,
}

impl fmt::Debug for MessageFeedbackItem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MessageFeedbackItem")
            .field("message_id", &self.message_id)
            .field("rating", &self.rating)
            .field("note_len", &self.note.as_ref().map(String::len))
            .field("category", &self.category)
            .field("version", &self.version)
            .field("created_at", &self.created_at)
            .field("updated_at", &self.updated_at)
            .finish()
    }
}

/// Payload of `feedback/message-put` (`message-feedback/src/types.ts:38-43`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MessageFeedbackPut {
    /// Owning Session; inherited feedback in a fork belongs to its parent.
    pub session_id: SessionId,
    /// Complete item value after this mutation.
    pub item: MessageFeedbackItem,
}

/// Payload of `feedback/message-delete` (`message-feedback/src/types.ts:46-51`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MessageFeedbackDelete {
    /// Session that owns the deleted feedback.
    pub session_id: SessionId,
    /// Message whose feedback was removed.
    pub message_id: MessageId,
}

/// Request to create or replace feedback for one assistant message
/// (`message-feedback/src/types.ts:79-92`).
///
/// `Debug` redacts `note` (reporting only UTF-8 byte length).
#[derive(Clone, PartialEq, Eq)]
pub struct MessageFeedbackPutRequest {
    /// Session owning the target assistant message.
    pub session_id: SessionId,
    /// Target assistant-message identity.
    pub message_id: MessageId,
    /// Desired rating.
    pub rating: MessageFeedbackRating,
    /// Optional non-blank explanation (preserved verbatim on accept).
    pub note: Option<String>,
    /// Optional category; `None` keeps/clears uncategorized.
    pub category: Option<FeedbackCategory>,
    /// Observed item version, or `None` to require that no item exists.
    pub if_version: Option<MessageFeedbackVersion>,
}

impl fmt::Debug for MessageFeedbackPutRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MessageFeedbackPutRequest")
            .field("session_id", &self.session_id)
            .field("message_id", &self.message_id)
            .field("rating", &self.rating)
            .field("note_len", &self.note.as_ref().map(String::len))
            .field("category", &self.category)
            .field("if_version", &self.if_version)
            .finish()
    }
}

/// Request to delete feedback for one message (`message-feedback/src/types.ts:98-105`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MessageFeedbackDeleteRequest {
    /// Session owning the target message.
    pub session_id: SessionId,
    /// Message whose feedback should be absent after this operation.
    pub message_id: MessageId,
    /// Observed item version; ignored when the item is already absent.
    pub if_version: MessageFeedbackVersion,
}

/// Version-conflict failure payload (`message-feedback/src/types.ts:123-127`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MessageFeedbackVersionConflict {
    /// Authoritative current item, or `None` when it does not exist.
    pub current: Option<MessageFeedbackItem>,
}

impl MessageFeedbackVersionConflict {
    /// Stable wire error code (`message-feedback/src/types.ts:124`).
    pub const CODE: &'static str = "version-conflict";
}

/// Business failures shared by public message-feedback operations
/// (`message-feedback/src/types.ts:116-145`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MessageFeedbackFailure {
    /// Target message is not an accepted append-origin assistant message
    /// (`message-feedback/src/types.ts:116-120`).
    TargetNotFound {
        /// Owning session id.
        session_id: SessionId,
        /// Rejected message id.
        message_id: MessageId,
    },
    /// Observed version did not match current item version
    /// (`message-feedback/src/types.ts:123-127`).
    VersionConflict(MessageFeedbackVersionConflict),
    /// Supplied note contained no non-whitespace character
    /// (`message-feedback/src/types.ts:130-132`).
    NoteBlank,
    /// Supplied note exceeded configured UTF-8 byte limit
    /// (`message-feedback/src/types.ts:135-139`, `index.ts:245-248`).
    NoteTooLarge {
        /// Configured UTF-8 byte limit.
        max_bytes: usize,
        /// Actual UTF-8 byte length of the rejected note.
        actual_bytes: usize,
    },
}

impl MessageFeedbackFailure {
    /// Stable upstream wire failure code (`message-feedback/src/types.ts:117-136`).
    pub const fn code(&self) -> &'static str {
        match self {
            Self::TargetNotFound { .. } => "target-not-found",
            Self::VersionConflict(_) => "version-conflict",
            Self::NoteBlank => "note-blank",
            Self::NoteTooLarge { .. } => "note-too-large",
        }
    }
}

// ---------------------------------------------------------------------------
// Validation helpers (`message-feedback/src/index.ts`, `projection.ts`)
// ---------------------------------------------------------------------------

fn validate_timestamp(ts: u64, location: &'static str) -> Result<(), FeedbackError> {
    if ts > MAX_SAFE_INTEGER {
        return Err(FeedbackError::new(
            FeedbackErrorCode::InvalidTimestamp,
            format!("timestamp <= {MAX_SAFE_INTEGER}"),
            format!("timestamp={ts}"),
            location,
        ));
    }
    Ok(())
}

/// Validate a [`MessageFeedbackItem`] against the persisted projection schema
/// (`message-feedback-projection.ts:21-30`):
/// - `message_id` non-empty
/// - if `note` is `Some`, UTF-8 byte length <= [`MAX_NOTE_INPUT_BYTES`] and
///   contains at least one non-whitespace character
/// - `version` is a valid 8-4-4-4-12 hex UUID
/// - `created_at` and `updated_at` are `<= MAX_SAFE_INTEGER`
/// - `updated_at >= created_at`
pub fn validate_message_feedback_item(item: &MessageFeedbackItem) -> Result<(), FeedbackError> {
    if item.message_id.as_str().is_empty() {
        return Err(FeedbackError::new(
            FeedbackErrorCode::InvalidItem,
            "non-empty message_id",
            "message_id_len=0",
            "harness-feedback::validate_message_feedback_item (message-feedback-projection.ts:23)",
        ));
    }
    if let Some(note) = &item.note {
        if note.len() > MAX_NOTE_INPUT_BYTES {
            return Err(FeedbackError::new(
                FeedbackErrorCode::InputTooLarge,
                format!("note <= {MAX_NOTE_INPUT_BYTES} UTF-8 bytes"),
                format!("note_bytes={}", note.len()),
                "harness-feedback::validate_message_feedback_item (message-feedback-projection.ts:25)",
            ));
        }
        if note.trim().is_empty() {
            return Err(FeedbackError::new(
                FeedbackErrorCode::InvalidItem,
                "non-blank note when present",
                format!("blank note_bytes={}", note.len()),
                "harness-feedback::validate_message_feedback_item (message-feedback-projection.ts:25)",
            ));
        }
    }
    if !is_valid_uuid(item.version.as_str()) {
        return Err(FeedbackError::new(
            FeedbackErrorCode::InvalidUuid,
            "36-byte ASCII UUID (8-4-4-4-12 hex)",
            format!("version_len={}", item.version.as_str().len()),
            "harness-feedback::validate_message_feedback_item (message-feedback-projection.ts:27)",
        ));
    }
    validate_timestamp(
        item.created_at,
        "harness-feedback::validate_message_feedback_item (message-feedback-projection.ts:28)",
    )?;
    validate_timestamp(
        item.updated_at,
        "harness-feedback::validate_message_feedback_item (message-feedback-projection.ts:29)",
    )?;
    if item.updated_at < item.created_at {
        return Err(FeedbackError::new(
            FeedbackErrorCode::InvalidItem,
            "updated_at >= created_at",
            format!("created_at={} updated_at={}", item.created_at, item.updated_at),
            "harness-feedback::validate_message_feedback_item (message-feedback-projection.ts:30)",
        ));
    }
    Ok(())
}

/// Validate an optional note against `config.max_note_bytes` in UTF-8 bytes
/// (`message-feedback/src/index.ts:242-250`).
///
/// On success returns the note **verbatim** (untrimmed), matching upstream.
/// Returns `Err(FeedbackError)` if `config` itself is invalid; returns
/// `Ok(Err(MessageFeedbackFailure))` for business rejections (`note-blank` or
/// `note-too-large`).
pub fn resolve_note(
    note: Option<&str>,
    config: MessageFeedbackConfig,
) -> Result<Result<Option<String>, MessageFeedbackFailure>, FeedbackError> {
    let config = config.validate()?;
    let Some(raw) = note else {
        return Ok(Ok(None));
    };
    let actual_bytes = raw.len();
    // Bar v2: bound scanning before checking trim on huge inputs.
    if actual_bytes > MAX_NOTE_INPUT_BYTES {
        return Ok(Err(MessageFeedbackFailure::NoteTooLarge {
            max_bytes: config.max_note_bytes,
            actual_bytes,
        }));
    }
    if raw.trim().is_empty() {
        return Ok(Err(MessageFeedbackFailure::NoteBlank));
    }
    if actual_bytes > config.max_note_bytes {
        return Ok(Err(MessageFeedbackFailure::NoteTooLarge {
            max_bytes: config.max_note_bytes,
            actual_bytes,
        }));
    }
    Ok(Ok(Some(raw.to_string())))
}

// ---------------------------------------------------------------------------
// Message-feedback projection (`message-feedback-projection.ts`)
// ---------------------------------------------------------------------------

/// Plain projection state for one Session (`message-feedback-projection.ts:40-47`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MessageFeedbackState {
    /// Id of the Session whose feedback this state carries.
    pub owner: SessionId,
    /// Current feedback items in first-insertion order (capped at [`MAX_ITEMS`]).
    pub items: Vec<MessageFeedbackItem>,
    /// Ratable assistant message ids from accepted surface appends, in log
    /// order (capped at [`MAX_TARGETS`]).
    pub targets: Vec<MessageId>,
}

/// Distilled Session log event consumed by the message-feedback projection
/// (`message-feedback-projection.ts:65-95`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MessageFeedbackProjectionEvent {
    /// An `assistant/message` event (`message-feedback-projection.ts:67-72`).
    AssistantMessage {
        /// Whether `isAppendSurfaceEvent(event)` is true (`surfaceOp == "append"`).
        is_append_surface: bool,
        /// Result of `deriveEventMessage(event)?.id`; `None` when empty or
        /// non-projected.
        derived_message_id: Option<MessageId>,
    },
    /// A `feedback/message-put` event (`message-feedback-projection.ts:73-81`).
    MessagePut(MessageFeedbackPut),
    /// A `feedback/message-delete` event (`message-feedback-projection.ts:82-88`).
    MessageDelete(MessageFeedbackDelete),
    /// Any unrelated event (`message-feedback-projection.ts:89-91`).
    Other,
}

impl MessageFeedbackState {
    /// Initialize empty projection state for `owner`
    /// (`message-feedback-projection.ts:60-64`).
    pub fn init(owner: SessionId) -> Self {
        Self {
            owner,
            items: Vec::new(),
            targets: Vec::new(),
        }
    }

    /// Validate a restored projection state against `stateSchema` and Bar v2
    /// bounds (`message-feedback-projection.ts:55-59`).
    pub fn validate(&self) -> Result<(), FeedbackError> {
        if self.owner.as_str().is_empty() {
            return Err(FeedbackError::new(
                FeedbackErrorCode::InvalidItem,
                "non-empty owner session_id",
                "owner_len=0",
                "harness-feedback::MessageFeedbackState::validate (message-feedback-projection.ts:56)",
            ));
        }
        if self.items.len() > MAX_ITEMS {
            return Err(FeedbackError::new(
                FeedbackErrorCode::CapacityExceeded,
                format!("items <= {MAX_ITEMS}"),
                format!("items={}", self.items.len()),
                "harness-feedback::MessageFeedbackState::validate (message-feedback-projection.ts:57)",
            ));
        }
        if self.targets.len() > MAX_TARGETS {
            return Err(FeedbackError::new(
                FeedbackErrorCode::CapacityExceeded,
                format!("targets <= {MAX_TARGETS}"),
                format!("targets={}", self.targets.len()),
                "harness-feedback::MessageFeedbackState::validate (message-feedback-projection.ts:58)",
            ));
        }
        for item in &self.items {
            validate_message_feedback_item(item)?;
        }
        for target in &self.targets {
            if target.as_str().is_empty() {
                return Err(FeedbackError::new(
                    FeedbackErrorCode::InvalidItem,
                    "non-empty target message_id",
                    "target_len=0",
                    "harness-feedback::MessageFeedbackState::validate (message-feedback-projection.ts:58)",
                ));
            }
        }
        Ok(())
    }

    /// Apply one event in place (`message-feedback-projection.ts:65-95`).
    /// Returns `Ok(true)` when state changed, `Ok(false)` when unchanged.
    pub fn apply_event(
        &mut self,
        event: &MessageFeedbackProjectionEvent,
    ) -> Result<bool, FeedbackError> {
        match event {
            MessageFeedbackProjectionEvent::AssistantMessage {
                is_append_surface,
                derived_message_id,
            } => {
                if !*is_append_surface {
                    return Ok(false);
                }
                let Some(message_id) = derived_message_id else {
                    return Ok(false);
                };
                if message_id.as_str().is_empty() || self.targets.contains(message_id) {
                    return Ok(false);
                }
                if self.targets.len() >= MAX_TARGETS {
                    return Err(FeedbackError::new(
                        FeedbackErrorCode::CapacityExceeded,
                        format!("targets < {MAX_TARGETS}"),
                        format!("targets={}", self.targets.len()),
                        "harness-feedback::MessageFeedbackState::apply_event (message-feedback-projection.ts:71)",
                    ));
                }
                self.targets.push(message_id.clone());
                Ok(true)
            }
            MessageFeedbackProjectionEvent::MessagePut(put) => {
                // Validate payload before owner filtering, matching upstream
                // `putSchema.parse(event.data)` (`message-feedback-projection.ts:74-75`).
                if put.session_id.as_str().is_empty() {
                    return Err(FeedbackError::new(
                        FeedbackErrorCode::InvalidItem,
                        "non-empty session_id in feedback/message-put",
                        "session_id_len=0",
                        "harness-feedback::MessageFeedbackState::apply_event (message-feedback-projection.ts:74)",
                    ));
                }
                validate_message_feedback_item(&put.item)?;
                if put.session_id != self.owner {
                    return Ok(false);
                }
                if let Some(pos) = self
                    .items
                    .iter()
                    .position(|entry| entry.message_id == put.item.message_id)
                {
                    self.items[pos] = put.item.clone();
                    return Ok(true);
                }
                if self.items.len() >= MAX_ITEMS {
                    return Err(FeedbackError::new(
                        FeedbackErrorCode::CapacityExceeded,
                        format!("items < {MAX_ITEMS}"),
                        format!("items={}", self.items.len()),
                        "harness-feedback::MessageFeedbackState::apply_event (message-feedback-projection.ts:77)",
                    ));
                }
                self.items.push(put.item.clone());
                Ok(true)
            }
            MessageFeedbackProjectionEvent::MessageDelete(del) => {
                // Validate payload before owner filtering, matching upstream
                // `deleteSchema.parse(event.data)` (`message-feedback-projection.ts:83-84`).
                if del.session_id.as_str().is_empty() || del.message_id.as_str().is_empty() {
                    return Err(FeedbackError::new(
                        FeedbackErrorCode::InvalidItem,
                        "non-empty session_id and message_id in feedback/message-delete",
                        format!(
                            "session_id_len={} message_id_len={}",
                            del.session_id.as_str().len(),
                            del.message_id.as_str().len()
                        ),
                        "harness-feedback::MessageFeedbackState::apply_event (message-feedback-projection.ts:83)",
                    ));
                }
                if del.session_id != self.owner {
                    return Ok(false);
                }
                let Some(pos) = self
                    .items
                    .iter()
                    .position(|entry| entry.message_id == del.message_id)
                else {
                    return Ok(false);
                };
                self.items.remove(pos);
                Ok(true)
            }
            MessageFeedbackProjectionEvent::Other => Ok(false),
        }
    }

    /// Return cloned current feedback items in first-insertion order
    /// (`message-feedback/src/index.ts:124-128`).
    pub fn list_items(&self) -> Vec<MessageFeedbackItem> {
        self.items.clone()
    }
}

/// Functional single-step fold (`message-feedback-projection.ts:65-95`).
pub fn apply_message_feedback_event(
    state: &MessageFeedbackState,
    event: &MessageFeedbackProjectionEvent,
) -> Result<MessageFeedbackState, FeedbackError> {
    let mut next = state.clone();
    next.apply_event(event)?;
    Ok(next)
}

/// Fold a slice of projection events from an empty state for `owner`
/// (`message-feedback-projection.ts:60-95`), bounded by
/// [`MAX_PROJECTION_EVENTS`], [`MAX_ITEMS`], and [`MAX_TARGETS`].
pub fn fold_message_feedback(
    owner: SessionId,
    events: &[MessageFeedbackProjectionEvent],
) -> Result<MessageFeedbackState, FeedbackError> {
    if events.len() > MAX_PROJECTION_EVENTS {
        return Err(FeedbackError::new(
            FeedbackErrorCode::InputTooLarge,
            format!("events <= {MAX_PROJECTION_EVENTS}"),
            format!("events={}", events.len()),
            "harness-feedback::fold_message_feedback (message-feedback-projection.ts:65)",
        ));
    }
    let mut state = MessageFeedbackState::init(owner);
    for event in events {
        state.apply_event(event)?;
    }
    Ok(state)
}

// ---------------------------------------------------------------------------
// Put & Delete pure decisions (`message-feedback/src/index.ts:137-194`)
// ---------------------------------------------------------------------------

/// Decision produced by [`decide_message_feedback_put`]
/// (`message-feedback/src/index.ts:137-172`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MessageFeedbackPutDecision {
    /// Material create or update: append `event` to the Session log and return
    /// `item`.
    Append {
        /// New durable item snapshot.
        item: MessageFeedbackItem,
        /// `feedback/message-put` payload to append.
        event: MessageFeedbackPut,
    },
    /// Matching no-op: append no event and retain existing item & version.
    NoOp {
        /// Unchanged standing item snapshot.
        item: MessageFeedbackItem,
    },
    /// Explicit business failure (`target-not-found`, `version-conflict`,
    /// `note-blank`, or `note-too-large`).
    Rejected(MessageFeedbackFailure),
}

/// Pure `put` decision mirroring `MessageFeedbackService.put`
/// (`message-feedback/src/index.ts:137-172`):
/// 1. Validates `config`, `now_ms`, and `request.session_id == state.owner`.
/// 2. Validates `request.note` in UTF-8 bytes before target/version checks
///    (`note-blank` / `note-too-large`).
/// 3. Requires `request.message_id` in `state.targets` (`target-not-found`).
/// 4. Requires `request.if_version` to equal the standing item's version
///    (or `None` when absent; `version-conflict`).
/// 5. Returns `NoOp` preserving existing version when `rating`, `note`, and
///    `category` are unchanged.
/// 6. On material create/update, invokes `next_version()`, validates it as a
///    UUID, preserves `created_at`, sets `updated_at = max(now_ms, prev.updated_at)`,
///    and emits `Append`.
pub fn decide_message_feedback_put<F>(
    state: &MessageFeedbackState,
    request: &MessageFeedbackPutRequest,
    config: MessageFeedbackConfig,
    now_ms: u64,
    next_version: F,
) -> Result<MessageFeedbackPutDecision, FeedbackError>
where
    F: FnOnce() -> String,
{
    let config = config.validate()?;
    validate_timestamp(
        now_ms,
        "harness-feedback::decide_message_feedback_put (message-feedback/src/index.ts:156)",
    )?;
    if request.session_id != state.owner {
        return Err(FeedbackError::new(
            FeedbackErrorCode::OwnerMismatch,
            "request.session_id == state.owner",
            "session_id != owner",
            "harness-feedback::decide_message_feedback_put (message-feedback/src/index.ts:144)",
        ));
    }

    // 1. Validate note first (`index.ts:138-139`).
    let resolved_note = match resolve_note(request.note.as_deref(), config)? {
        Ok(note) => note,
        Err(failure) => return Ok(MessageFeedbackPutDecision::Rejected(failure)),
    };

    // 2. Target check (`index.ts:144-146`).
    if !state.targets.contains(&request.message_id) {
        return Ok(MessageFeedbackPutDecision::Rejected(
            MessageFeedbackFailure::TargetNotFound {
                session_id: state.owner.clone(),
                message_id: request.message_id.clone(),
            },
        ));
    }

    // 3. Standing item + CAS version check (`index.ts:147-150`).
    let existing = state
        .items
        .iter()
        .find(|item| item.message_id == request.message_id);
    if let Some(item) = existing {
        validate_message_feedback_item(item)?;
    }
    let current_version = existing.map(|item| &item.version);
    if request.if_version.as_ref() != current_version {
        return Ok(MessageFeedbackPutDecision::Rejected(
            MessageFeedbackFailure::VersionConflict(MessageFeedbackVersionConflict {
                current: existing.cloned(),
            }),
        ));
    }

    // 4. Matching no-op retains version and appends no event (`index.ts:151-155`).
    if let Some(prev) = existing {
        if prev.rating == request.rating
            && prev.note == resolved_note
            && prev.category == request.category
        {
            return Ok(MessageFeedbackPutDecision::NoOp { item: prev.clone() });
        }
    } else if state.items.len() >= MAX_ITEMS {
        return Err(FeedbackError::new(
            FeedbackErrorCode::CapacityExceeded,
            format!("items < {MAX_ITEMS}"),
            format!("items={}", state.items.len()),
            "harness-feedback::decide_message_feedback_put (message-feedback/src/index.ts:156)",
        ));
    }

    // 5. Material create/update (`index.ts:156-170`).
    let raw_version = next_version();
    let version = MessageFeedbackVersion::parse(&raw_version)?;
    let (created_at, updated_at) = match existing {
        None => (now_ms, now_ms),
        Some(prev) => (prev.created_at, now_ms.max(prev.updated_at)),
    };
    let item = MessageFeedbackItem {
        message_id: request.message_id.clone(),
        rating: request.rating,
        note: resolved_note,
        category: request.category,
        version,
        created_at,
        updated_at,
    };
    let event = MessageFeedbackPut {
        session_id: state.owner.clone(),
        item: item.clone(),
    };
    Ok(MessageFeedbackPutDecision::Append { item, event })
}

/// Decision produced by [`decide_message_feedback_delete`]
/// (`message-feedback/src/index.ts:179-194`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MessageFeedbackDeleteDecision {
    /// Material deletion: append `event` (`absent: true`).
    Append {
        /// `feedback/message-delete` payload to append.
        event: MessageFeedbackDelete,
    },
    /// Item was already absent: append no event, idempotent success (`absent: true`).
    AlreadyAbsent,
    /// Standing item exists with a different version (`version-conflict`).
    Rejected(MessageFeedbackVersionConflict),
}

/// Pure `delete` decision mirroring `MessageFeedbackService.delete`
/// (`message-feedback/src/index.ts:179-194`):
/// - When the item exists and `request.if_version == existing.version`, emits
///   `Append` with `feedback/message-delete`.
/// - When the item exists and versions differ, returns `Rejected(version-conflict)`.
/// - When the item is already absent, returns `AlreadyAbsent` idempotently
///   regardless of `if_version`.
pub fn decide_message_feedback_delete(
    state: &MessageFeedbackState,
    request: &MessageFeedbackDeleteRequest,
) -> Result<MessageFeedbackDeleteDecision, FeedbackError> {
    if request.session_id != state.owner {
        return Err(FeedbackError::new(
            FeedbackErrorCode::OwnerMismatch,
            "request.session_id == state.owner",
            "session_id != owner",
            "harness-feedback::decide_message_feedback_delete (message-feedback/src/index.ts:183)",
        ));
    }
    let Some(existing) = state
        .items
        .iter()
        .find(|item| item.message_id == request.message_id)
    else {
        return Ok(MessageFeedbackDeleteDecision::AlreadyAbsent);
    };
    if request.if_version != existing.version {
        return Ok(MessageFeedbackDeleteDecision::Rejected(
            MessageFeedbackVersionConflict {
                current: Some(existing.clone()),
            },
        ));
    }
    Ok(MessageFeedbackDeleteDecision::Append {
        event: MessageFeedbackDelete {
            session_id: state.owner.clone(),
            message_id: request.message_id.clone(),
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sid(s: &str) -> SessionId {
        SessionId::new(s).unwrap()
    }

    fn mid(s: &str) -> MessageId {
        MessageId::new(s).unwrap()
    }

    fn uuid(n: u32) -> String {
        format!("00000000-0000-4000-8000-{n:012}")
    }

    fn ver(n: u32) -> MessageFeedbackVersion {
        MessageFeedbackVersion::parse(&uuid(n)).unwrap()
    }

    fn sample_item(id: &str, n: u32, rating: MessageFeedbackRating) -> MessageFeedbackItem {
        MessageFeedbackItem {
            message_id: mid(id),
            rating,
            note: Some(format!("note {id}")),
            category: Some(FeedbackCategory::TaskResult),
            version: ver(n),
            created_at: 10,
            updated_at: 20,
        }
    }

    #[test]
    fn categories_order_and_roundtrip_match_upstream() {
        let wire: Vec<&str> = FEEDBACK_CATEGORIES.iter().map(|c| c.as_str()).collect();
        assert_eq!(
            wire,
            vec![
                "task-result",
                "instruction-following",
                "product-interaction",
                "service-stability",
                "resource-cost",
                "security-privacy-permission",
                "other",
            ]
        );
        for cat in FEEDBACK_CATEGORIES {
            assert_eq!(FeedbackCategory::parse(cat.as_str()), Some(cat));
            assert_eq!(cat.to_string(), cat.as_str());
        }
        assert_eq!(FeedbackCategory::parse("unknown"), None);
        assert_eq!(declared_caps().len(), 0);
    }

    #[test]
    fn command_feedback_record_normalization_and_validation() {
        let r1 = normalize_feedback_record(
            Some("  the diff view is unreadable "),
            Some(FeedbackCategory::ProductInteraction),
        )
        .unwrap();
        assert_eq!(r1.text.as_deref(), Some("the diff view is unreadable"));
        assert_eq!(r1.category, Some(FeedbackCategory::ProductInteraction));

        // Blank text becomes absent; neither text nor category still records.
        let r2 = normalize_feedback_record(
            Some(" \n\t "),
            Some(FeedbackCategory::ServiceStability),
        )
        .unwrap();
        assert_eq!(r2.text, None);
        assert_eq!(r2.category, Some(FeedbackCategory::ServiceStability));

        let r3 = normalize_feedback_record(None, None).unwrap();
        assert_eq!(r3.text, None);
        assert_eq!(r3.category, None);

        // `/feedback` command requires non-blank text.
        let cmd_ok = validate_feedback_command_input(" /plan felt SLOW\n\ttwice ").unwrap();
        assert_eq!(cmd_ok.text.as_deref(), Some("/plan felt SLOW\n\ttwice"));
        assert_eq!(
            validate_feedback_command_input("   \n\t ").unwrap_err().code,
            FeedbackErrorCode::FeedbackTextRequired
        );
        assert_eq!(
            validate_feedback_command_input("").unwrap_err().code,
            FeedbackErrorCode::FeedbackTextRequired
        );

        // Oversized text fails closed (Bar v2).
        let huge = "a".repeat(MAX_FEEDBACK_TEXT_BYTES + 1);
        assert_eq!(
            normalize_feedback_record(Some(&huge), None).unwrap_err().code,
            FeedbackErrorCode::InputTooLarge
        );
        assert_eq!(
            validate_feedback_command_input(&huge).unwrap_err().code,
            FeedbackErrorCode::InputTooLarge
        );

        // Request helper works and Debug redacts text.
        let req = SessionFeedbackRecordRequest {
            session_id: sid("s1"),
            text: Some("  secret feedback prose  ".into()),
            category: Some(FeedbackCategory::Other),
        };
        assert_eq!(
            req.normalize_record().unwrap().text.as_deref(),
            Some("secret feedback prose")
        );
        assert!(!format!("{req:?}").contains("secret"));
        assert!(!format!("{r1:?}").contains("unreadable"));
    }

    #[test]
    fn note_validation_uses_utf8_bytes_and_preserves_verbatim() {
        let cfg = MessageFeedbackConfig { max_note_bytes: 4 };
        assert_eq!(resolve_note(None, cfg).unwrap(), Ok(None));
        assert_eq!(
            resolve_note(Some(" \n\t "), cfg).unwrap(),
            Err(MessageFeedbackFailure::NoteBlank)
        );
        // 'ééé' = 6 UTF-8 bytes (3 UTF-16 units) -> exceeds 4 bytes!
        assert_eq!(
            resolve_note(Some("ééé"), cfg).unwrap(),
            Err(MessageFeedbackFailure::NoteTooLarge {
                max_bytes: 4,
                actual_bytes: 6,
            })
        );
        // 4-byte emoji fits exactly.
        assert_eq!(
            resolve_note(Some("😀"), cfg).unwrap(),
            Ok(Some("😀".to_string()))
        );
        // Verbatim preservation (surrounding spaces kept).
        let cfg_wide = MessageFeedbackConfig { max_note_bytes: 64 };
        assert_eq!(
            resolve_note(Some("  exact prose  "), cfg_wide).unwrap(),
            Ok(Some("  exact prose  ".to_string()))
        );
        // Invalid config fails closed.
        assert_eq!(
            resolve_note(Some("hi"), MessageFeedbackConfig { max_note_bytes: 0 })
                .unwrap_err()
                .code,
            FeedbackErrorCode::InvalidConfig
        );
        assert_eq!(
            MessageFeedbackConfig {
                max_note_bytes: MAX_NOTE_INPUT_BYTES + 1
            }
            .validate()
            .unwrap_err()
            .code,
            FeedbackErrorCode::InvalidConfig
        );
        // Oversized note fails closed without scanning.
        let huge = " ".repeat(MAX_NOTE_INPUT_BYTES + 1);
        assert_eq!(
            resolve_note(Some(&huge), cfg_wide).unwrap(),
            Err(MessageFeedbackFailure::NoteTooLarge {
                max_bytes: 64,
                actual_bytes: MAX_NOTE_INPUT_BYTES + 1,
            })
        );
    }

    #[test]
    fn item_validation_checks_note_version_and_timestamps() {
        let good = sample_item("m1", 1, MessageFeedbackRating::Positive);
        assert!(validate_message_feedback_item(&good).is_ok());

        let mut blank_note = good.clone();
        blank_note.note = Some("  \t\n ".into());
        assert_eq!(
            validate_message_feedback_item(&blank_note).unwrap_err().code,
            FeedbackErrorCode::InvalidItem
        );

        let mut bad_order = good.clone();
        bad_order.created_at = 25;
        bad_order.updated_at = 20;
        assert_eq!(
            validate_message_feedback_item(&bad_order).unwrap_err().code,
            FeedbackErrorCode::InvalidItem
        );

        let mut bad_ts = good.clone();
        bad_ts.updated_at = MAX_SAFE_INTEGER + 1;
        assert_eq!(
            validate_message_feedback_item(&bad_ts).unwrap_err().code,
            FeedbackErrorCode::InvalidTimestamp
        );

        assert_eq!(
            MessageFeedbackVersion::parse("not-a-uuid").unwrap_err().code,
            FeedbackErrorCode::InvalidUuid
        );
        assert!(MessageFeedbackVersion::parse("01234567-89AB-4CDE-8F01-23456789ABCD").is_ok());
    }

    #[test]
    fn projection_fold_targets_owner_filter_first_insertion_order_replace_and_delete() {
        let owner = sid("projection-owner");
        let other = sid("projection-other");
        let a1 = sample_item("a", 1, MessageFeedbackRating::Positive);
        let b1 = sample_item("b", 2, MessageFeedbackRating::Negative);
        let a2 = sample_item("a", 3, MessageFeedbackRating::Negative);
        let x_foreign = sample_item("x", 4, MessageFeedbackRating::Positive);

        let events = vec![
            MessageFeedbackProjectionEvent::AssistantMessage {
                is_append_surface: true,
                derived_message_id: Some(mid("a")),
            },
            // Duplicate target ignored.
            MessageFeedbackProjectionEvent::AssistantMessage {
                is_append_surface: true,
                derived_message_id: Some(mid("a")),
            },
            // Empty assistant message ignored.
            MessageFeedbackProjectionEvent::AssistantMessage {
                is_append_surface: true,
                derived_message_id: None,
            },
            // Non-append surfaceOp ('replace') ignored.
            MessageFeedbackProjectionEvent::AssistantMessage {
                is_append_surface: false,
                derived_message_id: Some(mid("replaced")),
            },
            MessageFeedbackProjectionEvent::AssistantMessage {
                is_append_surface: true,
                derived_message_id: Some(mid("__proto__")),
            },
            MessageFeedbackProjectionEvent::MessagePut(MessageFeedbackPut {
                session_id: owner.clone(),
                item: a1.clone(),
            }),
            MessageFeedbackProjectionEvent::MessagePut(MessageFeedbackPut {
                session_id: owner.clone(),
                item: b1.clone(),
            }),
            // Foreign owner put ignored (fork-inherited prefix).
            MessageFeedbackProjectionEvent::MessagePut(MessageFeedbackPut {
                session_id: other.clone(),
                item: x_foreign,
            }),
            // Replace 'a' in place: preserves first-insertion order ['a', 'b'].
            MessageFeedbackProjectionEvent::MessagePut(MessageFeedbackPut {
                session_id: owner.clone(),
                item: a2.clone(),
            }),
            // Foreign delete ignored.
            MessageFeedbackProjectionEvent::MessageDelete(MessageFeedbackDelete {
                session_id: other.clone(),
                message_id: mid("a"),
            }),
            // Missing delete is no-op.
            MessageFeedbackProjectionEvent::MessageDelete(MessageFeedbackDelete {
                session_id: owner.clone(),
                message_id: mid("missing"),
            }),
            MessageFeedbackProjectionEvent::Other,
        ];

        let state = fold_message_feedback(owner.clone(), &events).unwrap();
        assert_eq!(state.targets, vec![mid("a"), mid("__proto__")]);
        assert_eq!(state.items.len(), 2);
        assert_eq!(state.items[0].message_id, mid("a"));
        assert_eq!(state.items[0].version, a2.version);
        assert_eq!(state.items[1].message_id, mid("b"));
        assert_eq!(state.items[1].version, b1.version);

        // Delete 'a' leaves ['b'].
        let after_del = apply_message_feedback_event(
            &state,
            &MessageFeedbackProjectionEvent::MessageDelete(MessageFeedbackDelete {
                session_id: owner.clone(),
                message_id: mid("a"),
            }),
        )
        .unwrap();
        assert_eq!(after_del.list_items(), vec![b1]);
        assert!(after_del.validate().is_ok());

        // Malformed foreign-owner put is still rejected (schema parsed before owner check).
        let mut bad_foreign = a1;
        bad_foreign.updated_at = 5;
        assert_eq!(
            apply_message_feedback_event(
                &after_del,
                &MessageFeedbackProjectionEvent::MessagePut(MessageFeedbackPut {
                    session_id: other,
                    item: bad_foreign,
                }),
            )
            .unwrap_err()
            .code,
            FeedbackErrorCode::InvalidItem
        );
    }

    #[test]
    fn put_and_delete_decisions_cover_all_branches_and_monotonic_timestamps() {
        let owner = sid("sess-1");
        let cfg = MessageFeedbackConfig { max_note_bytes: 64 };
        let mut state = MessageFeedbackState::init(owner.clone());
        state
            .apply_event(&MessageFeedbackProjectionEvent::AssistantMessage {
                is_append_surface: true,
                derived_message_id: Some(mid("m1")),
            })
            .unwrap();

        // Target not found.
        let req_missing = MessageFeedbackPutRequest {
            session_id: owner.clone(),
            message_id: mid("unknown"),
            rating: MessageFeedbackRating::Positive,
            note: None,
            category: None,
            if_version: None,
        };
        assert_eq!(
            decide_message_feedback_put(&state, &req_missing, cfg, 1000, || uuid(1)).unwrap(),
            MessageFeedbackPutDecision::Rejected(MessageFeedbackFailure::TargetNotFound {
                session_id: owner.clone(),
                message_id: mid("unknown"),
            })
        );

        // Absent item requires if_version == None.
        let req_stale_create = MessageFeedbackPutRequest {
            session_id: owner.clone(),
            message_id: mid("m1"),
            rating: MessageFeedbackRating::Positive,
            note: None,
            category: None,
            if_version: Some(ver(99)),
        };
        assert_eq!(
            decide_message_feedback_put(&state, &req_stale_create, cfg, 1000, || uuid(1)).unwrap(),
            MessageFeedbackPutDecision::Rejected(MessageFeedbackFailure::VersionConflict(
                MessageFeedbackVersionConflict { current: None }
            ))
        );

        // Create item.
        let req_create = MessageFeedbackPutRequest {
            session_id: owner.clone(),
            message_id: mid("m1"),
            rating: MessageFeedbackRating::Positive,
            note: Some("  exact prose  ".into()),
            category: Some(FeedbackCategory::TaskResult),
            if_version: None,
        };
        let created = match decide_message_feedback_put(&state, &req_create, cfg, 1000, || uuid(1))
            .unwrap()
        {
            MessageFeedbackPutDecision::Append { item, event } => {
                state
                    .apply_event(&MessageFeedbackProjectionEvent::MessagePut(event))
                    .unwrap();
                item
            }
            other => panic!("expected Append, got {other:?}"),
        };
        assert_eq!(created.created_at, 1000);
        assert_eq!(created.updated_at, 1000);
        assert_eq!(created.note.as_deref(), Some("  exact prose  "));

        // Matching no-op retains version and does not invoke generator.
        let mut gen_called = false;
        let req_noop = MessageFeedbackPutRequest {
            if_version: Some(created.version.clone()),
            ..req_create.clone()
        };
        assert_eq!(
            decide_message_feedback_put(&state, &req_noop, cfg, 2000, || {
                gen_called = true;
                uuid(2)
            })
            .unwrap(),
            MessageFeedbackPutDecision::NoOp {
                item: created.clone()
            }
        );
        assert!(!gen_called);

        // Material update with backwards clock preserves created_at and clamps updated_at = max.
        let req_update = MessageFeedbackPutRequest {
            session_id: owner.clone(),
            message_id: mid("m1"),
            rating: MessageFeedbackRating::Negative,
            note: None,
            category: None,
            if_version: Some(created.version.clone()),
        };
        let updated = match decide_message_feedback_put(&state, &req_update, cfg, 500, || uuid(2))
            .unwrap()
        {
            MessageFeedbackPutDecision::Append { item, event } => {
                state
                    .apply_event(&MessageFeedbackProjectionEvent::MessagePut(event))
                    .unwrap();
                item
            }
            other => panic!("expected Append, got {other:?}"),
        };
        assert_eq!(updated.created_at, 1000);
        assert_eq!(updated.updated_at, 1000);
        assert_eq!(updated.version, ver(2));
        assert_eq!(updated.note, None);
        assert_eq!(updated.category, None);

        // Stale delete -> version-conflict.
        let del_stale = MessageFeedbackDeleteRequest {
            session_id: owner.clone(),
            message_id: mid("m1"),
            if_version: created.version.clone(),
        };
        assert_eq!(
            decide_message_feedback_delete(&state, &del_stale).unwrap(),
            MessageFeedbackDeleteDecision::Rejected(MessageFeedbackVersionConflict {
                current: Some(updated.clone()),
            })
        );

        // Matching delete -> Append.
        let del_ok = MessageFeedbackDeleteRequest {
            session_id: owner.clone(),
            message_id: mid("m1"),
            if_version: updated.version.clone(),
        };
        match decide_message_feedback_delete(&state, &del_ok).unwrap() {
            MessageFeedbackDeleteDecision::Append { event } => {
                state
                    .apply_event(&MessageFeedbackProjectionEvent::MessageDelete(event))
                    .unwrap();
            }
            other => panic!("expected Append, got {other:?}"),
        }
        assert!(state.items.is_empty());

        // Absent delete is idempotent regardless of if_version.
        assert_eq!(
            decide_message_feedback_delete(&state, &del_stale).unwrap(),
            MessageFeedbackDeleteDecision::AlreadyAbsent
        );

        // Owner mismatch fails closed.
        let foreign_del = MessageFeedbackDeleteRequest {
            session_id: sid("other"),
            message_id: mid("m1"),
            if_version: ver(1),
        };
        assert_eq!(
            decide_message_feedback_delete(&state, &foreign_del)
                .unwrap_err()
                .code,
            FeedbackErrorCode::OwnerMismatch
        );

        // Note validation runs before target lookup (matches upstream `index.ts:138-145`).
        let bad_note_missing_target = MessageFeedbackPutRequest {
            session_id: owner.clone(),
            message_id: mid("does-not-exist"),
            rating: MessageFeedbackRating::Positive,
            note: Some("   \t\n ".into()),
            category: None,
            if_version: None,
        };
        assert_eq!(
            decide_message_feedback_put(&state, &bad_note_missing_target, cfg, 2000, || uuid(9))
                .unwrap(),
            MessageFeedbackPutDecision::Rejected(MessageFeedbackFailure::NoteBlank)
        );

        // Put with mismatched owner, unsafe timestamp, or invalid generated version fails closed.
        let foreign_put = MessageFeedbackPutRequest {
            session_id: sid("other"),
            ..req_create.clone()
        };
        assert_eq!(
            decide_message_feedback_put(&state, &foreign_put, cfg, 2000, || uuid(9))
                .unwrap_err()
                .code,
            FeedbackErrorCode::OwnerMismatch
        );
        assert_eq!(
            decide_message_feedback_put(
                &state,
                &req_create,
                cfg,
                MAX_SAFE_INTEGER + 1,
                || uuid(9)
            )
            .unwrap_err()
            .code,
            FeedbackErrorCode::InvalidTimestamp
        );
        assert_eq!(
            decide_message_feedback_put(&state, &req_create, cfg, 2000, || "bad-uuid".into())
                .unwrap_err()
                .code,
            FeedbackErrorCode::InvalidUuid
        );

        // ABA version conflict: stale token rejected even if value returned to original state.
        let v1 = match decide_message_feedback_put(&state, &req_create, cfg, 2000, || uuid(10))
            .unwrap()
        {
            MessageFeedbackPutDecision::Append { item, event } => {
                state
                    .apply_event(&MessageFeedbackProjectionEvent::MessagePut(event))
                    .unwrap();
                item
            }
            other => panic!("expected Append, got {other:?}"),
        };
        let req_flip = MessageFeedbackPutRequest {
            rating: MessageFeedbackRating::Negative,
            if_version: Some(v1.version.clone()),
            ..req_create.clone()
        };
        let v2 = match decide_message_feedback_put(&state, &req_flip, cfg, 2100, || uuid(11))
            .unwrap()
        {
            MessageFeedbackPutDecision::Append { item, event } => {
                state
                    .apply_event(&MessageFeedbackProjectionEvent::MessagePut(event))
                    .unwrap();
                item
            }
            other => panic!("expected Append, got {other:?}"),
        };
        let req_back = MessageFeedbackPutRequest {
            if_version: Some(v2.version.clone()),
            ..req_create.clone()
        };
        let v3 = match decide_message_feedback_put(&state, &req_back, cfg, 2200, || uuid(12))
            .unwrap()
        {
            MessageFeedbackPutDecision::Append { item, event } => {
                state
                    .apply_event(&MessageFeedbackProjectionEvent::MessagePut(event))
                    .unwrap();
                item
            }
            other => panic!("expected Append, got {other:?}"),
        };
        let stale_aba = MessageFeedbackPutRequest {
            if_version: Some(v1.version),
            ..req_create
        };
        assert_eq!(
            decide_message_feedback_put(&state, &stale_aba, cfg, 2300, || uuid(13)).unwrap(),
            MessageFeedbackPutDecision::Rejected(MessageFeedbackFailure::VersionConflict(
                MessageFeedbackVersionConflict { current: Some(v3) }
            ))
        );
    }

    #[test]
    fn debug_redacts_notes_and_capacity_bounds_fail_closed() {
        let item = MessageFeedbackItem {
            message_id: mid("m1"),
            rating: MessageFeedbackRating::Negative,
            note: Some("TOP_SECRET_USER_NOTE".into()),
            category: Some(FeedbackCategory::SecurityPrivacyPermission),
            version: ver(1),
            created_at: 1,
            updated_at: 2,
        };
        let req = MessageFeedbackPutRequest {
            session_id: sid("s1"),
            message_id: mid("m1"),
            rating: MessageFeedbackRating::Negative,
            note: Some("TOP_SECRET_REQUEST_NOTE".into()),
            category: None,
            if_version: None,
        };
        let conflict = MessageFeedbackFailure::VersionConflict(MessageFeedbackVersionConflict {
            current: Some(item.clone()),
        });
        assert!(!format!("{item:?}").contains("TOP_SECRET"));
        assert!(!format!("{req:?}").contains("TOP_SECRET"));
        assert!(!format!("{conflict:?}").contains("TOP_SECRET"));
        assert_eq!(conflict.code(), "version-conflict");

        // Capacity bound on items (`MAX_ITEMS`).
        let owner = sid("cap");
        let mut state = MessageFeedbackState::init(owner.clone());
        state.items = (0..MAX_ITEMS)
            .map(|i| MessageFeedbackItem {
                message_id: mid(&format!("m-{i}")),
                rating: MessageFeedbackRating::Positive,
                note: None,
                category: None,
                version: ver(1),
                created_at: 1,
                updated_at: 1,
            })
            .collect();
        let overflow_put = MessageFeedbackProjectionEvent::MessagePut(MessageFeedbackPut {
            session_id: owner.clone(),
            item: sample_item("overflow", 2, MessageFeedbackRating::Positive),
        });
        assert_eq!(
            state.apply_event(&overflow_put).unwrap_err().code,
            FeedbackErrorCode::CapacityExceeded
        );
        // Updating an existing item at capacity still succeeds.
        let update_existing = MessageFeedbackProjectionEvent::MessagePut(MessageFeedbackPut {
            session_id: owner.clone(),
            item: sample_item("m-0", 3, MessageFeedbackRating::Negative),
        });
        assert!(state.apply_event(&update_existing).unwrap());

        // Creating a new item via `decide_message_feedback_put` at MAX_ITEMS fails closed.
        state.targets.push(mid("overflow"));
        let req_overflow = MessageFeedbackPutRequest {
            session_id: owner.clone(),
            message_id: mid("overflow"),
            rating: MessageFeedbackRating::Positive,
            note: None,
            category: None,
            if_version: None,
        };
        let err = decide_message_feedback_put(
            &state,
            &req_overflow,
            MessageFeedbackConfig { max_note_bytes: 64 },
            100,
            || uuid(4),
        )
        .unwrap_err();
        assert_eq!(err.code, FeedbackErrorCode::CapacityExceeded);
        assert_eq!(err.into_harness_error().code, ErrorCode::InvalidInput);

        // Capacity bound on targets (`MAX_TARGETS`).
        let mut target_state = MessageFeedbackState::init(owner);
        target_state.targets = (0..MAX_TARGETS).map(|i| mid(&format!("t-{i}"))).collect();
        let overflow_target = MessageFeedbackProjectionEvent::AssistantMessage {
            is_append_surface: true,
            derived_message_id: Some(mid("t-overflow")),
        };
        assert_eq!(
            target_state.apply_event(&overflow_target).unwrap_err().code,
            FeedbackErrorCode::CapacityExceeded
        );
    }

    #[test]
    fn error_codes_and_ratings_roundtrip() {
        for code in [
            FeedbackErrorCode::InvalidConfig,
            FeedbackErrorCode::InputTooLarge,
            FeedbackErrorCode::CapacityExceeded,
            FeedbackErrorCode::InvalidUuid,
            FeedbackErrorCode::InvalidItem,
            FeedbackErrorCode::InvalidTimestamp,
            FeedbackErrorCode::OwnerMismatch,
            FeedbackErrorCode::FeedbackTextRequired,
        ] {
            assert_eq!(FeedbackErrorCode::parse(code.as_str()), Some(code));
        }
        assert_eq!(FeedbackErrorCode::parse("NOPE"), None);
        assert_eq!(
            MessageFeedbackRating::parse("positive"),
            Some(MessageFeedbackRating::Positive)
        );
        assert_eq!(
            MessageFeedbackRating::parse("negative"),
            Some(MessageFeedbackRating::Negative)
        );
        assert_eq!(MessageFeedbackRating::parse("neutral"), None);
    }
}
