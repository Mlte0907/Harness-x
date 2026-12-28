//! Command descriptors, submission attachments, results, and lifecycle event vocabulary.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/interaction/commands/src/types.ts:1-121`
//!     (`CommandSubmitAttachment`, `CommandInputDescriptor`, `CommandResult`, `CommandExecution`,
//!     `CommandDescriptor`, `CommandSource`, `command/run`, `command/done`)
//!   - `upstream/dsh/packages/interaction/commands/src/index.ts:30,40-85`
//!     (`name`, `CommandInvocation`, `CommandDefinition`, `ParsedCommand`)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/style.txt:36-46` (closed sum types `CommandSubmitAttachment`,
//!     `AdmittedCommandAttachment`, `CommandResult`, `CommandSource`, `CommandLifecycleEvent`)
//!   - `AGENTS.md` §6 (manual `Debug` redacts all user input, raw args, hints, descriptions,
//!     receipt IDs, agent IDs, and handler result text)

use std::fmt;

use harness_attachment::{EncodedImageAttachment, FileAttachmentRef, ImageAttachmentRef};
use harness_types::SessionId;

use crate::brand::{CommandDefinitionId, CommandId};

/// Cordis service name matching upstream `commands/src/index.ts:30`.
pub const SERVICE_NAME: &str = "commands";

/// Maximum accepted UTF-8 byte length for a command name (DoS cap).
pub const MAX_COMMAND_NAME_BYTES: usize = 128;

/// Maximum accepted UTF-8 byte length for a command description (DoS cap).
pub const MAX_COMMAND_DESCRIPTION_BYTES: usize = 2_048;

/// Maximum accepted UTF-8 byte length for a command input hint (DoS cap).
pub const MAX_COMMAND_INPUT_HINT_BYTES: usize = 512;

/// Maximum accepted UTF-8 byte length for a candidate slash-command line (DoS cap).
pub const MAX_COMMAND_LINE_BYTES: usize = 1_048_576;

/// Maximum accepted UTF-8 byte length for a command result text payload (DoS cap).
pub const MAX_COMMAND_RESULT_TEXT_BYTES: usize = 1_048_576;

/// Maximum registered commands allowed in a single global or agent scope layer (DoS cap).
pub const MAX_COMMANDS_PER_LAYER: usize = 1_024;

/// Maximum active agent-scoped command layers tracked simultaneously (DoS cap).
pub const MAX_SCOPED_LAYERS: usize = 1_024;

/// Maximum attachments submitted with one command invocation (DoS cap).
pub const MAX_SUBMIT_ATTACHMENTS: usize = 128;

/// Maximum UTF-8 byte length for a staged file upload receipt ID (DoS cap).
pub const MAX_RECEIPT_ID_BYTES: usize = 512;

/// Maximum IEEE-754 safe integer (`Number.MAX_SAFE_INTEGER = 2^53 - 1`, `index.ts:235`).
pub const MAX_SAFE_JS_INTEGER: u64 = 9_007_199_254_740_991;

/// One browser-submitted command attachment (`types.ts:15-17`).
#[derive(Clone, PartialEq, Eq)]
pub enum CommandSubmitAttachment {
    /// Encoded image input (`{ type: 'image', ...EncodedImageAttachment }`).
    Image(EncodedImageAttachment),
    /// Session-scoped staged file upload receipt (`{ type: 'file', receiptId }`).
    File {
        /// Opaque staged file receipt identifier.
        receipt_id: String,
    },
}

impl fmt::Debug for CommandSubmitAttachment {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Image(img) => f.debug_tuple("CommandSubmitAttachment::Image").field(img).finish(),
            Self::File { receipt_id } => f
                .debug_struct("CommandSubmitAttachment::File")
                .field("receipt_id_bytes", &receipt_id.len())
                .finish(),
        }
    }
}

/// Durably admitted image or file block delivered to a command handler (`index.ts:52`).
#[derive(Clone, PartialEq, Eq)]
pub enum AdmittedCommandAttachment {
    /// Admitted image attachment block.
    Image(ImageAttachmentRef),
    /// Admitted file attachment block.
    File(FileAttachmentRef),
}

impl fmt::Debug for AdmittedCommandAttachment {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Image(img) => f.debug_tuple("AdmittedCommandAttachment::Image").field(img).finish(),
            Self::File(file) => f.debug_tuple("AdmittedCommandAttachment::File").field(file).finish(),
        }
    }
}

/// Immutable metadata for a command's optional unstructured input (`types.ts:20-31`).
#[derive(Clone, PartialEq, Eq)]
pub struct CommandInputDescriptor {
    /// Placeholder shown before the user supplies free-form input.
    pub hint: String,
    /// Whether composer attachments may accompany an invocation (default `false`).
    pub attachments: bool,
}

impl CommandInputDescriptor {
    /// Construct an input descriptor that does not accept attachments.
    pub fn new(hint: impl Into<String>) -> Self {
        Self {
            hint: hint.into(),
            attachments: false,
        }
    }

    /// Construct an input descriptor with explicit attachment acceptance.
    pub fn with_attachments(hint: impl Into<String>, attachments: bool) -> Self {
        Self {
            hint: hint.into(),
            attachments,
        }
    }

    /// Whether composer attachments may accompany this command (`types.ts:30`).
    pub const fn accepts_attachments(&self) -> bool {
        self.attachments
    }
}

impl fmt::Debug for CommandInputDescriptor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CommandInputDescriptor")
            .field("hint_bytes", &self.hint.len())
            .field("attachments", &self.attachments)
            .finish()
    }
}

/// Discriminant kind of a settled [`CommandResult`] (`types.ts:34-42, 113`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CommandResultKind {
    /// Command settled successfully (`"success"`).
    Success,
    /// Command settled with an expected user-facing error (`"error"`).
    Error,
}

impl CommandResultKind {
    /// Wire string representation.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Success => "success",
            Self::Error => "error",
        }
    }
}

impl fmt::Display for CommandResultKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Expected command outcome rendered directly by the dispatching UI (`types.ts:34-42`).
#[derive(Clone, PartialEq, Eq)]
pub enum CommandResult {
    /// Successful command settlement with optional text and optional authoritative `sourceEventSeq`.
    Success {
        /// Optional output text rendered by the UI.
        text: Option<String>,
        /// Optional earlier authoritative domain event sequence number (`SessionSeq`).
        source_event_seq: Option<u64>,
    },
    /// Expected error settlement with non-empty text.
    Error {
        /// Non-empty user-facing error message.
        text: String,
    },
}

impl CommandResult {
    /// Convenience constructor for a silent success result.
    pub const fn ok_empty() -> Self {
        Self::Success {
            text: None,
            source_event_seq: None,
        }
    }

    /// Convenience constructor for a success result with text.
    pub fn ok_text(text: impl Into<String>) -> Self {
        Self::Success {
            text: Some(text.into()),
            source_event_seq: None,
        }
    }

    /// Convenience constructor for a success result linked to an earlier authoritative event.
    pub fn ok_linked(text: Option<String>, source_event_seq: u64) -> Self {
        Self::Success {
            text,
            source_event_seq: Some(source_event_seq),
        }
    }

    /// Convenience constructor for an expected error result.
    pub fn err(text: impl Into<String>) -> Self {
        Self::Error { text: text.into() }
    }

    /// Discriminant kind of this result.
    pub const fn kind(&self) -> CommandResultKind {
        match self {
            Self::Success { .. } => CommandResultKind::Success,
            Self::Error { .. } => CommandResultKind::Error,
        }
    }

    /// Borrow the optional result text.
    pub fn text(&self) -> Option<&str> {
        match self {
            Self::Success { text, .. } => text.as_deref(),
            Self::Error { text } => Some(text.as_str()),
        }
    }
}

impl fmt::Debug for CommandResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Success {
                text,
                source_event_seq,
            } => f
                .debug_struct("CommandResult::Success")
                .field("text_bytes", &text.as_ref().map(String::len))
                .field("source_event_seq", source_event_seq)
                .finish(),
            Self::Error { text } => f
                .debug_struct("CommandResult::Error")
                .field("text_bytes", &text.len())
                .finish(),
        }
    }
}

/// One settled command execution paired with its lifecycle `commandId` (`types.ts:50-55`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandExecution {
    /// Pairing id carried by this execution's `command/run` and `command/done` events.
    pub command_id: CommandId,
    /// Handler's normalized outcome.
    pub result: CommandResult,
}

/// Handler-free immutable command view returned to UI adapters (`types.ts:58-67`).
#[derive(Clone, PartialEq, Eq)]
pub struct CommandDescriptor {
    /// Stable plugin-owned identity; absent for definitions without identity-based behavior.
    pub definition_id: Option<CommandDefinitionId>,
    /// Lowercase command name without the leading slash.
    pub name: String,
    /// Human-readable summary used in discovery UI.
    pub description: String,
    /// Optional free-form input hint advertised to capable clients.
    pub input: Option<CommandInputDescriptor>,
}

impl fmt::Debug for CommandDescriptor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CommandDescriptor")
            .field("definition_id", &self.definition_id)
            .field("name", &self.name)
            .field("description_bytes", &self.description.len())
            .field("input", &self.input)
            .finish()
    }
}

/// Who issued a command line (`types.ts:75-80`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CommandSource {
    /// Human-facing UI surface dispatching a human-typed line (`{ kind: 'user' }`).
    User,
}

impl CommandSource {
    /// Wire discriminant string.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::User => "user",
        }
    }
}

/// Pure representation of log-only `command/run` and `command/done` lifecycle records
/// (`types.ts:103-118`).
#[derive(Clone, PartialEq, Eq)]
pub enum CommandLifecycleEvent {
    /// `command/run` appended before the handler enters (`types.ts:104`).
    Run {
        /// Pairing id minted for this execution.
        command_id: CommandId,
        /// Resolved command name without leading slash.
        name: String,
        /// Exact `rawInput` following the command name, or `None` when `record_input == false`.
        args: Option<String>,
        /// Producer record (`user`).
        source: CommandSource,
    },
    /// `command/done` appended after settlement (`types.ts:111-116`).
    Done {
        /// Pairing id matching the earlier `command/run`.
        command_id: CommandId,
        /// Outcome kind (`success` or `error`).
        kind: CommandResultKind,
        /// Verbatim outcome or rendered failure text, when present.
        text: Option<String>,
        /// Optional earlier authoritative domain event sequence number on success.
        source_event_seq: Option<u64>,
    },
}

impl fmt::Debug for CommandLifecycleEvent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Run {
                command_id,
                name,
                args,
                source,
            } => f
                .debug_struct("CommandLifecycleEvent::Run")
                .field("command_id", command_id)
                .field("name", name)
                .field("args_bytes", &args.as_ref().map(String::len))
                .field("source", source)
                .finish(),
            Self::Done {
                command_id,
                kind,
                text,
                source_event_seq,
            } => f
                .debug_struct("CommandLifecycleEvent::Done")
                .field("command_id", command_id)
                .field("kind", kind)
                .field("text_bytes", &text.as_ref().map(String::len))
                .field("source_event_seq", source_event_seq)
                .finish(),
        }
    }
}

/// Syntactically valid slash command before registry resolution (`index.ts:81-86`).
#[derive(Clone, PartialEq, Eq)]
pub struct ParsedCommand {
    /// Lowercase command name without the leading slash.
    pub name: String,
    /// Exact verbatim text following the command name (separator whitespace included).
    pub raw_input: String,
}

impl fmt::Debug for ParsedCommand {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ParsedCommand")
            .field("name", &self.name)
            .field("raw_input_bytes", &self.raw_input.len())
            .finish()
    }
}

/// Pure plugin-owned command registration metadata (`index.ts:58-78`, handler injected at execution).
#[derive(Clone, PartialEq, Eq)]
pub struct CommandRegistration {
    /// Stable plugin-owned identity; absent for definitions without identity-based behavior.
    pub definition_id: Option<CommandDefinitionId>,
    /// Lowercase command name without the leading slash.
    pub name: String,
    /// Human-readable summary used in discovery UI.
    pub description: String,
    /// Optional free-form input hint advertised to capable clients.
    pub input: Option<CommandInputDescriptor>,
    /// Whether `command/run` records `rawInput`. Defaults to `true` (`index.ts:75`).
    pub record_input: bool,
}

impl CommandRegistration {
    /// Construct a minimal registration with `record_input = true`.
    pub fn new(name: impl Into<String>, description: impl Into<String>) -> Self {
        Self {
            definition_id: None,
            name: name.into(),
            description: description.into(),
            input: None,
            record_input: true,
        }
    }
}

impl fmt::Debug for CommandRegistration {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CommandRegistration")
            .field("definition_id", &self.definition_id)
            .field("name", &self.name)
            .field("description_bytes", &self.description.len())
            .field("input", &self.input)
            .field("record_input", &self.record_input)
            .finish()
    }
}

/// Invocation context passed to a caller-injected command handler (`index.ts:40-55`).
#[derive(Clone, PartialEq, Eq)]
pub struct CommandInvocation {
    /// Pairing id already recorded in this invocation's `command/run` event.
    pub command_id: CommandId,
    /// Receiving agent's session identifier.
    pub agent_id: SessionId,
    /// Exact text following the registered command name, including separator whitespace.
    pub raw_input: String,
    /// Durably admitted image and file blocks in submission order.
    pub attachments: Vec<AdmittedCommandAttachment>,
}

impl fmt::Debug for CommandInvocation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CommandInvocation")
            .field("command_id", &self.command_id)
            .field("agent_id_bytes", &self.agent_id.as_str().len())
            .field("raw_input_bytes", &self.raw_input.len())
            .field("attachments_len", &self.attachments.len())
            .finish()
    }
}
