//! Closed command error codes and structured five-field error type.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/interaction/commands/src/index.ts:104-106,179-252,291-293,362-425`
//!     (duplicate registration, definition metadata validation, handler result validation,
//!     file receipt resolver single-owner guard, attachment admission & abort errors)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/style.txt:36-46` (closed error code enum)
//!   - `AGENTS.md` §6 (structured five-field diagnostics; raw user input, arguments, receipt IDs,
//!     and handler text are never echoed verbatim)

use std::fmt;

/// All closed `CommandErrorCode` wire strings.
pub const COMMAND_ERROR_CODES: [&str; 13] = [
    "COMMAND_INVALID_BRAND_ID",
    "COMMAND_INVALID_NAME",
    "COMMAND_INVALID_DESCRIPTION",
    "COMMAND_INVALID_INPUT_HINT",
    "COMMAND_DUPLICATE_COMMAND",
    "COMMAND_DUPLICATE_RECEIPT_RESOLVER",
    "COMMAND_INVALID_RESULT",
    "COMMAND_ATTACHMENTS_NOT_ACCEPTED",
    "COMMAND_ATTACHMENT_STORE_UNAVAILABLE",
    "COMMAND_ATTACHMENT_ADMISSION_FAILED",
    "COMMAND_ABORTED",
    "COMMAND_HANDLER_FAILED",
    "COMMAND_LIMIT_EXCEEDED",
];

/// Closed error codes raised by `harness-commands`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CommandErrorCode {
    /// Branded `CommandDefinitionId` or `CommandId` is empty or exceeds maximum byte length.
    InvalidBrandId,
    /// Command name fails `/^[a-z][a-z0-9_-]*$/` or exceeds byte cap (`index.ts:180-182`).
    InvalidName,
    /// Command description is empty/whitespace or exceeds byte cap (`index.ts:186-188`).
    InvalidDescription,
    /// Command input hint is empty/whitespace or exceeds byte cap (`index.ts:199-201`).
    InvalidInputHint,
    /// Command name is already registered in the same layer (`index.ts:104-106`).
    DuplicateCommand,
    /// A file receipt resolver is already registered (`index.ts:291-293`).
    DuplicateReceiptResolver,
    /// Handler returned a malformed result (`index.ts:224-252`).
    InvalidResult,
    /// Command invocation supplied attachments when `input.attachments` is false (`index.ts:378-380`).
    AttachmentsNotAccepted,
    /// Command invocation supplied attachments without an attachment store (`index.ts:381-384`).
    AttachmentStoreUnavailable,
    /// Attachment or staged file receipt admission failed (`index.ts:386-398`).
    AttachmentAdmissionFailed,
    /// Invocation was cancelled before or during admission/execution (`index.ts:362,403-407`).
    Aborted,
    /// Handler failed during execution (`index.ts:413-417`).
    HandlerFailed,
    /// Structural count, byte, or arithmetic DoS limit was exceeded.
    LimitExceeded,
}

impl CommandErrorCode {
    /// Wire string representation.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InvalidBrandId => "COMMAND_INVALID_BRAND_ID",
            Self::InvalidName => "COMMAND_INVALID_NAME",
            Self::InvalidDescription => "COMMAND_INVALID_DESCRIPTION",
            Self::InvalidInputHint => "COMMAND_INVALID_INPUT_HINT",
            Self::DuplicateCommand => "COMMAND_DUPLICATE_COMMAND",
            Self::DuplicateReceiptResolver => "COMMAND_DUPLICATE_RECEIPT_RESOLVER",
            Self::InvalidResult => "COMMAND_INVALID_RESULT",
            Self::AttachmentsNotAccepted => "COMMAND_ATTACHMENTS_NOT_ACCEPTED",
            Self::AttachmentStoreUnavailable => "COMMAND_ATTACHMENT_STORE_UNAVAILABLE",
            Self::AttachmentAdmissionFailed => "COMMAND_ATTACHMENT_ADMISSION_FAILED",
            Self::Aborted => "COMMAND_ABORTED",
            Self::HandlerFailed => "COMMAND_HANDLER_FAILED",
            Self::LimitExceeded => "COMMAND_LIMIT_EXCEEDED",
        }
    }

    /// Parse a wire error code string.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "COMMAND_INVALID_BRAND_ID" => Some(Self::InvalidBrandId),
            "COMMAND_INVALID_NAME" => Some(Self::InvalidName),
            "COMMAND_INVALID_DESCRIPTION" => Some(Self::InvalidDescription),
            "COMMAND_INVALID_INPUT_HINT" => Some(Self::InvalidInputHint),
            "COMMAND_DUPLICATE_COMMAND" => Some(Self::DuplicateCommand),
            "COMMAND_DUPLICATE_RECEIPT_RESOLVER" => Some(Self::DuplicateReceiptResolver),
            "COMMAND_INVALID_RESULT" => Some(Self::InvalidResult),
            "COMMAND_ATTACHMENTS_NOT_ACCEPTED" => Some(Self::AttachmentsNotAccepted),
            "COMMAND_ATTACHMENT_STORE_UNAVAILABLE" => Some(Self::AttachmentStoreUnavailable),
            "COMMAND_ATTACHMENT_ADMISSION_FAILED" => Some(Self::AttachmentAdmissionFailed),
            "COMMAND_ABORTED" => Some(Self::Aborted),
            "COMMAND_HANDLER_FAILED" => Some(Self::HandlerFailed),
            "COMMAND_LIMIT_EXCEEDED" => Some(Self::LimitExceeded),
            _ => None,
        }
    }
}

impl fmt::Display for CommandErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Structured five-field failure returned by `harness-commands` (`AGENTS.md` §6).
///
/// Raw user input, arguments, receipt IDs, and handler output are never echoed verbatim.
#[derive(Clone, PartialEq, Eq)]
pub struct CommandError {
    /// Closed error code.
    pub code: CommandErrorCode,
    /// Concise diagnostic message without user input payloads.
    pub message: String,
    /// Expected precondition or input shape.
    pub expected: String,
    /// Observed invalid state or redacted summary.
    pub found: String,
    /// Module/function location with upstream provenance.
    pub location: &'static str,
    /// Actionable remediation hint.
    pub fix_hint: &'static str,
}

impl CommandError {
    /// Construct a structured five-field command error.
    pub fn new(
        code: CommandErrorCode,
        message: impl Into<String>,
        expected: impl Into<String>,
        found: impl Into<String>,
        location: &'static str,
        fix_hint: &'static str,
    ) -> Self {
        Self {
            code,
            message: message.into(),
            expected: expected.into(),
            found: found.into(),
            location,
            fix_hint,
        }
    }
}

impl fmt::Debug for CommandError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CommandError")
            .field("code", &self.code)
            .field("message_bytes", &self.message.len())
            .field("expected", &self.expected)
            .field("found", &self.found)
            .field("location", &self.location)
            .field("fix_hint", &self.fix_hint)
            .finish()
    }
}

impl fmt::Display for CommandError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}: {} (expected {}, found {} at {}; hint: {})",
            self.code, self.message, self.expected, self.found, self.location, self.fix_hint
        )
    }
}

impl std::error::Error for CommandError {}
