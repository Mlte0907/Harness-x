//! Authorization vocabularies, notice/prompt/method shape validation, and pure
//! registration / `begin` / `cancel` / `commit` / `settle` decision logic.
//!
//! # Provenance
//! - `upstream/dsh/packages/credentials/authorization/src/types.ts:10-91`
//!   (`AuthorizationMethod`, `AuthorizationNotice`, `AuthorizationPromptOption`,
//!   `AuthorizationPrompt`, `AuthorizationStatus`, `AuthorizationSettlement`,
//!   `AuthorizationOutcome`, `AuthorizationEntry`)
//! - `upstream/dsh/packages/credentials/authorization/src/index.ts:37-68,169-378`
//!   (`AuthorizationError` codes, `AuthorizationDeclinedError`,
//!   `AuthorizationService` registerFlow/list/describe/cancel/begin/attempt/settle)

use std::collections::BTreeMap;
use std::fmt;
use std::str::FromStr;

use crate::identifiers::CredentialKey;
use crate::{CredentialsError, CredentialsErrorCode};

/// Bar v2 cap on registered authorization flows in one [`AuthorizationRegistry`].
pub const MAX_AUTHORIZATION_FLOWS: usize = 256;

/// Bar v2 cap on methods offered by a single authorization flow.
pub const MAX_METHODS_PER_FLOW: usize = 32;

/// Bar v2 cap on options in a `select` prompt.
pub const MAX_PROMPT_OPTIONS: usize = 128;

/// Bar v2 byte cap on method / option identifiers.
pub const MAX_AUTH_ID_BYTES: usize = 128;

/// Bar v2 byte cap on flow / method / option labels.
pub const MAX_AUTH_LABEL_BYTES: usize = 512;

/// Bar v2 byte cap on notice / prompt messages, placeholders, and descriptions.
pub const MAX_AUTH_TEXT_BYTES: usize = 4_096;

/// Bar v2 byte cap on notice URLs.
pub const MAX_AUTH_URL_BYTES: usize = 2_048;

/// Bar v2 byte cap on short device/verification codes in notices.
pub const MAX_AUTH_CODE_BYTES: usize = 256;

/// Bar v2 byte cap on prompt answers (including secret prompt inputs).
pub const MAX_PROMPT_ANSWER_BYTES: usize = 16_384;

/// Prompt presentation kind (`authorization/src/types.ts:43-61`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AuthorizationPromptKind {
    /// `'text'`
    Text,
    /// `'secret'`
    Secret,
    /// `'select'`
    Select,
}

impl AuthorizationPromptKind {
    /// All 3 prompt kinds in upstream order (`types.ts:43-61`).
    pub const ALL: [Self; 3] = [Self::Text, Self::Secret, Self::Select];

    /// Stable wire string.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Text => "text",
            Self::Secret => "secret",
            Self::Select => "select",
        }
    }

    /// Parse one wire prompt kind string.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "text" => Some(Self::Text),
            "secret" => Some(Self::Secret),
            "select" => Some(Self::Select),
            _ => None,
        }
    }
}

impl fmt::Display for AuthorizationPromptKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for AuthorizationPromptKind {
    type Err = CredentialsError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s).ok_or_else(|| {
            CredentialsError::new(
                CredentialsErrorCode::InvalidVocabulary,
                "one of text, secret, select",
                format!("raw_len={}", s.len()),
                "harness-credentials::AuthorizationPromptKind::from_str (authorization/types.ts:43-61)",
            )
        })
    }
}

/// How one authorization attempt ended, as its own caller sees it
/// (`authorization/src/types.ts:64`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AuthorizationStatus {
    /// `'authorized'`
    Authorized,
    /// `'cancelled'`
    Cancelled,
}

impl AuthorizationStatus {
    /// Both statuses in upstream order (`types.ts:64`).
    pub const ALL: [Self; 2] = [Self::Authorized, Self::Cancelled];

    /// Stable wire string.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Authorized => "authorized",
            Self::Cancelled => "cancelled",
        }
    }

    /// Parse one wire status string.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "authorized" => Some(Self::Authorized),
            "cancelled" => Some(Self::Cancelled),
            _ => None,
        }
    }
}

impl fmt::Display for AuthorizationStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for AuthorizationStatus {
    type Err = CredentialsError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s).ok_or_else(|| {
            CredentialsError::new(
                CredentialsErrorCode::InvalidVocabulary,
                "one of authorized, cancelled",
                format!("raw_len={}", s.len()),
                "harness-credentials::AuthorizationStatus::from_str (authorization/types.ts:64)",
            )
        })
    }
}

/// How one attempt ended on the event stream (`authorization/src/types.ts:72`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AuthorizationSettlement {
    /// `'authorized'`
    Authorized,
    /// `'cancelled'`
    Cancelled,
    /// `'failed'`
    Failed,
}

impl AuthorizationSettlement {
    /// All 3 settlement values in upstream order (`types.ts:72`).
    pub const ALL: [Self; 3] = [Self::Authorized, Self::Cancelled, Self::Failed];

    /// Stable wire string.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Authorized => "authorized",
            Self::Cancelled => "cancelled",
            Self::Failed => "failed",
        }
    }

    /// Parse one wire settlement string.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "authorized" => Some(Self::Authorized),
            "cancelled" => Some(Self::Cancelled),
            "failed" => Some(Self::Failed),
            _ => None,
        }
    }
}

impl From<AuthorizationStatus> for AuthorizationSettlement {
    fn from(status: AuthorizationStatus) -> Self {
        match status {
            AuthorizationStatus::Authorized => Self::Authorized,
            AuthorizationStatus::Cancelled => Self::Cancelled,
        }
    }
}

impl fmt::Display for AuthorizationSettlement {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for AuthorizationSettlement {
    type Err = CredentialsError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s).ok_or_else(|| {
            CredentialsError::new(
                CredentialsErrorCode::InvalidVocabulary,
                "one of authorized, cancelled, failed",
                format!("raw_len={}", s.len()),
                "harness-credentials::AuthorizationSettlement::from_str (authorization/types.ts:72)",
            )
        })
    }
}

/// Stable upstream error codes raised by `AuthorizationService`
/// (`authorization/src/index.ts:64,190,242,247,251,334,369,375`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AuthorizationErrorCode {
    /// `'DECLINED'` — human declined an authorization prompt (`index.ts:64`).
    Declined,
    /// `'DUPLICATE_FLOW'` — a flow is already registered for this key (`index.ts:190`).
    DuplicateFlow,
    /// `'NO_FLOW'` — no authorization flow is registered for this key (`index.ts:242`).
    NoFlow,
    /// `'UNKNOWN_METHOD'` — named method is not offered by the flow (`index.ts:247`).
    UnknownMethod,
    /// `'ALREADY_IN_FLIGHT'` — an attempt for this key is already running (`index.ts:251`).
    AlreadyInFlight,
    /// `'CANCELLED'` — commit attempted on an inactive/cancelled attempt (`index.ts:334`).
    Cancelled,
    /// `'NOT_COMMITTED'` — flow resolved without committing or deleted its record (`index.ts:369,375`).
    NotCommitted,
}

impl AuthorizationErrorCode {
    /// All 7 upstream authorization error codes.
    pub const ALL: [Self; 7] = [
        Self::Declined,
        Self::DuplicateFlow,
        Self::NoFlow,
        Self::UnknownMethod,
        Self::AlreadyInFlight,
        Self::Cancelled,
        Self::NotCommitted,
    ];

    /// Exact upstream wire error code string.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Declined => "DECLINED",
            Self::DuplicateFlow => "DUPLICATE_FLOW",
            Self::NoFlow => "NO_FLOW",
            Self::UnknownMethod => "UNKNOWN_METHOD",
            Self::AlreadyInFlight => "ALREADY_IN_FLIGHT",
            Self::Cancelled => "CANCELLED",
            Self::NotCommitted => "NOT_COMMITTED",
        }
    }

    /// Parse one upstream authorization error code string.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "DECLINED" => Some(Self::Declined),
            "DUPLICATE_FLOW" => Some(Self::DuplicateFlow),
            "NO_FLOW" => Some(Self::NoFlow),
            "UNKNOWN_METHOD" => Some(Self::UnknownMethod),
            "ALREADY_IN_FLIGHT" => Some(Self::AlreadyInFlight),
            "CANCELLED" => Some(Self::Cancelled),
            "NOT_COMMITTED" => Some(Self::NotCommitted),
            _ => None,
        }
    }
}

impl fmt::Display for AuthorizationErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for AuthorizationErrorCode {
    type Err = CredentialsError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s).ok_or_else(|| {
            CredentialsError::new(
                CredentialsErrorCode::InvalidVocabulary,
                "valid AuthorizationErrorCode",
                format!("raw_len={}", s.len()),
                "harness-credentials::AuthorizationErrorCode::from_str (authorization/index.ts:42-376)",
            )
        })
    }
}

fn validate_non_empty_bounded(
    value: &str,
    max_bytes: usize,
    field: &'static str,
    location: &'static str,
) -> Result<String, CredentialsError> {
    if value.is_empty() {
        return Err(CredentialsError::new(
            CredentialsErrorCode::InvalidAuthorizationShape,
            format!("non-empty {field}"),
            format!("{field}_len=0"),
            location,
        ));
    }
    if value.len() > max_bytes {
        return Err(CredentialsError::new(
            CredentialsErrorCode::InputTooLarge,
            format!("{field} length <= {max_bytes} bytes"),
            format!("{field}_len={}", value.len()),
            location,
        ));
    }
    if value.bytes().any(|b| b == 0) {
        return Err(CredentialsError::new(
            CredentialsErrorCode::InvalidAuthorizationShape,
            format!("{field} free of NUL bytes"),
            format!("{field}_len={}", value.len()),
            location,
        ));
    }
    Ok(value.to_string())
}

fn validate_optional_bounded(
    value: Option<&str>,
    max_bytes: usize,
    field: &'static str,
    location: &'static str,
) -> Result<Option<String>, CredentialsError> {
    match value {
        None => Ok(None),
        Some(v) => validate_non_empty_bounded(v, max_bytes, field, location).map(Some),
    }
}

/// One way a flow can obtain its credential (`authorization/src/types.ts:10-15`).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct AuthorizationMethod {
    /// Flow-owned identifier.
    pub id: String,
    /// User-facing label for a picker.
    pub label: String,
}

impl AuthorizationMethod {
    /// Construct and validate an [`AuthorizationMethod`] (`authorization/types.ts:10-15`).
    pub fn new(id: &str, label: &str) -> Result<Self, CredentialsError> {
        let id = validate_non_empty_bounded(
            id,
            MAX_AUTH_ID_BYTES,
            "method.id",
            "harness-credentials::AuthorizationMethod::new (authorization/types.ts:10-15)",
        )?;
        let label = validate_non_empty_bounded(
            label,
            MAX_AUTH_LABEL_BYTES,
            "method.label",
            "harness-credentials::AuthorizationMethod::new (authorization/types.ts:10-15)",
        )?;
        Ok(Self { id, label })
    }
}

/// A running flow's progress/instruction report (`authorization/src/types.ts:18-25`).
///
/// `Debug` redacts `code` to byte length only.
#[derive(Clone, PartialEq, Eq)]
pub struct AuthorizationNotice {
    /// What is happening, or what the human must do next.
    pub message: String,
    /// Optional page URL the human must open to continue.
    pub url: Option<String>,
    /// Optional short code the human must enter on that page.
    pub code: Option<String>,
}

impl AuthorizationNotice {
    /// Construct and validate an [`AuthorizationNotice`] (`authorization/types.ts:18-25`).
    pub fn new(
        message: &str,
        url: Option<&str>,
        code: Option<&str>,
    ) -> Result<Self, CredentialsError> {
        let message = validate_non_empty_bounded(
            message,
            MAX_AUTH_TEXT_BYTES,
            "notice.message",
            "harness-credentials::AuthorizationNotice::new (authorization/types.ts:18-25)",
        )?;
        let url = validate_optional_bounded(
            url,
            MAX_AUTH_URL_BYTES,
            "notice.url",
            "harness-credentials::AuthorizationNotice::new (authorization/types.ts:18-25)",
        )?;
        let code = validate_optional_bounded(
            code,
            MAX_AUTH_CODE_BYTES,
            "notice.code",
            "harness-credentials::AuthorizationNotice::new (authorization/types.ts:18-25)",
        )?;
        Ok(Self { message, url, code })
    }
}

impl fmt::Debug for AuthorizationNotice {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthorizationNotice")
            .field("message_len", &self.message.len())
            .field("url_len", &self.url.as_ref().map(String::len))
            .field("code_len", &self.code.as_ref().map(String::len))
            .finish()
    }
}

/// One choice offered by a `select` prompt (`authorization/src/types.ts:28-35`).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct AuthorizationPromptOption {
    /// Value returned when this option is chosen.
    pub id: String,
    /// User-facing label.
    pub label: String,
    /// Optional extra context rendered by capable surfaces.
    pub description: Option<String>,
}

impl AuthorizationPromptOption {
    /// Construct and validate an [`AuthorizationPromptOption`] (`authorization/types.ts:28-35`).
    pub fn new(
        id: &str,
        label: &str,
        description: Option<&str>,
    ) -> Result<Self, CredentialsError> {
        let id = validate_non_empty_bounded(
            id,
            MAX_AUTH_ID_BYTES,
            "option.id",
            "harness-credentials::AuthorizationPromptOption::new (authorization/types.ts:28-35)",
        )?;
        let label = validate_non_empty_bounded(
            label,
            MAX_AUTH_LABEL_BYTES,
            "option.label",
            "harness-credentials::AuthorizationPromptOption::new (authorization/types.ts:28-35)",
        )?;
        let description = validate_optional_bounded(
            description,
            MAX_AUTH_TEXT_BYTES,
            "option.description",
            "harness-credentials::AuthorizationPromptOption::new (authorization/types.ts:28-35)",
        )?;
        Ok(Self {
            id,
            label,
            description,
        })
    }
}

/// A question a flow must have answered before it can continue
/// (`authorization/src/types.ts:42-61`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthorizationPrompt {
    /// Plain text input prompt.
    Text {
        /// Question text.
        message: String,
        /// Optional placeholder hint.
        placeholder: Option<String>,
    },
    /// Masked secret input prompt; answers must stay out of logs and `Debug`.
    Secret {
        /// Question text.
        message: String,
        /// Optional placeholder hint.
        placeholder: Option<String>,
    },
    /// Choice picker prompt; answer must be one option's `id`.
    Select {
        /// Question text.
        message: String,
        /// Non-empty bounded list of options.
        options: Vec<AuthorizationPromptOption>,
    },
}

impl AuthorizationPrompt {
    /// Construct and validate a `text` prompt (`authorization/types.ts:49-53`).
    pub fn text(message: &str, placeholder: Option<&str>) -> Result<Self, CredentialsError> {
        let message = validate_non_empty_bounded(
            message,
            MAX_AUTH_TEXT_BYTES,
            "prompt.message",
            "harness-credentials::AuthorizationPrompt::text (authorization/types.ts:49-53)",
        )?;
        let placeholder = validate_optional_bounded(
            placeholder,
            MAX_AUTH_TEXT_BYTES,
            "prompt.placeholder",
            "harness-credentials::AuthorizationPrompt::text (authorization/types.ts:49-53)",
        )?;
        Ok(Self::Text {
            message,
            placeholder,
        })
    }

    /// Construct and validate a `secret` prompt (`authorization/types.ts:53-57`).
    pub fn secret(message: &str, placeholder: Option<&str>) -> Result<Self, CredentialsError> {
        let message = validate_non_empty_bounded(
            message,
            MAX_AUTH_TEXT_BYTES,
            "prompt.message",
            "harness-credentials::AuthorizationPrompt::secret (authorization/types.ts:53-57)",
        )?;
        let placeholder = validate_optional_bounded(
            placeholder,
            MAX_AUTH_TEXT_BYTES,
            "prompt.placeholder",
            "harness-credentials::AuthorizationPrompt::secret (authorization/types.ts:53-57)",
        )?;
        Ok(Self::Secret {
            message,
            placeholder,
        })
    }

    /// Construct and validate a `select` prompt (`authorization/types.ts:57-61`).
    pub fn select(
        message: &str,
        options: Vec<AuthorizationPromptOption>,
    ) -> Result<Self, CredentialsError> {
        let message = validate_non_empty_bounded(
            message,
            MAX_AUTH_TEXT_BYTES,
            "prompt.message",
            "harness-credentials::AuthorizationPrompt::select (authorization/types.ts:57-61)",
        )?;
        if options.is_empty() {
            return Err(CredentialsError::new(
                CredentialsErrorCode::InvalidAuthorizationShape,
                "at least one select prompt option",
                "options_len=0",
                "harness-credentials::AuthorizationPrompt::select (authorization/types.ts:57-61)",
            ));
        }
        if options.len() > MAX_PROMPT_OPTIONS {
            return Err(CredentialsError::new(
                CredentialsErrorCode::LimitExceeded,
                format!("select prompt options <= {MAX_PROMPT_OPTIONS}"),
                format!("options_len={}", options.len()),
                "harness-credentials::AuthorizationPrompt::select (authorization/types.ts:57-61)",
            ));
        }
        Ok(Self::Select { message, options })
    }

    /// Discriminant kind of this prompt.
    pub const fn kind(&self) -> AuthorizationPromptKind {
        match self {
            Self::Text { .. } => AuthorizationPromptKind::Text,
            Self::Secret { .. } => AuthorizationPromptKind::Secret,
            Self::Select { .. } => AuthorizationPromptKind::Select,
        }
    }
}

/// Validated answer to an [`AuthorizationPrompt`].
///
/// `Debug` redacts `Text` and `Secret` answers to byte length only so secrets
/// never enter logs or panic diagnostics.
#[derive(Clone, PartialEq, Eq)]
pub enum AuthorizationPromptAnswer {
    /// Answer to a `text` prompt (redacted in `Debug`).
    Text(String),
    /// Answer to a `secret` prompt (never printed in `Debug`; carries length only).
    Secret {
        /// Byte length of the secret answer; the raw secret is not stored here.
        value_len: usize,
    },
    /// Chosen option `id` for a `select` prompt.
    SelectOptionId(String),
}

impl fmt::Debug for AuthorizationPromptAnswer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Text(v) => f
                .debug_struct("Text")
                .field("len", &v.len())
                .finish(),
            Self::Secret { value_len } => f
                .debug_struct("Secret")
                .field("len", value_len)
                .finish(),
            Self::SelectOptionId(id) => f
                .debug_tuple("SelectOptionId")
                .field(id)
                .finish(),
        }
    }
}

/// Validate a prompt answer against its prompt shape (`authorization/types.ts:38-61`).
///
/// Secret answers are shape-checked only (returning [`AuthorizationPromptAnswer::Secret`]
/// with byte length and never storing or echoing the raw secret).
pub fn validate_prompt_answer(
    prompt: &AuthorizationPrompt,
    raw_answer: &str,
) -> Result<AuthorizationPromptAnswer, CredentialsError> {
    if raw_answer.len() > MAX_PROMPT_ANSWER_BYTES {
        return Err(CredentialsError::new(
            CredentialsErrorCode::InputTooLarge,
            format!("prompt answer length <= {MAX_PROMPT_ANSWER_BYTES} bytes"),
            format!("answer_len={}", raw_answer.len()),
            "harness-credentials::validate_prompt_answer (authorization/types.ts:38-61)",
        ));
    }
    match prompt {
        AuthorizationPrompt::Text { .. } => {
            Ok(AuthorizationPromptAnswer::Text(raw_answer.to_string()))
        }
        AuthorizationPrompt::Secret { .. } => Ok(AuthorizationPromptAnswer::Secret {
            value_len: raw_answer.len(),
        }),
        AuthorizationPrompt::Select { options, .. } => {
            if options.iter().any(|opt| opt.id == raw_answer) {
                Ok(AuthorizationPromptAnswer::SelectOptionId(
                    raw_answer.to_string(),
                ))
            } else {
                Err(CredentialsError::new(
                    CredentialsErrorCode::InvalidAuthorizationShape,
                    "chosen option id present in select prompt options",
                    format!("answer_len={}", raw_answer.len()),
                    "harness-credentials::validate_prompt_answer (authorization/types.ts:57-61)",
                ))
            }
        }
    }
}

/// The result of one `begin()` attempt (`authorization/src/types.ts:75-78`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct AuthorizationOutcome {
    /// `authorized` once committed and observed; `cancelled` when declined or withdrawn.
    pub status: AuthorizationStatus,
}

/// A registered flow as a surface sees it (`authorization/src/types.ts:81-91`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthorizationEntry {
    /// The credential record this flow writes.
    pub key: CredentialKey,
    /// User-facing name of what is being authorized.
    pub label: String,
    /// The methods this flow offers, most preferred first.
    pub methods: Vec<AuthorizationMethod>,
    /// Whether an attempt for this key is running right now.
    pub in_flight: bool,
}

/// Pure specification of a registered authorization flow
/// (`authorization/src/index.ts:104-125`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthorizationFlowSpec {
    /// The credential record this flow writes.
    pub key: CredentialKey,
    /// User-facing name of what is being authorized.
    pub label: String,
    /// Non-empty methods offered, most preferred first.
    pub methods: Vec<AuthorizationMethod>,
}

impl AuthorizationFlowSpec {
    /// Validate a flow registration spec (`authorization/src/index.ts:104-117`).
    pub fn new(
        key: CredentialKey,
        label: &str,
        methods: Vec<AuthorizationMethod>,
    ) -> Result<Self, CredentialsError> {
        let label = validate_non_empty_bounded(
            label,
            MAX_AUTH_LABEL_BYTES,
            "flow.label",
            "harness-credentials::AuthorizationFlowSpec::new (authorization/index.ts:104-117)",
        )?;
        if methods.is_empty() {
            return Err(CredentialsError::new(
                CredentialsErrorCode::InvalidAuthorizationShape,
                "at least one authorization method",
                "methods_len=0",
                "harness-credentials::AuthorizationFlowSpec::new (authorization/index.ts:111-116)",
            ));
        }
        if methods.len() > MAX_METHODS_PER_FLOW {
            return Err(CredentialsError::new(
                CredentialsErrorCode::LimitExceeded,
                format!("authorization methods <= {MAX_METHODS_PER_FLOW}"),
                format!("methods_len={}", methods.len()),
                "harness-credentials::AuthorizationFlowSpec::new (authorization/index.ts:111-116)",
            ));
        }
        Ok(Self {
            key,
            label,
            methods,
        })
    }
}

/// Token identifying one active in-flight attempt inside [`AuthorizationRegistry`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthorizationAttemptToken {
    /// Target credential key.
    pub key: CredentialKey,
    /// Monotonic attempt sequence id.
    pub attempt_id: u64,
    /// Resolved method id selected for this attempt.
    pub method: String,
}

/// Pure decision returned by [`AuthorizationRegistry::begin`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BeginDecision {
    /// Caller's signal was already aborted before start; no slot was claimed and
    /// no `authorization/settled` event should be emitted (`authorization/index.ts:254-260`).
    CancelledBeforeStart(AuthorizationOutcome),
    /// In-flight slot claimed; caller/host may run the flow with this attempt token.
    Started(AuthorizationAttemptToken),
}

/// How the flow runner terminated before settlement (`authorization/src/index.ts:351-365`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FlowRunResult {
    /// The flow resolved normally.
    Resolved,
    /// The attempt was withdrawn while waiting on the flow (`Promise.race` won by abort).
    Withdrawn,
    /// The flow rejected with an error.
    Rejected,
}

/// Pure settlement decision returned by [`AuthorizationRegistry::settle`]
/// (`authorization/src/index.ts:268-277,351-376`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SettleDecision {
    /// Attempt returned an [`AuthorizationOutcome`] to its caller and emits the
    /// matching [`AuthorizationSettlement`] to onlookers.
    Outcome {
        /// Caller-visible outcome (`authorized` or `cancelled`).
        outcome: AuthorizationOutcome,
        /// Event-stream settlement (`authorized` or `cancelled`).
        settlement: AuthorizationSettlement,
    },
    /// Attempt propagates an error to its caller while emitting
    /// `AuthorizationSettlement::Failed` to onlookers.
    CallerError {
        /// Always `AuthorizationSettlement::Failed`.
        settlement: AuthorizationSettlement,
        /// Structured authorization error code when the seam itself rejected
        /// (e.g. `NOT_COMMITTED`); `None` when propagating the flow's own error.
        seam_error: Option<AuthorizationErrorCode>,
    },
}

#[derive(Debug, Clone)]
struct InFlightAttempt {
    attempt_id: u64,
    committing: bool,
    aborted: bool,
    observed_committed: bool,
    observed_declined: bool,
}

/// Pure decision state machine mirroring `AuthorizationService` registration,
/// `begin`, `cancel`, `commit` admission, observation, and `settle`
/// (`authorization/src/index.ts:169-378`).
#[derive(Debug, Default, Clone)]
pub struct AuthorizationRegistry {
    order: Vec<CredentialKey>,
    flows: BTreeMap<CredentialKey, AuthorizationFlowSpec>,
    running: BTreeMap<CredentialKey, InFlightAttempt>,
    next_attempt_id: u64,
}

impl AuthorizationRegistry {
    /// Create an empty registry.
    pub fn new() -> Self {
        Self::default()
    }

    /// Number of currently registered flows.
    pub fn flow_count(&self) -> usize {
        self.flows.len()
    }

    /// Number of currently in-flight attempts.
    pub fn in_flight_count(&self) -> usize {
        self.running.len()
    }

    /// Register one authorization flow (`authorization/src/index.ts:186-201`).
    ///
    /// Rejects duplicate keys with `DUPLICATE_FLOW` and enforces
    /// [`MAX_AUTHORIZATION_FLOWS`].
    pub fn register_flow(&mut self, spec: AuthorizationFlowSpec) -> Result<(), CredentialsError> {
        if self.flows.contains_key(&spec.key) {
            return Err(CredentialsError::authorization(
                AuthorizationErrorCode::DuplicateFlow,
                format!("unique authorization flow for \"{}\"", spec.key),
                format!("duplicate key \"{}\"", spec.key),
                "harness-credentials::AuthorizationRegistry::register_flow (authorization/index.ts:188-191)",
            ));
        }
        if self.flows.len() >= MAX_AUTHORIZATION_FLOWS {
            return Err(CredentialsError::new(
                CredentialsErrorCode::LimitExceeded,
                format!("registered authorization flows <= {MAX_AUTHORIZATION_FLOWS}"),
                format!("flow_count={}", self.flows.len()),
                "harness-credentials::AuthorizationRegistry::register_flow (authorization/index.ts:186-201)",
            ));
        }
        self.order.push(spec.key.clone());
        self.flows.insert(spec.key.clone(), spec);
        Ok(())
    }

    /// Unregister a flow and cancel any non-committing in-flight attempt for its
    /// key (`authorization/src/index.ts:193-199`).
    pub fn unregister_flow(&mut self, key: &CredentialKey) -> bool {
        let removed = self.flows.remove(key).is_some();
        if removed {
            self.order.retain(|k| k != key);
            let _ = self.cancel(key);
        }
        removed
    }

    /// List all registered flows in registration order (`authorization/src/index.ts:207-209`).
    pub fn list(&self) -> Vec<AuthorizationEntry> {
        self.order
            .iter()
            .filter_map(|key| self.describe(key))
            .collect()
    }

    /// Describe one registered flow (`authorization/src/index.ts:216-219`).
    pub fn describe(&self, key: &CredentialKey) -> Option<AuthorizationEntry> {
        let flow = self.flows.get(key)?;
        Some(AuthorizationEntry {
            key: flow.key.clone(),
            label: flow.label.clone(),
            methods: flow.methods.clone(),
            in_flight: self.running.contains_key(key),
        })
    }

    /// Withdraw a running attempt for `key` if it is active and not yet
    /// committing (`authorization/src/index.ts:238-241`).
    pub fn cancel(&mut self, key: &CredentialKey) -> bool {
        if let Some(attempt) = self.running.get_mut(key) {
            if !attempt.committing {
                attempt.aborted = true;
                return true;
            }
        }
        false
    }

    /// Whether an active attempt for `key` has been aborted.
    pub fn is_attempt_aborted(&self, key: &CredentialKey, attempt_id: u64) -> bool {
        self.running
            .get(key)
            .is_some_and(|a| a.attempt_id == attempt_id && a.aborted)
    }

    /// Decide whether a `begin` request can start, returns early cancelled, or
    /// fails validation (`authorization/src/index.ts:240-266`).
    ///
    /// Order matches upstream exactly:
    /// 1. `NO_FLOW` if unregistered
    /// 2. Default method to `flow.methods[0].id`, then `UNKNOWN_METHOD` if absent
    /// 3. `ALREADY_IN_FLIGHT` if an attempt is already occupying `key`
    /// 4. If `signal_aborted`, return `CancelledBeforeStart` without claiming slot
    /// 5. Otherwise claim slot and return `Started`.
    pub fn begin(
        &mut self,
        key: &CredentialKey,
        requested_method: Option<&str>,
        signal_aborted: bool,
    ) -> Result<BeginDecision, CredentialsError> {
        let flow = self.flows.get(key).ok_or_else(|| {
            CredentialsError::authorization(
                AuthorizationErrorCode::NoFlow,
                format!("registered authorization flow for \"{key}\""),
                format!("no flow for \"{key}\""),
                "harness-credentials::AuthorizationRegistry::begin (authorization/index.ts:241-243)",
            )
        })?;

        let method = match requested_method {
            Some(m) => {
                if m.len() > MAX_AUTH_ID_BYTES {
                    return Err(CredentialsError::new(
                        CredentialsErrorCode::InputTooLarge,
                        format!("method id length <= {MAX_AUTH_ID_BYTES} bytes"),
                        format!("method_len={}", m.len()),
                        "harness-credentials::AuthorizationRegistry::begin (authorization/index.ts:244-248)",
                    ));
                }
                if !flow.methods.iter().any(|candidate| candidate.id == m) {
                    return Err(CredentialsError::authorization(
                        AuthorizationErrorCode::UnknownMethod,
                        format!("method offered by flow \"{key}\""),
                        format!("unknown method_len={}", m.len()),
                        "harness-credentials::AuthorizationRegistry::begin (authorization/index.ts:245-248)",
                    ));
                }
                m.to_string()
            }
            None => flow.methods[0].id.clone(),
        };

        if self.running.contains_key(key) {
            return Err(CredentialsError::authorization(
                AuthorizationErrorCode::AlreadyInFlight,
                format!("no in-flight attempt for \"{key}\""),
                format!("attempt already running for \"{key}\""),
                "harness-credentials::AuthorizationRegistry::begin (authorization/index.ts:249-252)",
            ));
        }

        if signal_aborted {
            return Ok(BeginDecision::CancelledBeforeStart(AuthorizationOutcome {
                status: AuthorizationStatus::Cancelled,
            }));
        }

        let attempt_id = self.next_attempt_id.checked_add(1).ok_or_else(|| {
            CredentialsError::new(
                CredentialsErrorCode::LimitExceeded,
                "monotonic attempt_id within u64",
                "attempt_id=u64::MAX",
                "harness-credentials::AuthorizationRegistry::begin (authorization/index.ts:266)",
            )
        })?;
        self.next_attempt_id = attempt_id;
        self.running.insert(
            key.clone(),
            InFlightAttempt {
                attempt_id,
                committing: false,
                aborted: false,
                observed_committed: false,
                observed_declined: false,
            },
        );
        Ok(BeginDecision::Started(AuthorizationAttemptToken {
            key: key.clone(),
            attempt_id,
            method,
        }))
    }

    /// Caller-side signal withdrawal for one active attempt
    /// (`authorization/src/index.ts:261-264`).
    pub fn withdraw_attempt(&mut self, token: &AuthorizationAttemptToken) -> bool {
        if let Some(attempt) = self.running.get_mut(&token.key) {
            if attempt.attempt_id == token.attempt_id && !attempt.committing {
                attempt.aborted = true;
                return true;
            }
        }
        false
    }

    /// Admit a record commit for an active, non-aborted attempt
    /// (`authorization/src/index.ts:330-337`).
    ///
    /// Rejects stale, settled, or cancelled attempts with `CANCELLED`. Once
    /// admitted, `committing = true` prevents subsequent cancellation from
    /// aborting the in-progress commit.
    pub fn admit_commit(
        &mut self,
        token: &AuthorizationAttemptToken,
    ) -> Result<(), CredentialsError> {
        let Some(attempt) = self.running.get_mut(&token.key) else {
            return Err(CredentialsError::authorization(
                AuthorizationErrorCode::Cancelled,
                format!("active attempt for \"{}\"", token.key),
                "attempt no longer active",
                "harness-credentials::AuthorizationRegistry::admit_commit (authorization/index.ts:330-335)",
            ));
        };
        if attempt.attempt_id != token.attempt_id || attempt.aborted {
            return Err(CredentialsError::authorization(
                AuthorizationErrorCode::Cancelled,
                format!("active non-aborted attempt for \"{}\"", token.key),
                "attempt aborted or superseded",
                "harness-credentials::AuthorizationRegistry::admit_commit (authorization/index.ts:330-335)",
            ));
        }
        attempt.committing = true;
        Ok(())
    }

    /// Record that `credentials/record-updated` fired for `key` while an
    /// attempt is running (`authorization/src/index.ts:323-325`).
    pub fn observe_record_updated(&mut self, key: &CredentialKey) {
        if let Some(attempt) = self.running.get_mut(key) {
            attempt.observed_committed = true;
        }
    }

    /// Record that a prompt was declined with `AuthorizationDeclinedError`
    /// during this attempt (`authorization/src/index.ts:346-348`).
    pub fn observe_prompt_declined(&mut self, token: &AuthorizationAttemptToken) {
        if let Some(attempt) = self.running.get_mut(&token.key) {
            if attempt.attempt_id == token.attempt_id {
                attempt.observed_declined = true;
            }
        }
    }

    /// Settle one running attempt, releasing its in-flight slot and computing
    /// both caller outcome and event-stream settlement
    /// (`authorization/src/index.ts:268-277,351-376`).
    pub fn settle(
        &mut self,
        token: &AuthorizationAttemptToken,
        run_result: FlowRunResult,
        record_still_configured: bool,
    ) -> Result<SettleDecision, CredentialsError> {
        let matches_active = self
            .running
            .get(&token.key)
            .is_some_and(|a| a.attempt_id == token.attempt_id);
        if !matches_active {
            return Err(CredentialsError::authorization(
                AuthorizationErrorCode::Cancelled,
                format!("active attempt_id={} for \"{}\"", token.attempt_id, token.key),
                "attempt not active",
                "harness-credentials::AuthorizationRegistry::settle (authorization/index.ts:268-277)",
            ));
        }
        // Release slot before returning settlement (`index.ts:274-276`).
        let state = self.running.remove(&token.key).ok_or_else(|| {
            CredentialsError::authorization(
                AuthorizationErrorCode::Cancelled,
                format!("active attempt for \"{}\"", token.key),
                "attempt missing",
                "harness-credentials::AuthorizationRegistry::settle (authorization/index.ts:274)",
            )
        })?;

        let decision = match run_result {
            FlowRunResult::Withdrawn => SettleDecision::Outcome {
                outcome: AuthorizationOutcome {
                    status: AuthorizationStatus::Cancelled,
                },
                settlement: AuthorizationSettlement::Cancelled,
            },
            FlowRunResult::Rejected => {
                if state.aborted || state.observed_declined {
                    SettleDecision::Outcome {
                        outcome: AuthorizationOutcome {
                            status: AuthorizationStatus::Cancelled,
                        },
                        settlement: AuthorizationSettlement::Cancelled,
                    }
                } else {
                    SettleDecision::CallerError {
                        settlement: AuthorizationSettlement::Failed,
                        seam_error: None,
                    }
                }
            }
            FlowRunResult::Resolved => {
                if !state.observed_committed || !record_still_configured {
                    SettleDecision::CallerError {
                        settlement: AuthorizationSettlement::Failed,
                        seam_error: Some(AuthorizationErrorCode::NotCommitted),
                    }
                } else {
                    SettleDecision::Outcome {
                        outcome: AuthorizationOutcome {
                            status: AuthorizationStatus::Authorized,
                        },
                        settlement: AuthorizationSettlement::Authorized,
                    }
                }
            }
        };
        Ok(decision)
    }
}
