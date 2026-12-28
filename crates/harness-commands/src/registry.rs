//! Pure slash-command parsing, validation, scoped registry, attachment admission, and execution
//! lifecycle orchestration.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/interaction/commands/src/index.ts:32-531`
//!     (`COMMAND_NAME`, `parseCommand`, `normalizeDefinition`, `normalizeResult`, `CommandLayer`,
//!     `CommandRuntime.register`, `registerFileReceiptResolver`, `list`, `find`, `execute`,
//!     `mintCommandId`, `admitCommandAttachments`)
//!   - Tests mirrored: `upstream/dsh/packages/interaction/commands/tests/commands.spec.ts:40-680`
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/effects.txt:5-23` & `AGENTS.md` §4 Invariant #3 (pure `std`, zero
//!     ambient randomness/clock/Cordis I/O; instance token, attachment backend, receipt resolver,
//!     handler callback, and cancellation check are all caller-injected)
//!   - `upstream/blood-guide/traps.txt:19-28` (linear O(N) byte parser without regex, checked
//!     sequence arithmetic, layer/attachment/line DoS caps, zero panics)

use std::collections::BTreeMap;
use std::fmt;

use harness_attachment::{
    admit_encoded_images, AttachmentBackend, AttachmentError, AttachmentErrorCode,
    EncodedImageAttachment, FileAttachmentRef,
};
use harness_types::SessionId;

use crate::brand::CommandId;
use crate::error::{CommandError, CommandErrorCode};
use crate::types::{
    AdmittedCommandAttachment, CommandDescriptor, CommandExecution, CommandInputDescriptor,
    CommandInvocation, CommandLifecycleEvent, CommandRegistration, CommandResult,
    CommandResultKind, CommandSource, CommandSubmitAttachment, ParsedCommand,
    MAX_COMMANDS_PER_LAYER, MAX_COMMAND_DESCRIPTION_BYTES, MAX_COMMAND_INPUT_HINT_BYTES,
    MAX_COMMAND_LINE_BYTES, MAX_COMMAND_NAME_BYTES, MAX_COMMAND_RESULT_TEXT_BYTES,
    MAX_RECEIPT_ID_BYTES, MAX_SAFE_JS_INTEGER, MAX_SCOPED_LAYERS, MAX_SUBMIT_ATTACHMENTS,
};

/// Ownership scope of a registered command (`index.ts:99-107, 258-262`).
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CommandScope {
    /// Global command layer visible to all agents unless shadowed.
    Global,
    /// Per-agent scoped layer shadowing globals for that exact agent.
    Agent(SessionId),
}

impl fmt::Debug for CommandScope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Global => f.write_str("CommandScope::Global"),
            Self::Agent(id) => write!(f, "CommandScope::Agent(<{} bytes>)", id.as_str().len()),
        }
    }
}

/// Deterministic command ID minter (`index.ts:264-267, 459-462`).
///
/// The `instance_token` is caller-injected instead of reading ambient `randomUUID()`.
#[derive(Clone, PartialEq, Eq)]
pub struct CommandIdGenerator {
    instance_token: String,
    seq: u64,
}

impl CommandIdGenerator {
    /// Create a generator using a validated non-empty caller-supplied instance token.
    pub fn new(instance_token: impl Into<String>) -> Result<Self, CommandError> {
        let token = instance_token.into();
        if token.is_empty() || token.len() > 64 {
            return Err(CommandError::new(
                CommandErrorCode::InvalidBrandId,
                "Command instance token must be 1..=64 bytes.",
                "1..=64 byte instance token",
                format!("{} bytes", token.len()),
                "harness-commands::registry::CommandIdGenerator::new (index.ts:267)",
                "supply a bounded non-empty instance token",
            ));
        }
        Ok(Self {
            instance_token: token,
            seq: 0,
        })
    }

    /// Mint the next monotonic `CommandId` (`cmd-{instance_token}-{seq}`).
    pub fn mint(&mut self) -> Result<CommandId, CommandError> {
        let next = self.seq.checked_add(1).ok_or_else(|| {
            CommandError::new(
                CommandErrorCode::LimitExceeded,
                "Command execution sequence counter overflowed u64.",
                "seq < u64::MAX",
                "u64::MAX",
                "harness-commands::registry::CommandIdGenerator::mint (index.ts:460)",
                "start a new CommandIdGenerator instance",
            )
        })?;
        let id = CommandId::new(format!("cmd-{}-{next}", self.instance_token))?;
        self.seq = next;
        Ok(id)
    }

    /// Current monotonic sequence count.
    pub const fn seq(&self) -> u64 {
        self.seq
    }
}

impl fmt::Debug for CommandIdGenerator {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CommandIdGenerator")
            .field("instance_token_bytes", &self.instance_token.len())
            .field("seq", &self.seq)
            .finish()
    }
}

/// Validate a command name against `/^[a-z][a-z0-9_-]*$/` and `MAX_COMMAND_NAME_BYTES`
/// (`index.ts:32`).
pub fn is_valid_command_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_COMMAND_NAME_BYTES {
        return false;
    }
    if !bytes[0].is_ascii_lowercase() {
        return false;
    }
    bytes[1..]
        .iter()
        .all(|&b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
}

/// Parse an exact slash command without normalizing its trailing input (`index.ts:126-133`).
///
/// Mirrors `/^\/([a-z][a-z0-9_-]*)(?=$|[\t\n\r ])/u` in linear O(N) time without regex.
/// Returns `None` for non-commands, invalid names, or lines exceeding `MAX_COMMAND_LINE_BYTES`.
pub fn parse_command(line: &str) -> Option<ParsedCommand> {
    if line.len() > MAX_COMMAND_LINE_BYTES {
        return None;
    }
    let bytes = line.as_bytes();
    if bytes.first() != Some(&b'/') {
        return None;
    }
    let first_name_byte = *bytes.get(1)?;
    if !first_name_byte.is_ascii_lowercase() {
        return None;
    }
    let mut end = 2usize;
    while let Some(&b) = bytes.get(end) {
        if b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-' {
            end = end.checked_add(1)?;
        } else {
            break;
        }
    }
    let name_len = end.checked_sub(1)?;
    if name_len > MAX_COMMAND_NAME_BYTES {
        return None;
    }
    // Lookahead `(?=$|[\t\n\r ])`: reject `/goal/path` and `/goal🔥`.
    if let Some(&next) = bytes.get(end) {
        if !matches!(next, b'\t' | b'\n' | b'\r' | b' ') {
            return None;
        }
    }
    let name = line.get(1..end)?.to_owned();
    let raw_input = line.get(end..)?.to_owned();
    Some(ParsedCommand { name, raw_input })
}

/// Validate and normalize command registration metadata before storing (`index.ts:179-221`).
pub fn normalize_registration(
    reg: CommandRegistration,
) -> Result<(CommandRegistration, CommandDescriptor), CommandError> {
    let location = "harness-commands::registry::normalize_registration (index.ts:179)";
    if !is_valid_command_name(&reg.name) {
        return Err(CommandError::new(
            CommandErrorCode::InvalidName,
            "Command name must match /^[a-z][a-z0-9_-]*$/ and fit within byte limit.",
            format!("lowercase ASCII identifier (1..={MAX_COMMAND_NAME_BYTES} bytes)"),
            format!("{} bytes", reg.name.len()),
            location,
            "use a lowercase ASCII command name starting with a-z",
        ));
    }
    if reg.description.trim().is_empty() {
        return Err(CommandError::new(
            CommandErrorCode::InvalidDescription,
            "Command description must not be empty.",
            "non-empty non-whitespace description",
            "empty or whitespace-only description",
            location,
            "provide a non-empty command description",
        ));
    }
    if reg.description.len() > MAX_COMMAND_DESCRIPTION_BYTES {
        return Err(CommandError::new(
            CommandErrorCode::InvalidDescription,
            "Command description exceeds maximum byte length.",
            format!("<= {MAX_COMMAND_DESCRIPTION_BYTES} bytes"),
            format!("{} bytes", reg.description.len()),
            location,
            "shorten the command description",
        ));
    }
    let input = match reg.input {
        None => None,
        Some(raw) => {
            if raw.hint.trim().is_empty() {
                return Err(CommandError::new(
                    CommandErrorCode::InvalidInputHint,
                    "Command input hint must not be empty.",
                    "non-empty non-whitespace input hint",
                    "empty or whitespace-only input hint",
                    location,
                    "provide a non-empty input hint or omit input metadata",
                ));
            }
            if raw.hint.len() > MAX_COMMAND_INPUT_HINT_BYTES {
                return Err(CommandError::new(
                    CommandErrorCode::InvalidInputHint,
                    "Command input hint exceeds maximum byte length.",
                    format!("<= {MAX_COMMAND_INPUT_HINT_BYTES} bytes"),
                    format!("{} bytes", raw.hint.len()),
                    location,
                    "shorten the command input hint",
                ));
            }
            Some(CommandInputDescriptor {
                hint: raw.hint,
                attachments: raw.attachments,
            })
        }
    };
    let normalized = CommandRegistration {
        definition_id: reg.definition_id.clone(),
        name: reg.name.clone(),
        description: reg.description.clone(),
        input: input.clone(),
        record_input: reg.record_input,
    };
    let descriptor = CommandDescriptor {
        definition_id: normalized.definition_id.clone(),
        name: normalized.name.clone(),
        description: normalized.description.clone(),
        input,
    };
    Ok((normalized, descriptor))
}

/// Validate a handler's [`CommandResult`] at the registry boundary (`index.ts:224-252`).
pub fn normalize_result(result: CommandResult) -> Result<CommandResult, CommandError> {
    let location = "harness-commands::registry::normalize_result (index.ts:224)";
    match result {
        CommandResult::Success {
            text,
            source_event_seq,
        } => {
            if let Some(ref t) = text {
                if t.len() > MAX_COMMAND_RESULT_TEXT_BYTES {
                    return Err(CommandError::new(
                        CommandErrorCode::LimitExceeded,
                        "Command success text exceeds maximum byte length.",
                        format!("<= {MAX_COMMAND_RESULT_TEXT_BYTES} bytes"),
                        format!("{} bytes", t.len()),
                        location,
                        "bound command output text",
                    ));
                }
            }
            if let Some(seq) = source_event_seq {
                if seq > MAX_SAFE_JS_INTEGER {
                    return Err(CommandError::new(
                        CommandErrorCode::InvalidResult,
                        "Command success sourceEventSeq must be a non-negative safe integer.",
                        format!("0..={MAX_SAFE_JS_INTEGER}"),
                        format!("{seq}"),
                        location,
                        "pass a valid SessionSeq within JS safe integer range",
                    ));
                }
            }
            Ok(CommandResult::Success {
                text,
                source_event_seq,
            })
        }
        CommandResult::Error { text } => {
            if text.trim().is_empty() {
                return Err(CommandError::new(
                    CommandErrorCode::InvalidResult,
                    "Command error text must be a non-empty string.",
                    "non-empty non-whitespace error text",
                    "empty or whitespace-only string",
                    location,
                    "supply a non-empty error message",
                ));
            }
            if text.len() > MAX_COMMAND_RESULT_TEXT_BYTES {
                return Err(CommandError::new(
                    CommandErrorCode::LimitExceeded,
                    "Command error text exceeds maximum byte length.",
                    format!("<= {MAX_COMMAND_RESULT_TEXT_BYTES} bytes"),
                    format!("{} bytes", text.len()),
                    location,
                    "bound command error text",
                ));
            }
            Ok(CommandResult::Error { text })
        }
    }
}

/// Admit a mixed command attachment batch and restore its original submission order
/// (`index.ts:498-531`).
///
/// Resolves all staged file receipts before admitting any encoded image so an unknown file
/// receipt starts zero image writes (`commands.spec.ts:593-600`).
pub fn admit_command_attachments<B, F>(
    store: &mut B,
    attachments: &[CommandSubmitAttachment],
    mut resolve_file_receipt: F,
) -> Result<Vec<AdmittedCommandAttachment>, AttachmentError>
where
    B: AttachmentBackend,
    F: FnMut(&str) -> Option<FileAttachmentRef>,
{
    let location = "harness-commands::registry::admit_command_attachments (index.ts:498)";
    if attachments.len() > MAX_SUBMIT_ATTACHMENTS {
        return Err(AttachmentError::new(
            AttachmentErrorCode::TooManyImages,
            "Command attachment batch exceeds structural count limit.",
            format!("<= {MAX_SUBMIT_ATTACHMENTS} attachments"),
            format!("{} attachments", attachments.len()),
            location,
            "reduce the number of submitted command attachments",
        ));
    }

    let mut resolved_files: BTreeMap<&str, FileAttachmentRef> = BTreeMap::new();
    for attachment in attachments {
        let CommandSubmitAttachment::File { receipt_id } = attachment else {
            continue;
        };
        if receipt_id.is_empty() || receipt_id.len() > MAX_RECEIPT_ID_BYTES {
            return Err(AttachmentError::new(
                AttachmentErrorCode::AttachmentNotFound,
                "File upload receipt is unknown for this session.",
                format!("1..={MAX_RECEIPT_ID_BYTES} byte receipt id"),
                format!("{} bytes", receipt_id.len()),
                location,
                "supply a valid staged file upload receipt id",
            ));
        }
        if resolved_files.contains_key(receipt_id.as_str()) {
            continue;
        }
        let Some(file_ref) = resolve_file_receipt(receipt_id.as_str()) else {
            return Err(AttachmentError::new(
                AttachmentErrorCode::AttachmentNotFound,
                "File upload receipt is unknown for this session.",
                "known session file upload receipt",
                "unknown receipt",
                location,
                "ensure the file receipt belongs to the current session",
            ));
        };
        resolved_files.insert(receipt_id.as_str(), file_ref);
    }

    let images: Vec<EncodedImageAttachment> = attachments
        .iter()
        .filter_map(|attachment| match attachment {
            CommandSubmitAttachment::Image(img) => Some(img.clone()),
            CommandSubmitAttachment::File { .. } => None,
        })
        .collect();

    let image_refs = if images.is_empty() {
        Vec::new()
    } else {
        admit_encoded_images(store, &images)?
    };

    let mut image_iter = image_refs.into_iter();
    let mut blocks = Vec::with_capacity(attachments.len());
    for attachment in attachments {
        match attachment {
            CommandSubmitAttachment::Image(_) => {
                let Some(img_ref) = image_iter.next() else {
                    return Err(AttachmentError::new(
                        AttachmentErrorCode::AttachmentWriteFailed,
                        "Admitted image count did not match submitted image count.",
                        "matching admitted image count",
                        "fewer admitted images than submitted",
                        location,
                        "ensure attachment backend returns one ref per image",
                    ));
                };
                blocks.push(AdmittedCommandAttachment::Image(img_ref));
            }
            CommandSubmitAttachment::File { receipt_id } => {
                let Some(file_ref) = resolved_files.get(receipt_id.as_str()) else {
                    return Err(AttachmentError::new(
                        AttachmentErrorCode::AttachmentNotFound,
                        "File upload receipt is unknown for this session.",
                        "resolved file receipt",
                        "missing resolved receipt",
                        location,
                        "ensure the file receipt belongs to the current session",
                    ));
                };
                blocks.push(AdmittedCommandAttachment::File(file_ref.clone()));
            }
        }
    }
    Ok(blocks)
}

/// Outcome of pure command execution orchestration (`index.ts:352-443`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExecuteOutcome {
    /// Syntax or command name did not resolve; zero lifecycle events recorded (`index.ts:358-361`).
    NotMatched,
    /// Command resolved and settled (success or expected error) with paired `run`/`done` events.
    Settled {
        /// Settled execution with minted `CommandId` and normalized result.
        execution: CommandExecution,
        /// Ordered log-only lifecycle events (`[Run, Done]`) for the caller to append.
        lifecycle: Vec<CommandLifecycleEvent>,
    },
    /// Command failed loudly (pre-abort, mid-flight abort, handler error, invalid handler result).
    ///
    /// When failure happened before `command/run` (pre-aborted signal), `lifecycle` is empty;
    /// otherwise `lifecycle` carries the paired `[Run, Done(Error)]`.
    Failed {
        /// Structured error describing the failure.
        error: CommandError,
        /// Any lifecycle events recorded before/at failure.
        lifecycle: Vec<CommandLifecycleEvent>,
    },
}

/// Single-owner file receipt resolver slot guard (`index.ts:270, 290-298`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FileReceiptResolverSlot {
    active_owner: Option<u64>,
    next_owner: u64,
}

impl FileReceiptResolverSlot {
    /// Create an empty resolver slot.
    pub const fn new() -> Self {
        Self {
            active_owner: None,
            next_owner: 0,
        }
    }

    /// Claim sole ownership of the file receipt resolver slot (`index.ts:290-298`).
    pub fn acquire(&mut self) -> Result<u64, CommandError> {
        let location = "harness-commands::registry::FileReceiptResolverSlot::acquire (index.ts:290)";
        if self.active_owner.is_some() {
            return Err(CommandError::new(
                CommandErrorCode::DuplicateReceiptResolver,
                "commands: a file receipt resolver is already registered",
                "no active file receipt resolver",
                "resolver already registered",
                location,
                "release the existing file receipt resolver before registering another",
            ));
        }
        let token = self.next_owner.checked_add(1).ok_or_else(|| {
            CommandError::new(
                CommandErrorCode::LimitExceeded,
                "File receipt resolver owner token overflowed.",
                "owner token < u64::MAX",
                "u64::MAX",
                location,
                "recreate the FileReceiptResolverSlot",
            )
        })?;
        self.next_owner = token;
        self.active_owner = Some(token);
        Ok(token)
    }

    /// Release ownership only if `token` matches the currently active owner (idempotent).
    pub fn release(&mut self, token: u64) -> bool {
        if self.active_owner == Some(token) {
            self.active_owner = None;
            true
        } else {
            false
        }
    }

    /// Whether a resolver is currently registered.
    pub const fn is_registered(&self) -> bool {
        self.active_owner.is_some()
    }
}

#[derive(Clone, PartialEq, Eq)]
struct RegisteredEntry {
    registration: CommandRegistration,
    descriptor: CommandDescriptor,
}

/// Pure scoped human-command registry and execution decision engine (`index.ts:258-495`).
///
/// Global registrations live in the base layer; per-agent scoped registrations shadow globals
/// for that exact agent while remaining isolated from sibling agents.
#[derive(Clone)]
pub struct CommandRegistry {
    global: BTreeMap<String, RegisteredEntry>,
    scoped: BTreeMap<SessionId, BTreeMap<String, RegisteredEntry>>,
    id_gen: CommandIdGenerator,
    receipt_slot: FileReceiptResolverSlot,
}

impl fmt::Debug for CommandRegistry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CommandRegistry")
            .field("global_count", &self.global.len())
            .field("scoped_layer_count", &self.scoped.len())
            .field("id_gen", &self.id_gen)
            .field("receipt_resolver_registered", &self.receipt_slot.is_registered())
            .finish()
    }
}

impl CommandRegistry {
    /// Construct an empty registry with a caller-injected instance token for deterministic
    /// `CommandId` minting.
    pub fn new(instance_token: impl Into<String>) -> Result<Self, CommandError> {
        Ok(Self {
            global: BTreeMap::new(),
            scoped: BTreeMap::new(),
            id_gen: CommandIdGenerator::new(instance_token)?,
            receipt_slot: FileReceiptResolverSlot::new(),
        })
    }

    /// Access the single-owner file receipt resolver slot guard.
    pub fn receipt_resolver_slot(&mut self) -> &mut FileReceiptResolverSlot {
        &mut self.receipt_slot
    }

    /// Register a global or agent-scoped command (`index.ts:278-284`).
    ///
    /// Rejects duplicate names within the same layer while permitting an agent-scoped layer
    /// to shadow a global command of the same name.
    pub fn register(
        &mut self,
        scope: CommandScope,
        registration: CommandRegistration,
    ) -> Result<CommandDescriptor, CommandError> {
        let location = "harness-commands::registry::CommandRegistry::register (index.ts:278)";
        let (normalized, descriptor) = normalize_registration(registration)?;
        let name = normalized.name.clone();
        match scope {
            CommandScope::Global => {
                if self.global.contains_key(&name) {
                    return Err(CommandError::new(
                        CommandErrorCode::DuplicateCommand,
                        "Command is already registered in global scope (use an agent scope for per-agent shadow).",
                        "unique command name in global layer",
                        "duplicate global command name",
                        location,
                        "unregister the existing command or register in an agent scope",
                    ));
                }
                if self.global.len() >= MAX_COMMANDS_PER_LAYER {
                    return Err(CommandError::new(
                        CommandErrorCode::LimitExceeded,
                        "Global command layer reached MAX_COMMANDS_PER_LAYER.",
                        format!("< {MAX_COMMANDS_PER_LAYER} commands"),
                        format!("{} commands", self.global.len()),
                        location,
                        "unregister unused commands before registering more",
                    ));
                }
                self.global.insert(
                    name,
                    RegisteredEntry {
                        registration: normalized,
                        descriptor: descriptor.clone(),
                    },
                );
            }
            CommandScope::Agent(agent_id) => {
                if !self.scoped.contains_key(&agent_id) && self.scoped.len() >= MAX_SCOPED_LAYERS {
                    return Err(CommandError::new(
                        CommandErrorCode::LimitExceeded,
                        "Scoped command layer count reached MAX_SCOPED_LAYERS.",
                        format!("< {MAX_SCOPED_LAYERS} agent scopes"),
                        format!("{} agent scopes", self.scoped.len()),
                        location,
                        "dispose inactive agent scopes before adding new ones",
                    ));
                }
                let layer = self.scoped.entry(agent_id).or_default();
                if layer.contains_key(&name) {
                    return Err(CommandError::new(
                        CommandErrorCode::DuplicateCommand,
                        "Command is already registered in this agent scope.",
                        "unique command name in agent scope",
                        "duplicate scoped command name",
                        location,
                        "unregister the existing scoped command first",
                    ));
                }
                if layer.len() >= MAX_COMMANDS_PER_LAYER {
                    return Err(CommandError::new(
                        CommandErrorCode::LimitExceeded,
                        "Agent command layer reached MAX_COMMANDS_PER_LAYER.",
                        format!("< {MAX_COMMANDS_PER_LAYER} commands"),
                        format!("{} commands", layer.len()),
                        location,
                        "unregister unused scoped commands before registering more",
                    ));
                }
                layer.insert(
                    name,
                    RegisteredEntry {
                        registration: normalized,
                        descriptor: descriptor.clone(),
                    },
                );
            }
        }
        Ok(descriptor)
    }

    /// Unregister a command from the specified layer (`index.ts:110-112, 278`).
    ///
    /// Automatically prunes an agent scope once its layer becomes empty.
    pub fn unregister(&mut self, scope: &CommandScope, name: &str) -> bool {
        match scope {
            CommandScope::Global => self.global.remove(name).is_some(),
            CommandScope::Agent(agent_id) => {
                let removed = self
                    .scoped
                    .get_mut(agent_id)
                    .map(|layer| layer.remove(name).is_some())
                    .unwrap_or(false);
                if removed
                    && self
                        .scoped
                        .get(agent_id)
                        .map(BTreeMap::is_empty)
                        .unwrap_or(false)
                {
                    self.scoped.remove(agent_id);
                }
                removed
            }
        }
    }

    /// Dispose an entire agent scope, restoring shadowed global commands (`commands.spec.ts:103`).
    pub fn dispose_scope(&mut self, agent_id: &SessionId) -> usize {
        self.scoped.remove(agent_id).map_or(0, |layer| layer.len())
    }

    /// List the effective immutable command descriptors for `agent_id`, sorted by name
    /// (`index.ts:304-310`).
    pub fn list(&self, agent_id: &SessionId) -> Vec<CommandDescriptor> {
        let mut effective: BTreeMap<&str, &CommandDescriptor> = self
            .global
            .iter()
            .map(|(k, v)| (k.as_str(), &v.descriptor))
            .collect();
        if let Some(layer) = self.scoped.get(agent_id) {
            for (k, v) in layer {
                effective.insert(k.as_str(), &v.descriptor);
            }
        }
        effective.into_values().cloned().collect()
    }

    /// Resolve one effective command registration for `agent_id` (`index.ts:318-320`).
    pub fn find(&self, agent_id: &SessionId, name: &str) -> Option<&CommandRegistration> {
        if let Some(entry) = self.scoped.get(agent_id).and_then(|layer| layer.get(name)) {
            return Some(&entry.registration);
        }
        self.global.get(name).map(|entry| &entry.registration)
    }

    /// Pure synchronous command execution decision engine (`index.ts:352-443`).
    ///
    /// Enforces exact upstream ordering:
    /// 1. Parse line and look up effective registration (misses return `NotMatched` with zero events).
    /// 2. Check cancellation before minting/logging (aborted returns `Failed` with zero events).
    /// 3. Mint monotonic `CommandId` and record `command/run` (omitting `args` when `record_input == false`).
    /// 4. Enforce attachment declaration, backend availability, mixed attachment admission, and
    ///    post-admission cancellation check before entering the handler.
    /// 5. Invoke caller-injected handler, validate result via [`normalize_result`], and pair with
    ///    `command/done`.
    #[allow(clippy::too_many_arguments)]
    pub fn execute<B, R, H, C>(
        &mut self,
        agent_id: &SessionId,
        line: &str,
        submitted_attachments: &[CommandSubmitAttachment],
        mut store: Option<&mut B>,
        mut resolve_file_receipt: R,
        mut is_cancelled: C,
        mut handler: H,
    ) -> ExecuteOutcome
    where
        B: AttachmentBackend,
        R: FnMut(&str) -> Option<FileAttachmentRef>,
        C: FnMut() -> Option<String>,
        H: FnMut(&CommandInvocation) -> Result<CommandResult, String>,
    {
        let location = "harness-commands::registry::CommandRegistry::execute (index.ts:352)";
        let Some(parsed) = parse_command(line) else {
            return ExecuteOutcome::NotMatched;
        };
        let Some(registration) = self.find(agent_id, &parsed.name).cloned() else {
            return ExecuteOutcome::NotMatched;
        };
        if let Some(reason) = is_cancelled() {
            return ExecuteOutcome::Failed {
                error: CommandError::new(
                    CommandErrorCode::Aborted,
                    if reason.is_empty() {
                        "command aborted".to_owned()
                    } else {
                        reason
                    },
                    "active command request",
                    "aborted before execution",
                    location,
                    "retry command with an active request",
                ),
                lifecycle: Vec::new(),
            };
        }
        let command_id = match self.id_gen.mint() {
            Ok(id) => id,
            Err(error) => {
                return ExecuteOutcome::Failed {
                    error,
                    lifecycle: Vec::new(),
                };
            }
        };
        let mut lifecycle = Vec::with_capacity(2);
        lifecycle.push(CommandLifecycleEvent::Run {
            command_id: command_id.clone(),
            name: parsed.name.clone(),
            args: if registration.record_input {
                Some(parsed.raw_input.clone())
            } else {
                None
            },
            source: CommandSource::User,
        });

        let settle = |lifecycle: &mut Vec<CommandLifecycleEvent>,
                      command_id: CommandId,
                      result: CommandResult|
         -> ExecuteOutcome {
            let (kind, text, source_event_seq) = match &result {
                CommandResult::Success {
                    text,
                    source_event_seq,
                } => (CommandResultKind::Success, text.clone(), *source_event_seq),
                CommandResult::Error { text } => {
                    (CommandResultKind::Error, Some(text.clone()), None)
                }
            };
            lifecycle.push(CommandLifecycleEvent::Done {
                command_id: command_id.clone(),
                kind,
                text,
                source_event_seq,
            });
            ExecuteOutcome::Settled {
                execution: CommandExecution { command_id, result },
                lifecycle: std::mem::take(lifecycle),
            }
        };

        let mut admitted_attachments = Vec::new();
        if !submitted_attachments.is_empty() {
            let accepts = registration
                .input
                .as_ref()
                .map_or(false, CommandInputDescriptor::accepts_attachments);
            if !accepts {
                return settle(
                    &mut lifecycle,
                    command_id,
                    CommandResult::err(format!("/{} does not accept attachments", parsed.name)),
                );
            }
            let Some(backend) = store.as_deref_mut() else {
                return settle(
                    &mut lifecycle,
                    command_id,
                    CommandResult::err(format!(
                        "/{}: attachments are unavailable because no attachment store is composed",
                        parsed.name
                    )),
                );
            };
            match admit_command_attachments(backend, submitted_attachments, |receipt_id| {
                resolve_file_receipt(receipt_id)
            }) {
                Ok(blocks) => {
                    admitted_attachments = blocks;
                }
                Err(att_err) => {
                    // Upstream index.ts:392-394 settles AttachmentError as an expected error result.
                    return settle(
                        &mut lifecycle,
                        command_id,
                        CommandResult::err(att_err.message),
                    );
                }
            }
            if let Some(reason) = is_cancelled() {
                let text = if reason.is_empty() {
                    "command aborted".to_owned()
                } else {
                    reason
                };
                lifecycle.push(CommandLifecycleEvent::Done {
                    command_id,
                    kind: CommandResultKind::Error,
                    text: Some(text.clone()),
                    source_event_seq: None,
                });
                return ExecuteOutcome::Failed {
                    error: CommandError::new(
                        CommandErrorCode::Aborted,
                        text,
                        "active command request after admission",
                        "aborted during attachment admission",
                        location,
                        "retry command without cancelling during admission",
                    ),
                    lifecycle,
                };
            }
        }

        let invocation = CommandInvocation {
            command_id: command_id.clone(),
            agent_id: agent_id.clone(),
            raw_input: parsed.raw_input,
            attachments: admitted_attachments,
        };
        let raw_output = match handler(&invocation) {
            Ok(out) => out,
            Err(err_text) => {
                let text = if err_text.is_empty() {
                    "command handler failed".to_owned()
                } else {
                    err_text
                };
                lifecycle.push(CommandLifecycleEvent::Done {
                    command_id,
                    kind: CommandResultKind::Error,
                    text: Some(text.clone()),
                    source_event_seq: None,
                });
                return ExecuteOutcome::Failed {
                    error: CommandError::new(
                        CommandErrorCode::HandlerFailed,
                        text,
                        "command handler returning CommandResult",
                        "handler failure",
                        location,
                        "inspect command handler failure",
                    ),
                    lifecycle,
                };
            }
        };

        // Honor cancellation triggered synchronously inside the handler (`commands.spec.ts:276-288`).
        if let Some(reason) = is_cancelled() {
            let text = if reason.is_empty() {
                "command aborted".to_owned()
            } else {
                reason
            };
            lifecycle.push(CommandLifecycleEvent::Done {
                command_id,
                kind: CommandResultKind::Error,
                text: Some(text.clone()),
                source_event_seq: None,
            });
            return ExecuteOutcome::Failed {
                error: CommandError::new(
                    CommandErrorCode::Aborted,
                    text,
                    "active command request",
                    "aborted during handler execution",
                    location,
                    "retry command with an active request",
                ),
                lifecycle,
            };
        }

        match normalize_result(raw_output) {
            Ok(valid) => settle(&mut lifecycle, command_id, valid),
            Err(error) => {
                lifecycle.push(CommandLifecycleEvent::Done {
                    command_id,
                    kind: CommandResultKind::Error,
                    text: Some(error.message.clone()),
                    source_event_seq: None,
                });
                ExecuteOutcome::Failed { error, lifecycle }
            }
        }
    }
}
