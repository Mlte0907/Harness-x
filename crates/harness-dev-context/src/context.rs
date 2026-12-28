//! Pure prompt-section assembly, legacy-prompt projection fold, execution-host locality gating,
//! and bounded runtime-context formatting for `harness-dev-context`.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/context/harness-dev-context/src/index.ts:24-190`
//!     (`name`, `inject`, `HARNESS_SOURCE`, `WEB_SURFACE`, `HARNESS_SOURCE_GUIDANCE`,
//!     `HARNESS_SOURCE_PROMPT`, `WEB_SURFACE_GUIDANCE`, `WEB_SURFACE_PROMPT`, `LEGACY_SOURCE`,
//!     `LEGACY_WEB_SURFACE`, `LEGACY_PROMPT`, `legacyParagraph`, `foldLegacyPrompt`,
//!     `ADMITS_NOTHING`, `onThisMachine`, section & context registrations)
//!   - `upstream/dsh/packages/core/system-prompt/src/index.ts:224-225,240-241`
//!     (`SECTION_ORDERS.HARNESS_SOURCE = 10000`, `SECTION_ORDERS.WEB_SURFACE = 10100`,
//!     `CONTEXT_ORDERS.HARNESS_SOURCE = 200`, `CONTEXT_ORDERS.WEB_SURFACE = 210`)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/effects.txt:5-23` & `AGENTS.md` §4 Invariant #3 (pure `std`, zero
//!     filesystem/network/process/env/clock/Cordis I/O; checkout root, advertised URL, host
//!     policy, and session events are injected by the caller)
//!   - `upstream/blood-guide/style.txt:36-46` (closed enums `ExecHostSwitchPolicy`,
//!     `SystemMessageBlock`, `SectionRecordState`, `DevContextSessionEvent`)
//!   - `upstream/blood-guide/traps.txt:19-28` (byte/block/section/event DoS caps, checked
//!     arithmetic, UTF-8 char-boundary truncation, zero panics on all public APIs)
//!   - `AGENTS.md` §6 (manual `Debug` implementations redact checkout paths, URLs, and prompt
//!     text to byte lengths)

use std::fmt;

use harness_types::json_escape;

use crate::error::{HarnessDevContextError, HarnessDevContextErrorCode};

/// Stable Cordis plugin name (`index.ts:25`).
pub const PLUGIN_NAME: &str = "harness-dev-context";

/// Services injected by the live plugin (`index.ts:28`).
pub const INJECT_SERVICES: [&str; 3] = ["systemPrompt", "sessionProjections", "webApp"];

/// Prompt-section and runtime-context name for the implementation checkout (`index.ts:34`).
pub const HARNESS_SOURCE_NAME: &str = "harness:source";

/// Prompt-section and runtime-context name for the Web GUI orientation and its URL (`index.ts:37`).
pub const WEB_SURFACE_NAME: &str = "app:web-surface";

/// Host-only projection key of the value-bearing paragraphs a Session admitted (`index.ts:86`).
pub const LEGACY_PROMPT_PROJECTION_KEY: &str = "harnessDevLegacyPrompt";

/// Projection state schema version (`index.ts:144`).
pub const LEGACY_PROMPT_STATE_VERSION: u32 = 2;

/// `SECTION_ORDERS` key name for `harness:source` (`index.ts:160`).
pub const SECTION_ORDER_HARNESS_SOURCE_NAME: &str = "HARNESS_SOURCE";
/// `SECTION_ORDERS.HARNESS_SOURCE` value (`core/system-prompt/src/index.ts:224`).
pub const SECTION_ORDER_HARNESS_SOURCE: u32 = 10_000;

/// `SECTION_ORDERS` key name for `app:web-surface` (`index.ts:176`).
pub const SECTION_ORDER_WEB_SURFACE_NAME: &str = "WEB_SURFACE";
/// `SECTION_ORDERS.WEB_SURFACE` value (`core/system-prompt/src/index.ts:225`).
pub const SECTION_ORDER_WEB_SURFACE: u32 = 10_100;

/// `CONTEXT_ORDERS` key name for `harness:source` (`index.ts:167`).
pub const CONTEXT_ORDER_HARNESS_SOURCE_NAME: &str = "HARNESS_SOURCE";
/// `CONTEXT_ORDERS.HARNESS_SOURCE` value (`core/system-prompt/src/index.ts:240`).
pub const CONTEXT_ORDER_HARNESS_SOURCE: u32 = 200;

/// `CONTEXT_ORDERS` key name for `app:web-surface` (`index.ts:183`).
pub const CONTEXT_ORDER_WEB_SURFACE_NAME: &str = "WEB_SURFACE";
/// `CONTEXT_ORDERS.WEB_SURFACE` value (`core/system-prompt/src/index.ts:241`).
pub const CONTEXT_ORDER_WEB_SURFACE: u32 = 210;

/// Current checkout guidance shared inside [`HARNESS_SOURCE_PROMPT`] (`index.ts:39-41`).
pub const HARNESS_SOURCE_GUIDANCE: &str = "The checkout location and current working directory are separate values and may differ; never infer the working directory from the checkout path. Use pwd to determine the current working directory. Use this checkout only to inspect or extend DSH itself.";

/// Value-free system prompt text for `harness:source` (`index.ts:43`).
pub const HARNESS_SOURCE_PROMPT: &str = "The runtime context names the DeepSeek Harness implementation checkout. The checkout location and current working directory are separate values and may differ; never infer the working directory from the checkout path. Use pwd to determine the current working directory. Use this checkout only to inspect or extend DSH itself.";

/// Retirement notice for `harness:source` (`index.ts:163`).
pub const HARNESS_SOURCE_RETIREMENT: &str =
    "The harness-development instructions no longer apply.";

/// Current Web GUI guidance shared inside [`WEB_SURFACE_PROMPT`] (`index.ts:45-53`).
pub const WEB_SURFACE_GUIDANCE: &str = "When the user refers to \"this page\", \"this GUI\", or \"this app\" without naming another target, they mean this GUI. The browser provides no implicit DOM, route, or screenshot context. The client-plugin HMR receiver is active, but client-plugin changes reload without a refresh only while `pnpm run dev:web` is also running from this same checkout to rebuild their bundles; verify that watcher before promising automatic updates. Every other change — the apps/web shell and plain packages — requires rebuilding the affected Web artifacts and verifying this existing URL after a page refresh. Starting another server does not update this GUI. The apps/web Vite entry builds the shell but is not a standalone application because only dsh web injects window.__DSH_BOOT__. Do not start a replacement server unless the user asks; if one is needed, use a managed background job and verify its exact URL.";

/// Value-free system prompt text for `app:web-surface` (`index.ts:55`).
pub const WEB_SURFACE_PROMPT: &str = "You are interacting with the user through the DeepSeek Harness Web GUI whose URL the runtime context names. When the user refers to \"this page\", \"this GUI\", or \"this app\" without naming another target, they mean this GUI. The browser provides no implicit DOM, route, or screenshot context. The client-plugin HMR receiver is active, but client-plugin changes reload without a refresh only while `pnpm run dev:web` is also running from this same checkout to rebuild their bundles; verify that watcher before promising automatic updates. Every other change — the apps/web shell and plain packages — requires rebuilding the affected Web artifacts and verifying this existing URL after a page refresh. Starting another server does not update this GUI. The apps/web Vite entry builds the shell but is not a standalone application because only dsh web injects window.__DSH_BOOT__. Do not start a replacement server unless the user asks; if one is needed, use a managed background job and verify its exact URL.";

/// Retirement notice for `app:web-surface` (`index.ts:179`).
pub const WEB_SURFACE_RETIREMENT: &str =
    "The Web-client development instructions no longer apply.";

/// Frozen prefix of earlier value-bearing `harness:source` paragraphs (`index.ts:63-64`).
pub const LEGACY_SOURCE_PREFIX: &str = "The DeepSeek Harness implementation checkout is at ";

/// Frozen suffix of earlier value-bearing `harness:source` paragraphs (`index.ts:65-67`).
pub const LEGACY_SOURCE_SUFFIX: &str = ". The checkout location and current working directory are separate values and may differ; never infer the working directory from this path. Use pwd to determine the current working directory. Use this checkout only to inspect or extend DSH itself.";

/// Frozen prefix of earlier value-bearing `app:web-surface` paragraphs (`index.ts:71-72`).
pub const LEGACY_WEB_SURFACE_PREFIX: &str =
    "You are interacting with the user through the DeepSeek Harness Web GUI at ";

/// Frozen suffix of earlier value-bearing `app:web-surface` paragraphs (`index.ts:73-81`).
pub const LEGACY_WEB_SURFACE_SUFFIX: &str = ". When the user refers to \"this page\", \"this GUI\", or \"this app\" without naming another target, they mean this GUI. The browser provides no implicit DOM, route, or screenshot context. The client-plugin HMR receiver is active, but client-plugin changes reload without a refresh only while `pnpm run dev:web` is also running from this same checkout to rebuild their bundles; verify that watcher before promising automatic updates. Every other change — the apps/web shell and plain packages — requires rebuilding the affected Web artifacts and verifying this existing URL after a page refresh. Starting another server does not update this GUI. The apps/web Vite entry builds the shell but is not a standalone application because only dsh web injects window.__DSH_BOOT__. Do not start a replacement server unless the user asks; if one is needed, use a managed background job and verify its exact URL.";

/// Maximum byte length accepted for `source_root` (Bar v2 DoS cap).
pub const MAX_SOURCE_ROOT_BYTES: usize = 4_096;

/// Maximum byte length accepted for `advertised_url` (Bar v2 DoS cap).
pub const MAX_ADVERTISED_URL_BYTES: usize = 4_096;

/// Maximum byte length accepted for a single system prompt text scanned for legacy paragraphs
/// (1 MiB, Bar v2 DoS cap).
pub const MAX_PROMPT_TEXT_BYTES: usize = 1_048_576;

/// Maximum content blocks accepted in one `system/message` event (Bar v2 DoS cap).
pub const MAX_CONTENT_BLOCKS: usize = 1_024;

/// Maximum section metadata records accepted in one `system/message` event (Bar v2 DoS cap).
pub const MAX_SECTION_RECORDS: usize = 256;

/// Maximum events folded in a single [`fold_legacy_prompt`] call (Bar v2 DoS cap).
pub const MAX_EVENTS_PER_FOLD: usize = 100_000;

/// Maximum runtime context entries accepted by [`render_runtime_contexts`] (Bar v2 DoS cap).
pub const MAX_ASSEMBLY_ENTRIES: usize = 256;

/// Result of querying `ctx.get('execHostPolicy')?.canSwitchHosts(session)` (`index.ts:155`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ExecHostSwitchPolicy {
    /// Policy reports the model can switch hosts (`true`).
    CanSwitch,
    /// Policy reports the model cannot switch hosts (`false`).
    CannotSwitch,
    /// No `execHostPolicy` service is installed (`undefined`).
    Unavailable,
}

/// Caller-injected machine-locality state used by `onThisMachine` (`index.ts:154-157`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct MachineLocality {
    /// Whether an agent/session is present in `AssembleContext`.
    pub has_agent: bool,
    /// Execution-host switch policy for the agent's session.
    pub exec_host_policy: ExecHostSwitchPolicy,
    /// Whether `ctx.workingDirectory.host(agent.session)` is `Some(_)`.
    pub has_selected_execution_host: bool,
}

impl Default for MachineLocality {
    fn default() -> Self {
        Self {
            has_agent: false,
            exec_host_policy: ExecHostSwitchPolicy::Unavailable,
            has_selected_execution_host: false,
        }
    }
}

impl MachineLocality {
    /// Whether the checkout and Web GUI on this machine are reachable by the agent
    /// (`index.ts:154-157`).
    ///
    /// Returns `false` only when an agent is present, `execHostPolicy` reports `CannotSwitch`,
    /// and the session has a selected execution host.
    pub const fn is_on_this_machine(&self) -> bool {
        if !self.has_agent {
            return true;
        }
        if !matches!(self.exec_host_policy, ExecHostSwitchPolicy::CannotSwitch) {
            return true;
        }
        !self.has_selected_execution_host
    }
}

/// Value-bearing paragraphs of the latest nonempty system prompt a Session committed
/// (`index.ts:88-91`, `ADMITS_NOTHING` = `Default`).
#[derive(Clone, Default, PartialEq, Eq)]
pub struct LegacyPromptState {
    /// Admitted legacy `harness:source` paragraph, if any.
    pub source: Option<String>,
    /// Admitted legacy `app:web-surface` paragraph, if any.
    pub web: Option<String>,
}

impl fmt::Debug for LegacyPromptState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LegacyPromptState")
            .field("source_bytes", &self.source.as_ref().map(String::len))
            .field("web_bytes", &self.web.as_ref().map(String::len))
            .finish()
    }
}

/// Content block inside a `system/message` event (`index.ts:108,124`).
#[derive(Clone, PartialEq, Eq)]
pub enum SystemMessageBlock {
    /// Text block.
    Text(String),
    /// Non-text block (e.g. reasoning) ignored during whole-prompt concatenation.
    NonText,
}

impl fmt::Debug for SystemMessageBlock {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Text(t) => write!(f, "SystemMessageBlock::Text(<{} bytes>)", t.len()),
            Self::NonText => f.write_str("SystemMessageBlock::NonText"),
        }
    }
}

/// Lifecycle state of one section entry in `system/message` metadata (`index.ts:119-126`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SectionRecordState {
    /// Active section pointing at `content[content_index]`.
    Active {
        /// Index into the message's `content` vector.
        content_index: usize,
    },
    /// Section retired by this system message.
    Retired,
}

/// One section entry recorded in `system/message` metadata (`index.ts:117-127`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SystemPromptSectionRecord {
    /// Registered section name (e.g. `"harness:source"`, `"app:web-surface"`).
    pub name: String,
    /// Active or retired state.
    pub state: SectionRecordState,
}

/// Metadata attached to a `system/message` event (`index.ts:106-117`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SystemMessageMetadata {
    /// Whether earlier sections were reset (`metadata.reset === true`).
    pub reset: bool,
    /// Optional structured section metadata (`None` for legacy whole-prompt messages).
    pub sections: Option<Vec<SystemPromptSectionRecord>>,
}

/// Session event projection input for [`fold_legacy_prompt_event`] (`index.ts:104-129`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DevContextSessionEvent {
    /// `system/message` event.
    SystemMessage {
        /// Message content blocks.
        content: Vec<SystemMessageBlock>,
        /// System-prompt section metadata.
        metadata: SystemMessageMetadata,
    },
    /// Any non-`system/message` session event (no-op for legacy prompt fold).
    Other,
}

/// Assembled system-prompt section entry (`index.ts:158-164, 174-180`).
#[derive(Clone, PartialEq, Eq)]
pub struct PromptSectionEntry {
    /// Section name (`harness:source` or `app:web-surface`).
    pub name: &'static str,
    /// Central `SECTION_ORDERS` position.
    pub order: u32,
    /// Always `false` (no template interpolation).
    pub interpolate: bool,
    /// Section text (admitted legacy paragraph or current value-free prompt).
    pub text: String,
    /// Retirement text emitted when the section is removed.
    pub retirement: &'static str,
}

impl fmt::Debug for PromptSectionEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PromptSectionEntry")
            .field("name", &self.name)
            .field("order", &self.order)
            .field("interpolate", &self.interpolate)
            .field("text_bytes", &self.text.len())
            .field("retirement_bytes", &self.retirement.len())
            .finish()
    }
}

/// Assembled runtime-context entry (`index.ts:165-173, 181-189`).
#[derive(Clone, PartialEq, Eq)]
pub struct RuntimeContextEntry {
    /// Context name (`harness:source` or `app:web-surface`).
    pub name: &'static str,
    /// Central `CONTEXT_ORDERS` position.
    pub order: u32,
    /// Always `false` (no template interpolation).
    pub interpolate: bool,
    /// Context text (empty string when `!locality.is_on_this_machine()`).
    pub text: String,
}

impl fmt::Debug for RuntimeContextEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RuntimeContextEntry")
            .field("name", &self.name)
            .field("order", &self.order)
            .field("interpolate", &self.interpolate)
            .field("text_bytes", &self.text.len())
            .finish()
    }
}

/// Caller-injected inputs for [`assemble_dev_context`].
#[derive(Clone, PartialEq, Eq)]
pub struct DevContextInputs {
    /// Implementation checkout root path (`SOURCE_ROOT`, injected by caller).
    pub source_root: String,
    /// Advertised Web GUI URL (`ctx.webApp.getAdvertisedUrl()`, injected by caller).
    pub advertised_url: String,
    /// Agent/host locality state.
    pub locality: MachineLocality,
    /// Previously admitted legacy paragraphs folded from session history.
    pub admitted: LegacyPromptState,
}

impl fmt::Debug for DevContextInputs {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DevContextInputs")
            .field("source_root_bytes", &self.source_root.len())
            .field("advertised_url_bytes", &self.advertised_url.len())
            .field("locality", &self.locality)
            .field("admitted", &self.admitted)
            .finish()
    }
}

/// Complete assembled system-prompt sections and runtime-context entries (`index.ts:158-189`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DevContextAssembly {
    /// Value-free (or admitted legacy) system-prompt sections.
    pub sections: Vec<PromptSectionEntry>,
    /// Runtime-context entries (empty text when not on this machine).
    pub contexts: Vec<RuntimeContextEntry>,
}

/// Resolve a `SECTION_ORDERS` key used by `harness-dev-context`
/// (`core/system-prompt/src/index.ts:224-225`).
pub fn resolve_section_order(name: &str) -> Result<u32, HarnessDevContextError> {
    match name {
        SECTION_ORDER_HARNESS_SOURCE_NAME => Ok(SECTION_ORDER_HARNESS_SOURCE),
        SECTION_ORDER_WEB_SURFACE_NAME => Ok(SECTION_ORDER_WEB_SURFACE),
        _ => Err(HarnessDevContextError::new(
            HarnessDevContextErrorCode::InvalidInput,
            "unknown harness-dev-context section order key",
            "\"HARNESS_SOURCE\" or \"WEB_SURFACE\"",
            "unknown section order key",
            "harness-dev-context::context::resolve_section_order (upstream: core/system-prompt/src/index.ts:224-225)",
            "pass HARNESS_SOURCE or WEB_SURFACE",
        )),
    }
}

/// Resolve a `CONTEXT_ORDERS` key used by `harness-dev-context`
/// (`core/system-prompt/src/index.ts:240-241`).
pub fn resolve_context_order(name: &str) -> Result<u32, HarnessDevContextError> {
    match name {
        CONTEXT_ORDER_HARNESS_SOURCE_NAME => Ok(CONTEXT_ORDER_HARNESS_SOURCE),
        CONTEXT_ORDER_WEB_SURFACE_NAME => Ok(CONTEXT_ORDER_WEB_SURFACE),
        _ => Err(HarnessDevContextError::new(
            HarnessDevContextErrorCode::InvalidInput,
            "unknown harness-dev-context context order key",
            "\"HARNESS_SOURCE\" or \"WEB_SURFACE\"",
            "unknown context order key",
            "harness-dev-context::context::resolve_context_order (upstream: core/system-prompt/src/index.ts:240-241)",
            "pass HARNESS_SOURCE or WEB_SURFACE",
        )),
    }
}

/// Extract the complete single-line paragraph between `prefix` and `suffix`, or `None` when
/// absent, multi-line, or exceeding [`MAX_PROMPT_TEXT_BYTES`] (`index.ts:94-101`).
pub fn extract_legacy_paragraph(prompt: &str, prefix: &str, suffix: &str) -> Option<String> {
    if prompt.len() > MAX_PROMPT_TEXT_BYTES {
        return None;
    }
    let start = prompt.find(prefix)?;
    let search_from = start.checked_add(prefix.len())?;
    let rel_end = prompt.get(search_from..)?.find(suffix)?;
    let end = search_from.checked_add(rel_end)?.checked_add(suffix.len())?;
    let paragraph = prompt.get(start..end)?;
    if paragraph.contains('\n') {
        None
    } else {
        Some(paragraph.to_owned())
    }
}

/// Pure projection transition folding one session event into [`LegacyPromptState`]
/// (`index.ts:104-129`).
pub fn fold_legacy_prompt_event(
    state: &LegacyPromptState,
    event: &DevContextSessionEvent,
) -> Result<LegacyPromptState, HarnessDevContextError> {
    let location =
        "harness-dev-context::context::fold_legacy_prompt_event (upstream: harness-dev-context/src/index.ts:104-129)";
    let DevContextSessionEvent::SystemMessage { content, metadata } = event else {
        return Ok(state.clone());
    };
    if content.len() > MAX_CONTENT_BLOCKS {
        return Err(HarnessDevContextError::new(
            HarnessDevContextErrorCode::BudgetExceeded,
            "system message content block count exceeds MAX_CONTENT_BLOCKS",
            format!("<= {MAX_CONTENT_BLOCKS} blocks"),
            format!("{} blocks", content.len()),
            location,
            "bound system message content blocks",
        ));
    }

    let Some(sections) = &metadata.sections else {
        let mut total_bytes: usize = 0;
        for block in content {
            if let SystemMessageBlock::Text(text) = block {
                total_bytes = total_bytes.checked_add(text.len()).ok_or_else(|| {
                    HarnessDevContextError::new(
                        HarnessDevContextErrorCode::BudgetExceeded,
                        "system message text byte count overflow",
                        format!("<= {MAX_PROMPT_TEXT_BYTES} bytes"),
                        "overflow",
                        location,
                        "bound system prompt text size",
                    )
                })?;
                if total_bytes > MAX_PROMPT_TEXT_BYTES {
                    return Err(HarnessDevContextError::new(
                        HarnessDevContextErrorCode::BudgetExceeded,
                        "system message text exceeds MAX_PROMPT_TEXT_BYTES",
                        format!("<= {MAX_PROMPT_TEXT_BYTES} bytes"),
                        format!("{total_bytes} bytes"),
                        location,
                        "bound system prompt text to MAX_PROMPT_TEXT_BYTES",
                    ));
                }
            }
        }
        if total_bytes == 0 {
            return Ok(state.clone());
        }
        let mut joined = String::with_capacity(total_bytes);
        for block in content {
            if let SystemMessageBlock::Text(text) = block {
                joined.push_str(text);
            }
        }
        let source = extract_legacy_paragraph(&joined, LEGACY_SOURCE_PREFIX, LEGACY_SOURCE_SUFFIX);
        let web =
            extract_legacy_paragraph(&joined, LEGACY_WEB_SURFACE_PREFIX, LEGACY_WEB_SURFACE_SUFFIX);
        return Ok(LegacyPromptState { source, web });
    };

    if sections.len() > MAX_SECTION_RECORDS {
        return Err(HarnessDevContextError::new(
            HarnessDevContextErrorCode::BudgetExceeded,
            "system message section count exceeds MAX_SECTION_RECORDS",
            format!("<= {MAX_SECTION_RECORDS} sections"),
            format!("{} sections", sections.len()),
            location,
            "bound section metadata entries per system message",
        ));
    }

    let mut source = if metadata.reset {
        None
    } else {
        state.source.clone()
    };
    let mut web = if metadata.reset {
        None
    } else {
        state.web.clone()
    };

    for section in sections {
        if section.name != HARNESS_SOURCE_NAME && section.name != WEB_SURFACE_NAME {
            continue;
        }
        match section.state {
            SectionRecordState::Retired => {
                if section.name == HARNESS_SOURCE_NAME {
                    source = None;
                } else {
                    web = None;
                }
            }
            SectionRecordState::Active { content_index } => {
                let Some(block) = content.get(content_index) else {
                    return Err(HarnessDevContextError::new(
                        HarnessDevContextErrorCode::InvalidInput,
                        "section contentIndex is out of bounds",
                        format!("contentIndex < {}", content.len()),
                        format!("contentIndex={content_index}"),
                        location,
                        "ensure active section contentIndex refers to a valid text block",
                    ));
                };
                let SystemMessageBlock::Text(text) = block else {
                    return Err(HarnessDevContextError::new(
                        HarnessDevContextErrorCode::InvalidInput,
                        "section contentIndex did not refer to a text block",
                        "SystemMessageBlock::Text",
                        "SystemMessageBlock::NonText",
                        location,
                        "point active section contentIndex at a text block",
                    ));
                };
                if text.len() > MAX_PROMPT_TEXT_BYTES {
                    return Err(HarnessDevContextError::new(
                        HarnessDevContextErrorCode::BudgetExceeded,
                        "section text exceeds MAX_PROMPT_TEXT_BYTES",
                        format!("<= {MAX_PROMPT_TEXT_BYTES} bytes"),
                        format!("{} bytes", text.len()),
                        location,
                        "bound section text to MAX_PROMPT_TEXT_BYTES",
                    ));
                }
                if section.name == HARNESS_SOURCE_NAME {
                    source =
                        extract_legacy_paragraph(text, LEGACY_SOURCE_PREFIX, LEGACY_SOURCE_SUFFIX);
                } else {
                    web = extract_legacy_paragraph(
                        text,
                        LEGACY_WEB_SURFACE_PREFIX,
                        LEGACY_WEB_SURFACE_SUFFIX,
                    );
                }
            }
        }
    }

    Ok(LegacyPromptState { source, web })
}

/// Fold a sequence of session events from `ADMITS_NOTHING` (`LegacyPromptState::default()`).
pub fn fold_legacy_prompt(
    events: &[DevContextSessionEvent],
) -> Result<LegacyPromptState, HarnessDevContextError> {
    let location =
        "harness-dev-context::context::fold_legacy_prompt (upstream: harness-dev-context/src/index.ts:104-131)";
    if events.len() > MAX_EVENTS_PER_FOLD {
        return Err(HarnessDevContextError::new(
            HarnessDevContextErrorCode::BudgetExceeded,
            "event slice exceeds MAX_EVENTS_PER_FOLD",
            format!("<= {MAX_EVENTS_PER_FOLD} events"),
            format!("{} events", events.len()),
            location,
            "bound session events folded per call",
        ));
    }
    let mut state = LegacyPromptState::default();
    for event in events {
        state = fold_legacy_prompt_event(&state, event)?;
    }
    Ok(state)
}

/// Format the `harness:source` runtime-context line (`index.ts:169-172`).
///
/// Returns `""` when `!locality.is_on_this_machine()`.
pub fn format_harness_source_context(
    source_root: &str,
    locality: &MachineLocality,
) -> Result<String, HarnessDevContextError> {
    let location =
        "harness-dev-context::context::format_harness_source_context (upstream: harness-dev-context/src/index.ts:169-172)";
    if source_root.len() > MAX_SOURCE_ROOT_BYTES {
        return Err(HarnessDevContextError::new(
            HarnessDevContextErrorCode::BudgetExceeded,
            "source_root exceeds MAX_SOURCE_ROOT_BYTES",
            format!("<= {MAX_SOURCE_ROOT_BYTES} bytes"),
            format!("{} bytes", source_root.len()),
            location,
            "bound checkout path to MAX_SOURCE_ROOT_BYTES",
        ));
    }
    if source_root.contains('\0') {
        return Err(HarnessDevContextError::new(
            HarnessDevContextErrorCode::InvalidInput,
            "source_root must not contain NUL bytes",
            "valid path without NUL",
            "NUL byte present",
            location,
            "strip NUL bytes from source_root",
        ));
    }
    if !locality.is_on_this_machine() {
        return Ok(String::new());
    }
    if source_root.trim().is_empty() {
        return Err(HarnessDevContextError::new(
            HarnessDevContextErrorCode::InvalidInput,
            "source_root must not be blank when reporting local checkout",
            "non-empty checkout path",
            "blank path",
            location,
            "inject the local implementation checkout path",
        ));
    }
    Ok(format!(
        "Current DeepSeek Harness implementation checkout: {}.",
        json_escape(source_root)
    ))
}

/// Format the `app:web-surface` runtime-context line (`index.ts:185-188`).
///
/// Returns `""` when `!locality.is_on_this_machine()`.
pub fn format_web_surface_context(
    advertised_url: &str,
    locality: &MachineLocality,
) -> Result<String, HarnessDevContextError> {
    let location =
        "harness-dev-context::context::format_web_surface_context (upstream: harness-dev-context/src/index.ts:185-188)";
    if advertised_url.len() > MAX_ADVERTISED_URL_BYTES {
        return Err(HarnessDevContextError::new(
            HarnessDevContextErrorCode::BudgetExceeded,
            "advertised_url exceeds MAX_ADVERTISED_URL_BYTES",
            format!("<= {MAX_ADVERTISED_URL_BYTES} bytes"),
            format!("{} bytes", advertised_url.len()),
            location,
            "bound advertised Web GUI URL to MAX_ADVERTISED_URL_BYTES",
        ));
    }
    if advertised_url.contains('\0') {
        return Err(HarnessDevContextError::new(
            HarnessDevContextErrorCode::InvalidInput,
            "advertised_url must not contain NUL bytes",
            "valid URL without NUL",
            "NUL byte present",
            location,
            "strip NUL bytes from advertised_url",
        ));
    }
    if !locality.is_on_this_machine() {
        return Ok(String::new());
    }
    if advertised_url.trim().is_empty() {
        return Err(HarnessDevContextError::new(
            HarnessDevContextErrorCode::InvalidInput,
            "advertised_url must not be blank when reporting local Web GUI URL",
            "non-empty advertised URL",
            "blank URL",
            location,
            "inject webApp.getAdvertisedUrl()",
        ));
    }
    Ok(format!(
        "Current DeepSeek Harness Web GUI URL: {}.",
        json_escape(advertised_url)
    ))
}

/// Assemble both system-prompt sections and both runtime-context entries from caller-injected
/// inputs (`index.ts:158-189`).
pub fn assemble_dev_context(
    inputs: &DevContextInputs,
) -> Result<DevContextAssembly, HarnessDevContextError> {
    let location =
        "harness-dev-context::context::assemble_dev_context (upstream: harness-dev-context/src/index.ts:158-189)";
    if let Some(src) = &inputs.admitted.source {
        if src.len() > MAX_PROMPT_TEXT_BYTES {
            return Err(HarnessDevContextError::new(
                HarnessDevContextErrorCode::BudgetExceeded,
                "admitted legacy source prompt exceeds MAX_PROMPT_TEXT_BYTES",
                format!("<= {MAX_PROMPT_TEXT_BYTES} bytes"),
                format!("{} bytes", src.len()),
                location,
                "bound admitted prompt text to MAX_PROMPT_TEXT_BYTES",
            ));
        }
    }
    if let Some(web) = &inputs.admitted.web {
        if web.len() > MAX_PROMPT_TEXT_BYTES {
            return Err(HarnessDevContextError::new(
                HarnessDevContextErrorCode::BudgetExceeded,
                "admitted legacy web prompt exceeds MAX_PROMPT_TEXT_BYTES",
                format!("<= {MAX_PROMPT_TEXT_BYTES} bytes"),
                format!("{} bytes", web.len()),
                location,
                "bound admitted prompt text to MAX_PROMPT_TEXT_BYTES",
            ));
        }
    }
    let source_section_text = inputs
        .admitted
        .source
        .clone()
        .unwrap_or_else(|| HARNESS_SOURCE_PROMPT.to_owned());
    let web_section_text = inputs
        .admitted
        .web
        .clone()
        .unwrap_or_else(|| WEB_SURFACE_PROMPT.to_owned());

    let source_context_text =
        format_harness_source_context(&inputs.source_root, &inputs.locality)?;
    let web_context_text = format_web_surface_context(&inputs.advertised_url, &inputs.locality)?;

    Ok(DevContextAssembly {
        sections: vec![
            PromptSectionEntry {
                name: HARNESS_SOURCE_NAME,
                order: SECTION_ORDER_HARNESS_SOURCE,
                interpolate: false,
                text: source_section_text,
                retirement: HARNESS_SOURCE_RETIREMENT,
            },
            PromptSectionEntry {
                name: WEB_SURFACE_NAME,
                order: SECTION_ORDER_WEB_SURFACE,
                interpolate: false,
                text: web_section_text,
                retirement: WEB_SURFACE_RETIREMENT,
            },
        ],
        contexts: vec![
            RuntimeContextEntry {
                name: HARNESS_SOURCE_NAME,
                order: CONTEXT_ORDER_HARNESS_SOURCE,
                interpolate: false,
                text: source_context_text,
            },
            RuntimeContextEntry {
                name: WEB_SURFACE_NAME,
                order: CONTEXT_ORDER_WEB_SURFACE,
                interpolate: false,
                text: web_context_text,
            },
        ],
    })
}

/// Join non-empty runtime context entries in ascending `order` (preserving relative order on ties)
/// with `"\n\n"`, optionally truncating the rendered UTF-8 output to `max_bytes` on a valid
/// Unicode scalar boundary (pure budget-bounded helper for M2-050).
pub fn render_runtime_contexts(
    entries: &[RuntimeContextEntry],
    max_bytes: Option<usize>,
) -> Result<String, HarnessDevContextError> {
    let location = "harness-dev-context::context::render_runtime_contexts";
    if entries.len() > MAX_ASSEMBLY_ENTRIES {
        return Err(HarnessDevContextError::new(
            HarnessDevContextErrorCode::BudgetExceeded,
            "runtime context entry count exceeds MAX_ASSEMBLY_ENTRIES",
            format!("<= {MAX_ASSEMBLY_ENTRIES} entries"),
            format!("{} entries", entries.len()),
            location,
            "bound runtime context entries",
        ));
    }
    let mut ordered: Vec<&RuntimeContextEntry> =
        entries.iter().filter(|e| !e.text.is_empty()).collect();
    ordered.sort_by_key(|e| e.order);

    let mut total_bytes: usize = 0;
    for (idx, entry) in ordered.iter().enumerate() {
        let sep = if idx == 0 { 0 } else { 2 };
        total_bytes = total_bytes
            .checked_add(sep)
            .and_then(|n| n.checked_add(entry.text.len()))
            .ok_or_else(|| {
                HarnessDevContextError::new(
                    HarnessDevContextErrorCode::BudgetExceeded,
                    "rendered runtime context byte count overflow",
                    format!("<= {MAX_PROMPT_TEXT_BYTES} bytes"),
                    "overflow",
                    location,
                    "reduce runtime context text size",
                )
            })?;
        if total_bytes > MAX_PROMPT_TEXT_BYTES {
            return Err(HarnessDevContextError::new(
                HarnessDevContextErrorCode::BudgetExceeded,
                "rendered runtime context exceeds MAX_PROMPT_TEXT_BYTES",
                format!("<= {MAX_PROMPT_TEXT_BYTES} bytes"),
                format!("{total_bytes} bytes"),
                location,
                "bound runtime context entries to MAX_PROMPT_TEXT_BYTES",
            ));
        }
    }

    let mut out = String::with_capacity(total_bytes);
    for (idx, entry) in ordered.iter().enumerate() {
        if idx > 0 {
            out.push_str("\n\n");
        }
        out.push_str(&entry.text);
    }

    if let Some(cap) = max_bytes {
        let bounded = truncate_utf8_bytes(&out, cap);
        Ok(bounded.to_owned())
    } else {
        Ok(out)
    }
}

/// Truncate `text` to at most `max_bytes` UTF-8 bytes without splitting any Unicode scalar.
pub fn truncate_utf8_bytes(text: &str, max_bytes: usize) -> &str {
    if text.len() <= max_bytes {
        return text;
    }
    let mut end = max_bytes;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    &text[..end]
}
