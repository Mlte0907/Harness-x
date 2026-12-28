//! Pure-`std` progress-updates section specification, fail-closed config validation, and
//! deterministic prompt-section mount/unmount logic.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/context/progress-updates/src/index.ts:6-20`
//!     (`name`, `inject`, `behavior:progress-updates` section registration and guidance text)
//!   - `upstream/dsh/packages/core/system-prompt/src/index.ts:195`
//!     (`SECTION_ORDERS.BEHAVIOR_PROGRESS_UPDATES = 100`)
//!   - `upstream/dsh/packages/context/progress-updates/tests/progress-updates.spec.ts:8-23`
//!     (section present while mounted, removed upon dispose)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/style.txt:36-46` (closed enum `ProgressUpdatesMountState`)
//!   - `upstream/blood-guide/effects.txt:5-23` (zero Cordis / FS / Net / Process / Env / Clock I/O)
//!   - `upstream/blood-guide/traps.txt:19-28` (checked arithmetic, DoS caps on section count and
//!     text/name bytes, zero panics on all public APIs)
//!   - `AGENTS.md` §6 (manual `Debug` redacts prompt prose and section names)

use std::fmt;

use crate::error::{ProgressUpdatesError, ProgressUpdatesErrorCode};

/// Cordis plugin name matching DSH (`index.ts:6`).
pub const PLUGIN_NAME: &str = "progress-updates";

/// Required Cordis service name matching DSH (`index.ts:9`).
pub const INJECT_SERVICES: [&str; 1] = ["systemPrompt"];

/// System-prompt section identifier matching DSH (`index.ts:17`).
pub const SECTION_NAME: &str = "behavior:progress-updates";

/// Central prompt-section order token matching DSH (`index.ts:18`).
pub const SECTION_ORDER_NAME: &str = "BEHAVIOR_PROGRESS_UPDATES";

/// Numeric section order matching `SECTION_ORDERS.BEHAVIOR_PROGRESS_UPDATES`
/// (`upstream/dsh/packages/core/system-prompt/src/index.ts:195`).
pub const SECTION_ORDER: i32 = 100;

/// Exact progress guidance text matching DSH (`index.ts:19`).
pub const GUIDANCE_TEXT: &str = "Send the user a 1–2 sentence update before starting and at natural checkpoints so they can follow along. Say what you just found or finished, and what you're doing next.";

/// Maximum number of config keys inspected during fail-closed validation (DoS cap).
pub const MAX_CONFIG_KEYS: usize = 64;

/// Maximum byte length of a prompt section name (DoS cap).
pub const MAX_SECTION_NAME_BYTES: usize = 128;

/// Maximum byte length of a prompt section body (DoS cap).
pub const MAX_SECTION_TEXT_BYTES: usize = 16_384;

/// Maximum existing sections accepted when applying or removing the progress section (DoS cap).
pub const MAX_PROMPT_SECTIONS: usize = 1_024;

/// Closed mount lifecycle state for pure section projection (`progress-updates.spec.ts:14-20`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum ProgressUpdatesMountState {
    /// Plugin is not mounted; `behavior:progress-updates` must not be injected.
    #[default]
    Unmounted,
    /// Plugin is mounted; `behavior:progress-updates` is active.
    Mounted,
}

/// Fail-closed configuration for `progress-updates` (`index.ts:15`).
///
/// Upstream `progress-updates` declares no configurable fields; any unknown key is rejected
/// fail-closed at plugin load time.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ProgressUpdatesConfig;

impl ProgressUpdatesConfig {
    /// Validate raw config keys fail-closed: only an empty key set is accepted (`index.ts:15`).
    pub fn validate_raw_keys(keys: &[&str]) -> Result<Self, ProgressUpdatesError> {
        let location = "harness-progress-updates::section::ProgressUpdatesConfig::validate_raw_keys (upstream: index.ts:15)";
        if keys.len() > MAX_CONFIG_KEYS {
            return Err(ProgressUpdatesError::new(
                ProgressUpdatesErrorCode::ProgressUpdatesInvalidConfig,
                "progress-updates: config key count exceeds MAX_CONFIG_KEYS",
                "0 config keys",
                format!("{} keys", keys.len()),
                location,
                "omit config fields for progress-updates",
            ));
        }
        if !keys.is_empty() {
            return Err(ProgressUpdatesError::new(
                ProgressUpdatesErrorCode::ProgressUpdatesInvalidConfig,
                "progress-updates: unexpected configuration key",
                "no configuration keys",
                format!("{} unexpected key(s)", keys.len()),
                location,
                "remove unsupported keys from progress-updates config",
            ));
        }
        Ok(Self)
    }
}

/// Resolve the upstream section order token fail-closed (`index.ts:18`,
/// `upstream/dsh/packages/core/system-prompt/src/index.ts:195`).
pub fn resolve_section_order(order_name: &str) -> Result<i32, ProgressUpdatesError> {
    let location = "harness-progress-updates::section::resolve_section_order (upstream: index.ts:18, system-prompt/src/index.ts:195)";
    if order_name == SECTION_ORDER_NAME {
        return Ok(SECTION_ORDER);
    }
    Err(ProgressUpdatesError::new(
        ProgressUpdatesErrorCode::ProgressUpdatesInvalidConfig,
        "progress-updates: unknown prompt section order token",
        SECTION_ORDER_NAME,
        format!("unrecognized order token ({} bytes)", order_name.len()),
        location,
        "use SECTION_ORDER_NAME (\"BEHAVIOR_PROGRESS_UPDATES\")",
    ))
}

/// One system-prompt section entry (`index.ts:16-20`).
///
/// Manual `Debug` redacts `name` and `text` contents (prints byte lengths only).
#[derive(Clone, PartialEq, Eq)]
pub struct PromptSection {
    /// Section identifier (e.g. `"behavior:progress-updates"`).
    pub name: String,
    /// Relative sort order in the assembled system prompt.
    pub order: i32,
    /// Model-visible guidance text.
    pub text: String,
}

impl PromptSection {
    /// Construct a prompt section after fail-closed validation.
    pub fn new(
        name: impl Into<String>,
        order: i32,
        text: impl Into<String>,
    ) -> Result<Self, ProgressUpdatesError> {
        let section = Self {
            name: name.into(),
            order,
            text: text.into(),
        };
        validate_section(&section)?;
        Ok(section)
    }
}

impl fmt::Debug for PromptSection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PromptSection")
            .field("name_bytes", &self.name.len())
            .field("order", &self.order)
            .field("text_bytes", &self.text.len())
            .finish()
    }
}

/// Validate a prompt section fail-closed (non-empty printable name, bounded lengths, no NUL).
pub fn validate_section(section: &PromptSection) -> Result<(), ProgressUpdatesError> {
    let location =
        "harness-progress-updates::section::validate_section (upstream: index.ts:16-20)";
    if section.name.is_empty()
        || section.name.len() > MAX_SECTION_NAME_BYTES
        || section.name.bytes().any(|b| b == 0 || b.is_ascii_control())
    {
        return Err(ProgressUpdatesError::new(
            ProgressUpdatesErrorCode::ProgressUpdatesInvalidInput,
            "prompt section name violated bounds or control-character invariants",
            format!("non-empty name without control chars (<= {MAX_SECTION_NAME_BYTES} bytes)"),
            format!("{} bytes", section.name.len()),
            location,
            "supply a valid non-empty section identifier",
        ));
    }
    if section.text.is_empty()
        || section.text.len() > MAX_SECTION_TEXT_BYTES
        || section.text.contains('\0')
    {
        return Err(ProgressUpdatesError::new(
            ProgressUpdatesErrorCode::ProgressUpdatesInvalidInput,
            "prompt section text violated bounds or NUL invariants",
            format!("non-empty UTF-8 text without NUL (<= {MAX_SECTION_TEXT_BYTES} bytes)"),
            format!("{} bytes", section.text.len()),
            location,
            "supply bounded non-empty UTF-8 guidance text",
        ));
    }
    Ok(())
}

/// Build the canonical `behavior:progress-updates` prompt section (`index.ts:16-20`).
pub fn progress_updates_section() -> PromptSection {
    PromptSection {
        name: SECTION_NAME.to_owned(),
        order: SECTION_ORDER,
        text: GUIDANCE_TEXT.to_owned(),
    }
}

/// Pure injection decision: whether the progress guidance section should be inserted given mount
/// state and whether an identical section is already present (`progress-updates.spec.ts:14-20`).
pub const fn should_inject_progress_guidance(
    mount_state: ProgressUpdatesMountState,
    already_present: bool,
) -> bool {
    matches!(mount_state, ProgressUpdatesMountState::Mounted) && !already_present
}

/// Apply or remove the canonical `behavior:progress-updates` section over an existing section list
/// (`index.ts:16-20`, `progress-updates.spec.ts:14-20`).
///
/// - When [`ProgressUpdatesMountState::Mounted`]: inserts (or updates in place) the canonical
///   `behavior:progress-updates` section in ascending `order` (stable relative to equal-order
///   entries).
/// - When [`ProgressUpdatesMountState::Unmounted`]: removes any `behavior:progress-updates` entry,
///   restoring the caller's initial sections.
pub fn apply_progress_updates_sections(
    existing: &[PromptSection],
    mount_state: ProgressUpdatesMountState,
) -> Result<Vec<PromptSection>, ProgressUpdatesError> {
    let location = "harness-progress-updates::section::apply_progress_updates_sections (upstream: index.ts:16-20)";
    if existing.len() > MAX_PROMPT_SECTIONS {
        return Err(ProgressUpdatesError::new(
            ProgressUpdatesErrorCode::ProgressUpdatesInvalidInput,
            "section list exceeds MAX_PROMPT_SECTIONS",
            format!("0..={MAX_PROMPT_SECTIONS} sections"),
            format!("{} sections", existing.len()),
            location,
            "bound prompt sections to MAX_PROMPT_SECTIONS",
        ));
    }
    for section in existing {
        validate_section(section)?;
    }

    match mount_state {
        ProgressUpdatesMountState::Unmounted => Ok(existing
            .iter()
            .filter(|s| s.name != SECTION_NAME)
            .cloned()
            .collect()),
        ProgressUpdatesMountState::Mounted => {
            let mut result: Vec<PromptSection> = existing
                .iter()
                .filter(|s| s.name != SECTION_NAME)
                .cloned()
                .collect();
            let next_len = result.len().checked_add(1).ok_or_else(|| {
                ProgressUpdatesError::new(
                    ProgressUpdatesErrorCode::ProgressUpdatesInvalidInput,
                    "section count overflow",
                    format!("<= {MAX_PROMPT_SECTIONS} sections"),
                    "overflow",
                    location,
                    "bound prompt sections to MAX_PROMPT_SECTIONS",
                )
            })?;
            if next_len > MAX_PROMPT_SECTIONS {
                return Err(ProgressUpdatesError::new(
                    ProgressUpdatesErrorCode::ProgressUpdatesInvalidInput,
                    "inserting progress-updates section would exceed MAX_PROMPT_SECTIONS",
                    format!("<= {MAX_PROMPT_SECTIONS} sections after insertion"),
                    format!("{next_len} sections"),
                    location,
                    "leave room for behavior:progress-updates within MAX_PROMPT_SECTIONS",
                ));
            }
            let target = progress_updates_section();
            let insert_at = result
                .iter()
                .position(|s| s.order > target.order)
                .unwrap_or(result.len());
            result.insert(insert_at, target);
            Ok(result)
        }
    }
}
