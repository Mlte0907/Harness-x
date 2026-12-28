//! Pure vocabulary types, constants, sandbox modes, built-in presets, and `harness-caps`
//! interop conversions for `harness-permission-presets`.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/interaction/permission-presets/src/types.ts:15-77`
//!     (`PresetOption`, `PermissionCatalog`, `PermissionSelection`, `PermissionPresetSetRequest`,
//!     `'permission-presets/catalog-changed'`, `'permissions'` projection key)
//!   - `upstream/dsh/packages/interaction/permission-presets/src/client.ts:1-10`
//!     (browser half-entry re-export of `./types.ts`)
//!   - `upstream/dsh/packages/interaction/permission-presets/src/index.ts:55-84,187-207,242-261`
//!     (`PresetSpec`, `CUSTOM_PRESET`, `AUTO_PRESET`, `AUTO_PRESET_SPEC`, default preset table,
//!     projection key/version, `/permission` command metadata)
//!   - `upstream/dsh/packages/sandbox/sandbox-policy/src/session-mode.ts:29` (`SANDBOX_MODES`)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/style.txt:36-46` (closed enum `SandboxMode`)
//!   - `AGENTS.md` §6 (manual `Debug` redacts preset keys, labels, descriptions, and session IDs)

use std::fmt;
use std::str::FromStr;

use harness_caps::ApprovalPolicy;
use harness_types::SessionId;

use crate::error::{PermissionPresetError, PermissionPresetErrorCode};

/// Derived current-value sentinel when effective knobs match no available preset (`index.ts:71`).
pub const CUSTOM_PRESET: &str = "custom";

/// Canonical identity of the session-only per-call review preset (`index.ts:74`).
pub const AUTO_PRESET: &str = "auto";

/// Cordis service name (`index.ts:207`).
pub const SERVICE_NAME: &str = "permissionPresets";

/// Session projection key (`types.ts:74`, `index.ts:242`).
pub const PROJECTION_KEY: &str = "permissions";

/// Session projection state version (`index.ts:243`).
pub const PROJECTION_STATE_VERSION: u32 = 2;

/// Payload-free catalog invalidation event name (`types.ts:61`).
pub const CATALOG_CHANGED_EVENT: &str = "permission-presets/catalog-changed";

/// Slash command name registered when `commands` is composed (`index.ts:259`).
pub const COMMAND_NAME: &str = "permission";

/// Command definition id (`index.ts:258`).
pub const COMMAND_DEFINITION_ID: &str = "@deepseek-ai/dsh-permission-presets";

/// Command description (`index.ts:260`).
pub const COMMAND_DESCRIPTION: &str =
    "Switch the permission preset (sandbox mode + approval policy)";

/// Command argument hint (`index.ts:261`).
pub const COMMAND_INPUT_HINT: &str = "<preset>";

/// Maximum configured presets allowed in a single table (Bar v2 DoS cap).
pub const MAX_PRESETS: usize = 64;

/// Maximum UTF-8 byte length for a preset key (DoS cap).
pub const MAX_PRESET_NAME_BYTES: usize = 256;

/// Maximum UTF-8 byte length for a preset display label (DoS cap).
pub const MAX_DISPLAY_NAME_BYTES: usize = 256;

/// Maximum UTF-8 byte length for a preset description (DoS cap).
pub const MAX_DESCRIPTION_BYTES: usize = 4_096;

/// Maximum UTF-8 byte length for `/permission` command raw input (DoS cap).
pub const MAX_COMMAND_INPUT_BYTES: usize = 4_096;

/// Maximum events folded in a single `fold_permission_events` call (DoS cap).
pub const MAX_FOLD_EVENTS: usize = 100_000;

/// Closed sandbox execution modes bundled by permission presets
/// (`upstream/dsh/packages/sandbox/sandbox-policy/src/session-mode.ts:29`,
/// `upstream/dsh/packages/interaction/permission-presets/src/index.ts:106-110`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SandboxMode {
    /// Read-only filesystem sandbox (`"read-only"`).
    ReadOnly,
    /// Workspace-scoped write sandbox (`"workspace-write"`).
    WorkspaceWrite,
    /// Unconfined full file access (`"danger-full-access"`).
    DangerFullAccess,
}

/// Complete list of valid sandbox modes (`sandbox-policy/src/session-mode.ts:29`).
pub const SANDBOX_MODES: [SandboxMode; 3] = [
    SandboxMode::ReadOnly,
    SandboxMode::WorkspaceWrite,
    SandboxMode::DangerFullAccess,
];

impl SandboxMode {
    /// Canonical wire string matching DSH.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ReadOnly => "read-only",
            Self::WorkspaceWrite => "workspace-write",
            Self::DangerFullAccess => "danger-full-access",
        }
    }

    /// Parse a wire sandbox mode string.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "read-only" => Some(Self::ReadOnly),
            "workspace-write" => Some(Self::WorkspaceWrite),
            "danger-full-access" => Some(Self::DangerFullAccess),
            _ => None,
        }
    }
}

impl fmt::Display for SandboxMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for SandboxMode {
    type Err = PermissionPresetError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s).ok_or_else(|| {
            PermissionPresetError::new(
                PermissionPresetErrorCode::InvalidInput,
                "invalid sandbox mode",
                "one of \"read-only\", \"workspace-write\", \"danger-full-access\"",
                format!("<{} bytes>", s.len()),
                "harness-permission-presets::types::SandboxMode::from_str (session-mode.ts:29)",
                "supply a canonical SandboxMode value",
            )
        })
    }
}

/// One preset's sandbox/approval bundle and optional client presentation (`index.ts:56-65`).
#[derive(Clone, PartialEq, Eq)]
pub struct PresetSpec {
    /// The `sandbox/mode` value the preset writes through.
    pub sandbox: SandboxMode,
    /// The `approval/policy` value the preset writes through.
    pub approval: ApprovalPolicy,
    /// Optional display label; falls back to the raw table key when omitted.
    pub name: Option<String>,
    /// Optional one-sentence description.
    pub description: Option<String>,
}

impl PresetSpec {
    /// Construct a [`PresetSpec`] with only its sandbox and approval knobs.
    pub const fn new(sandbox: SandboxMode, approval: ApprovalPolicy) -> Self {
        Self {
            sandbox,
            approval,
            name: None,
            description: None,
        }
    }

    /// Attach a display label.
    pub fn with_name(mut self, name: impl Into<String>) -> Self {
        self.name = Some(name.into());
        self
    }

    /// Attach a user-facing description.
    pub fn with_description(mut self, description: impl Into<String>) -> Self {
        self.description = Some(description.into());
        self
    }

    /// Validate optional `name` and `description` bounds and non-blank invariants.
    pub fn validate(&self) -> Result<(), PermissionPresetError> {
        let location = "harness-permission-presets::types::PresetSpec::validate (index.ts:56)";
        if let Some(ref n) = self.name {
            if n.len() > MAX_DISPLAY_NAME_BYTES {
                return Err(PermissionPresetError::new(
                    PermissionPresetErrorCode::LimitExceeded,
                    "preset display name exceeds MAX_DISPLAY_NAME_BYTES",
                    format!("<= {MAX_DISPLAY_NAME_BYTES} bytes"),
                    format!("{} bytes", n.len()),
                    location,
                    "shorten PresetSpec.name",
                ));
            }
            let trimmed = n.trim();
            if trimmed.is_empty() || trimmed != n {
                return Err(PermissionPresetError::new(
                    PermissionPresetErrorCode::InvalidInput,
                    "preset display name must be non-empty and trimmed",
                    "non-empty trimmed display name",
                    format!("<{} bytes>", n.len()),
                    location,
                    "omit PresetSpec.name or pass a non-empty trimmed label",
                ));
            }
        }
        if let Some(ref d) = self.description {
            if d.len() > MAX_DESCRIPTION_BYTES {
                return Err(PermissionPresetError::new(
                    PermissionPresetErrorCode::LimitExceeded,
                    "preset description exceeds MAX_DESCRIPTION_BYTES",
                    format!("<= {MAX_DESCRIPTION_BYTES} bytes"),
                    format!("{} bytes", d.len()),
                    location,
                    "shorten PresetSpec.description",
                ));
            }
            if d.trim().is_empty() {
                return Err(PermissionPresetError::new(
                    PermissionPresetErrorCode::InvalidInput,
                    "preset description must not be blank",
                    "omitted or non-blank description",
                    format!("<{} bytes>", d.len()),
                    location,
                    "omit PresetSpec.description or provide a non-blank sentence",
                ));
            }
        }
        Ok(())
    }
}

impl fmt::Debug for PresetSpec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PresetSpec")
            .field("sandbox", &self.sandbox)
            .field("approval", &self.approval)
            .field("name_bytes", &self.name.as_ref().map(String::len))
            .field(
                "description_bytes",
                &self.description.as_ref().map(String::len),
            )
            .finish()
    }
}

/// Fixed execution bundle for the live Auto integration (`index.ts:81-84`).
pub fn auto_preset_spec() -> PresetSpec {
    PresetSpec::new(SandboxMode::DangerFullAccess, ApprovalPolicy::Ask)
}

/// Shipped default preset table in declaration order (`index.ts:198-206`).
pub fn default_presets() -> Vec<(String, PresetSpec)> {
    vec![
        (
            "workspace-write".to_owned(),
            PresetSpec::new(SandboxMode::WorkspaceWrite, ApprovalPolicy::Ask)
                .with_name("workspace-write")
                .with_description(
                    "Write inside the workspace and permitted temporary directories; wider retries require approval.",
                ),
        ),
        (
            "danger-full-access".to_owned(),
            PresetSpec::new(SandboxMode::DangerFullAccess, ApprovalPolicy::Never)
                .with_name("danger-full-access")
                .with_description("Full file access without approval prompts."),
        ),
    ]
}

/// Presentation for an available preset or derived `custom` current value (`types.ts:15-22`).
///
/// Unlike [`harness_caps::PresetOption`] (which derives `Debug` for M1 wire validation), this
/// type redacts `value`, `name`, and `description` in `Debug` per batch22 A2 / Bar v2.
#[derive(Clone, PartialEq, Eq)]
pub struct PresetOption {
    /// Stable option value: configured preset key, live `"auto"`, or derived `"custom"`.
    pub value: String,
    /// Display label.
    pub name: String,
    /// Optional one-sentence description.
    pub description: Option<String>,
}

impl PresetOption {
    /// Construct a [`PresetOption`] without description.
    pub fn new(value: impl Into<String>, name: impl Into<String>) -> Self {
        Self {
            value: value.into(),
            name: name.into(),
            description: None,
        }
    }

    /// Attach a description.
    pub fn with_description(mut self, description: impl Into<String>) -> Self {
        self.description = Some(description.into());
        self
    }

    /// Convert to [`harness_caps::PresetOption`] for interop with the M1 caps seam.
    pub fn to_caps_option(&self) -> harness_caps::PresetOption {
        let mut opt = harness_caps::PresetOption::new(self.value.clone(), self.name.clone());
        if let Some(ref desc) = self.description {
            opt = opt.with_description(desc.clone());
        }
        opt
    }
}

impl From<harness_caps::PresetOption> for PresetOption {
    fn from(value: harness_caps::PresetOption) -> Self {
        Self {
            value: value.value,
            name: value.name,
            description: value.description,
        }
    }
}

impl fmt::Debug for PresetOption {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PresetOption")
            .field("value_bytes", &self.value.len())
            .field("name_bytes", &self.name.len())
            .field(
                "description_bytes",
                &self.description.as_ref().map(String::len),
            )
            .finish()
    }
}

/// Process-level permission catalog (`types.ts:28-35`).
#[derive(Clone, PartialEq, Eq)]
pub struct PermissionCatalog {
    /// Every currently selectable preset, in contribution order.
    pub options: Vec<PresetOption>,
    /// Configured presets eligible as defaults for future sessions (never includes `"auto"`).
    pub default_options: Vec<PresetOption>,
    /// Effective default preset when the config field is omitted.
    pub default_preset: String,
}

impl PermissionCatalog {
    /// Convert to [`harness_caps::PermissionCatalog`] for interop with the M1 caps seam.
    pub fn to_caps_catalog(&self) -> harness_caps::PermissionCatalog {
        harness_caps::PermissionCatalog::new(
            self.options.iter().map(PresetOption::to_caps_option).collect(),
            self.default_options
                .iter()
                .map(PresetOption::to_caps_option)
                .collect(),
            self.default_preset.clone(),
        )
    }
}

impl fmt::Debug for PermissionCatalog {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PermissionCatalog")
            .field("options_len", &self.options.len())
            .field("default_options_len", &self.default_options.len())
            .field("default_preset_bytes", &self.default_preset.len())
            .finish()
    }
}

/// Whole `permissions` Session projection payload: current durable selection only (`types.ts:38-41`).
#[derive(Clone, PartialEq, Eq)]
pub struct PermissionSelection {
    /// Effective current value: a configured preset key, `"auto"`, or `"custom"`.
    pub current_value: String,
}

impl PermissionSelection {
    /// Construct a [`PermissionSelection`].
    pub fn new(current_value: impl Into<String>) -> Self {
        Self {
            current_value: current_value.into(),
        }
    }

    /// Convert to [`harness_caps::PermissionSelection`].
    pub fn to_caps_selection(&self) -> harness_caps::PermissionSelection {
        harness_caps::PermissionSelection::new(self.current_value.clone())
    }
}

impl fmt::Debug for PermissionSelection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PermissionSelection")
            .field("current_value_bytes", &self.current_value.len())
            .finish()
    }
}

/// Request payload of the `permissionPresets.set` Remote (`types.ts:48-53`).
#[derive(Clone, PartialEq, Eq)]
pub struct PermissionPresetSetRequest {
    /// Live Session whose knobs the switch writes.
    pub session_id: SessionId,
    /// Preset name to switch to.
    pub preset: String,
}

impl PermissionPresetSetRequest {
    /// Construct a [`PermissionPresetSetRequest`].
    pub fn new(session_id: SessionId, preset: impl Into<String>) -> Self {
        Self {
            session_id,
            preset: preset.into(),
        }
    }
}

impl fmt::Debug for PermissionPresetSetRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PermissionPresetSetRequest")
            .field("session_id_bytes", &self.session_id.as_str().len())
            .field("preset_bytes", &self.preset.len())
            .finish()
    }
}

/// Validate a preset key string for non-empty trimmed form and byte limit.
pub(crate) fn validate_preset_key(
    key: &str,
    location: &'static str,
) -> Result<(), PermissionPresetError> {
    if key.len() > MAX_PRESET_NAME_BYTES {
        return Err(PermissionPresetError::new(
            PermissionPresetErrorCode::LimitExceeded,
            "preset name exceeds MAX_PRESET_NAME_BYTES",
            format!("<= {MAX_PRESET_NAME_BYTES} bytes"),
            format!("{} bytes", key.len()),
            location,
            "use a shorter preset name",
        ));
    }
    let trimmed = key.trim();
    if trimmed.is_empty() || trimmed != key {
        return Err(PermissionPresetError::new(
            PermissionPresetErrorCode::InvalidInput,
            "preset name must be non-empty and trimmed",
            "non-empty trimmed preset key",
            format!("<{} bytes>", key.len()),
            location,
            "provide a non-empty preset key without leading or trailing whitespace",
        ));
    }
    Ok(())
}
