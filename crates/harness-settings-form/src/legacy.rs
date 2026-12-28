//! Legacy `settings.yaml` section-to-namespace mapping and import decision projection
//! (pure logic, zero filesystem IO).
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/settings/settings/src/index.ts:201-208`
//!     (`LEGACY_SECTION_ENTRIES`: `ui-developer-tools` -> `ui-settings`,
//!     `ui-onboarding` -> `ui-settings-general`,
//!     `shell` -> `win32 ? pwsh-sandbox : bash-sandbox`)
//!   - `upstream/dsh/packages/settings/settings/src/index.ts:240-257`
//!     (`importLegacyDocument` per-section projection without IO)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/effects.txt:5-23` (platform injected as a value; zero
//!     `std::env` or `std::fs`)
//!   - `upstream/blood-guide/traps.txt:19-28` (Bar v2 section count/key byte caps;
//!     redacted `Debug`)

use std::collections::BTreeMap;
use std::fmt;

use crate::schema::{clone_json_shaped_root, FormValue, MAX_KEY_BYTES};
use crate::{check_bytes, check_count, SettingsFormError, SettingsFormErrorCode};

/// Bar v2 cap on sections projected from one legacy `settings.yaml` document.
pub const MAX_LEGACY_SECTIONS: usize = 1_024;

/// Legacy section key mapped to `ui-settings` (`index.ts:203`).
pub const LEGACY_SECTION_UI_DEVELOPER_TOOLS: &str = "ui-developer-tools";
/// Target namespace for `ui-developer-tools` (`index.ts:203`).
pub const TARGET_UI_SETTINGS: &str = "ui-settings";

/// Legacy section key mapped to `ui-settings-general` (`index.ts:204`).
pub const LEGACY_SECTION_UI_ONBOARDING: &str = "ui-onboarding";
/// Target namespace for `ui-onboarding` (`index.ts:204`).
pub const TARGET_UI_SETTINGS_GENERAL: &str = "ui-settings-general";

/// Legacy section key mapped to platform shell sandbox (`index.ts:206`).
pub const LEGACY_SECTION_SHELL: &str = "shell";
/// Target namespace for `shell` on `win32` (`index.ts:206`).
pub const TARGET_PWSH_SANDBOX: &str = "pwsh-sandbox";
/// Target namespace for `shell` on non-`win32` platforms (`index.ts:206`).
pub const TARGET_BASH_SANDBOX: &str = "bash-sandbox";

/// Caller-injected runtime platform selector mirroring `process.platform === 'win32'`
/// (`settings/src/index.ts:206`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LegacyPlatform {
    /// Windows (`process.platform === 'win32'`).
    Win32,
    /// Any non-Windows platform (`linux`, `darwin`, etc.).
    NonWin32,
}

impl LegacyPlatform {
    /// Classify a Node.js `process.platform` string (`"win32"` -> [`Self::Win32`],
    /// everything else -> [`Self::NonWin32`]).
    pub fn from_platform_str(platform: &str) -> Self {
        if platform == "win32" {
            Self::Win32
        } else {
            Self::NonWin32
        }
    }
}

/// Map a legacy `settings.yaml` section name to its target profile entry namespace
/// (`settings/src/index.ts:201-208`).
///
/// - `"ui-developer-tools"` -> `"ui-settings"`
/// - `"ui-onboarding"` -> `"ui-settings-general"`
/// - `"shell"` -> `"pwsh-sandbox"` on `Win32`, `"bash-sandbox"` on `NonWin32`
/// - Any other section name -> returned unchanged.
pub fn legacy_section_target<'a>(
    section: &'a str,
    platform: LegacyPlatform,
) -> Result<&'a str, SettingsFormError> {
    const LOC: &str = "harness-settings-form::legacy::legacy_section_target (index.ts:201-208)";
    check_bytes("legacy_section", section.len(), MAX_KEY_BYTES, LOC)?;
    Ok(match section {
        LEGACY_SECTION_UI_DEVELOPER_TOOLS => TARGET_UI_SETTINGS,
        LEGACY_SECTION_UI_ONBOARDING => TARGET_UI_SETTINGS_GENERAL,
        LEGACY_SECTION_SHELL => match platform {
            LegacyPlatform::Win32 => TARGET_PWSH_SANDBOX,
            LegacyPlatform::NonWin32 => TARGET_BASH_SANDBOX,
        },
        other => other,
    })
}

/// Per-section import decision projected from a parsed legacy `settings.yaml` document
/// (`settings/src/index.ts:247-255`).
#[derive(Clone, PartialEq)]
pub enum LegacySectionDecision {
    /// Section payload is a valid JSON-shaped object ready for `update(target_ns, patch)`.
    ApplyUpdate(FormValue),
    /// Section payload failed validation and should be skipped with a warning while
    /// remaining sections continue importing (`index.ts:251-254`).
    SkipInvalid(SettingsFormErrorCode),
}

impl fmt::Debug for LegacySectionDecision {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ApplyUpdate(val) => write!(f, "LegacySectionDecision::ApplyUpdate({val:?})"),
            Self::SkipInvalid(code) => write!(f, "LegacySectionDecision::SkipInvalid({code:?})"),
        }
    }
}

/// One projected legacy import action (`settings/src/index.ts:247-255`).
#[derive(Clone, PartialEq)]
pub struct LegacyImportEntry {
    /// Original section key in `settings.yaml`.
    pub source_section: String,
    /// Resolved target profile namespace (`LEGACY_SECTION_ENTRIES[section] ?? section`).
    pub target_ns: String,
    /// Whether to apply `update(target_ns, patch)` or skip with a warning.
    pub decision: LegacySectionDecision,
}

impl fmt::Debug for LegacyImportEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LegacyImportEntry")
            .field("source_section_len", &self.source_section.len())
            .field("target_ns_len", &self.target_ns.len())
            .field("decision", &self.decision)
            .finish()
    }
}

/// Pure decision projection of `importLegacyDocument` (`settings/src/index.ts:240-257`)
/// without touching the filesystem.
#[derive(Debug, Clone, PartialEq)]
pub struct LegacyImportPlan {
    /// Ordered per-section import actions.
    pub entries: Vec<LegacyImportEntry>,
}

/// Project parsed `settings.yaml` sections into ordered legacy import decisions
/// (`settings/src/index.ts:246-255`).
///
/// Fails closed if section count exceeds [`MAX_LEGACY_SECTIONS`] or a section key
/// exceeds [`MAX_KEY_BYTES`]. Per-section malformed values become
/// [`LegacySectionDecision::SkipInvalid`] so one bad section never aborts the rest.
pub fn plan_legacy_import(
    sections: Option<&BTreeMap<String, FormValue>>,
    platform: LegacyPlatform,
) -> Result<LegacyImportPlan, SettingsFormError> {
    const LOC: &str = "harness-settings-form::legacy::plan_legacy_import (index.ts:240-257)";
    let Some(map) = sections else {
        return Ok(LegacyImportPlan {
            entries: Vec::new(),
        });
    };
    check_count("legacy_sections", map.len(), MAX_LEGACY_SECTIONS, LOC)?;
    let mut entries = Vec::with_capacity(map.len());
    for (section, values) in map {
        let target_ns = legacy_section_target(section, platform)?.to_owned();
        let decision = match clone_json_shaped_root(values) {
            Ok(patch) => LegacySectionDecision::ApplyUpdate(patch),
            Err(err) => LegacySectionDecision::SkipInvalid(err.code),
        };
        entries.push(LegacyImportEntry {
            source_section: section.clone(),
            target_ns,
            decision,
        });
    }
    Ok(LegacyImportPlan { entries })
}
