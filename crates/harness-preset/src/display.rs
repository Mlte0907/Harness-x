//! Preset display copy resolution for built-in and user-authored roster rows.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/preset/agent-preset-registry/src/types.ts:5-30`
//!     (`BuiltInPresetCopyKey`, `PresetDisplaySource`, `PresetDisplayText`)
//!   - `upstream/dsh/packages/preset/agent-preset-registry/src/display.ts:11-51`
//!     (`PresetLocaleKeys`, `BUILT_IN_PRESET_KEYS`, `isBuiltInPreset`, `presetDisplayText`)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/style.txt:36-46` (closed enum vocabulary for locale copy keys)
//!   - `upstream/blood-guide/traps.txt:19-28` (Bar v2 byte caps, zero panics, redacted `Debug`)

use std::fmt;
use std::str::FromStr;

use crate::{check_bytes, PresetError, PresetErrorCode};

/// Bar v2 cap on preset identifier bytes.
pub const MAX_PRESET_ID_BYTES: usize = 256;
/// Bar v2 cap on preset display name bytes.
pub const MAX_PRESET_NAME_BYTES: usize = 1_024;
/// Bar v2 cap on preset description bytes.
pub const MAX_PRESET_DESCRIPTION_BYTES: usize = 4_096;
/// Bar v2 cap on localized copy returned by an injected locale lookup.
pub const MAX_LOCALE_TEXT_BYTES: usize = 4_096;

/// Dictionary keys carrying one shipped preset's display copy
/// (`agent-preset-registry/src/types.ts:5-10`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BuiltInPresetCopyKey {
    /// Localized name key for `standard`.
    PresetStandardName,
    /// Localized description key for `standard`.
    PresetStandardDescription,
    /// Localized name key for `chat`.
    PresetChatName,
    /// Localized description key for `chat`.
    PresetChatDescription,
    /// Localized name key for `ptc`.
    PresetPtcName,
    /// Localized description key for `ptc`.
    PresetPtcDescription,
    /// Localized name key for `minimal`.
    PresetMinimalName,
    /// Localized description key for `minimal`.
    PresetMinimalDescription,
    /// Localized name key for `cordis`.
    PresetCordisName,
    /// Localized description key for `cordis`.
    PresetCordisDescription,
}

impl BuiltInPresetCopyKey {
    /// All ten shipped locale copy keys in upstream declaration order
    /// (`agent-preset-registry/src/types.ts:5-10`).
    pub const ALL: [Self; 10] = [
        Self::PresetStandardName,
        Self::PresetStandardDescription,
        Self::PresetChatName,
        Self::PresetChatDescription,
        Self::PresetPtcName,
        Self::PresetPtcDescription,
        Self::PresetMinimalName,
        Self::PresetMinimalDescription,
        Self::PresetCordisName,
        Self::PresetCordisDescription,
    ];

    /// Upstream camelCase dictionary key string.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PresetStandardName => "presetStandardName",
            Self::PresetStandardDescription => "presetStandardDescription",
            Self::PresetChatName => "presetChatName",
            Self::PresetChatDescription => "presetChatDescription",
            Self::PresetPtcName => "presetPtcName",
            Self::PresetPtcDescription => "presetPtcDescription",
            Self::PresetMinimalName => "presetMinimalName",
            Self::PresetMinimalDescription => "presetMinimalDescription",
            Self::PresetCordisName => "presetCordisName",
            Self::PresetCordisDescription => "presetCordisDescription",
        }
    }

    /// Parse an upstream dictionary key string.
    pub fn parse(raw: &str) -> Option<Self> {
        Some(match raw {
            "presetStandardName" => Self::PresetStandardName,
            "presetStandardDescription" => Self::PresetStandardDescription,
            "presetChatName" => Self::PresetChatName,
            "presetChatDescription" => Self::PresetChatDescription,
            "presetPtcName" => Self::PresetPtcName,
            "presetPtcDescription" => Self::PresetPtcDescription,
            "presetMinimalName" => Self::PresetMinimalName,
            "presetMinimalDescription" => Self::PresetMinimalDescription,
            "presetCordisName" => Self::PresetCordisName,
            "presetCordisDescription" => Self::PresetCordisDescription,
            _ => return None,
        })
    }
}

impl fmt::Display for BuiltInPresetCopyKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for BuiltInPresetCopyKey {
    type Err = PresetError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s).ok_or_else(|| {
            PresetError::new(
                PresetErrorCode::InvalidVocabulary,
                "a documented BuiltInPresetCopyKey string",
                format!("key_len={}", s.len()),
                "harness-preset::display::BuiltInPresetCopyKey::from_str (types.ts:5-10)",
            )
        })
    }
}

/// Name and description dictionary keys for one shipped preset
/// (`agent-preset-registry/src/display.ts:11-14`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PresetLocaleKeys {
    /// Copy key for the preset name.
    pub name: BuiltInPresetCopyKey,
    /// Copy key for the preset description.
    pub description: BuiltInPresetCopyKey,
}

/// Complete built-in preset copy key table for the five shipped preset ids
/// (`agent-preset-registry/src/display.ts:16-22`).
pub const BUILT_IN_PRESET_KEYS: [(&str, PresetLocaleKeys); 5] = [
    (
        "standard",
        PresetLocaleKeys {
            name: BuiltInPresetCopyKey::PresetStandardName,
            description: BuiltInPresetCopyKey::PresetStandardDescription,
        },
    ),
    (
        "chat",
        PresetLocaleKeys {
            name: BuiltInPresetCopyKey::PresetChatName,
            description: BuiltInPresetCopyKey::PresetChatDescription,
        },
    ),
    (
        "ptc",
        PresetLocaleKeys {
            name: BuiltInPresetCopyKey::PresetPtcName,
            description: BuiltInPresetCopyKey::PresetPtcDescription,
        },
    ),
    (
        "minimal",
        PresetLocaleKeys {
            name: BuiltInPresetCopyKey::PresetMinimalName,
            description: BuiltInPresetCopyKey::PresetMinimalDescription,
        },
    ),
    (
        "cordis",
        PresetLocaleKeys {
            name: BuiltInPresetCopyKey::PresetCordisName,
            description: BuiltInPresetCopyKey::PresetCordisDescription,
        },
    ),
];

/// Look up the shipped copy keys for `id`, if `id` is one of the five built-in presets
/// (`agent-preset-registry/src/display.ts:16-22`).
pub fn built_in_preset_keys(id: &str) -> Option<PresetLocaleKeys> {
    BUILT_IN_PRESET_KEYS
        .iter()
        .find(|(key, _)| *key == id)
        .map(|(_, keys)| *keys)
}

/// Preset roster fields needed to resolve display copy
/// (`agent-preset-registry/src/types.ts:13-20`).
#[derive(Clone, PartialEq, Eq)]
pub struct PresetDisplaySource {
    /// Stable preset id.
    pub id: String,
    /// Unlocalized name published by the preset.
    pub name: Option<String>,
    /// Unlocalized description published by the preset.
    pub description: Option<String>,
}

impl PresetDisplaySource {
    /// Construct a display source with only an `id` (`name = None`, `description = None`).
    pub fn new(id: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            name: None,
            description: None,
        }
    }

    /// Attach an unlocalized name.
    pub fn with_name(mut self, name: impl Into<String>) -> Self {
        self.name = Some(name.into());
        self
    }

    /// Attach an unlocalized description.
    pub fn with_description(mut self, description: impl Into<String>) -> Self {
        self.description = Some(description.into());
        self
    }
}

impl fmt::Debug for PresetDisplaySource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PresetDisplaySource")
            .field("id_len", &self.id.len())
            .field("name_len", &self.name.as_ref().map(String::len))
            .field("description_len", &self.description.as_ref().map(String::len))
            .finish()
    }
}

/// Display copy resolved for the active locale
/// (`agent-preset-registry/src/types.ts:23-28`).
#[derive(Clone, PartialEq, Eq)]
pub struct PresetDisplayText {
    /// Localized built-in name or the preset's own fallback name.
    pub name: String,
    /// Localized built-in description or the preset's own description.
    pub description: Option<String>,
}

impl fmt::Debug for PresetDisplayText {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PresetDisplayText")
            .field("name_len", &self.name.len())
            .field("description_len", &self.description.as_ref().map(String::len))
            .finish()
    }
}

/// Whether a roster row is one of the shipped presets whose copy the dictionaries carry
/// (`agent-preset-registry/src/display.ts:28-32`).
///
/// Only true when `preset.name` is `None` (`undefined`) AND `preset.id` matches one of
/// the five shipped preset ids. A preset declaring its own `name` (even empty) owns its copy.
pub fn is_built_in_preset(preset: &PresetDisplaySource) -> bool {
    preset.name.is_none() && built_in_preset_keys(&preset.id).is_some()
}

/// Resolve preset display copy without making user-authored metadata translatable
/// (`agent-preset-registry/src/display.ts:39-51`).
///
/// Built-in presets (`is_built_in_preset(preset)`) resolve both `name` and `description`
/// through the injected locale lookup `t`. All other presets fall back to `name ?? id`
/// and emit `description` only when present.
pub fn preset_display_text<F>(
    preset: &PresetDisplaySource,
    mut t: F,
) -> Result<PresetDisplayText, PresetError>
where
    F: FnMut(BuiltInPresetCopyKey) -> String,
{
    const LOC: &str = "harness-preset::display::preset_display_text (display.ts:39-51)";
    check_bytes("preset_id", preset.id.len(), MAX_PRESET_ID_BYTES, LOC)?;
    if let Some(name) = &preset.name {
        check_bytes("preset_name", name.len(), MAX_PRESET_NAME_BYTES, LOC)?;
    }
    if let Some(desc) = &preset.description {
        check_bytes(
            "preset_description",
            desc.len(),
            MAX_PRESET_DESCRIPTION_BYTES,
            LOC,
        )?;
    }

    if let Some(keys) = is_built_in_preset(preset)
        .then(|| built_in_preset_keys(&preset.id))
        .flatten()
    {
        let name = t(keys.name);
        check_bytes("locale_name", name.len(), MAX_LOCALE_TEXT_BYTES, LOC)?;
        let description = t(keys.description);
        check_bytes(
            "locale_description",
            description.len(),
            MAX_LOCALE_TEXT_BYTES,
            LOC,
        )?;
        return Ok(PresetDisplayText {
            name,
            description: Some(description),
        });
    }

    Ok(PresetDisplayText {
        name: preset.name.clone().unwrap_or_else(|| preset.id.clone()),
        description: preset.description.clone(),
    })
}
