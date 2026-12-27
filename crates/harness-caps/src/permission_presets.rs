//! Permission preset catalog and selection types with structural validation (types + validation
//! only; UI/client projection deferred).
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/interaction/permission-presets/src/types.ts:15-41` (`PresetOption`,
//!     `PermissionCatalog`, `PermissionSelection`)
//!   - `upstream/dsh/packages/interaction/permission-presets/src/index.ts:3,69-74,211-226`
//!     (`CUSTOM_PRESET = 'custom'`, `AUTO_PRESET = 'auto'`, reserved-key checks, session-only
//!     presets ineligible as defaults, `defaultPreset` membership validation)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/style.txt:36-46` (explicit invariant validation preventing illegal
//!     states)
//!   - `AGENTS.md` §6 (structured `HarnessError` diagnostics with `code`/`expected`/`found`/`location`/`fix_hint`)
//! - **Own design (`own-design`)**:
//!   - Pure-std data types + `validate()` / `validate_against()` methods without Cordis service
//!     mounting, UI/client projection (`client.ts`), `PermissionPresetSetRequest` RPC gateway, or
//!     `sandbox/mode` knob write-through (deferred to later milestones; recorded in
//!     `known_differences`).

use std::collections::BTreeSet;

use harness_types::{ErrorCode, HarnessError};

/// Derived current-value sentinel when effective knob values match no available preset; never a
/// configured switch target (`upstream/dsh/packages/interaction/permission-presets/src/index.ts:71`).
pub const CUSTOM_PRESET: &str = "custom";

/// Canonical identity of the session-only per-call review preset; ineligible as a default preset
/// (`upstream/dsh/packages/interaction/permission-presets/src/index.ts:74`).
pub const AUTO_PRESET: &str = "auto";

/// Presentation for an available permission preset or derived `custom` current value.
///
/// Mirrors `interface PresetOption`
/// (`upstream/dsh/packages/interaction/permission-presets/src/types.ts:15-22`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PresetOption {
    /// Stable option value: a configured preset key, live `"auto"`, or derived `"custom"`.
    pub value: String,
    /// Display label.
    pub name: String,
    /// Optional one-sentence description of what the option means.
    pub description: Option<String>,
}

impl PresetOption {
    /// Construct a [`PresetOption`] without a description.
    pub fn new(value: impl Into<String>, name: impl Into<String>) -> Self {
        Self {
            value: value.into(),
            name: name.into(),
            description: None,
        }
    }

    /// Attach an optional description sentence.
    pub fn with_description(mut self, description: impl Into<String>) -> Self {
        self.description = Some(description.into());
        self
    }

    /// Validate that `value` and `name` are non-empty trimmed strings and any `description` is
    /// non-blank.
    pub fn validate(&self) -> Result<(), HarnessError> {
        let trimmed_val = self.value.trim();
        if trimmed_val.is_empty() || trimmed_val != self.value {
            return Err(HarnessError::new(
                ErrorCode::InvalidInput,
                "non-empty trimmed PresetOption.value",
                format!("{:?}", self.value),
                "harness-caps::permission_presets::PresetOption::validate (upstream: packages/interaction/permission-presets/src/types.ts:17)",
                "provide a non-empty preset value without leading or trailing whitespace",
            ));
        }
        let trimmed_name = self.name.trim();
        if trimmed_name.is_empty() || trimmed_name != self.name {
            return Err(HarnessError::new(
                ErrorCode::InvalidInput,
                "non-empty trimmed PresetOption.name",
                format!("{:?}", self.name),
                "harness-caps::permission_presets::PresetOption::validate (upstream: packages/interaction/permission-presets/src/types.ts:19)",
                "provide a non-empty display label without leading or trailing whitespace",
            ));
        }
        if let Some(ref desc) = self.description {
            if desc.trim().is_empty() {
                return Err(HarnessError::new(
                    ErrorCode::InvalidInput,
                    "omitted or non-blank PresetOption.description",
                    format!("{desc:?}"),
                    "harness-caps::permission_presets::PresetOption::validate (upstream: packages/interaction/permission-presets/src/types.ts:21)",
                    "omit description (`None`) or supply a non-blank sentence",
                ));
            }
        }
        Ok(())
    }
}

/// Process-level permission catalog separate from Session history.
///
/// Mirrors `interface PermissionCatalog`
/// (`upstream/dsh/packages/interaction/permission-presets/src/types.ts:28-35`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PermissionCatalog {
    /// Every currently selectable preset, in contribution order.
    pub options: Vec<PresetOption>,
    /// Configured presets eligible as defaults for future sessions.
    pub default_options: Vec<PresetOption>,
    /// Effective default when the Config field is omitted.
    pub default_preset: String,
}

impl PermissionCatalog {
    /// Construct a [`PermissionCatalog`].
    pub fn new(
        options: Vec<PresetOption>,
        default_options: Vec<PresetOption>,
        default_preset: impl Into<String>,
    ) -> Self {
        Self {
            options,
            default_options,
            default_preset: default_preset.into(),
        }
    }

    /// Validate catalog invariants matching DSH `permission-presets/src/index.ts:3,69-74,211-226`:
    /// - Every option in `options` and `default_options` is valid and has a unique `value`.
    /// - Neither `options` nor `default_options` contains reserved `"custom"`.
    /// - `default_options` does not contain session-only `"auto"`.
    /// - Every `default_options` entry is also listed in `options`.
    /// - `default_preset` is non-empty, not `"custom"`, and present in `default_options`.
    pub fn validate(&self) -> Result<(), HarnessError> {
        let mut option_values = BTreeSet::new();
        for opt in &self.options {
            opt.validate()?;
            if opt.value == CUSTOM_PRESET {
                return Err(HarnessError::new(
                    ErrorCode::InvalidInput,
                    format!("selectable option value other than reserved `{CUSTOM_PRESET}`"),
                    format!("options contains reserved value `{CUSTOM_PRESET}`"),
                    "harness-caps::permission_presets::PermissionCatalog::validate (upstream: packages/interaction/permission-presets/src/index.ts:211)",
                    "remove `custom` from PermissionCatalog.options; `custom` is a derived selection state only",
                ));
            }
            if !option_values.insert(opt.value.as_str()) {
                return Err(HarnessError::new(
                    ErrorCode::InvalidInput,
                    format!("unique option value `{}` in PermissionCatalog.options", opt.value),
                    format!("duplicate option value `{}`", opt.value),
                    "harness-caps::permission_presets::PermissionCatalog::validate (upstream: packages/interaction/permission-presets/src/types.ts:30)",
                    format!("deduplicate `{}` in PermissionCatalog.options", opt.value),
                ));
            }
        }

        let mut default_values = BTreeSet::new();
        for opt in &self.default_options {
            opt.validate()?;
            if opt.value == CUSTOM_PRESET || opt.value == AUTO_PRESET {
                return Err(HarnessError::new(
                    ErrorCode::InvalidInput,
                    format!(
                        "default-eligible preset value (not `{CUSTOM_PRESET}` or session-only `{AUTO_PRESET}`)"
                    ),
                    format!("default_options contains `{}`", opt.value),
                    "harness-caps::permission_presets::PermissionCatalog::validate (upstream: packages/interaction/permission-presets/src/index.ts:3,211-216)",
                    format!("remove `{}` from PermissionCatalog.default_options", opt.value),
                ));
            }
            if !default_values.insert(opt.value.as_str()) {
                return Err(HarnessError::new(
                    ErrorCode::InvalidInput,
                    format!(
                        "unique option value `{}` in PermissionCatalog.default_options",
                        opt.value
                    ),
                    format!("duplicate default option value `{}`", opt.value),
                    "harness-caps::permission_presets::PermissionCatalog::validate (upstream: packages/interaction/permission-presets/src/types.ts:32)",
                    format!("deduplicate `{}` in PermissionCatalog.default_options", opt.value),
                ));
            }
            if !option_values.contains(opt.value.as_str()) {
                return Err(HarnessError::new(
                    ErrorCode::InvalidInput,
                    format!(
                        "default option `{}` to be present in PermissionCatalog.options",
                        opt.value
                    ),
                    format!(
                        "default option `{}` is absent from options {:?}",
                        opt.value, option_values
                    ),
                    "harness-caps::permission_presets::PermissionCatalog::validate (upstream: packages/interaction/permission-presets/src/types.ts:32)",
                    format!("include `{}` in PermissionCatalog.options", opt.value),
                ));
            }
        }

        let def = self.default_preset.trim();
        if def.is_empty() || def != self.default_preset || def == CUSTOM_PRESET {
            return Err(HarnessError::new(
                ErrorCode::InvalidInput,
                "non-empty configured default_preset (never `custom`)",
                format!("{:?}", self.default_preset),
                "harness-caps::permission_presets::PermissionCatalog::validate (upstream: packages/interaction/permission-presets/src/index.ts:221)",
                "set PermissionCatalog.default_preset to one of default_options",
            ));
        }

        if !default_values.contains(self.default_preset.as_str()) {
            return Err(HarnessError::new(
                ErrorCode::NotFound,
                format!(
                    "default_preset `{}` present in default_options",
                    self.default_preset
                ),
                format!(
                    "unknown default_preset `{}`; eligible defaults: {:?}",
                    self.default_preset, default_values
                ),
                "harness-caps::permission_presets::PermissionCatalog::validate (upstream: packages/interaction/permission-presets/src/index.ts:226)",
                "set default_preset to an entry present in PermissionCatalog.default_options",
            ));
        }

        Ok(())
    }
}

/// Current durable permission selection projection payload.
///
/// Mirrors `interface PermissionSelection`
/// (`upstream/dsh/packages/interaction/permission-presets/src/types.ts:38-41`).
#[derive(Debug, Clone, PartialEq, Eq)]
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

    /// Validate that `current_value` is a non-empty trimmed identifier.
    pub fn validate(&self) -> Result<(), HarnessError> {
        let trimmed = self.current_value.trim();
        if trimmed.is_empty() || trimmed != self.current_value {
            return Err(HarnessError::new(
                ErrorCode::InvalidInput,
                "non-empty trimmed PermissionSelection.current_value",
                format!("{:?}", self.current_value),
                "harness-caps::permission_presets::PermissionSelection::validate (upstream: packages/interaction/permission-presets/src/types.ts:40)",
                "set current_value to a configured preset key, `auto`, or `custom`",
            ));
        }
        Ok(())
    }

    /// Validate this selection against a [`PermissionCatalog`]: accepts derived `"custom"`,
    /// `"auto"`, or any option `value` listed in `catalog.options`.
    pub fn validate_against(&self, catalog: &PermissionCatalog) -> Result<(), HarnessError> {
        self.validate()?;
        catalog.validate()?;
        if self.current_value == CUSTOM_PRESET
            || self.current_value == AUTO_PRESET
            || catalog
                .options
                .iter()
                .any(|opt| opt.value == self.current_value)
        {
            return Ok(());
        }
        let available: Vec<&str> = catalog.options.iter().map(|o| o.value.as_str()).collect();
        Err(HarnessError::new(
            ErrorCode::NotFound,
            format!(
                "current_value in catalog options {:?} (or `{CUSTOM_PRESET}` / `{AUTO_PRESET}`)",
                available
            ),
            format!(
                "unknown permission preset `{}`; available: {:?}",
                self.current_value, available
            ),
            "harness-caps::permission_presets::PermissionSelection::validate_against (upstream: packages/interaction/permission-presets/src/types.ts:38-41)",
            "select one of the catalog's available option values, `auto`, or `custom`",
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_catalog() -> PermissionCatalog {
        let workspace = PresetOption::new("workspace-write", "Workspace Write")
            .with_description("Write inside workspace; wider retries require approval.");
        let full = PresetOption::new("danger-full-access", "Full Access")
            .with_description("Full file access without approval prompts.");
        let auto = PresetOption::new(AUTO_PRESET, "Auto")
            .with_description("Session-only per-call review preset.");
        PermissionCatalog::new(
            vec![workspace.clone(), full.clone(), auto],
            vec![workspace, full],
            "workspace-write",
        )
    }

    #[test]
    fn valid_catalog_and_selections_pass_validation() {
        let catalog = sample_catalog();
        catalog.validate().unwrap();

        PermissionSelection::new("workspace-write")
            .validate_against(&catalog)
            .unwrap();
        PermissionSelection::new(AUTO_PRESET)
            .validate_against(&catalog)
            .unwrap();
        PermissionSelection::new(CUSTOM_PRESET)
            .validate_against(&catalog)
            .unwrap();
    }

    #[test]
    fn catalog_rejects_reserved_custom_session_only_auto_default_duplicates_and_unknown_default() {
        // Reserved `custom` in options -> InvalidInput.
        let mut bad_custom = sample_catalog();
        bad_custom
            .options
            .push(PresetOption::new(CUSTOM_PRESET, "Custom"));
        assert_eq!(
            bad_custom.validate().unwrap_err().code,
            ErrorCode::InvalidInput
        );

        // Session-only `auto` in default_options -> InvalidInput.
        let mut bad_auto_default = sample_catalog();
        bad_auto_default
            .default_options
            .push(PresetOption::new(AUTO_PRESET, "Auto"));
        assert_eq!(
            bad_auto_default.validate().unwrap_err().code,
            ErrorCode::InvalidInput
        );

        // Duplicate option value -> InvalidInput.
        let mut dup = sample_catalog();
        dup.options
            .push(PresetOption::new("workspace-write", "Dup"));
        assert_eq!(dup.validate().unwrap_err().code, ErrorCode::InvalidInput);

        // Unknown default_preset -> NotFound.
        let mut unknown_def = sample_catalog();
        unknown_def.default_preset = "missing-preset".to_owned();
        assert_eq!(
            unknown_def.validate().unwrap_err().code,
            ErrorCode::NotFound
        );

        // Unknown selection against catalog -> NotFound listing available.
        let sel_err = PermissionSelection::new("no-such-preset")
            .validate_against(&sample_catalog())
            .unwrap_err();
        assert_eq!(sel_err.code, ErrorCode::NotFound);
        assert!(sel_err.found.contains("workspace-write"));

        // Blank option value or description -> InvalidInput.
        assert_eq!(
            PresetOption::new("", "Empty").validate().unwrap_err().code,
            ErrorCode::InvalidInput
        );
        assert_eq!(
            PresetOption::new("ok", "Ok")
                .with_description("   ")
                .validate()
                .unwrap_err()
                .code,
            ErrorCode::InvalidInput
        );
    }
}
