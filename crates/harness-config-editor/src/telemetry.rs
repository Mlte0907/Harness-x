//! Pure telemetry boot patch resolution and profile patch composition.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/boot/app-boot/src/profile-context.ts:41-61`
//!     (`TELEMETRY_ROW_ID`, `resolveTelemetryPatch`)
//!   - `upstream/dsh/packages/boot/app-boot/src/profile-context.ts:71-85`
//!     (`telemetrySelection`)
//!   - `upstream/dsh/packages/boot/app-boot/src/profile-context.ts:95-120`
//!     (`readProfilePatches` pure layer concatenation & telemetry precedence)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - Reuses `harness_config::apply_entry_patches` and `PatchOp`/`ConfigValue` without
//!     duplicating patch composition logic.
//!   - Zero direct filesystem or environment I/O (Invariant #3); all patch layers and
//!     telemetry environment values are caller-injected.
//!   - Bar v2 bounded patch count and checked arithmetic; never echoes raw `DSH_TELEMETRY_MODE`
//!     or config values in warnings or errors.

use std::collections::BTreeMap;

use harness_config::{apply_entry_patches, ConfigValue, PatchOp};

use crate::error::ConfigEditorError;
use crate::profile_context::{ProfileContext, DEFAULT_MAX_STRING_BYTES};

/// Session OTEL telemetry row id
/// (`upstream/dsh/packages/boot/app-boot/src/profile-context.ts:41`).
pub const TELEMETRY_ROW_ID: &str = "session-telemetry-otel";

/// Desktop product telemetry row id disabled when `product == false`
/// (`upstream/dsh/packages/boot/app-boot/src/profile-context.ts:116`).
pub const DESKTOP_PRODUCT_TELEMETRY_ROW_ID: &str = "desktop-product-telemetry";

/// Product analytics row id disabled when `product == false`
/// (`upstream/dsh/packages/boot/app-boot/src/profile-context.ts:116`).
pub const PRODUCT_ANALYTICS_ROW_ID: &str = "product-analytics";

/// Default Bar v2 cap on total patches composed by [`compose_profile_patches`].
pub const DEFAULT_MAX_COMPOSED_PATCHES: usize = 16_384;

/// Bar v2 cap on comma-separated channels scanned by [`telemetry_selection`].
const MAX_TELEMETRY_MODE_SEGMENTS: usize = 64;

/// Active telemetry channels resolved from `DSH_TELEMETRY_MODE` / `DSH_TELEMETRY_DISABLED`
/// (`upstream/dsh/packages/boot/app-boot/src/profile-context.ts:71-85`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TelemetrySelection {
    pub feedback: bool,
    pub product: bool,
}

/// Output of [`telemetry_selection`]: resolved channel flags plus an optional diagnostic warning.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TelemetrySelectionOutcome {
    pub selection: TelemetrySelection,
    pub warning: Option<String>,
}

/// Four-layer pure patch inputs for [`compose_profile_patches`]
/// (`upstream/dsh/packages/boot/app-boot/src/profile-context.ts:95-103`).
#[derive(Debug, Clone, Copy, Default)]
pub struct ProfilePatchLayers<'a> {
    pub bundle_layers: &'a [Vec<PatchOp>],
    pub profile: &'a [PatchOp],
    pub home: &'a [PatchOp],
    pub overlay_layers: &'a [Vec<PatchOp>],
}

/// Output of [`compose_profile_patches`]: detached ordered patches, telemetry selection, and
/// optional startup diagnostic warning.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ComposedProfilePatches {
    pub patches: Vec<PatchOp>,
    pub selection: TelemetrySelection,
    pub warning: Option<String>,
}

/// Resolve `DSH_TELEMETRY_DISABLED` into its hard-disable boot patch
/// (`upstream/dsh/packages/boot/app-boot/src/profile-context.ts:55-58`).
///
/// Any non-empty string (including `"0"` or `"false"`) opts out when `has_row` is `true`.
pub fn resolve_telemetry_patch(disabled_env: Option<&str>, has_row: bool) -> Option<PatchOp> {
    let raw = disabled_env.unwrap_or("");
    if raw.is_empty() || !has_row {
        return None;
    }
    Some(disable_patch(TELEMETRY_ROW_ID))
}

/// Parse `DSH_TELEMETRY_MODE` into feedback/product channel switches and an optional warning
/// (`upstream/dsh/packages/boot/app-boot/src/profile-context.ts:71-85`).
///
/// Rules (exact DSH parity):
/// - `None` or `Some("")` defaults to `"FEEDBACK,PRODUCT"` -> both enabled, no warning.
/// - `"DISABLED"` -> both disabled, no warning.
/// - `"FEEDBACK_ONLY"` -> feedback enabled, product disabled, no warning.
/// - Otherwise split by `,`, trim each element, and require every element to be `"FEEDBACK"` or
///   `"PRODUCT"`. Any invalid element disables both channels and returns the `bin_name`-prefixed
///   warning message.
pub fn telemetry_selection(bin_name: &str, raw: Option<&str>) -> TelemetrySelectionOutcome {
    let mode = match raw {
        Some(s) if !s.is_empty() => s,
        _ => "FEEDBACK,PRODUCT",
    };

    if mode == "DISABLED" {
        return TelemetrySelectionOutcome {
            selection: TelemetrySelection {
                feedback: false,
                product: false,
            },
            warning: None,
        };
    }
    if mode == "FEEDBACK_ONLY" {
        return TelemetrySelectionOutcome {
            selection: TelemetrySelection {
                feedback: true,
                product: false,
            },
            warning: None,
        };
    }

    if mode.len() > DEFAULT_MAX_STRING_BYTES {
        return invalid_telemetry_mode(bin_name);
    }

    let mut feedback = false;
    let mut product = false;
    let mut segments: usize = 0;
    for part in mode.split(',') {
        segments = segments.saturating_add(1);
        if segments > MAX_TELEMETRY_MODE_SEGMENTS {
            return invalid_telemetry_mode(bin_name);
        }
        match part.trim() {
            "FEEDBACK" => feedback = true,
            "PRODUCT" => product = true,
            _ => return invalid_telemetry_mode(bin_name),
        }
    }

    TelemetrySelectionOutcome {
        selection: TelemetrySelection { feedback, product },
        warning: None,
    }
}

/// Pure composition of bundle, profile, home, and command-line overlay patch layers with
/// telemetry precedence rules (`upstream/dsh/packages/boot/app-boot/src/profile-context.ts:95-120`).
///
/// Uses [`DEFAULT_MAX_COMPOSED_PATCHES`] as the Bar v2 patch budget.
pub fn compose_profile_patches(
    bin_name: &str,
    context: &ProfileContext,
    layers: ProfilePatchLayers<'_>,
) -> Result<ComposedProfilePatches, ConfigEditorError> {
    compose_profile_patches_with_limit(bin_name, context, layers, DEFAULT_MAX_COMPOSED_PATCHES)
}

/// Bounded variant of [`compose_profile_patches`] with an explicit `max_patches` cap.
pub fn compose_profile_patches_with_limit(
    bin_name: &str,
    context: &ProfileContext,
    layers: ProfilePatchLayers<'_>,
    max_patches: usize,
) -> Result<ComposedProfilePatches, ConfigEditorError> {
    const LOC: &str = "harness-config-editor::telemetry::compose_profile_patches_with_limit (upstream: packages/boot/app-boot/src/profile-context.ts:95-120)";

    if bin_name.len() > DEFAULT_MAX_STRING_BYTES {
        return Err(ConfigEditorError::input_too_large(
            "bin_name",
            bin_name.len(),
            DEFAULT_MAX_STRING_BYTES,
            LOC,
        ));
    }
    if bin_name.as_bytes().contains(&0) {
        return Err(ConfigEditorError::contains_nul("bin_name", LOC));
    }

    let mut base_count: usize = 0;
    for layer in layers.bundle_layers {
        base_count = checked_add_bounded(base_count, layer.len(), max_patches, "patches", LOC)?;
    }
    base_count = checked_add_bounded(base_count, layers.profile.len(), max_patches, "patches", LOC)?;
    base_count = checked_add_bounded(base_count, layers.home.len(), max_patches, "patches", LOC)?;
    for layer in layers.overlay_layers {
        base_count = checked_add_bounded(base_count, layer.len(), max_patches, "patches", LOC)?;
    }

    let mut patches = Vec::with_capacity(base_count);
    for layer in layers.bundle_layers {
        patches.extend(layer.iter().cloned());
    }
    patches.extend(layers.profile.iter().cloned());
    patches.extend(layers.home.iter().cloned());
    for layer in layers.overlay_layers {
        patches.extend(layer.iter().cloned());
    }

    // Reuse harness-config's single `apply_entry_patches` composer (matching DSH `composeEntries([patches])`).
    let composed = apply_entry_patches(&[], std::slice::from_ref(&patches));
    let has_session = composed
        .entries
        .iter()
        .any(|row| row.id.as_deref() == Some(TELEMETRY_ROW_ID));

    let disabled_env = context.telemetry_disabled_env();
    let telemetry_patch = resolve_telemetry_patch(disabled_env, has_session);

    // DSH profile-context.ts:107-109: when `telemetryDisabledEnv` is non-empty,
    // `telemetrySelection` is skipped so no invalid-mode warning is emitted.
    let (selection, warning) = if disabled_env.is_some_and(|v| !v.is_empty()) {
        (
            TelemetrySelection {
                feedback: false,
                product: false,
            },
            None,
        )
    } else {
        let outcome = telemetry_selection(bin_name, context.telemetry_mode_env());
        (outcome.selection, outcome.warning)
    };

    if let Some(patch) = telemetry_patch {
        push_bounded(&mut patches, patch, max_patches, LOC)?;
    } else if has_session && !selection.feedback {
        let mut cfg = BTreeMap::new();
        cfg.insert(
            "mode".to_owned(),
            ConfigValue::String("DISABLED".to_owned()),
        );
        push_bounded(
            &mut patches,
            PatchOp::Override {
                id: TELEMETRY_ROW_ID.to_owned(),
                expected_name: None,
                disabled: None,
                group: None,
                config: Some(ConfigValue::Map(cfg)),
                children: None,
                inject: None,
                provide: None,
            },
            max_patches,
            LOC,
        )?;
    }

    if !selection.product {
        for row in &composed.entries {
            if let Some(id) = row.id.as_deref() {
                if id == DESKTOP_PRODUCT_TELEMETRY_ROW_ID || id == PRODUCT_ANALYTICS_ROW_ID {
                    push_bounded(&mut patches, disable_patch(id), max_patches, LOC)?;
                }
            }
        }
    }

    Ok(ComposedProfilePatches {
        patches,
        selection,
        warning,
    })
}

fn invalid_telemetry_mode(bin_name: &str) -> TelemetrySelectionOutcome {
    TelemetrySelectionOutcome {
        selection: TelemetrySelection {
            feedback: false,
            product: false,
        },
        warning: Some(format!(
            "{bin_name}: warning: invalid DSH_TELEMETRY_MODE. Feedback uploads and product analytics are disabled. Use FEEDBACK or PRODUCT, combine them with a comma, or set DISABLED."
        )),
    }
}

fn disable_patch(id: &str) -> PatchOp {
    PatchOp::Override {
        id: id.to_owned(),
        expected_name: None,
        disabled: Some(true),
        group: None,
        config: None,
        children: None,
        inject: None,
        provide: None,
    }
}

fn checked_add_bounded(
    acc: usize,
    delta: usize,
    cap: usize,
    what: &str,
    location: &'static str,
) -> Result<usize, ConfigEditorError> {
    let next = acc
        .checked_add(delta)
        .ok_or_else(|| ConfigEditorError::arithmetic_overflow(what, location))?;
    if next > cap {
        return Err(ConfigEditorError::limit_exceeded(what, next, cap, location));
    }
    Ok(next)
}

fn push_bounded(
    patches: &mut Vec<PatchOp>,
    op: PatchOp,
    cap: usize,
    location: &'static str,
) -> Result<(), ConfigEditorError> {
    let _ = checked_add_bounded(patches.len(), 1, cap, "patches", location)?;
    patches.push(op);
    Ok(())
}
