//! `harness-config-editor` — Pure-`std` `ProfileContext`, telemetry boot patch resolution,
//! and `configEditor` target / inherited / configuration decision projections for HarnessX.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/boot/app-boot/src/profile-context.ts:6-38`
//!     (`ProfilePnpmInvocation`, `ProfileContext`, Cordis `profileContext` declaration)
//!   - `upstream/dsh/packages/boot/app-boot/src/profile-context.ts:41-120`
//!     (`TELEMETRY_ROW_ID`, `resolveTelemetryPatch`, `telemetrySelection`, `readProfilePatches`
//!     pure layer concatenation & telemetry precedence)
//!   - `upstream/dsh/packages/boot/app-boot/src/profile.ts:29`
//!     (`PROFILE_PATCH_FILENAME = 'cordis.patch.yml'`)
//!   - `upstream/dsh/packages/boot/config-editor/src/index.ts:23-25,53-127,364-386`
//!     (`flatten`, `ConfigEditor.inject = ['loader', 'profileContext']`, `super(..., 'configEditor')`,
//!     `entries`, `homePatchPath`, `configuration`, `target`, `matchesOverride`, `overridesConfig`,
//!     `inherited`, `overridden`)
//!   - `upstream/dsh/vendor/include/src/patch.ts:44-184`
//!     (`EntryOwner`, `PatchIndex`)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/packages.txt:27-30` & `AGENTS.md` §4 Invariant #2
//!     (`declared_caps() -> vec![]`, `CONFIG_EDITOR_DECLARED_CAPS = []`; zero new third-party deps)
//!   - `upstream/blood-guide/effects.txt:5-23` & Invariant #3 (pure `std`: zero direct FS, env,
//!     cwd, home, process, or clock I/O; every path, patch layer, and env value is explicitly injected)
//!   - `upstream/blood-guide/style.txt:36-46` (closed enums `ConfigEditorErrorCode`, `EntryOwner`,
//!     `EmbeddedOwnerKey`, `TargetLayer` make invalid states unrepresentable)
//!   - `upstream/blood-guide/traps.txt:19-28` (Bar v2 string/path/count/depth limits, checked
//!     arithmetic, iterative `flatten_entries`, zero production `unwrap`/`expect`/`panic`,
//!     redacted `Debug` on `ProfilePnpmInvocation` reporting only `env_count`, structured
//!     five-field errors per `AGENTS.md` §6 without echoing config or env values)
//! - **Known differences** (`docs/tasks/M2-batch52.yaml` M2-103):
//!   - Pure-logic crate only: real filesystem loading (`loadProfileDirectory`/`loadOptionalPatches`/
//!     `loadOverlayPatches`), file locking, HMR `runExclusive`, YAML AST comment-preserving editing,
//!     `!!js` tag round-trip, Loader live reconciliation/rollback, and live Cordis `Service` /
//!     `FnPlugin` mounting are deferred to the later `configEditor` host assembly batch.
//!   - `CONFIG_EDITOR_DESCRIPTOR` exposes service name, `inject`, and `declared_caps = []` metadata
//!     only and does not impersonate live Cordis service registration.
//!   - `PatchOwnershipIndex::from_patches` traces entry declaration and `config` override ownership
//!     from `harness_config::PatchOp` slices so `project_configuration` can invoke `select_target`
//!     purely while delegating all entry/config composition to `harness_config::apply_entry_patches`.

#![forbid(unsafe_code)]

pub mod editor;
pub mod error;
pub mod profile_context;
pub mod telemetry;

use harness_caps::Cap;

pub use editor::{
    addressable_entries, addressable_entries_with_limits, flatten_entries,
    flatten_entries_with_limits, inherited_config, inherited_config_with_limits, inserted_ids,
    inserted_ids_with_limits, matches_override, overrides_config, project_configuration,
    project_configuration_with_limits, select_target, EditorLimits, EmbeddedOwnerKey,
    EntryCandidate, EntryConfiguration, EntryIdentity, EntryOwner, PatchOwnershipIndex,
    TargetLayer, TargetSelection, DEFAULT_MAX_ENTRIES, DEFAULT_MAX_FLATTEN_DEPTH,
    DEFAULT_MAX_PATCHES,
};
pub use error::{overridden_error, ConfigEditorError, ConfigEditorErrorCode};
pub use profile_context::{
    ProfileContext, ProfileContextInput, ProfileContextLimits, ProfilePnpmInvocation,
    DEFAULT_MAX_ENV_KEY_BYTES, DEFAULT_MAX_ENV_VALUE_BYTES, DEFAULT_MAX_OVERLAY_PATHS,
    DEFAULT_MAX_PATH_BYTES, DEFAULT_MAX_PNPM_ARGS, DEFAULT_MAX_PNPM_ENV_ENTRIES,
    DEFAULT_MAX_STARTED_BUNDLES, DEFAULT_MAX_STRING_BYTES, PROFILE_PATCH_FILENAME,
};
pub use telemetry::{
    compose_profile_patches, compose_profile_patches_with_limit, resolve_telemetry_patch,
    telemetry_selection, ComposedProfilePatches, ProfilePatchLayers, TelemetrySelection,
    TelemetrySelectionOutcome, DEFAULT_MAX_COMPOSED_PATCHES, DESKTOP_PRODUCT_TELEMETRY_ROW_ID,
    PRODUCT_ANALYTICS_ROW_ID, TELEMETRY_ROW_ID,
};

/// Cordis service registration name for `ConfigEditor`
/// (`upstream/dsh/packages/boot/config-editor/src/index.ts:57`).
pub const CONFIG_EDITOR_SERVICE_NAME: &str = "configEditor";

/// Cordis context slot name for `ProfileContext`
/// (`upstream/dsh/packages/boot/app-boot/src/profile-context.ts:37`).
pub const PROFILE_CONTEXT_SERVICE_NAME: &str = "profileContext";

/// Cordis `static inject` dependencies of `ConfigEditor`
/// (`upstream/dsh/packages/boot/config-editor/src/index.ts:54`).
pub const CONFIG_EDITOR_INJECT: [&str; 2] = ["loader", "profileContext"];

/// Static zero-capability declaration for pure-logic `harness-config-editor` (Invariant #2).
pub const CONFIG_EDITOR_DECLARED_CAPS: [Cap; 0] = [];

/// Pure metadata descriptor for the upstream `configEditor` Cordis service contract.
///
/// Describes service name, `inject` dependencies, and pure-logic `declared_caps = []` without
/// mounting a live Cordis `Service` or `FnPlugin`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConfigEditorServiceDescriptor {
    pub service_name: &'static str,
    pub inject: &'static [&'static str],
    pub declared_caps: &'static [Cap],
}

/// Canonical Cordis service descriptor for `configEditor`
/// (`upstream/dsh/packages/boot/config-editor/src/index.ts:54-58`).
pub const CONFIG_EDITOR_DESCRIPTOR: ConfigEditorServiceDescriptor = ConfigEditorServiceDescriptor {
    service_name: CONFIG_EDITOR_SERVICE_NAME,
    inject: &CONFIG_EDITOR_INJECT,
    declared_caps: &CONFIG_EDITOR_DECLARED_CAPS,
};

/// Zero host capabilities: pure logic declares none (Invariant #2).
pub fn declared_caps() -> Vec<Cap> {
    Vec::new()
}

#[cfg(test)]
mod tests;
