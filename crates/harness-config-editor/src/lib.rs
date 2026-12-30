//! `harness-config-editor` — `ProfileContext`, telemetry boot patch resolution,
//! `configEditor` target / inherited / configuration decision projections, and
//! [`ConfigEditorService`] host patch editing & Cordis `FnPlugin` wiring for HarnessX.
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
//!   - `upstream/dsh/packages/boot/app-boot/src/index.ts:535-563`
//!     (`loadOptionalPatches`, `loadOverlayPatches`)
//!   - `upstream/dsh/packages/boot/config-editor/src/index.ts:23-388`
//!     (`flatten`, `ConfigEditor`, `static inject = ['loader', 'profileContext']`,
//!     `super(..., 'configEditor')`, `documentPath`, `entries`, `homePatchPath`, `configuration`,
//!     `load`, `target`, `edit`, `editRow`, `insert`, `remove`, `replaceConfig`, `exclusive`,
//!     `synchronize`, `reconcile`, `commit`, `matchesOverride`, `overridesConfig`, `inherited`,
//!     `overridden`)
//!   - `upstream/dsh/vendor/include/src/patch.ts:44-184`
//!     (`EntryOwner`, `PatchIndex`)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/packages.txt:27-30` & `AGENTS.md` §4 Invariant #2
//!     (pure-logic `declared_caps() -> []`, live service `service_declared_caps() -> [Cap::Fs]`;
//!     zero new third-party deps)
//!   - `upstream/blood-guide/effects.txt:5-23` & Invariant #3 (zero ambient env, cwd, home,
//!     process, or clock reads; `ProfileContext`, `LoaderSnapshotProvider`, and
//!     `ProfileReconciler` are explicitly injected)
//!   - `upstream/blood-guide/ownership.txt:39-48` & Invariant #4 (consuming
//!     `ConfigEditorService::close(self)`, Cordis disposal -> `shutdown(&self)`, explicit
//!     `FileLockGuard` release via `harness_host_fs::with_file_lock`)
//!   - `upstream/blood-guide/style.txt:36-46` (closed enums `ConfigEditorErrorCode`, `EntryOwner`,
//!     `EmbeddedOwnerKey`, `TargetLayer` make invalid states unrepresentable)
//!   - `upstream/blood-guide/traps.txt:19-28` (Bar v2 string/path/count/depth/byte limits, checked
//!     arithmetic, iterative `flatten_entries`, zero production `unwrap`/`expect`/`panic`,
//!     `catch_unwind` isolation around callbacks, redacted `Debug` and structured five-field
//!     errors per `AGENTS.md` §6 without echoing config, YAML, panic payloads, or env values)
//! - **Known differences** (`docs/tasks/M2-batch52.yaml` M2-103, `docs/tasks/M2-batch54.yaml` M2-105):
//!   - Live Loader / `app-boot` bundle resolution (`loadProfileDirectory`) and HMR
//!     `hmr.runExclusive` wiring are deferred to the later loader/hmr/app-boot batch;
//!     [`ConfigEditorService`] accepts explicitly injected [`LoaderSnapshotProvider`] and
//!     [`ProfileReconciler`] traits.
//!   - Patch YAML parsing reuses `harness_config::parse_yaml_bounded` / `parse_patches_yaml`
//!     without introducing a second YAML parser; because `harness-config`'s `ConfigValue` DOM
//!     does not retain YAML comments/formatting and explicitly rejects `!!js` expressions,
//!     [`ConfigEditorService`] emits canonical deterministic block YAML (round-trip verified via
//!     `harness-config` before write) without comment preservation or `!!js` tag round-trip.
//!   - Unlike upstream `index.ts:305` (`realpathSync(target)` for home patch symlinks),
//!     [`ConfigEditorService`] enforces `harness-host-fs` `O_NOFOLLOW`/symlink rejection
//!     fail-closed on both profile and home patch files and their parent directories.
//!   - External-modification rollback guard (`ConfigEditorErrorCode::ExternalModification`)
//!     protects both home and profile patch files against clobbering concurrent external writes
//!     after a rejected reconcile (strictly stronger than upstream's home-only check at
//!     `index.ts:351-353`).
//!   - `CONFIG_EDITOR_DESCRIPTOR` / `declared_caps()` remain pure-logic zero-cap metadata from
//!     batch 52 for backward compatibility; live [`ConfigEditorService::plugin`] declares
//!     [`CONFIG_EDITOR_SERVICE_DECLARED_CAPS`] (`[Cap::Fs]`).

#![forbid(unsafe_code)]

pub mod editor;
pub mod error;
pub mod profile_context;
pub mod service;
pub mod telemetry;
mod yaml_render;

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
pub use service::{
    service_declared_caps, ConfigEditorOptions, ConfigEditorService, InsertRow,
    LoaderEntrySnapshot, LoaderSnapshotProvider, ProfileReconciler,
    CONFIG_EDITOR_SERVICE_DECLARED_CAPS, DEFAULT_BIN_NAME,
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
mod service_tests;
#[cfg(test)]
mod tests;
