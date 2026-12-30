//! Explicitly injected, bounded `ProfileContext` and `ProfilePnpmInvocation` data models.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/boot/app-boot/src/profile-context.ts:6-38`
//!     (`ProfilePnpmInvocation`, `ProfileContext`, Cordis `profileContext` declaration)
//!   - `upstream/dsh/packages/boot/app-boot/src/profile.ts:29`
//!     (`PROFILE_PATCH_FILENAME = 'cordis.patch.yml'`)
//!   - `upstream/dsh/packages/boot/config-editor/src/index.ts:74`
//!     (`homePatchPath = join(profileContext.home, PROFILE_PATCH_FILENAME)`)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/effects.txt:5-23` & Invariant #3: zero ambient `env`/`cwd`/`home`
//!     or filesystem I/O; every path and launch-time env value is explicitly injected by the caller.
//!   - `upstream/blood-guide/traps.txt:19-28`: Bar v2 byte/entry limits enforced at construction;
//!     `ProfilePnpmInvocation` `Debug` redacts all `env` values and reports only the entry count;
//!     validation errors on `env` values report only the key name and byte length.

use std::collections::BTreeMap;
use std::fmt;
use std::path::{Path, PathBuf};

use crate::error::ConfigEditorError;

/// User patch filename inside a profile directory and under the Harness home
/// (`upstream/dsh/packages/boot/app-boot/src/profile.ts:29`).
pub const PROFILE_PATCH_FILENAME: &str = "cordis.patch.yml";

/// Default Bar v2 cap for single string fields (name, runtime version, command, arg, telemetry env).
pub const DEFAULT_MAX_STRING_BYTES: usize = 4 * 1024;
/// Default Bar v2 cap for path fields (`dir`, `patch_path`, `install_anchor`, `cwd`, `home`, overlays).
pub const DEFAULT_MAX_PATH_BYTES: usize = 4 * 1024;
/// Default Bar v2 cap for a `pnpm` environment variable key in bytes.
pub const DEFAULT_MAX_ENV_KEY_BYTES: usize = 256;
/// Default Bar v2 cap for a `pnpm` environment variable value in bytes.
pub const DEFAULT_MAX_ENV_VALUE_BYTES: usize = 16 * 1024;
/// Default Bar v2 cap for `ProfilePnpmInvocation::args` length.
pub const DEFAULT_MAX_PNPM_ARGS: usize = 128;
/// Default Bar v2 cap for `ProfilePnpmInvocation::env` entry count.
pub const DEFAULT_MAX_PNPM_ENV_ENTRIES: usize = 256;
/// Default Bar v2 cap for `ProfileContext::started_bundles` length.
pub const DEFAULT_MAX_STARTED_BUNDLES: usize = 128;
/// Default Bar v2 cap for `ProfileContext::overlay_paths` length.
pub const DEFAULT_MAX_OVERLAY_PATHS: usize = 128;

/// Bar v2 validation bounds for [`ProfilePnpmInvocation`] and [`ProfileContext`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProfileContextLimits {
    pub max_string_bytes: usize,
    pub max_path_bytes: usize,
    pub max_env_key_bytes: usize,
    pub max_env_value_bytes: usize,
    pub max_pnpm_args: usize,
    pub max_pnpm_env_entries: usize,
    pub max_started_bundles: usize,
    pub max_overlay_paths: usize,
}

impl Default for ProfileContextLimits {
    fn default() -> Self {
        Self {
            max_string_bytes: DEFAULT_MAX_STRING_BYTES,
            max_path_bytes: DEFAULT_MAX_PATH_BYTES,
            max_env_key_bytes: DEFAULT_MAX_ENV_KEY_BYTES,
            max_env_value_bytes: DEFAULT_MAX_ENV_VALUE_BYTES,
            max_pnpm_args: DEFAULT_MAX_PNPM_ARGS,
            max_pnpm_env_entries: DEFAULT_MAX_PNPM_ENV_ENTRIES,
            max_started_bundles: DEFAULT_MAX_STARTED_BUNDLES,
            max_overlay_paths: DEFAULT_MAX_OVERLAY_PATHS,
        }
    }
}

/// Application-owned package manager executable
/// (`upstream/dsh/packages/boot/app-boot/src/profile-context.ts:7-11`).
///
/// `Debug` redacts all `env` values and reports only `env_count` (the number of keys).
#[derive(Clone, PartialEq, Eq)]
pub struct ProfilePnpmInvocation {
    command: String,
    args: Vec<String>,
    env: BTreeMap<String, String>,
}

impl ProfilePnpmInvocation {
    /// Construct and validate a [`ProfilePnpmInvocation`] under [`ProfileContextLimits::default`].
    pub fn new(
        command: impl Into<String>,
        args: Vec<String>,
        env: BTreeMap<String, String>,
    ) -> Result<Self, ConfigEditorError> {
        Self::new_with_limits(command, args, env, ProfileContextLimits::default())
    }

    /// Construct and validate a [`ProfilePnpmInvocation`] under explicit `limits`.
    pub fn new_with_limits(
        command: impl Into<String>,
        args: Vec<String>,
        env: BTreeMap<String, String>,
        limits: ProfileContextLimits,
    ) -> Result<Self, ConfigEditorError> {
        const LOC: &str = "harness-config-editor::profile_context::ProfilePnpmInvocation::new_with_limits (upstream: packages/boot/app-boot/src/profile-context.ts:7-11)";
        let command = command.into();
        validate_required_str("package_manager.command", &command, limits.max_string_bytes, LOC)?;

        if args.len() > limits.max_pnpm_args {
            return Err(ConfigEditorError::limit_exceeded(
                "package_manager.args",
                args.len(),
                limits.max_pnpm_args,
                LOC,
            ));
        }
        for (idx, arg) in args.iter().enumerate() {
            validate_bounded_str(
                &format!("package_manager.args[{idx}]"),
                arg,
                limits.max_string_bytes,
                LOC,
            )?;
        }

        if env.len() > limits.max_pnpm_env_entries {
            return Err(ConfigEditorError::limit_exceeded(
                "package_manager.env",
                env.len(),
                limits.max_pnpm_env_entries,
                LOC,
            ));
        }
        for (key, value) in &env {
            validate_required_str("package_manager.env key", key, limits.max_env_key_bytes, LOC)?;
            // Report only the key name and length on failure — never echo the env value.
            let value_field = format!("package_manager.env[{key}]");
            validate_bounded_str(&value_field, value, limits.max_env_value_bytes, LOC)?;
        }

        Ok(Self { command, args, env })
    }

    /// Re-validate an existing invocation against stricter `limits`.
    fn validate_against(&self, limits: ProfileContextLimits) -> Result<(), ConfigEditorError> {
        const LOC: &str = "harness-config-editor::profile_context::ProfilePnpmInvocation::validate_against (upstream: packages/boot/app-boot/src/profile-context.ts:7-11)";
        validate_required_str(
            "package_manager.command",
            &self.command,
            limits.max_string_bytes,
            LOC,
        )?;
        if self.args.len() > limits.max_pnpm_args {
            return Err(ConfigEditorError::limit_exceeded(
                "package_manager.args",
                self.args.len(),
                limits.max_pnpm_args,
                LOC,
            ));
        }
        for (idx, arg) in self.args.iter().enumerate() {
            validate_bounded_str(
                &format!("package_manager.args[{idx}]"),
                arg,
                limits.max_string_bytes,
                LOC,
            )?;
        }
        if self.env.len() > limits.max_pnpm_env_entries {
            return Err(ConfigEditorError::limit_exceeded(
                "package_manager.env",
                self.env.len(),
                limits.max_pnpm_env_entries,
                LOC,
            ));
        }
        for (key, value) in &self.env {
            validate_required_str("package_manager.env key", key, limits.max_env_key_bytes, LOC)?;
            let value_field = format!("package_manager.env[{key}]");
            validate_bounded_str(&value_field, value, limits.max_env_value_bytes, LOC)?;
        }
        Ok(())
    }

    /// Executable command path or name.
    pub fn command(&self) -> &str {
        &self.command
    }

    /// Prefix arguments supplied to the package manager.
    pub fn args(&self) -> &[String] {
        &self.args
    }

    /// Environment overrides applied only to package operations.
    pub fn env(&self) -> &BTreeMap<String, String> {
        &self.env
    }
}

impl fmt::Debug for ProfilePnpmInvocation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Redact env values completely; report only key count.
        f.debug_struct("ProfilePnpmInvocation")
            .field("command", &self.command)
            .field("args", &self.args)
            .field("env_count", &self.env.len())
            .finish()
    }
}

/// Caller-supplied fields used to construct a validated [`ProfileContext`]
/// (`upstream/dsh/packages/boot/app-boot/src/profile-context.ts:14-32`).
///
/// Every field is explicitly injected — no environment variables, working directory, or home
/// directory are ever read implicitly.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProfileContextInput {
    pub name: String,
    pub runtime_version: Option<String>,
    pub package_manager: Option<ProfilePnpmInvocation>,
    pub dir: PathBuf,
    pub patch_path: PathBuf,
    pub install_anchor: PathBuf,
    pub cwd: PathBuf,
    pub home: PathBuf,
    pub started_bundles: Vec<String>,
    pub overlay_paths: Vec<PathBuf>,
    pub telemetry_disabled_env: Option<String>,
    pub telemetry_mode_env: Option<String>,
}

/// Validated current profile facts owned by the launcher
/// (`upstream/dsh/packages/boot/app-boot/src/profile-context.ts:14-32`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProfileContext {
    name: String,
    runtime_version: Option<String>,
    package_manager: Option<ProfilePnpmInvocation>,
    dir: PathBuf,
    patch_path: PathBuf,
    install_anchor: PathBuf,
    cwd: PathBuf,
    home: PathBuf,
    started_bundles: Vec<String>,
    overlay_paths: Vec<PathBuf>,
    telemetry_disabled_env: Option<String>,
    telemetry_mode_env: Option<String>,
}

impl ProfileContext {
    /// Validate and construct a [`ProfileContext`] under [`ProfileContextLimits::default`].
    pub fn new(input: ProfileContextInput) -> Result<Self, ConfigEditorError> {
        Self::new_with_limits(input, ProfileContextLimits::default())
    }

    /// Validate and construct a [`ProfileContext`] under explicit `limits`.
    pub fn new_with_limits(
        input: ProfileContextInput,
        limits: ProfileContextLimits,
    ) -> Result<Self, ConfigEditorError> {
        const LOC: &str = "harness-config-editor::profile_context::ProfileContext::new_with_limits (upstream: packages/boot/app-boot/src/profile-context.ts:14-32)";

        validate_required_str("name", &input.name, limits.max_string_bytes, LOC)?;
        if let Some(version) = input.runtime_version.as_deref() {
            validate_bounded_str("runtime_version", version, limits.max_string_bytes, LOC)?;
        }
        if let Some(pm) = input.package_manager.as_ref() {
            pm.validate_against(limits)?;
        }

        validate_required_path("dir", &input.dir, limits.max_path_bytes, LOC)?;
        validate_required_path("patch_path", &input.patch_path, limits.max_path_bytes, LOC)?;
        validate_bounded_path(
            "install_anchor",
            &input.install_anchor,
            limits.max_path_bytes,
            LOC,
        )?;
        validate_bounded_path("cwd", &input.cwd, limits.max_path_bytes, LOC)?;
        validate_required_path("home", &input.home, limits.max_path_bytes, LOC)?;

        if input.started_bundles.len() > limits.max_started_bundles {
            return Err(ConfigEditorError::limit_exceeded(
                "started_bundles",
                input.started_bundles.len(),
                limits.max_started_bundles,
                LOC,
            ));
        }
        for (idx, bundle) in input.started_bundles.iter().enumerate() {
            validate_required_str(
                &format!("started_bundles[{idx}]"),
                bundle,
                limits.max_string_bytes,
                LOC,
            )?;
        }

        if input.overlay_paths.len() > limits.max_overlay_paths {
            return Err(ConfigEditorError::limit_exceeded(
                "overlay_paths",
                input.overlay_paths.len(),
                limits.max_overlay_paths,
                LOC,
            ));
        }
        for (idx, overlay) in input.overlay_paths.iter().enumerate() {
            validate_required_path(
                &format!("overlay_paths[{idx}]"),
                overlay,
                limits.max_path_bytes,
                LOC,
            )?;
        }

        if let Some(disabled_env) = input.telemetry_disabled_env.as_deref() {
            validate_bounded_str(
                "telemetry_disabled_env",
                disabled_env,
                limits.max_string_bytes,
                LOC,
            )?;
        }
        if let Some(mode_env) = input.telemetry_mode_env.as_deref() {
            validate_bounded_str("telemetry_mode_env", mode_env, limits.max_string_bytes, LOC)?;
        }

        Ok(Self {
            name: input.name,
            runtime_version: input.runtime_version,
            package_manager: input.package_manager,
            dir: input.dir,
            patch_path: input.patch_path,
            install_anchor: input.install_anchor,
            cwd: input.cwd,
            home: input.home,
            started_bundles: input.started_bundles,
            overlay_paths: input.overlay_paths,
            telemetry_disabled_env: input.telemetry_disabled_env,
            telemetry_mode_env: input.telemetry_mode_env,
        })
    }

    /// Profile name.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Running runtime release version when supplied by the launcher.
    pub fn runtime_version(&self) -> Option<&str> {
        self.runtime_version.as_deref()
    }

    /// Bundled package manager invocation when supplied by the launcher.
    pub fn package_manager(&self) -> Option<&ProfilePnpmInvocation> {
        self.package_manager.as_ref()
    }

    /// Profile directory path.
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Active profile's patch file path (`documentPath` in DSH `ConfigEditor`).
    pub fn patch_path(&self) -> &Path {
        &self.patch_path
    }

    /// Installation anchor path (`package.json` of the owning installation).
    pub fn install_anchor(&self) -> &Path {
        &self.install_anchor
    }

    /// Explicitly injected working directory.
    pub fn cwd(&self) -> &Path {
        &self.cwd
    }

    /// Explicitly injected Harness home directory.
    pub fn home(&self) -> &Path {
        &self.home
    }

    /// Pure path join `home + "cordis.patch.yml"` without touching the filesystem
    /// (`upstream/dsh/packages/boot/app-boot/src/profile.ts:29`,
    /// `upstream/dsh/packages/boot/config-editor/src/index.ts:74`).
    pub fn home_patch_path(&self) -> PathBuf {
        self.home.join(PROFILE_PATCH_FILENAME)
    }

    /// Bundle packages used to start this process, before any persisted edits.
    pub fn started_bundles(&self) -> &[String] {
        &self.started_bundles
    }

    /// Command-line overlay files in argv order.
    pub fn overlay_paths(&self) -> &[PathBuf] {
        &self.overlay_paths
    }

    /// Launch-time `DSH_TELEMETRY_DISABLED` value (`None` when unset).
    pub fn telemetry_disabled_env(&self) -> Option<&str> {
        self.telemetry_disabled_env.as_deref()
    }

    /// Launch-time `DSH_TELEMETRY_MODE` value (`None` when unset).
    pub fn telemetry_mode_env(&self) -> Option<&str> {
        self.telemetry_mode_env.as_deref()
    }
}

fn validate_required_str(
    field: &str,
    value: &str,
    max_bytes: usize,
    location: &'static str,
) -> Result<(), ConfigEditorError> {
    if value.trim().is_empty() {
        return Err(ConfigEditorError::empty_field(field, location));
    }
    validate_bounded_str(field, value, max_bytes, location)
}

fn validate_bounded_str(
    field: &str,
    value: &str,
    max_bytes: usize,
    location: &'static str,
) -> Result<(), ConfigEditorError> {
    if value.len() > max_bytes {
        return Err(ConfigEditorError::input_too_large(
            field,
            value.len(),
            max_bytes,
            location,
        ));
    }
    if value.as_bytes().contains(&0) {
        return Err(ConfigEditorError::contains_nul(field, location));
    }
    Ok(())
}

fn validate_required_path(
    field: &str,
    path: &Path,
    max_bytes: usize,
    location: &'static str,
) -> Result<(), ConfigEditorError> {
    let raw = path.as_os_str();
    if raw.is_empty() || path.to_str().is_some_and(|s| s.trim().is_empty()) {
        return Err(ConfigEditorError::empty_field(field, location));
    }
    validate_bounded_path(field, path, max_bytes, location)
}

fn validate_bounded_path(
    field: &str,
    path: &Path,
    max_bytes: usize,
    location: &'static str,
) -> Result<(), ConfigEditorError> {
    let raw = path.as_os_str();
    let len = raw.len();
    if len > max_bytes {
        return Err(ConfigEditorError::input_too_large(
            field, len, max_bytes, location,
        ));
    }
    if path.to_string_lossy().as_bytes().contains(&0) {
        return Err(ConfigEditorError::contains_nul(field, location));
    }
    Ok(())
}
