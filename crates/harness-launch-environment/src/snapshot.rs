//! Immutable three-layer launch-time environment snapshot (`process` >
//! `project-env` > `user-env`), platform-injected name folding, Cordis context
//! lookup helper, and SSH launch detection.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/util/launch-environment/src/index.ts:14-18`
//!     (`LaunchEnvironmentSource`, canonical `SOURCE_ORDER`)
//!   - `upstream/dsh/packages/util/launch-environment/src/index.ts:21-28`
//!     (`LaunchEnvironmentEntry`)
//!   - `upstream/dsh/packages/util/launch-environment/src/index.ts:37-52`
//!     (`LaunchEnvironmentSnapshot`: `get`, `getFrom`)
//!   - `upstream/dsh/packages/util/launch-environment/src/index.ts:59-62`
//!     (`lookupKey`: Windows case-folding vs POSIX exact match)
//!   - `upstream/dsh/packages/util/launch-environment/src/index.ts:65-101`
//!     (`LaunchEnvironmentLayerInput`, `createLaunchEnvironmentSnapshot` copy +
//!     `Map.set` replacement per source)
//!   - `upstream/dsh/packages/util/launch-environment/src/index.ts:104-116`
//!     (`DSH_LAUNCH_ENVIRONMENT_KEY`, `launchEnvironmentOf`)
//!   - `upstream/dsh/packages/util/launch-environment/src/index.ts:122-127`
//!     (`launchedThroughSsh`: non-empty `SSH_CONNECTION`/`SSH_TTY` in `process` layer only)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/effects.txt:5-23` & Invariant #3 (zero ambient
//!     `std::env` or `process.platform` reads; `LaunchPlatform` and `process`
//!     layer entries are explicitly injected)
//!   - `upstream/blood-guide/style.txt:36-46` & `traps.txt:19-28` (closed enums,
//!     Bar v2 limits, checked arithmetic, redacted `Debug` that never prints
//!     secret values, raw variable names, or raw paths)

use std::collections::BTreeMap;
use std::fmt;
use std::str::FromStr;
use std::sync::Arc;

use harness_cordis::{Context, Service};

use crate::error::{LaunchEnvironmentError, LaunchEnvironmentErrorCode};

/// Cordis context slot the launcher fills with this run's snapshot
/// (`launch-environment/src/index.ts:104`).
pub const DSH_LAUNCH_ENVIRONMENT_KEY: &str = "launchEnvironment";

/// Bar v2 default maximum number of input layers accepted by snapshot construction.
pub const DEFAULT_MAX_LAYERS: usize = 32;

/// Bar v2 default maximum number of entries accepted in a single layer.
pub const DEFAULT_MAX_ENTRIES_PER_LAYER: usize = 4_096;

/// Bar v2 default maximum UTF-8 byte length of a variable name.
pub const DEFAULT_MAX_NAME_BYTES: usize = 4_096;

/// Bar v2 default maximum UTF-8 byte length of a variable value.
pub const DEFAULT_MAX_VALUE_BYTES: usize = 65_536;

/// Bar v2 default maximum UTF-8 byte length of an optional layer file path.
pub const DEFAULT_MAX_PATH_BYTES: usize = 4_096;

/// Bar v2 default maximum total UTF-8 byte budget (names + values + paths) stored
/// across all layers of one snapshot.
pub const DEFAULT_MAX_TOTAL_BYTES: usize = 4 * 1024 * 1024;

/// Bar v2 default maximum UTF-8 byte length of a raw `.env` file text input.
pub const DEFAULT_MAX_DOTENV_BYTES: usize = 262_144;

/// Bar v2 bounds enforced when parsing `.env` text and building snapshots.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LaunchEnvironmentLimits {
    /// Maximum number of input layers accepted by [`create_launch_environment_snapshot_with_limits`].
    pub max_layers: usize,
    /// Maximum number of entries in any single layer.
    pub max_entries_per_layer: usize,
    /// Maximum UTF-8 byte length of any variable name.
    pub max_name_bytes: usize,
    /// Maximum UTF-8 byte length of any variable value.
    pub max_value_bytes: usize,
    /// Maximum UTF-8 byte length of any optional layer file path.
    pub max_path_bytes: usize,
    /// Maximum total UTF-8 bytes stored across all layers of one snapshot.
    pub max_total_bytes: usize,
    /// Maximum UTF-8 byte length of one `.env` file text input.
    pub max_dotenv_bytes: usize,
}

impl Default for LaunchEnvironmentLimits {
    fn default() -> Self {
        Self {
            max_layers: DEFAULT_MAX_LAYERS,
            max_entries_per_layer: DEFAULT_MAX_ENTRIES_PER_LAYER,
            max_name_bytes: DEFAULT_MAX_NAME_BYTES,
            max_value_bytes: DEFAULT_MAX_VALUE_BYTES,
            max_path_bytes: DEFAULT_MAX_PATH_BYTES,
            max_total_bytes: DEFAULT_MAX_TOTAL_BYTES,
            max_dotenv_bytes: DEFAULT_MAX_DOTENV_BYTES,
        }
    }
}

impl LaunchEnvironmentLimits {
    /// Verify all limits are strictly positive.
    pub fn validate(&self, location: &'static str) -> Result<(), LaunchEnvironmentError> {
        if self.max_layers == 0
            || self.max_entries_per_layer == 0
            || self.max_name_bytes == 0
            || self.max_value_bytes == 0
            || self.max_path_bytes == 0
            || self.max_total_bytes == 0
            || self.max_dotenv_bytes == 0
        {
            return Err(LaunchEnvironmentError::new(
                LaunchEnvironmentErrorCode::InvalidInput,
                "all LaunchEnvironmentLimits fields > 0",
                format!(
                    "max_layers={}, max_entries_per_layer={}, max_name_bytes={}, max_value_bytes={}, max_path_bytes={}, max_total_bytes={}, max_dotenv_bytes={}",
                    self.max_layers,
                    self.max_entries_per_layer,
                    self.max_name_bytes,
                    self.max_value_bytes,
                    self.max_path_bytes,
                    self.max_total_bytes,
                    self.max_dotenv_bytes,
                ),
                location,
                "configure strictly positive LaunchEnvironmentLimits values",
            ));
        }
        Ok(())
    }
}

/// Which layer supplied a launch-environment value, in canonical trust order
/// (`launch-environment/src/index.ts:14-18`): `process` > `project-env` > `user-env`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LaunchEnvironmentSource {
    /// Inherited process environment (`'process'`). Most trusted; never carries a file path.
    Process,
    /// Invoking directory's `.env` (`'project-env'`).
    ProjectEnv,
    /// Harness home's `.env` (`'user-env'`). Least trusted.
    UserEnv,
}

/// Canonical trust order of launch environment layers, most trusted first
/// (`launch-environment/src/index.ts:18`).
pub const SOURCE_ORDER: [LaunchEnvironmentSource; 3] = [
    LaunchEnvironmentSource::Process,
    LaunchEnvironmentSource::ProjectEnv,
    LaunchEnvironmentSource::UserEnv,
];

impl LaunchEnvironmentSource {
    /// Canonical trust order (`process`, `project-env`, `user-env`).
    pub const ALL: [Self; 3] = SOURCE_ORDER;

    /// Stable upstream wire identifier.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Process => "process",
            Self::ProjectEnv => "project-env",
            Self::UserEnv => "user-env",
        }
    }

    /// Parse one upstream wire identifier.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "process" => Some(Self::Process),
            "project-env" => Some(Self::ProjectEnv),
            "user-env" => Some(Self::UserEnv),
            _ => None,
        }
    }
}

impl fmt::Display for LaunchEnvironmentSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for LaunchEnvironmentSource {
    type Err = LaunchEnvironmentError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s).ok_or_else(|| {
            LaunchEnvironmentError::new(
                LaunchEnvironmentErrorCode::InvalidInput,
                "one of process, project-env, user-env",
                format!("raw_len={}", s.len()),
                "harness-launch-environment::LaunchEnvironmentSource::from_str (launch-environment/src/index.ts:15)",
                "supply a valid LaunchEnvironmentSource wire string",
            )
        })
    }
}

/// Explicitly injected OS platform controlling environment variable name folding
/// (`launch-environment/src/index.ts:59-62`).
///
/// Never reads `process.platform` or `cfg!` implicitly so callers and SimHost
/// tests control platform semantics deterministically (Invariant #3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LaunchPlatform {
    /// POSIX platforms (`linux`, `darwin`, etc.): exact case-sensitive variable names.
    Posix,
    /// Windows (`win32`): case-insensitive variable names folded with `.to_uppercase()`.
    Win32,
}

impl LaunchPlatform {
    /// Stable identifier string.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Posix => "posix",
            Self::Win32 => "win32",
        }
    }

    /// Parse one platform identifier (`"posix"` or `"win32"`).
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "posix" => Some(Self::Posix),
            "win32" => Some(Self::Win32),
            _ => None,
        }
    }

    /// Map a Node-style `process.platform` identifier (`"win32"` -> [`Self::Win32`],
    /// non-empty other identifiers -> [`Self::Posix`]).
    pub fn from_process_platform(raw: &str) -> Result<Self, LaunchEnvironmentError> {
        if raw.is_empty() || raw.len() > 64 {
            return Err(LaunchEnvironmentError::new(
                LaunchEnvironmentErrorCode::InvalidInput,
                "non-empty platform identifier (<= 64 bytes)",
                format!("raw_len={}", raw.len()),
                "harness-launch-environment::LaunchPlatform::from_process_platform (launch-environment/src/index.ts:61)",
                "supply a valid platform string such as \"linux\", \"darwin\", or \"win32\"",
            ));
        }
        if raw == "win32" {
            Ok(Self::Win32)
        } else {
            Ok(Self::Posix)
        }
    }
}

impl fmt::Display for LaunchPlatform {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for LaunchPlatform {
    type Err = LaunchEnvironmentError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s).ok_or_else(|| {
            LaunchEnvironmentError::new(
                LaunchEnvironmentErrorCode::InvalidInput,
                "one of posix, win32",
                format!("raw_len={}", s.len()),
                "harness-launch-environment::LaunchPlatform::from_str (launch-environment/src/index.ts:61)",
                "supply \"posix\" or \"win32\"",
            )
        })
    }
}

/// Compute the normalized map key for `name` under `platform`
/// (`launch-environment/src/index.ts:59-62`).
pub(crate) fn lookup_key(name: &str, platform: LaunchPlatform) -> String {
    match platform {
        LaunchPlatform::Win32 => name.to_uppercase(),
        LaunchPlatform::Posix => name.to_string(),
    }
}

/// One resolved environment variable and the layer that supplied it
/// (`launch-environment/src/index.ts:21-28`).
///
/// `value` may be empty (`""`); each consumer decides whether empty counts as
/// configured. `path` is always `None` for [`LaunchEnvironmentSource::Process`].
///
/// `Debug` redacts `value` and `path` to byte lengths only — secret values and
/// raw filesystem paths never enter `Debug`. Intentionally omits `Display`.
#[derive(Clone, PartialEq, Eq)]
pub struct LaunchEnvironmentEntry {
    /// Raw value supplied by the winning layer (may be empty).
    pub value: String,
    /// Layer that supplied this value.
    pub source: LaunchEnvironmentSource,
    /// Optional path of the `.env` file that supplied this value; always `None` for `Process`.
    pub path: Option<String>,
}

impl fmt::Debug for LaunchEnvironmentEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LaunchEnvironmentEntry")
            .field("source", &self.source)
            .field("value_bytes", &self.value.len())
            .field("path_bytes", &self.path.as_ref().map(String::len))
            .finish()
    }
}

/// One layer's raw contents passed into [`create_launch_environment_snapshot`]
/// (`launch-environment/src/index.ts:65-70`).
///
/// `values` preserves entry order so Windows case-folding resolves in-layer
/// collisions deterministically (later entry wins, matching JS `Object.entries`
/// -> `new Map(...)`).
///
/// `Debug` prints only `source`, `path_bytes`, and `entry_count` — never values,
/// raw variable names, or raw paths.
#[derive(Clone, PartialEq, Eq)]
pub struct LaunchEnvironmentLayerInput {
    /// Layer identity.
    pub source: LaunchEnvironmentSource,
    /// Optional file path behind this layer; must be `None` for `Process`.
    pub path: Option<String>,
    /// Ordered `(name, value)` pairs supplied by this layer.
    pub values: Vec<(String, String)>,
}

impl LaunchEnvironmentLayerInput {
    /// Construct a `Process` layer input (`path = None`) from an ordered pair iterator.
    pub fn process<I, K, V>(entries: I) -> Self
    where
        I: IntoIterator<Item = (K, V)>,
        K: Into<String>,
        V: Into<String>,
    {
        Self {
            source: LaunchEnvironmentSource::Process,
            path: None,
            values: entries
                .into_iter()
                .map(|(k, v)| (k.into(), v.into()))
                .collect(),
        }
    }

    /// Construct a layer input from any `source`, optional `path`, and `(name, value)` iterator.
    pub fn new<I, K, V>(
        source: LaunchEnvironmentSource,
        path: Option<String>,
        entries: I,
    ) -> Self
    where
        I: IntoIterator<Item = (K, V)>,
        K: Into<String>,
        V: Into<String>,
    {
        Self {
            source,
            path,
            values: entries
                .into_iter()
                .map(|(k, v)| (k.into(), v.into()))
                .collect(),
        }
    }

    /// Construct a layer input by cloning a `BTreeMap<String, String>`.
    pub fn from_map(
        source: LaunchEnvironmentSource,
        path: Option<String>,
        values: &BTreeMap<String, String>,
    ) -> Self {
        Self {
            source,
            path,
            values: values
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect(),
        }
    }
}

impl fmt::Debug for LaunchEnvironmentLayerInput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LaunchEnvironmentLayerInput")
            .field("source", &self.source)
            .field("path_bytes", &self.path.as_ref().map(String::len))
            .field("entry_count", &self.values.len())
            .finish()
    }
}

#[derive(Clone, PartialEq, Eq)]
struct StoredLayer {
    path: Option<String>,
    values: BTreeMap<String, String>,
    byte_len: usize,
}

/// Frozen, immutable environment snapshot of one launch
/// (`launch-environment/src/index.ts:37-101`).
///
/// Constructed via [`create_launch_environment_snapshot`] or
/// [`crate::build_layered_launch_environment`]. Copies all layer contents at
/// construction so later mutations to caller inputs can never change it.
///
/// `Debug` prints only `platform`, `layer_count`, per-layer `(source, entry_count)`,
/// and `total_bytes` — never secret values, raw variable names, or raw paths.
#[derive(Clone, PartialEq, Eq)]
pub struct LaunchEnvironmentSnapshot {
    platform: LaunchPlatform,
    layers: BTreeMap<LaunchEnvironmentSource, StoredLayer>,
    total_bytes: usize,
}

impl fmt::Debug for LaunchEnvironmentSnapshot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let layer_counts: Vec<(LaunchEnvironmentSource, usize)> = self
            .layers
            .iter()
            .map(|(source, layer)| (*source, layer.values.len()))
            .collect();
        f.debug_struct("LaunchEnvironmentSnapshot")
            .field("platform", &self.platform)
            .field("layer_count", &self.layers.len())
            .field("layers", &layer_counts)
            .field("total_bytes", &self.total_bytes)
            .finish()
    }
}

impl Service for LaunchEnvironmentSnapshot {
    fn name(&self) -> &str {
        DSH_LAUNCH_ENVIRONMENT_KEY
    }

    fn check(&self) -> bool {
        true
    }
}

impl LaunchEnvironmentSnapshot {
    /// Construct an empty snapshot for `platform`.
    pub fn empty(platform: LaunchPlatform) -> Self {
        Self {
            platform,
            layers: BTreeMap::new(),
            total_bytes: 0,
        }
    }

    /// Configured platform used for variable name folding.
    pub fn platform(&self) -> LaunchPlatform {
        self.platform
    }

    /// Number of distinct layers currently stored (`0..=3`).
    pub fn layer_count(&self) -> usize {
        self.layers.len()
    }

    /// Number of entries stored in `source` (`0` when the layer is absent).
    pub fn layer_entry_count(&self, source: LaunchEnvironmentSource) -> usize {
        self.layers.get(&source).map_or(0, |l| l.values.len())
    }

    /// Total UTF-8 bytes stored across all layers (keys + values + paths).
    pub fn total_bytes(&self) -> usize {
        self.total_bytes
    }

    /// Resolve `name` across every layer in canonical trust order
    /// (`process` > `project-env` > `user-env`)
    /// (`launch-environment/src/index.ts:42,98`).
    pub fn get(&self, name: &str) -> Option<LaunchEnvironmentEntry> {
        self.get_from(name, &SOURCE_ORDER)
    }

    /// Resolve `name` only from `sources`, preserving canonical trust order
    /// regardless of the order of `sources` (`launch-environment/src/index.ts:49,88-96`).
    ///
    /// Layers not listed in `sources` are unreachable; an empty `sources` slice
    /// always returns `None`.
    pub fn get_from(
        &self,
        name: &str,
        sources: &[LaunchEnvironmentSource],
    ) -> Option<LaunchEnvironmentEntry> {
        if name.is_empty() || sources.is_empty() {
            return None;
        }
        let key = lookup_key(name, self.platform);
        for source in SOURCE_ORDER {
            if !sources.contains(&source) {
                continue;
            }
            let Some(layer) = self.layers.get(&source) else {
                continue;
            };
            let Some(value) = layer.values.get(&key) else {
                continue;
            };
            return Some(LaunchEnvironmentEntry {
                value: value.clone(),
                source,
                path: layer.path.clone(),
            });
        }
        None
    }

    /// Detect SSH from non-empty `SSH_CONNECTION` or `SSH_TTY` in the `process`
    /// layer only (`launch-environment/src/index.ts:122-127`).
    pub fn launched_through_ssh(&self) -> bool {
        launched_through_ssh(self)
    }
}

/// Build an immutable [`LaunchEnvironmentSnapshot`] using default Bar v2 limits
/// (`launch-environment/src/index.ts:78-101`).
///
/// - Copies all inputs so later caller mutations cannot affect the snapshot.
/// - Layers may be passed in any order; lookups always follow canonical trust
///   order (`process` > `project-env` > `user-env`).
/// - Duplicate layers with the same `source` replace the earlier layer
///   wholesale (matching upstream `bySource.set(layer.source, ...)`).
/// - `Process` layers must have `path == None`.
pub fn create_launch_environment_snapshot(
    layers: &[LaunchEnvironmentLayerInput],
    platform: LaunchPlatform,
) -> Result<LaunchEnvironmentSnapshot, LaunchEnvironmentError> {
    create_launch_environment_snapshot_with_limits(
        layers,
        platform,
        LaunchEnvironmentLimits::default(),
    )
}

/// Same as [`create_launch_environment_snapshot`] with explicit Bar v2
/// [`LaunchEnvironmentLimits`].
pub fn create_launch_environment_snapshot_with_limits(
    layers: &[LaunchEnvironmentLayerInput],
    platform: LaunchPlatform,
    limits: LaunchEnvironmentLimits,
) -> Result<LaunchEnvironmentSnapshot, LaunchEnvironmentError> {
    const LOC: &str = "harness-launch-environment::create_launch_environment_snapshot (launch-environment/src/index.ts:78-101)";
    limits.validate(LOC)?;

    if layers.len() > limits.max_layers {
        return Err(LaunchEnvironmentError::new(
            LaunchEnvironmentErrorCode::LimitExceeded,
            format!("layer count <= {}", limits.max_layers),
            format!("layer_count={}", layers.len()),
            LOC,
            "pass at most max_layers layers when constructing a LaunchEnvironmentSnapshot",
        ));
    }

    let mut by_source: BTreeMap<LaunchEnvironmentSource, StoredLayer> = BTreeMap::new();

    for layer in layers {
        if layer.source == LaunchEnvironmentSource::Process && layer.path.is_some() {
            return Err(LaunchEnvironmentError::new(
                LaunchEnvironmentErrorCode::InvalidLayer,
                "process layer with path=None",
                format!(
                    "source=process, path_bytes={}",
                    layer.path.as_ref().map_or(0, String::len)
                ),
                LOC,
                "omit path on the process layer",
            ));
        }

        if let Some(ref p) = layer.path {
            validate_layer_path(p, limits.max_path_bytes, LOC)?;
        }

        if layer.values.len() > limits.max_entries_per_layer {
            return Err(LaunchEnvironmentError::new(
                LaunchEnvironmentErrorCode::LimitExceeded,
                format!("entries per layer <= {}", limits.max_entries_per_layer),
                format!("source={}, entry_count={}", layer.source, layer.values.len()),
                LOC,
                "reduce layer entries within max_entries_per_layer",
            ));
        }

        let mut stored_values: BTreeMap<String, String> = BTreeMap::new();
        let mut layer_bytes: usize = layer.path.as_ref().map_or(0, String::len);
        if layer_bytes > limits.max_total_bytes {
            return Err(LaunchEnvironmentError::new(
                LaunchEnvironmentErrorCode::LimitExceeded,
                format!("total snapshot bytes <= {}", limits.max_total_bytes),
                format!("layer_bytes={layer_bytes}"),
                LOC,
                "keep layer path and entries within max_total_bytes",
            ));
        }

        for (raw_name, raw_value) in &layer.values {
            validate_entry_pair(
                raw_name,
                raw_value,
                limits.max_name_bytes,
                limits.max_value_bytes,
                LOC,
            )?;

            let key = lookup_key(raw_name, platform);
            if key.len() > limits.max_name_bytes {
                return Err(LaunchEnvironmentError::new(
                    LaunchEnvironmentErrorCode::InputTooLarge,
                    format!("folded variable name <= {} bytes", limits.max_name_bytes),
                    format!("folded_name_bytes={}", key.len()),
                    LOC,
                    "keep variable name length within max_name_bytes",
                ));
            }

            if let Some(prev_val) = stored_values.get(&key) {
                layer_bytes = layer_bytes.saturating_sub(prev_val.len());
                layer_bytes = checked_add_bytes(
                    layer_bytes,
                    raw_value.len(),
                    limits.max_total_bytes,
                    LOC,
                )?;
            } else {
                let entry_bytes =
                    checked_add_bytes(key.len(), raw_value.len(), limits.max_total_bytes, LOC)?;
                layer_bytes =
                    checked_add_bytes(layer_bytes, entry_bytes, limits.max_total_bytes, LOC)?;
            }
            stored_values.insert(key, raw_value.clone());
        }

        // Upstream `bySource.set(layer.source, ...)` replaces any earlier layer
        // of the same source wholesale (`index.ts:83`).
        by_source.insert(
            layer.source,
            StoredLayer {
                path: layer.path.clone(),
                values: stored_values,
                byte_len: layer_bytes,
            },
        );
    }

    let mut total_bytes: usize = 0;
    for layer in by_source.values() {
        total_bytes = checked_add_bytes(total_bytes, layer.byte_len, limits.max_total_bytes, LOC)?;
    }

    Ok(LaunchEnvironmentSnapshot {
        platform,
        layers: by_source,
        total_bytes,
    })
}

/// Return the launcher's snapshot from `ctx` (`DSH_LAUNCH_ENVIRONMENT_KEY`), or
/// build a single-layer `process` snapshot from the caller-injected
/// `fallback_process` map when no snapshot was mounted
/// (`launch-environment/src/index.ts:112-116`).
///
/// Unlike upstream TypeScript, this never reads ambient `std::env::vars()`
/// (Invariant #3).
pub fn launch_environment_of(
    ctx: &Context,
    fallback_process: &BTreeMap<String, String>,
    platform: LaunchPlatform,
) -> Result<Arc<LaunchEnvironmentSnapshot>, LaunchEnvironmentError> {
    if let Ok(Some(snapshot)) =
        ctx.get::<LaunchEnvironmentSnapshot>(DSH_LAUNCH_ENVIRONMENT_KEY, false)
    {
        return Ok(snapshot);
    }
    let layer = LaunchEnvironmentLayerInput::from_map(
        LaunchEnvironmentSource::Process,
        None,
        fallback_process,
    );
    let snapshot = create_launch_environment_snapshot(&[layer], platform)?;
    Ok(Arc::new(snapshot))
}

/// Detect SSH from non-empty `SSH_CONNECTION` or `SSH_TTY` inherited at launch
/// (`launch-environment/src/index.ts:122-127`).
///
/// Project and user `.env` values never establish an SSH session.
pub fn launched_through_ssh(environment: &LaunchEnvironmentSnapshot) -> bool {
    ["SSH_CONNECTION", "SSH_TTY"].iter().any(|name| {
        environment
            .get_from(name, &[LaunchEnvironmentSource::Process])
            .is_some_and(|entry| !entry.value.is_empty())
    })
}

pub(crate) fn validate_layer_path(
    path: &str,
    max_path_bytes: usize,
    location: &'static str,
) -> Result<(), LaunchEnvironmentError> {
    if path.is_empty() {
        return Err(LaunchEnvironmentError::new(
            LaunchEnvironmentErrorCode::InvalidLayer,
            "non-empty layer path",
            "path_bytes=0",
            location,
            "omit path or supply a non-empty path",
        ));
    }
    if path.as_bytes().contains(&0) {
        return Err(LaunchEnvironmentError::new(
            LaunchEnvironmentErrorCode::InvalidInput,
            "layer path without NUL bytes",
            format!("path_bytes={}", path.len()),
            location,
            "remove NUL bytes from the layer path",
        ));
    }
    if path.len() > max_path_bytes {
        return Err(LaunchEnvironmentError::new(
            LaunchEnvironmentErrorCode::InputTooLarge,
            format!("layer path <= {max_path_bytes} bytes"),
            format!("path_bytes={}", path.len()),
            location,
            "keep layer path within max_path_bytes",
        ));
    }
    Ok(())
}

pub(crate) fn validate_entry_pair(
    name: &str,
    value: &str,
    max_name_bytes: usize,
    max_value_bytes: usize,
    location: &'static str,
) -> Result<(), LaunchEnvironmentError> {
    if name.is_empty() {
        return Err(LaunchEnvironmentError::new(
            LaunchEnvironmentErrorCode::InvalidInput,
            "non-empty environment variable name",
            "name_bytes=0",
            location,
            "omit empty variable names",
        ));
    }
    if name.as_bytes().contains(&0) {
        return Err(LaunchEnvironmentError::new(
            LaunchEnvironmentErrorCode::InvalidInput,
            "environment variable name without NUL bytes",
            format!("name_bytes={}", name.len()),
            location,
            "remove NUL bytes from environment variable names",
        ));
    }
    if name.len() > max_name_bytes {
        return Err(LaunchEnvironmentError::new(
            LaunchEnvironmentErrorCode::InputTooLarge,
            format!("variable name <= {max_name_bytes} bytes"),
            format!("name_bytes={}", name.len()),
            location,
            "keep variable name length within max_name_bytes",
        ));
    }
    if value.as_bytes().contains(&0) {
        return Err(LaunchEnvironmentError::new(
            LaunchEnvironmentErrorCode::InvalidInput,
            "environment variable value without NUL bytes",
            format!("name_bytes={}, value_bytes={}", name.len(), value.len()),
            location,
            "remove NUL bytes from environment variable values",
        ));
    }
    if value.len() > max_value_bytes {
        return Err(LaunchEnvironmentError::new(
            LaunchEnvironmentErrorCode::InputTooLarge,
            format!("variable value <= {max_value_bytes} bytes"),
            format!("name_bytes={}, value_bytes={}", name.len(), value.len()),
            location,
            "keep variable value length within max_value_bytes",
        ));
    }
    Ok(())
}

pub(crate) fn checked_add_bytes(
    current: usize,
    delta: usize,
    limit: usize,
    location: &'static str,
) -> Result<usize, LaunchEnvironmentError> {
    let next = current.checked_add(delta).ok_or_else(|| {
        LaunchEnvironmentError::new(
            LaunchEnvironmentErrorCode::LimitExceeded,
            format!("total bytes <= {limit}"),
            "total_bytes=overflow",
            location,
            "stay within max_total_bytes",
        )
    })?;
    if next > limit {
        return Err(LaunchEnvironmentError::new(
            LaunchEnvironmentErrorCode::LimitExceeded,
            format!("total bytes <= {limit}"),
            format!("total_bytes={next}"),
            location,
            "stay within max_total_bytes",
        ));
    }
    Ok(next)
}
