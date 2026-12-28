//! Process-local dynamic Plugin registry, opaque identity mints, approval bookkeeping,
//! source-free projections, and pending approval request index
//! (`upstream/dsh/packages/extensions/cordis-host-runner/src/registry.ts:1-277` and pure
//! define/undefine/reference/inspection logic from `src/index.ts:171-244,507-652,801-835`).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use harness_types::SessionId;

use crate::error::ExtensionsError;
use crate::types::{
    ApprovalRequestId, CordisDynamicPackageId, CordisDynamicPluginId, CordisDynamicPluginRunId,
    CordisDynamicRunMode, DynamicCordisActiveRunRef, DynamicCordisCodeSource,
    DynamicCordisInventoryPackage, DynamicCordisInventoryRow, DynamicCordisRunAttempt,
    DynamicCordisRunFailureReason, DynamicCordisUndefineFailureReason,
    DynamicCordisUndefineReceipt,
};

/// Maximum UTF-8 byte length for a plugin package `name` (`own-design` DoS cap).
pub const MAX_PLUGIN_NAME_BYTES: usize = 256;
/// Maximum UTF-8 byte length for a plugin package `purpose` (`own-design` DoS cap).
pub const MAX_PLUGIN_PURPOSE_BYTES: usize = 4_096;
/// Maximum UTF-8 byte length for each source half (`host` or `client`) (`own-design` DoS cap).
pub const MAX_CODE_HALF_BYTES: usize = 1_000_000;
/// Maximum immutable package versions stored on a single plugin (`own-design` DoS cap).
pub const MAX_PACKAGES_PER_PLUGIN: usize = 256;
/// Maximum concurrent plugins stored in one registry (`own-design` DoS cap).
pub const MAX_PLUGINS: usize = 1_024;
/// Maximum concurrent pending approval requests in one registry (`own-design` DoS cap).
pub const MAX_PENDING_APPROVALS: usize = 1_024;
/// Maximum byte length for a plugin ID prefix passed to `mint_plugin_id` (`own-design` DoS cap).
pub const MAX_PREFIX_BYTES: usize = 64;
/// Minimum ASCII letter count for strict `cordis_define` plugin prefix
/// (`upstream/dsh/packages/extensions/cordis-host-runner/src/index.ts:189`, `/^[a-z]{3,6}$/`).
pub const STRICT_PREFIX_MIN_LEN: usize = 3;
/// Maximum ASCII letter count for strict `cordis_define` plugin prefix
/// (`upstream/dsh/packages/extensions/cordis-host-runner/src/index.ts:189`, `/^[a-z]{3,6}$/`).
pub const STRICT_PREFIX_MAX_LEN: usize = 6;

/// Validate a lowercase semantic plugin ID prefix (`registry.ts:146-153`, `own-design` bounds).
///
/// Rules: non-empty, `<= MAX_PREFIX_BYTES`, ASCII lowercase `[a-z0-9-]`, no leading or trailing
/// hyphen. For strict upstream `cordis_define` parity (`/^[a-z]{3,6}$/`,
/// `cordis-host-runner/src/index.ts:188-190`), use [`validate_plugin_prefix_strict`].
pub fn validate_plugin_prefix(prefix: &str) -> Result<(), ExtensionsError> {
    let location =
        "harness-extensions::registry::validate_plugin_prefix (upstream: registry.ts:146-153)";
    if prefix.is_empty() {
        return Err(ExtensionsError::new(
            "EXT_INVALID_PREFIX",
            "non-empty lowercase semantic prefix [a-z0-9-]",
            "empty string",
            location,
            "provide a non-empty lowercase ASCII prefix such as \"demo\" or \"my-plugin\"",
        ));
    }
    if prefix.len() > MAX_PREFIX_BYTES {
        return Err(ExtensionsError::new(
            "EXT_PREFIX_TOO_LONG",
            format!("prefix <= {MAX_PREFIX_BYTES} bytes"),
            format!("{} bytes", prefix.len()),
            location,
            "shorten id_prefix to <= 64 bytes",
        ));
    }
    if prefix.starts_with('-') || prefix.ends_with('-') {
        return Err(ExtensionsError::new(
            "EXT_INVALID_PREFIX",
            "prefix without leading or trailing hyphen",
            "prefix starts or ends with '-'",
            location,
            "remove leading and trailing hyphens from id_prefix",
        ));
    }
    if !prefix
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    {
        return Err(ExtensionsError::new(
            "EXT_INVALID_PREFIX",
            "ASCII lowercase letters, digits, and hyphens [a-z0-9-]",
            "prefix contains disallowed characters",
            location,
            "use only lowercase ASCII letters, digits, and interior hyphens",
        ));
    }
    Ok(())
}

/// Strictly validate a `cordis_define` plugin ID prefix against upstream `/^[a-z]{3,6}$/`
/// (`upstream/dsh/packages/extensions/cordis-host-runner/src/index.ts:188-190`, batch15 A1).
///
/// Accepts ONLY 3 to 6 ASCII lowercase letters (`'a'..='z'`); rejects digits, hyphens, uppercase,
/// whitespace, non-ASCII, and lengths outside `3..=6`.
pub fn validate_plugin_prefix_strict(prefix: &str) -> Result<(), ExtensionsError> {
    let location = "harness-extensions::registry::validate_plugin_prefix_strict (upstream: cordis-host-runner/src/index.ts:188-190)";
    if !prefix.bytes().all(|b| b.is_ascii_lowercase()) {
        return Err(ExtensionsError::new(
            "EXT_INVALID_PREFIX",
            "3-6 lowercase ASCII letters [a-z]{3,6}",
            "prefix contains characters outside a-z",
            location,
            "use only 3 to 6 lowercase ASCII letters (a-z) without digits, hyphens, or uppercase",
        ));
    }
    let len = prefix.len();
    if !(STRICT_PREFIX_MIN_LEN..=STRICT_PREFIX_MAX_LEN).contains(&len) {
        return Err(ExtensionsError::new(
            "EXT_INVALID_PREFIX",
            format!("prefix length in {STRICT_PREFIX_MIN_LEN}..={STRICT_PREFIX_MAX_LEN} matching [a-z]{{3,6}}"),
            format!("{len} bytes"),
            location,
            "use 3 to 6 lowercase ASCII letters (a-z) such as \"demo\" or \"notes\"",
        ));
    }
    Ok(())
}

/// Target plugin selector for [`DynamicCordisDefineRequest`] (`registry.ts:81-83`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DynamicCordisDefineTarget {
    /// Mint a brand-new plugin ID from `id_prefix`.
    New {
        /// Validated lowercase semantic prefix.
        id_prefix: String,
    },
    /// Append a new immutable package version to an existing plugin owned by the same session.
    Existing {
        /// Existing stable plugin ID.
        plugin_id: CordisDynamicPluginId,
    },
}

/// Request accepted by [`DynamicCordisRegistry::define`] (`registry.ts:77-90`).
///
/// Manual `Debug` redacts `code` (shows presence and byte lengths only).
#[derive(Clone, PartialEq, Eq)]
pub struct DynamicCordisDefineRequest {
    /// Session that owns the plugin.
    pub session_id: SessionId,
    /// Create a plugin or append to an existing one.
    pub plugin: DynamicCordisDefineTarget,
    /// Package label.
    pub name: String,
    /// User-facing purpose.
    pub purpose: String,
    /// At least one non-empty source half.
    pub code: DynamicCordisCodeSource,
}

impl fmt::Debug for DynamicCordisDefineRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DynamicCordisDefineRequest")
            .field("session_id", &self.session_id)
            .field("plugin", &self.plugin)
            .field("name", &self.name)
            .field("purpose", &self.purpose)
            .field("code", &self.code)
            .finish()
    }
}

/// Successful [`DynamicCordisRegistry::define`] receipt (`registry.ts:93-100`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DynamicCordisDefineReceipt {
    /// Stable plugin identity.
    pub plugin_id: CordisDynamicPluginId,
    /// Newly minted immutable package version identity.
    pub package_id: CordisDynamicPackageId,
    /// Trimmed package label.
    pub name: String,
    /// Trimmed user-facing purpose.
    pub purpose: String,
    /// Whether this package contains Host code.
    pub has_host_half: bool,
    /// Whether this package contains Client code.
    pub has_client_half: bool,
}

/// One immutable package version stored on a plugin (`registry.ts:36-47`).
///
/// Manual `Debug` redacts `host_code` and `client_code` (shows presence and byte lengths only).
#[derive(Clone, PartialEq, Eq)]
pub struct DynamicCordisDefinition {
    /// Package identity.
    pub package_id: CordisDynamicPackageId,
    /// Package label.
    pub name: String,
    /// User-facing purpose.
    pub purpose: String,
    /// Host source body, if present.
    pub host_code: Option<String>,
    /// Client source body, if present.
    pub client_code: Option<String>,
}

impl DynamicCordisDefinition {
    /// Whether this package version contains Host source code.
    pub const fn has_host_half(&self) -> bool {
        self.host_code.is_some()
    }

    /// Whether this package version contains Client source code.
    pub const fn has_client_half(&self) -> bool {
        self.client_code.is_some()
    }

    /// Source-free inventory summary (`types.ts:218-229`).
    pub fn to_inventory_package(&self) -> DynamicCordisInventoryPackage {
        DynamicCordisInventoryPackage {
            package_id: self.package_id.clone(),
            name: self.name.clone(),
            purpose: self.purpose.clone(),
            has_host_half: self.has_host_half(),
            has_client_half: self.has_client_half(),
        }
    }
}

impl fmt::Debug for DynamicCordisDefinition {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DynamicCordisDefinition")
            .field("package_id", &self.package_id)
            .field("name", &self.name)
            .field("purpose", &self.purpose)
            .field("has_host", &self.host_code.is_some())
            .field(
                "host_bytes",
                &self.host_code.as_ref().map(String::len).unwrap_or(0),
            )
            .field("has_client", &self.client_code.is_some())
            .field(
                "client_bytes",
                &self.client_code.as_ref().map(String::len).unwrap_or(0),
            )
            .finish()
    }
}

/// Stable plugin instance containing immutable package versions (`registry.ts:50-65`).
///
/// Manual `Debug` never prints source code.
#[derive(Clone, PartialEq, Eq)]
pub struct DynamicCordisPlugin {
    /// Stable identity.
    pub plugin_id: CordisDynamicPluginId,
    /// Owning session.
    pub session_id: SessionId,
    /// Immutable package versions in define order.
    pub packages: Vec<DynamicCordisDefinition>,
    /// Client-bearing Packages individually authorized by the user.
    pub approved_client_packages: BTreeSet<CordisDynamicPackageId>,
    /// Whether one user decision authorized future Package versions of this Plugin.
    pub client_version_updates_approved: bool,
    /// Last successfully activated version.
    pub current_package_id: Option<CordisDynamicPackageId>,
    /// Failed or in-progress target version.
    pub next_package_id: Option<CordisDynamicPackageId>,
    /// Current active run summary, absent while stopped.
    pub active_run: Option<DynamicCordisActiveRunRef>,
    /// Latest activation attempt, including approval and diagnostic state.
    pub latest_run: Option<DynamicCordisRunAttempt>,
}

impl DynamicCordisPlugin {
    /// Look up an immutable package definition by ID.
    pub fn package(&self, package_id: &CordisDynamicPackageId) -> Option<&DynamicCordisDefinition> {
        self.packages.iter().find(|p| &p.package_id == package_id)
    }

    /// Whether activating `package_id` requires explicit user approval
    /// (`index.ts:305-306`, Invariant #2).
    ///
    /// - Host-only packages NEVER require client approval (`Ok(false)`).
    /// - Client-bearing packages require approval unless `package_id` is in
    ///   `approved_client_packages` OR `client_version_updates_approved` is true.
    pub fn requires_approval(
        &self,
        package_id: &CordisDynamicPackageId,
    ) -> Result<bool, ExtensionsError> {
        let Some(def) = self.package(package_id) else {
            return Err(ExtensionsError::new(
                "EXT_PACKAGE_NOT_FOUND",
                "existing package_id on plugin",
                format!(
                    "package \"{}\" not found on plugin \"{}\"",
                    package_id, self.plugin_id
                ),
                "harness-extensions::registry::DynamicCordisPlugin::requires_approval (upstream: index.ts:305-306)",
                "define the package first or pass a valid package_id",
            ));
        };
        if !def.has_client_half() {
            return Ok(false);
        }
        Ok(!self.client_version_updates_approved
            && !self.approved_client_packages.contains(package_id))
    }

    /// Source-free inventory row (`index.ts:512-529`).
    pub fn to_inventory_row(&self) -> DynamicCordisInventoryRow {
        DynamicCordisInventoryRow {
            plugin_id: self.plugin_id.clone(),
            agent_id: self.session_id.clone(),
            packages: self
                .packages
                .iter()
                .map(DynamicCordisDefinition::to_inventory_package)
                .collect(),
            current_package_id: self.current_package_id.clone(),
            next_package_id: self.next_package_id.clone(),
            active_run: self.active_run.clone(),
            latest_run: self.latest_run.clone(),
        }
    }
}

impl fmt::Debug for DynamicCordisPlugin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DynamicCordisPlugin")
            .field("plugin_id", &self.plugin_id)
            .field("session_id", &self.session_id)
            .field("packages", &self.packages)
            .field("approved_client_packages", &self.approved_client_packages)
            .field(
                "client_version_updates_approved",
                &self.client_version_updates_approved,
            )
            .field("current_package_id", &self.current_package_id)
            .field("next_package_id", &self.next_package_id)
            .field("active_run", &self.active_run)
            .field("latest_run", &self.latest_run)
            .finish()
    }
}

/// One suspended model-driven activation (`registry.ts:68-74`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DynamicCordisPendingRequest {
    /// Session whose model requested this activation.
    pub agent_id: SessionId,
    /// Stable plugin identity.
    pub plugin_id: CordisDynamicPluginId,
    /// Target immutable package version.
    pub package_id: CordisDynamicPackageId,
    /// Exact attempt identity.
    pub plugin_run_id: CordisDynamicPluginRunId,
    /// Explicit run/update intent.
    pub mode: CordisDynamicRunMode,
    /// Whether this request must wait for an explicit user decision.
    pub requires_approval: bool,
}

/// Source-free modification context for an explicit `@pluginId` reference (`registry.ts:103-112`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DynamicCordisReference {
    /// Stable plugin identity.
    pub plugin_id: CordisDynamicPluginId,
    /// Selected package version (`next_package_id ?? current_package_id ?? latest` when omitted).
    pub package_id: CordisDynamicPackageId,
    /// Package label.
    pub name: String,
    /// User-facing purpose.
    pub purpose: String,
    /// Last successfully activated version.
    pub current_package_id: Option<CordisDynamicPackageId>,
    /// Failed or in-progress target version.
    pub next_package_id: Option<CordisDynamicPackageId>,
    /// Active run pointer, if running.
    pub active_run: Option<DynamicCordisActiveRunRef>,
    /// Latest activation attempt, if any.
    pub latest_run: Option<DynamicCordisRunAttempt>,
}

/// Source-free Plugin summary returned by layered self inspection (`registry.ts:115-124`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DynamicCordisPluginInspection {
    /// Source-free reference metadata.
    pub reference: DynamicCordisReference,
    /// Immutable Package summaries in define order (source-free).
    pub packages: Vec<DynamicCordisInventoryPackage>,
}

/// Exact immutable Package metadata and source returned ONLY by explicit inspection
/// (`registry.ts:127-130`).
///
/// Manual `Debug` redacts `code` so printing or logging this struct never dumps source text.
#[derive(Clone, PartialEq, Eq)]
pub struct DynamicCordisPackageInspection {
    /// Source-free reference metadata for the inspected package.
    pub reference: DynamicCordisReference,
    /// Host and Client source bodies stored for this Package.
    pub code: DynamicCordisCodeSource,
}

impl fmt::Debug for DynamicCordisPackageInspection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DynamicCordisPackageInspection")
            .field("reference", &self.reference)
            .field("code", &self.code)
            .finish()
    }
}

/// Pure process-local dynamic plugin registry, identity mints, and pending approval index
/// (`registry.ts:133-277`).
#[derive(Clone)]
pub struct DynamicCordisRegistry {
    plugins: BTreeMap<CordisDynamicPluginId, DynamicCordisPlugin>,
    creation_order: Vec<CordisDynamicPluginId>,
    pending_requests: BTreeMap<ApprovalRequestId, DynamicCordisPendingRequest>,
    pending_order: Vec<ApprovalRequestId>,
    next_plugin: u64,
    next_package: u64,
    next_run: u64,
    next_approval: u64,
}

impl fmt::Debug for DynamicCordisRegistry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DynamicCordisRegistry")
            .field("plugin_count", &self.plugins.len())
            .field("pending_request_count", &self.pending_requests.len())
            .field("next_plugin", &self.next_plugin)
            .field("next_package", &self.next_package)
            .field("next_run", &self.next_run)
            .field("next_approval", &self.next_approval)
            .finish()
    }
}

impl Default for DynamicCordisRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl DynamicCordisRegistry {
    /// Create an empty registry with all counters starting at 1 (`registry.ts:136-139`).
    pub fn new() -> Self {
        Self {
            plugins: BTreeMap::new(),
            creation_order: Vec::new(),
            pending_requests: BTreeMap::new(),
            pending_order: Vec::new(),
            next_plugin: 1,
            next_package: 1,
            next_run: 1,
            next_approval: 1,
        }
    }

    #[cfg(test)]
    pub(crate) fn set_counters_for_test(
        &mut self,
        next_plugin: u64,
        next_package: u64,
        next_run: u64,
        next_approval: u64,
    ) {
        self.next_plugin = next_plugin;
        self.next_package = next_package;
        self.next_run = next_run;
        self.next_approval = next_approval;
    }

    /// Mint a process-unique semantic plugin ID `{prefix}-{N}`, skipping collisions with existing
    /// plugins (`registry.ts:146-151`). Uses checked arithmetic (overflow returns structured error).
    pub fn mint_plugin_id(&mut self, prefix: &str) -> Result<CordisDynamicPluginId, ExtensionsError> {
        validate_plugin_prefix(prefix)?;
        let mut cursor = self.next_plugin;
        loop {
            let next_after = cursor.checked_add(1).ok_or_else(|| {
                ExtensionsError::new(
                    "EXT_COUNTER_OVERFLOW",
                    "plugin ID counter < u64::MAX",
                    "plugin ID counter reached u64::MAX",
                    "harness-extensions::registry::DynamicCordisRegistry::mint_plugin_id (upstream: registry.ts:146-151)",
                    "create a new registry instance; counter cannot wrap",
                )
            })?;
            let candidate = CordisDynamicPluginId::new(format!("{prefix}-{cursor}"))?;
            cursor = next_after;
            if !self.plugins.contains_key(&candidate) {
                self.next_plugin = cursor;
                return Ok(candidate);
            }
        }
    }

    /// Mint an immutable package ID `pkg-{N}` (`registry.ts:157-159`).
    pub fn mint_package_id(&mut self) -> Result<CordisDynamicPackageId, ExtensionsError> {
        let current = self.next_package;
        let next = current.checked_add(1).ok_or_else(|| {
            ExtensionsError::new(
                "EXT_COUNTER_OVERFLOW",
                "package ID counter < u64::MAX",
                "package ID counter reached u64::MAX",
                "harness-extensions::registry::DynamicCordisRegistry::mint_package_id (upstream: registry.ts:157-159)",
                "create a new registry instance; counter cannot wrap",
            )
        })?;
        let id = CordisDynamicPackageId::new(format!("pkg-{current}"))?;
        self.next_package = next;
        Ok(id)
    }

    /// Mint an activation run ID `run-{N}` (`registry.ts:165-167`).
    pub fn mint_plugin_run_id(&mut self) -> Result<CordisDynamicPluginRunId, ExtensionsError> {
        let current = self.next_run;
        let next = current.checked_add(1).ok_or_else(|| {
            ExtensionsError::new(
                "EXT_COUNTER_OVERFLOW",
                "plugin run ID counter < u64::MAX",
                "plugin run ID counter reached u64::MAX",
                "harness-extensions::registry::DynamicCordisRegistry::mint_plugin_run_id (upstream: registry.ts:165-167)",
                "create a new registry instance; counter cannot wrap",
            )
        })?;
        let id = CordisDynamicPluginRunId::new(format!("run-{current}"))?;
        self.next_run = next;
        Ok(id)
    }

    /// Mint an approval request ID `approval-{N}` (`registry.ts:173-175`).
    pub fn mint_approval_request_id(&mut self) -> Result<ApprovalRequestId, ExtensionsError> {
        let current = self.next_approval;
        let next = current.checked_add(1).ok_or_else(|| {
            ExtensionsError::new(
                "EXT_COUNTER_OVERFLOW",
                "approval request ID counter < u64::MAX",
                "approval request ID counter reached u64::MAX",
                "harness-extensions::registry::DynamicCordisRegistry::mint_approval_request_id (upstream: registry.ts:173-175)",
                "create a new registry instance; counter cannot wrap",
            )
        })?;
        let id = ApprovalRequestId::new(format!("approval-{current}"))?;
        self.next_approval = next;
        Ok(id)
    }

    /// Define a new plugin's first immutable package or append a new immutable package version to
    /// an existing plugin owned by the same session (`index.ts:171-229`, `registry.ts:77-100`).
    ///
    /// Validation is atomic: a rejected call leaves registry state and counters unchanged.
    pub fn define(
        &mut self,
        request: DynamicCordisDefineRequest,
    ) -> Result<DynamicCordisDefineReceipt, ExtensionsError> {
        let location =
            "harness-extensions::registry::DynamicCordisRegistry::define (upstream: index.ts:171-229)";

        let name = request.name.trim();
        if name.is_empty() {
            return Err(ExtensionsError::new(
                "EXT_INVALID_DEFINE",
                "non-empty `name` after trim",
                "empty `name`",
                location,
                "provide a non-empty plugin package name",
            ));
        }
        if name.len() > MAX_PLUGIN_NAME_BYTES {
            return Err(ExtensionsError::new(
                "EXT_LIMIT_EXCEEDED",
                format!("`name` <= {MAX_PLUGIN_NAME_BYTES} bytes"),
                format!("{} bytes", name.len()),
                location,
                "shorten `name` to <= 256 bytes",
            ));
        }

        let purpose = request.purpose.trim();
        if purpose.is_empty() {
            return Err(ExtensionsError::new(
                "EXT_INVALID_DEFINE",
                "non-empty `purpose` after trim",
                "empty `purpose`",
                location,
                "provide a non-empty user-facing purpose",
            ));
        }
        if purpose.len() > MAX_PLUGIN_PURPOSE_BYTES {
            return Err(ExtensionsError::new(
                "EXT_LIMIT_EXCEEDED",
                format!("`purpose` <= {MAX_PLUGIN_PURPOSE_BYTES} bytes"),
                format!("{} bytes", purpose.len()),
                location,
                "shorten `purpose` to <= 4096 bytes",
            ));
        }

        let host_code = match request.code.host {
            Some(code) => {
                if code.trim().is_empty() {
                    return Err(ExtensionsError::new(
                        "EXT_INVALID_DEFINE",
                        "non-empty `code.host` when provided",
                        "empty `code.host`",
                        location,
                        "omit `code.host` or supply non-empty host source code",
                    ));
                }
                if code.len() > MAX_CODE_HALF_BYTES {
                    return Err(ExtensionsError::new(
                        "EXT_LIMIT_EXCEEDED",
                        format!("`code.host` <= {MAX_CODE_HALF_BYTES} bytes"),
                        format!("{} bytes", code.len()),
                        location,
                        "reduce `code.host` size to <= 1_000_000 bytes",
                    ));
                }
                Some(code)
            }
            None => None,
        };

        let client_code = match request.code.client {
            Some(code) => {
                if code.trim().is_empty() {
                    return Err(ExtensionsError::new(
                        "EXT_INVALID_DEFINE",
                        "non-empty `code.client` when provided",
                        "empty `code.client`",
                        location,
                        "omit `code.client` or supply non-empty client source code",
                    ));
                }
                if code.len() > MAX_CODE_HALF_BYTES {
                    return Err(ExtensionsError::new(
                        "EXT_LIMIT_EXCEEDED",
                        format!("`code.client` <= {MAX_CODE_HALF_BYTES} bytes"),
                        format!("{} bytes", code.len()),
                        location,
                        "reduce `code.client` size to <= 1_000_000 bytes",
                    ));
                }
                Some(code)
            }
            None => None,
        };

        if host_code.is_none() && client_code.is_none() {
            return Err(ExtensionsError::new(
                "EXT_INVALID_DEFINE",
                "at least one of `code.host` or `code.client`",
                "neither `code.host` nor `code.client` provided",
                location,
                "provide non-empty `code.host`, `code.client`, or both",
            ));
        }

        // Pre-check package counter before mutating plugin map so overflow leaves no partial state.
        if self.next_package.checked_add(1).is_none() {
            return Err(ExtensionsError::new(
                "EXT_COUNTER_OVERFLOW",
                "package ID counter < u64::MAX",
                "package ID counter reached u64::MAX",
                location,
                "create a new registry instance; counter cannot wrap",
            ));
        }

        let name_owned = name.to_owned();
        let purpose_owned = purpose.to_owned();

        match request.plugin {
            DynamicCordisDefineTarget::New { id_prefix } => {
                if self.plugins.len() >= MAX_PLUGINS {
                    return Err(ExtensionsError::new(
                        "EXT_LIMIT_EXCEEDED",
                        format!("plugin count < {MAX_PLUGINS}"),
                        format!("registry already holds {} plugins", self.plugins.len()),
                        location,
                        "undefine unused plugins before defining new ones",
                    ));
                }
                let trimmed_prefix = id_prefix.trim();
                let plugin_id = self.mint_plugin_id(trimmed_prefix)?;
                let package_id = self.mint_package_id()?;
                let definition = DynamicCordisDefinition {
                    package_id: package_id.clone(),
                    name: name_owned.clone(),
                    purpose: purpose_owned.clone(),
                    host_code,
                    client_code,
                };
                let has_host_half = definition.has_host_half();
                let has_client_half = definition.has_client_half();
                let plugin = DynamicCordisPlugin {
                    plugin_id: plugin_id.clone(),
                    session_id: request.session_id,
                    packages: vec![definition],
                    approved_client_packages: BTreeSet::new(),
                    client_version_updates_approved: false,
                    current_package_id: None,
                    next_package_id: None,
                    active_run: None,
                    latest_run: None,
                };
                self.creation_order.push(plugin_id.clone());
                self.plugins.insert(plugin_id.clone(), plugin);
                Ok(DynamicCordisDefineReceipt {
                    plugin_id,
                    package_id,
                    name: name_owned,
                    purpose: purpose_owned,
                    has_host_half,
                    has_client_half,
                })
            }
            DynamicCordisDefineTarget::Existing { plugin_id } => {
                let Some(existing) = self.plugins.get(&plugin_id) else {
                    return Err(missing_plugin_error(&plugin_id, location));
                };
                if existing.session_id != request.session_id {
                    return Err(ExtensionsError::new(
                        "EXT_CROSS_SESSION_DENIED",
                        format!("owning session for plugin \"{plugin_id}\""),
                        format!("caller session \"{}\"", request.session_id),
                        location,
                        "only the session that created a plugin may define new versions on it",
                    ));
                }
                if existing.packages.len() >= MAX_PACKAGES_PER_PLUGIN {
                    return Err(ExtensionsError::new(
                        "EXT_LIMIT_EXCEEDED",
                        format!("packages per plugin < {MAX_PACKAGES_PER_PLUGIN}"),
                        format!(
                            "plugin \"{}\" already has {} packages",
                            plugin_id,
                            existing.packages.len()
                        ),
                        location,
                        "undefine the plugin or start a new plugin instance",
                    ));
                }
                let package_id = self.mint_package_id()?;
                let definition = DynamicCordisDefinition {
                    package_id: package_id.clone(),
                    name: name_owned.clone(),
                    purpose: purpose_owned.clone(),
                    host_code,
                    client_code,
                };
                let has_host_half = definition.has_host_half();
                let has_client_half = definition.has_client_half();
                if let Some(plugin) = self.plugins.get_mut(&plugin_id) {
                    plugin.packages.push(definition);
                }
                Ok(DynamicCordisDefineReceipt {
                    plugin_id,
                    package_id,
                    name: name_owned,
                    purpose: purpose_owned,
                    has_host_half,
                    has_client_half,
                })
            }
        }
    }

    /// Add one pre-built plugin record under its stable ID (`registry.ts:181-183`).
    ///
    /// Rejects duplicate IDs and enforces `MAX_PLUGINS` fail-closed.
    pub fn add(&mut self, plugin: DynamicCordisPlugin) -> Result<(), ExtensionsError> {
        let location =
            "harness-extensions::registry::DynamicCordisRegistry::add (upstream: registry.ts:181-183)";
        if self.plugins.contains_key(&plugin.plugin_id) {
            return Err(ExtensionsError::new(
                "EXT_PLUGIN_EXISTS",
                "unique plugin_id",
                format!("plugin \"{}\" already exists", plugin.plugin_id),
                location,
                "use a distinct plugin_id or define a new package version",
            ));
        }
        if self.plugins.len() >= MAX_PLUGINS {
            return Err(ExtensionsError::new(
                "EXT_LIMIT_EXCEEDED",
                format!("plugin count < {MAX_PLUGINS}"),
                format!("registry already holds {} plugins", self.plugins.len()),
                location,
                "delete unused plugins before adding more",
            ));
        }
        if plugin.packages.len() > MAX_PACKAGES_PER_PLUGIN {
            return Err(ExtensionsError::new(
                "EXT_LIMIT_EXCEEDED",
                format!("packages per plugin <= {MAX_PACKAGES_PER_PLUGIN}"),
                format!("{} packages", plugin.packages.len()),
                location,
                "limit packages per plugin to <= 256",
            ));
        }
        self.creation_order.push(plugin.plugin_id.clone());
        self.plugins.insert(plugin.plugin_id.clone(), plugin);
        Ok(())
    }

    /// Read one plugin by ID (`registry.ts:190-192`).
    pub fn get(&self, id: &CordisDynamicPluginId) -> Option<&DynamicCordisPlugin> {
        self.plugins.get(id)
    }

    /// Read one plugin only if owned by `session_id` (`index.ts:1271-1274`).
    pub fn get_owned(
        &self,
        session_id: &SessionId,
        id: &CordisDynamicPluginId,
    ) -> Option<&DynamicCordisPlugin> {
        self.plugins.get(id).filter(|p| &p.session_id == session_id)
    }

    /// Delete one plugin and all its package versions (`registry.ts:199-201`).
    pub fn delete(&mut self, id: &CordisDynamicPluginId) -> bool {
        if self.plugins.remove(id).is_some() {
            self.creation_order.retain(|existing| existing != id);
            true
        } else {
            false
        }
    }

    /// Read all plugins in creation order (`registry.ts:207-209`).
    pub fn all(&self) -> Vec<&DynamicCordisPlugin> {
        self.creation_order
            .iter()
            .filter_map(|id| self.plugins.get(id))
            .collect()
    }

    /// Read one session's plugins in creation order (`registry.ts:216-218`).
    pub fn of_session(&self, session_id: &SessionId) -> Vec<&DynamicCordisPlugin> {
        self.all()
            .into_iter()
            .filter(|plugin| &plugin.session_id == session_id)
            .collect()
    }

    /// Source-free frame-wide inventory in creation order (`index.ts:512-529`).
    pub fn inventory(&self) -> Vec<DynamicCordisInventoryRow> {
        self.all()
            .into_iter()
            .map(DynamicCordisPlugin::to_inventory_row)
            .collect()
    }

    /// Source-free modification context for an explicit plugin reference (`index.ts:572-593`).
    ///
    /// When `package_id` is `None`, resolves `next_package_id ?? current_package_id ?? latest`.
    /// Cross-session access is rejected fail-closed.
    pub fn reference(
        &self,
        session_id: &SessionId,
        plugin_id: &CordisDynamicPluginId,
        package_id: Option<&CordisDynamicPackageId>,
    ) -> Result<DynamicCordisReference, ExtensionsError> {
        let location =
            "harness-extensions::registry::DynamicCordisRegistry::reference (upstream: index.ts:572-593)";
        let plugin = self.require_owned(session_id, plugin_id, location)?;
        let selected_id = match package_id {
            Some(pid) => pid,
            None => plugin
                .next_package_id
                .as_ref()
                .or(plugin.current_package_id.as_ref())
                .or_else(|| plugin.packages.last().map(|p| &p.package_id))
                .ok_or_else(|| {
                    ExtensionsError::new(
                        "EXT_NO_PACKAGES",
                        "plugin with at least one package",
                        format!("plugin \"{plugin_id}\" has no packages"),
                        location,
                        "define a package on the plugin first",
                    )
                })?,
        };
        let def = plugin.package(selected_id).ok_or_else(|| {
            ExtensionsError::new(
                "EXT_PACKAGE_NOT_FOUND",
                "existing package_id on plugin",
                format!("package \"{selected_id}\" does not exist on plugin \"{plugin_id}\""),
                location,
                "choose a package_id returned by define/inspection",
            )
        })?;
        Ok(DynamicCordisReference {
            plugin_id: plugin.plugin_id.clone(),
            package_id: def.package_id.clone(),
            name: def.name.clone(),
            purpose: def.purpose.clone(),
            current_package_id: plugin.current_package_id.clone(),
            next_package_id: plugin.next_package_id.clone(),
            active_run: plugin.active_run.clone(),
            latest_run: plugin.latest_run.clone(),
        })
    }

    /// Source-free layered inspection of one plugin with all package summaries in define order
    /// (`index.ts:609-623`).
    pub fn inspection(
        &self,
        session_id: &SessionId,
        plugin_id: &CordisDynamicPluginId,
    ) -> Result<DynamicCordisPluginInspection, ExtensionsError> {
        let location =
            "harness-extensions::registry::DynamicCordisRegistry::inspection (upstream: index.ts:609-623)";
        let plugin = self.require_owned(session_id, plugin_id, location)?;
        let reference = self.reference(session_id, plugin_id, None)?;
        let packages = plugin
            .packages
            .iter()
            .map(DynamicCordisDefinition::to_inventory_package)
            .collect();
        Ok(DynamicCordisPluginInspection {
            reference,
            packages,
        })
    }

    /// Explicit immutable package inspection returning source code (`index.ts:633-658`).
    ///
    /// This is the ONLY projection returning `host_code` / `client_code`, and its returned
    /// [`DynamicCordisPackageInspection`] still redacts source code in `Debug`.
    pub fn package_inspection(
        &self,
        session_id: &SessionId,
        plugin_id: &CordisDynamicPluginId,
        package_id: &CordisDynamicPackageId,
    ) -> Result<DynamicCordisPackageInspection, ExtensionsError> {
        let location = "harness-extensions::registry::DynamicCordisRegistry::package_inspection (upstream: index.ts:633-658)";
        let plugin = self.require_owned(session_id, plugin_id, location)?;
        let def = plugin.package(package_id).ok_or_else(|| {
            ExtensionsError::new(
                "EXT_PACKAGE_NOT_FOUND",
                "existing package_id on plugin",
                format!("package \"{package_id}\" does not exist on plugin \"{plugin_id}\""),
                location,
                "choose a package_id owned by this plugin",
            )
        })?;
        let reference = self.reference(session_id, plugin_id, Some(package_id))?;
        Ok(DynamicCordisPackageInspection {
            reference,
            code: DynamicCordisCodeSource {
                host: def.host_code.clone(),
                client: def.client_code.clone(),
            },
        })
    }

    /// Approve a client-bearing package version, optionally authorizing all future versions of
    /// this plugin (`index.ts:375-378`, `registry.ts:57-59`).
    pub fn approve_client_package(
        &mut self,
        session_id: &SessionId,
        plugin_id: &CordisDynamicPluginId,
        package_id: &CordisDynamicPackageId,
        approve_future_versions: bool,
    ) -> Result<(), ExtensionsError> {
        let location = "harness-extensions::registry::DynamicCordisRegistry::approve_client_package (upstream: index.ts:375-378)";
        let plugin = self.require_owned_mut(session_id, plugin_id, location)?;
        if plugin.package(package_id).is_none() {
            return Err(ExtensionsError::new(
                "EXT_PACKAGE_NOT_FOUND",
                "existing package_id on plugin",
                format!("package \"{package_id}\" does not exist on plugin \"{plugin_id}\""),
                location,
                "approve an existing package_id",
            ));
        }
        plugin.approved_client_packages.insert(package_id.clone());
        if approve_future_versions {
            plugin.client_version_updates_approved = true;
        }
        Ok(())
    }

    /// Set `client_version_updates_approved = true` for a plugin (`registry.ts:59`).
    pub fn approve_client_version_updates(
        &mut self,
        session_id: &SessionId,
        plugin_id: &CordisDynamicPluginId,
    ) -> Result<(), ExtensionsError> {
        let location = "harness-extensions::registry::DynamicCordisRegistry::approve_client_version_updates (upstream: registry.ts:59)";
        let plugin = self.require_owned_mut(session_id, plugin_id, location)?;
        plugin.client_version_updates_approved = true;
        Ok(())
    }

    /// Check whether `package_id` on `plugin_id` requires user approval (`index.ts:305-306`).
    pub fn requires_approval(
        &self,
        plugin_id: &CordisDynamicPluginId,
        package_id: &CordisDynamicPackageId,
    ) -> Result<bool, ExtensionsError> {
        let location = "harness-extensions::registry::DynamicCordisRegistry::requires_approval (upstream: index.ts:305-306)";
        let Some(plugin) = self.plugins.get(plugin_id) else {
            return Err(missing_plugin_error(plugin_id, location));
        };
        plugin.requires_approval(package_id)
    }

    /// Point `current_package_id` at an existing package on an owned plugin (`registry.ts:61`).
    pub fn mark_current(
        &mut self,
        session_id: &SessionId,
        plugin_id: &CordisDynamicPluginId,
        package_id: &CordisDynamicPackageId,
    ) -> Result<(), ExtensionsError> {
        let location = "harness-extensions::registry::DynamicCordisRegistry::mark_current (upstream: registry.ts:61)";
        let plugin = self.require_owned_mut(session_id, plugin_id, location)?;
        if plugin.package(package_id).is_none() {
            return Err(ExtensionsError::new(
                "EXT_PACKAGE_NOT_FOUND",
                "existing package_id on plugin",
                format!("package \"{package_id}\" does not exist on plugin \"{plugin_id}\""),
                location,
                "define the package before marking it current",
            ));
        }
        plugin.current_package_id = Some(package_id.clone());
        Ok(())
    }

    /// Point `next_package_id` at an existing package on an owned plugin (`registry.ts:63`).
    pub fn mark_next(
        &mut self,
        session_id: &SessionId,
        plugin_id: &CordisDynamicPluginId,
        package_id: &CordisDynamicPackageId,
    ) -> Result<(), ExtensionsError> {
        let location = "harness-extensions::registry::DynamicCordisRegistry::mark_next (upstream: registry.ts:63)";
        let plugin = self.require_owned_mut(session_id, plugin_id, location)?;
        if plugin.package(package_id).is_none() {
            return Err(ExtensionsError::new(
                "EXT_PACKAGE_NOT_FOUND",
                "existing package_id on plugin",
                format!("package \"{package_id}\" does not exist on plugin \"{plugin_id}\""),
                location,
                "define the package before marking it next",
            ));
        }
        plugin.next_package_id = Some(package_id.clone());
        Ok(())
    }

    /// Clear `next_package_id` on an owned plugin (`index.ts:996`).
    pub fn clear_next(
        &mut self,
        session_id: &SessionId,
        plugin_id: &CordisDynamicPluginId,
    ) -> Result<(), ExtensionsError> {
        let location = "harness-extensions::registry::DynamicCordisRegistry::clear_next (upstream: index.ts:996)";
        let plugin = self.require_owned_mut(session_id, plugin_id, location)?;
        plugin.next_package_id = None;
        Ok(())
    }

    /// Record the active run pointer on an owned plugin (`registry.ts:64`).
    pub fn set_active_run(
        &mut self,
        session_id: &SessionId,
        plugin_id: &CordisDynamicPluginId,
        active_run: DynamicCordisActiveRunRef,
    ) -> Result<(), ExtensionsError> {
        let location = "harness-extensions::registry::DynamicCordisRegistry::set_active_run (upstream: registry.ts:64)";
        let plugin = self.require_owned_mut(session_id, plugin_id, location)?;
        if plugin.package(&active_run.package_id).is_none() {
            return Err(ExtensionsError::new(
                "EXT_PACKAGE_NOT_FOUND",
                "existing package_id on plugin",
                format!(
                    "package \"{}\" does not exist on plugin \"{}\"",
                    active_run.package_id, plugin_id
                ),
                location,
                "reference an existing package_id",
            ));
        }
        plugin.active_run = Some(active_run);
        Ok(())
    }

    /// Clear the active run pointer on an owned plugin (`index.ts:1264`).
    pub fn clear_active_run(
        &mut self,
        session_id: &SessionId,
        plugin_id: &CordisDynamicPluginId,
    ) -> Result<(), ExtensionsError> {
        let location = "harness-extensions::registry::DynamicCordisRegistry::clear_active_run (upstream: index.ts:1264)";
        let plugin = self.require_owned_mut(session_id, plugin_id, location)?;
        plugin.active_run = None;
        Ok(())
    }

    /// Record the latest run attempt snapshot on an owned plugin (`registry.ts:65`).
    pub fn set_latest_run(
        &mut self,
        session_id: &SessionId,
        plugin_id: &CordisDynamicPluginId,
        attempt: DynamicCordisRunAttempt,
    ) -> Result<(), ExtensionsError> {
        let location = "harness-extensions::registry::DynamicCordisRegistry::set_latest_run (upstream: registry.ts:65)";
        let plugin = self.require_owned_mut(session_id, plugin_id, location)?;
        if plugin.package(&attempt.package_id).is_none() {
            return Err(ExtensionsError::new(
                "EXT_PACKAGE_NOT_FOUND",
                "existing package_id on plugin",
                format!(
                    "package \"{}\" does not exist on plugin \"{}\"",
                    attempt.package_id, plugin_id
                ),
                location,
                "reference an existing package_id",
            ));
        }
        plugin.latest_run = Some(attempt);
        Ok(())
    }

    /// Validate `run` vs `update` activation mode against `current_package_id` (`index.ts:808-830`).
    pub fn validate_run_mode(
        &self,
        session_id: &SessionId,
        plugin_id: &CordisDynamicPluginId,
        package_id: &CordisDynamicPackageId,
        mode: CordisDynamicRunMode,
    ) -> Result<(), (DynamicCordisRunFailureReason, String)> {
        let Some(plugin) = self.get_owned(session_id, plugin_id) else {
            return Err((
                DynamicCordisRunFailureReason::PluginMissing,
                missing_plugin_message(plugin_id),
            ));
        };
        if plugin.package(package_id).is_none() {
            return Err((
                DynamicCordisRunFailureReason::PackageMissing,
                format!("plugin \"{plugin_id}\" has no package \"{package_id}\""),
            ));
        }
        let current = plugin.current_package_id.as_ref();
        match mode {
            CordisDynamicRunMode::Update => match current {
                None => Err((
                    DynamicCordisRunFailureReason::InvalidMode,
                    format!(
                        "plugin \"{plugin_id}\" has no successful version yet; start \"{package_id}\" with mode \"run\""
                    ),
                )),
                Some(cur) if cur == package_id => Err((
                    DynamicCordisRunFailureReason::InvalidMode,
                    format!("package \"{package_id}\" is already current; use mode \"run\""),
                )),
                Some(_) => Ok(()),
            },
            CordisDynamicRunMode::Run => match current {
                Some(cur) if cur != package_id => Err((
                    DynamicCordisRunFailureReason::InvalidMode,
                    format!("package \"{package_id}\" differs from current \"{cur}\"; use mode \"update\""),
                )),
                _ => Ok(()),
            },
        }
    }

    /// Publish one pending approval request (`registry.ts:227-229`).
    ///
    /// Enforces `MAX_PENDING_APPROVALS` and rejects duplicate request IDs fail-closed.
    pub fn arm_request(
        &mut self,
        id: ApprovalRequestId,
        pending: DynamicCordisPendingRequest,
    ) -> Result<(), ExtensionsError> {
        let location =
            "harness-extensions::registry::DynamicCordisRegistry::arm_request (upstream: registry.ts:227-229)";
        if self.pending_requests.contains_key(&id) {
            return Err(ExtensionsError::new(
                "EXT_DUPLICATE_REQUEST",
                "unique approval request ID",
                format!("approval request \"{id}\" is already armed"),
                location,
                "mint a fresh approval request ID with mint_approval_request_id",
            ));
        }
        if self.pending_requests.len() >= MAX_PENDING_APPROVALS {
            return Err(ExtensionsError::new(
                "EXT_LIMIT_EXCEEDED",
                format!("pending approvals < {MAX_PENDING_APPROVALS}"),
                format!(
                    "registry already holds {} pending approval requests",
                    self.pending_requests.len()
                ),
                location,
                "claim or disarm stale approval requests before arming new ones",
            ));
        }
        self.pending_order.push(id.clone());
        self.pending_requests.insert(id, pending);
        Ok(())
    }

    /// Read one pending approval without claiming it (`registry.ts:236-238`).
    pub fn peek_request(&self, id: &ApprovalRequestId) -> Option<&DynamicCordisPendingRequest> {
        self.pending_requests.get(id)
    }

    /// Claim one pending approval; first claim wins, second returns `None` (`registry.ts:245-249`).
    pub fn claim_request(&mut self, id: &ApprovalRequestId) -> Option<DynamicCordisPendingRequest> {
        let pending = self.pending_requests.remove(id)?;
        self.pending_order.retain(|existing| existing != id);
        Some(pending)
    }

    /// Cancel one pending approval (`registry.ts:255-257`).
    pub fn disarm_request(&mut self, id: &ApprovalRequestId) -> bool {
        if self.pending_requests.remove(id).is_some() {
            self.pending_order.retain(|existing| existing != id);
            true
        } else {
            false
        }
    }

    /// Find the first pending approval request for a plugin (`registry.ts:264-269`).
    pub fn pending_request_for(
        &self,
        plugin_id: &CordisDynamicPluginId,
    ) -> Option<&ApprovalRequestId> {
        self.pending_order.iter().find(|req_id| {
            self.pending_requests
                .get(*req_id)
                .is_some_and(|req| &req.plugin_id == plugin_id)
        })
    }

    /// Remove an owned plugin, disarm any pending approval for it, and return whether it had an
    /// active run (`index.ts:238-246`).
    ///
    /// Cross-session undefine is rejected fail-closed as `PluginMissing`.
    pub fn undefine(
        &mut self,
        session_id: &SessionId,
        plugin_id: &CordisDynamicPluginId,
    ) -> DynamicCordisUndefineReceipt {
        let Some(plugin) = self.get_owned(session_id, plugin_id) else {
            return DynamicCordisUndefineReceipt::Err {
                reason: DynamicCordisUndefineFailureReason::PluginMissing,
                message: missing_plugin_message(plugin_id),
            };
        };
        let was_running = plugin.active_run.is_some();
        let pending_ids: Vec<ApprovalRequestId> = self
            .pending_order
            .iter()
            .filter(|req_id| {
                self.pending_requests
                    .get(*req_id)
                    .is_some_and(|req| &req.plugin_id == plugin_id)
            })
            .cloned()
            .collect();
        for req_id in pending_ids {
            self.disarm_request(&req_id);
        }
        self.delete(plugin_id);
        DynamicCordisUndefineReceipt::Ok { was_running }
    }

    fn require_owned(
        &self,
        session_id: &SessionId,
        plugin_id: &CordisDynamicPluginId,
        location: &'static str,
    ) -> Result<&DynamicCordisPlugin, ExtensionsError> {
        let Some(plugin) = self.plugins.get(plugin_id) else {
            return Err(missing_plugin_error(plugin_id, location));
        };
        if &plugin.session_id != session_id {
            return Err(ExtensionsError::new(
                "EXT_CROSS_SESSION_DENIED",
                format!("owning session for plugin \"{plugin_id}\""),
                format!("caller session \"{session_id}\""),
                location,
                "only the owning session may access or mutate this plugin",
            ));
        }
        Ok(plugin)
    }

    fn require_owned_mut(
        &mut self,
        session_id: &SessionId,
        plugin_id: &CordisDynamicPluginId,
        location: &'static str,
    ) -> Result<&mut DynamicCordisPlugin, ExtensionsError> {
        let Some(plugin) = self.plugins.get_mut(plugin_id) else {
            return Err(missing_plugin_error(plugin_id, location));
        };
        if &plugin.session_id != session_id {
            return Err(ExtensionsError::new(
                "EXT_CROSS_SESSION_DENIED",
                format!("owning session for plugin \"{plugin_id}\""),
                format!("caller session \"{session_id}\""),
                location,
                "only the owning session may access or mutate this plugin",
            ));
        }
        Ok(plugin)
    }
}

/// Upstream-aligned missing plugin message (`index.ts:1284-1286`).
pub fn missing_plugin_message(id: &CordisDynamicPluginId) -> String {
    format!(
        "no dynamic plugin \"{id}\" in this process — it may have been removed or lost on DSH restart"
    )
}

fn missing_plugin_error(id: &CordisDynamicPluginId, location: &'static str) -> ExtensionsError {
    ExtensionsError::new(
        "EXT_PLUGIN_NOT_FOUND",
        "existing dynamic plugin owned by session",
        missing_plugin_message(id),
        location,
        "verify the plugin_id exists in the current session",
    )
}
