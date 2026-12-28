//! Pure logic for the Cordis inspect registry, live Config query parsing/pagination, and
//! first-party Host inspect provider manifests
//! (`upstream/dsh/packages/extensions/cordis-host-runner/src/inspect-registry.ts:1-366`,
//! `inspect-config.ts:1-126`, `inspect-providers.ts:1-136`).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use harness_types::{json_escape, SessionId};

use crate::error::{ExtensionsError, InspectError, InspectErrorCode};
use crate::types::{
    CordisInspectMethodManifest, CordisInspectPlatform, CordisInspectProviderManifest,
    CordisInspectProviderView, CordisInspectQueryFailureReason, CordisInspectQueryRequest,
    CordisInspectQueryResolution, CordisInspectRequestId, CordisInspectResolveAck,
};

/// Maximum Host or Client inspect providers per platform (`own-design` DoS cap).
pub const MAX_INSPECT_PROVIDERS: usize = 256;
/// Maximum methods declared by a single inspect provider (`own-design` DoS cap).
pub const MAX_METHODS_PER_PROVIDER: usize = 128;
/// Maximum byte length for an inspect provider ID or method name (`own-design` DoS cap).
pub const MAX_INSPECT_ID_BYTES: usize = 128;
/// Maximum byte length for an inspect provider or method description (`own-design` DoS cap).
pub const MAX_INSPECT_DESC_BYTES: usize = 2_048;
/// Maximum byte length for a JSON Schema text payload in a manifest (`own-design` DoS cap).
pub const MAX_INSPECT_SCHEMA_BYTES: usize = 65_536;
/// Maximum concurrent pending Client inspect queries (`own-design` DoS cap).
pub const MAX_PENDING_CLIENT_QUERIES: usize = 512;
/// Maximum byte length for an inspect query JSON input text (`own-design` DoS cap).
pub const MAX_INSPECT_INPUT_BYTES: usize = 262_144;
/// Maximum JSON nesting depth scanned by [`read_exact`] (`own-design` Acceptance Bar v2 cap).
pub const MAX_JSON_SCAN_DEPTH: usize = 64;

/// Default page size for `Config.listConfigs` (`inspect-config.ts:57`).
pub const DEFAULT_CONFIG_LIST_LIMIT: usize = 25;
/// Maximum page size for `Config.listConfigs` (`inspect-config.ts:58`).
pub const MAX_CONFIG_LIST_LIMIT: usize = 100;

/// Empty JSON object input schema (`inspect-providers.ts:11`).
pub const EMPTY_INPUT_SCHEMA: &str =
    r#"{"type":"object","properties":{},"additionalProperties":false}"#;
/// Generic provider output schema (`inspect-providers.ts:12`).
pub const ANY_OUTPUT_SCHEMA: &str =
    r#"{"description":"JSON data owned by this inspect provider."}"#;
/// `Service.listService` output schema (`inspect-providers.ts:15-17`).
pub const SERVICE_OUTPUT_SCHEMA: &str = r#"{"description":"Compact Service directory, or one exact Service contract with only its referenced type declarations."}"#;
/// `Event.listEvents` output schema (`inspect-providers.ts:18-20`).
pub const EVENT_OUTPUT_SCHEMA: &str = r#"{"description":"Compact Event directory, or one exact Event contract with only its referenced type declarations."}"#;
/// `Config.listConfigs` input schema (`inspect-providers.ts:21-30`).
pub const CONFIG_INPUT_SCHEMA: &str = r#"{"type":"object","properties":{"entry":{"type":"string","description":"Exact Loader entry id from the directory; returns that entry's projected Config schema."},"name":{"type":"string","description":"Exact plugin package name; limits the directory to its entries."},"offset":{"type":"number","description":"Zero-based directory offset; defaults to 0."},"limit":{"type":"number","description":"Directory page size, from 1 to 100; defaults to 25."}},"additionalProperties":false}"#;
/// `Config.listConfigs` output schema (`inspect-providers.ts:31-33`).
pub const CONFIG_OUTPUT_SCHEMA: &str = r#"{"description":"One directory page of live entries with patch ids, Config status, total, and nextOffset, or one entry's projected JSON Schema with shared definitions, omission acceptance, and projection limitations."}"#;
/// `Runtime.getVersion` output schema (`inspect-providers.ts:34-36`).
pub const RUNTIME_OUTPUT_SCHEMA: &str =
    r#"{"description":"Object whose version field is the exact running DSH version."}"#;

/// First-party Host provider description constants (`inspect-providers.ts:44-99`).
pub const HOST_PROVIDER_SERVICE_DESC: &str = "Progressive Host Service discovery: compact capability/signature directory, then one exact coding contract.";
/// First-party `Event` Host provider description (`inspect-providers.ts:53-55`).
pub const HOST_PROVIDER_EVENT_DESC: &str = "Progressive Host Event discovery: compact listener directory, then one exact event contract.";
/// First-party `Config` Host provider description (`inspect-providers.ts:61-63`).
pub const HOST_PROVIDER_CONFIG_DESC: &str = "Progressive live plugin Config discovery: paged entry directory with schema status, then one entry's exact JSON Schema.";
/// First-party `Runtime` Host provider description (`inspect-providers.ts:69-71`).
pub const HOST_PROVIDER_RUNTIME_DESC: &str = "Running DSH version, the version that plugin engines.dsh ranges and DSH peer dependencies are checked against.";
/// First-party `Tool` Host provider description (`inspect-providers.ts:78`).
pub const HOST_PROVIDER_TOOL_DESC: &str = "Tools the requesting Agent can call directly: under a native root, every tool it sees, including scoped and dynamic registrations; under a PTC root, only the program entry.";
/// First-party `Tool.listTools` method description (`inspect-providers.ts:81`).
pub const HOST_PROVIDER_TOOL_LIST_DESC: &str =
    "Return the schema of every Tool this Agent can call directly now.";

// ---------------------------------------------------------------------------
// Manifest validation & Host/Client inspect registry (`inspect-registry.ts`)
// ---------------------------------------------------------------------------

/// Validate one [`CordisInspectProviderManifest`] (`inspect-registry.ts:316-332`).
pub fn validate_manifest(manifest: &CordisInspectProviderManifest) -> Result<(), ExtensionsError> {
    let location =
        "harness-extensions::inspect::validate_manifest (upstream: inspect-registry.ts:316-332)";
    if manifest.id.trim().is_empty() {
        return Err(ExtensionsError::new(
            "EXT_INVALID_MANIFEST",
            "non-empty inspect provider id",
            "empty provider id",
            location,
            "provide a non-empty provider id",
        ));
    }
    if manifest.id.len() > MAX_INSPECT_ID_BYTES {
        return Err(ExtensionsError::new(
            "EXT_LIMIT_EXCEEDED",
            format!("provider id <= {MAX_INSPECT_ID_BYTES} bytes"),
            format!("{} bytes", manifest.id.len()),
            location,
            "shorten provider id to <= 128 bytes",
        ));
    }
    if manifest.description.trim().is_empty() {
        return Err(ExtensionsError::new(
            "EXT_INVALID_MANIFEST",
            "non-empty inspect provider description",
            format!("provider \"{}\" has empty description", manifest.id),
            location,
            "provide a non-empty description for the inspect provider",
        ));
    }
    if manifest.description.len() > MAX_INSPECT_DESC_BYTES {
        return Err(ExtensionsError::new(
            "EXT_LIMIT_EXCEEDED",
            format!("provider description <= {MAX_INSPECT_DESC_BYTES} bytes"),
            format!("{} bytes", manifest.description.len()),
            location,
            "shorten provider description to <= 2048 bytes",
        ));
    }
    if manifest.methods.len() > MAX_METHODS_PER_PROVIDER {
        return Err(ExtensionsError::new(
            "EXT_LIMIT_EXCEEDED",
            format!("methods per provider <= {MAX_METHODS_PER_PROVIDER}"),
            format!("{} methods", manifest.methods.len()),
            location,
            "limit each provider to <= 128 methods",
        ));
    }

    let mut seen_names = BTreeSet::new();
    for method in &manifest.methods {
        if method.name.trim().is_empty() {
            return Err(ExtensionsError::new(
                "EXT_INVALID_MANIFEST",
                "non-empty method name",
                format!("provider \"{}\" has an empty method name", manifest.id),
                location,
                "provide a non-empty name for every method",
            ));
        }
        if method.name.len() > MAX_INSPECT_ID_BYTES {
            return Err(ExtensionsError::new(
                "EXT_LIMIT_EXCEEDED",
                format!("method name <= {MAX_INSPECT_ID_BYTES} bytes"),
                format!("{} bytes", method.name.len()),
                location,
                "shorten method name to <= 128 bytes",
            ));
        }
        if !seen_names.insert(method.name.as_str()) {
            return Err(ExtensionsError::new(
                "EXT_DUPLICATE_METHOD",
                "unique method names within provider",
                format!(
                    "provider \"{}\" repeats method \"{}\"",
                    manifest.id, method.name
                ),
                location,
                "deduplicate method names within the provider manifest",
            ));
        }
        if method.description.trim().is_empty() {
            return Err(ExtensionsError::new(
                "EXT_INVALID_MANIFEST",
                "non-empty method description",
                format!(
                    "method {}.{} has empty description",
                    manifest.id, method.name
                ),
                location,
                "provide a non-empty description for every method",
            ));
        }
        if method.description.len() > MAX_INSPECT_DESC_BYTES {
            return Err(ExtensionsError::new(
                "EXT_LIMIT_EXCEEDED",
                format!("method description <= {MAX_INSPECT_DESC_BYTES} bytes"),
                format!("{} bytes", method.description.len()),
                location,
                "shorten method description to <= 2048 bytes",
            ));
        }
        if method.input_schema.trim().is_empty()
            || method.input_schema.len() > MAX_INSPECT_SCHEMA_BYTES
        {
            return Err(ExtensionsError::new(
                "EXT_INVALID_MANIFEST",
                format!("non-empty input_schema <= {MAX_INSPECT_SCHEMA_BYTES} bytes"),
                format!("{} bytes", method.input_schema.len()),
                location,
                "provide valid non-empty JSON Schema text within size cap",
            ));
        }
        if method.output_schema.trim().is_empty()
            || method.output_schema.len() > MAX_INSPECT_SCHEMA_BYTES
        {
            return Err(ExtensionsError::new(
                "EXT_INVALID_MANIFEST",
                format!("non-empty output_schema <= {MAX_INSPECT_SCHEMA_BYTES} bytes"),
                format!("{} bytes", method.output_schema.len()),
                location,
                "provide valid non-empty JSON Schema text within size cap",
            ));
        }
    }
    Ok(())
}

/// Unique token identifying one Host inspect provider registration (`own-design` modeling
/// upstream object-identity disposer semantics at `inspect-registry.ts:116-118`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct HostProviderRegistrationToken(u64);

impl HostProviderRegistrationToken {
    /// Raw monotonic registration sequence number.
    pub const fn raw(self) -> u64 {
        self.0
    }
}

#[derive(Debug, Clone)]
struct HostProviderEntry {
    token: HostProviderRegistrationToken,
    manifest: CordisInspectProviderManifest,
}

#[derive(Debug, Clone)]
struct PendingClientQueryEntry {
    request: CordisInspectQueryRequest,
    method: CordisInspectMethodManifest,
    first_failure: Option<String>,
}

/// Pure Host & Client inspect provider directory, query router, and pending Client query tracker
/// (`inspect-registry.ts:83-310`).
#[derive(Debug, Clone)]
pub struct CordisInspectRegistry {
    host_providers: BTreeMap<String, HostProviderEntry>,
    host_order: Vec<String>,
    client_manifest: Vec<CordisInspectProviderManifest>,
    pending: BTreeMap<CordisInspectRequestId, PendingClientQueryEntry>,
    pending_order: Vec<CordisInspectRequestId>,
    next_registration: u64,
    next_request: u64,
}

impl Default for CordisInspectRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl CordisInspectRegistry {
    /// Create an empty inspect registry.
    pub fn new() -> Self {
        Self {
            host_providers: BTreeMap::new(),
            host_order: Vec::new(),
            client_manifest: Vec::new(),
            pending: BTreeMap::new(),
            pending_order: Vec::new(),
            next_registration: 1,
            next_request: 1,
        }
    }

    #[cfg(test)]
    pub(crate) fn set_next_request_for_test(&mut self, next_request: u64) {
        self.next_request = next_request;
    }

    /// Register one Host provider (`inspect-registry.ts:110-119`).
    ///
    /// Rejects duplicate provider IDs and returns a [`HostProviderRegistrationToken`] so stale
    /// disposers cannot unregister a subsequent registration with the same ID.
    pub fn register_host(
        &mut self,
        manifest: CordisInspectProviderManifest,
    ) -> Result<HostProviderRegistrationToken, ExtensionsError> {
        let location =
            "harness-extensions::inspect::CordisInspectRegistry::register_host (upstream: inspect-registry.ts:110-119)";
        validate_manifest(&manifest)?;
        if self.host_providers.contains_key(&manifest.id) {
            return Err(ExtensionsError::new(
                "EXT_DUPLICATE_PROVIDER",
                "unique Host inspect provider id",
                format!(
                    "Host Cordis inspect provider \"{}\" is already registered",
                    manifest.id
                ),
                location,
                "unregister the existing provider before registering again",
            ));
        }
        if self.host_providers.len() >= MAX_INSPECT_PROVIDERS {
            return Err(ExtensionsError::new(
                "EXT_LIMIT_EXCEEDED",
                format!("Host inspect providers < {MAX_INSPECT_PROVIDERS}"),
                format!("{} providers registered", self.host_providers.len()),
                location,
                "unregister unused Host providers before adding more",
            ));
        }
        let seq = self.next_registration;
        let next_seq = seq.checked_add(1).ok_or_else(|| {
            ExtensionsError::new(
                "EXT_COUNTER_OVERFLOW",
                "registration token counter < u64::MAX",
                "registration counter reached u64::MAX",
                location,
                "create a new inspect registry; counter cannot wrap",
            )
        })?;
        self.next_registration = next_seq;
        let token = HostProviderRegistrationToken(seq);
        let id = manifest.id.clone();
        self.host_order.push(id.clone());
        self.host_providers
            .insert(id, HostProviderEntry { token, manifest });
        Ok(token)
    }

    /// Unregister a Host provider ONLY if its current registration matches `token`
    /// (`inspect-registry.ts:116-118`).
    pub fn unregister_host(&mut self, id: &str, token: HostProviderRegistrationToken) -> bool {
        let matches = self
            .host_providers
            .get(id)
            .is_some_and(|entry| entry.token == token);
        if matches {
            self.host_providers.remove(id);
            self.host_order.retain(|existing| existing != id);
            true
        } else {
            false
        }
    }

    /// Atomically replace the mirrored Client provider directory (`inspect-registry.ts:125-134`).
    ///
    /// If any provider manifest is invalid, exceeds caps, or repeats a provider ID, the previous
    /// Client manifest remains intact.
    pub fn sync_client_manifest(
        &mut self,
        providers: Vec<CordisInspectProviderManifest>,
    ) -> Result<(), ExtensionsError> {
        let location = "harness-extensions::inspect::CordisInspectRegistry::sync_client_manifest (upstream: inspect-registry.ts:125-134)";
        if providers.len() > MAX_INSPECT_PROVIDERS {
            return Err(ExtensionsError::new(
                "EXT_LIMIT_EXCEEDED",
                format!("Client inspect providers <= {MAX_INSPECT_PROVIDERS}"),
                format!("{} providers", providers.len()),
                location,
                "limit Client manifest snapshot to <= 256 providers",
            ));
        }
        let mut seen_ids = BTreeSet::new();
        for provider in &providers {
            validate_manifest(provider)?;
            if !seen_ids.insert(provider.id.as_str()) {
                return Err(ExtensionsError::new(
                    "EXT_DUPLICATE_PROVIDER",
                    "unique Client inspect provider ids in snapshot",
                    format!(
                        "Client Cordis inspect manifest repeats provider \"{}\"",
                        provider.id
                    ),
                    location,
                    "deduplicate provider ids in the Client manifest snapshot",
                ));
            }
        }
        self.client_manifest = providers;
        Ok(())
    }

    /// Return the complete known Host and Client provider directory: Host providers first, then
    /// Client providers (`inspect-registry.ts:140-145`).
    pub fn list(&self) -> Vec<CordisInspectProviderView> {
        let mut out = Vec::with_capacity(self.host_providers.len() + self.client_manifest.len());
        for id in &self.host_order {
            if let Some(entry) = self.host_providers.get(id) {
                out.push(to_provider_view(CordisInspectPlatform::Host, &entry.manifest));
            }
        }
        for manifest in &self.client_manifest {
            out.push(to_provider_view(CordisInspectPlatform::Client, manifest));
        }
        out
    }

    /// Resolve a `(platform, provider_id, method_name)` target to its declared method manifest,
    /// returning `INSPECT_PROVIDER_NOT_FOUND` or `INSPECT_METHOD_NOT_FOUND` fail-closed
    /// (`inspect-registry.ts:166-172,226-231,334-338`).
    pub fn resolve_method(
        &self,
        platform: CordisInspectPlatform,
        provider_id: &str,
        method_name: &str,
    ) -> Result<&CordisInspectMethodManifest, InspectError> {
        let location =
            "harness-extensions::inspect::CordisInspectRegistry::resolve_method (upstream: inspect-registry.ts:166-231)";
        let manifest = match platform {
            CordisInspectPlatform::Host => self
                .host_providers
                .get(provider_id)
                .map(|entry| &entry.manifest),
            CordisInspectPlatform::Client => self
                .client_manifest
                .iter()
                .find(|candidate| candidate.id == provider_id),
        };
        let Some(manifest) = manifest else {
            let plane = match platform {
                CordisInspectPlatform::Host => "Host",
                CordisInspectPlatform::Client => "Client",
            };
            return Err(InspectError::new(
                InspectErrorCode::InspectProviderNotFound,
                format!("{plane} Cordis inspect provider \"{provider_id}\" is not registered"),
                format!("registered {plane} inspect provider"),
                format!("provider \"{provider_id}\""),
                location,
                "call cordis_inspect without query first to list available providers",
            ));
        };
        manifest
            .methods
            .iter()
            .find(|m| m.name == method_name)
            .ok_or_else(|| {
                InspectError::new(
                    InspectErrorCode::InspectMethodNotFound,
                    format!(
                        "Cordis inspect provider \"{}\" has no method \"{}\"",
                        manifest.id, method_name
                    ),
                    format!("declared method on provider \"{}\"", manifest.id),
                    format!("method \"{method_name}\""),
                    location,
                    "choose one of the methods listed in the provider manifest",
                )
            })
    }

    /// Resolve a query target and run an injected input-schema validation closure (`own-design`
    /// seam replacing runtime Ajv/JSON-Schema evaluation at `inspect-registry.ts:340-350`).
    pub fn validate_query_input<F>(
        &self,
        platform: CordisInspectPlatform,
        provider_id: &str,
        method_name: &str,
        input: Option<&str>,
        validator: F,
    ) -> Result<&CordisInspectMethodManifest, InspectError>
    where
        F: FnOnce(&CordisInspectMethodManifest, Option<&str>) -> Vec<String>,
    {
        let location = "harness-extensions::inspect::CordisInspectRegistry::validate_query_input (upstream: inspect-registry.ts:340-350)";
        let method = self.resolve_method(platform, provider_id, method_name)?;
        if let Some(raw) = input {
            if raw.len() > MAX_INSPECT_INPUT_BYTES {
                return Err(InspectError::new(
                    InspectErrorCode::InspectInvalidInput,
                    format!(
                        "Cordis inspect {provider_id}.{method_name} rejected input: exceeds {MAX_INSPECT_INPUT_BYTES} bytes"
                    ),
                    format!("input <= {MAX_INSPECT_INPUT_BYTES} bytes"),
                    format!("{} bytes", raw.len()),
                    location,
                    "reduce query input size",
                ));
            }
        }
        let violations = validator(method, input);
        if !violations.is_empty() {
            let plane = match platform {
                CordisInspectPlatform::Host => "Host",
                CordisInspectPlatform::Client => "Client",
            };
            return Err(InspectError::new(
                InspectErrorCode::InspectInvalidInput,
                format!(
                    "{plane} Cordis inspect {provider_id}.{method_name} rejected input: {}",
                    violations.join("; ")
                ),
                "input matching method input_schema",
                format!("{} schema violation(s)", violations.len()),
                location,
                "adjust query input to match the method's input_schema",
            ));
        }
        Ok(method)
    }

    /// Begin a pending Client inspect query: validates Client provider/method + input via the
    /// injected validator, checks the pending cap, and mints `inspect-{N}`
    /// (`inspect-registry.ts:226-263`).
    pub fn begin_client_query<F>(
        &mut self,
        session_id: SessionId,
        provider_id: &str,
        method_name: &str,
        input: Option<String>,
        input_validator: F,
    ) -> Result<CordisInspectQueryRequest, InspectError>
    where
        F: FnOnce(&CordisInspectMethodManifest, Option<&str>) -> Vec<String>,
    {
        let location = "harness-extensions::inspect::CordisInspectRegistry::begin_client_query (upstream: inspect-registry.ts:226-263)";
        let method = self
            .validate_query_input(
                CordisInspectPlatform::Client,
                provider_id,
                method_name,
                input.as_deref(),
                input_validator,
            )?
            .clone();

        if self.pending.len() >= MAX_PENDING_CLIENT_QUERIES {
            return Err(InspectError::new(
                InspectErrorCode::InspectFailed,
                format!(
                    "Client inspect pending queue reached cap ({MAX_PENDING_CLIENT_QUERIES})"
                ),
                format!("pending queries < {MAX_PENDING_CLIENT_QUERIES}"),
                format!("{} pending queries", self.pending.len()),
                location,
                "settle, cancel, or time out pending Client queries before issuing more",
            ));
        }

        let seq = self.next_request;
        let next_seq = seq.checked_add(1).ok_or_else(|| {
            InspectError::new(
                InspectErrorCode::InspectFailed,
                "Client inspect request counter overflow",
                "next_request < u64::MAX",
                "u64::MAX",
                location,
                "create a new inspect registry; counter cannot wrap",
            )
        })?;
        let request_id = CordisInspectRequestId::new(format!("inspect-{seq}")).map_err(|err| {
            InspectError::new(
                InspectErrorCode::InspectFailed,
                err.to_string(),
                "valid CordisInspectRequestId",
                err.found,
                location,
                err.fix_hint,
            )
        })?;
        self.next_request = next_seq;

        let request = CordisInspectQueryRequest {
            request_id: request_id.clone(),
            agent_id: session_id,
            provider: provider_id.to_owned(),
            method: method_name.to_owned(),
            input,
        };
        self.pending_order.push(request_id.clone());
        self.pending.insert(
            request_id,
            PendingClientQueryEntry {
                request: request.clone(),
                method,
                first_failure: None,
            },
        );
        Ok(request)
    }

    /// Accept the first valid Client success for a pending query (`inspect-registry.ts:195-217`).
    ///
    /// - Unknown `request_id` or mismatched `session_id` -> `(Ack { accepted: false }, None)`.
    /// - `Err` resolution -> retains ONLY the first observed failure diagnostic, keeps query
    ///   pending for another page, returns `(Ack { accepted: false }, None)`.
    /// - `Ok` resolution failing `output_validator` -> retains first failure, keeps query
    ///   pending, returns `(Ack { accepted: false }, None)`.
    /// - Valid `Ok` resolution -> settles once, removes from pending, returns
    ///   `(Ack { accepted: true }, Some(Ok { data }))`. Subsequent late/duplicate answers return
    ///   `(Ack { accepted: false }, None)`.
    pub fn resolve_client_query<F>(
        &mut self,
        session_id: &SessionId,
        request_id: &CordisInspectRequestId,
        resolution: CordisInspectQueryResolution,
        output_validator: F,
    ) -> (CordisInspectResolveAck, Option<CordisInspectQueryResolution>)
    where
        F: FnOnce(&CordisInspectMethodManifest, &str) -> Vec<String>,
    {
        let Some(entry) = self.pending.get_mut(request_id) else {
            return (CordisInspectResolveAck { accepted: false }, None);
        };
        if &entry.request.agent_id != session_id {
            return (CordisInspectResolveAck { accepted: false }, None);
        }
        match resolution {
            CordisInspectQueryResolution::Err { reason, message } => {
                if entry.first_failure.is_none() {
                    entry.first_failure = Some(format!("{}: {}", reason.as_str(), message));
                }
                (CordisInspectResolveAck { accepted: false }, None)
            }
            CordisInspectQueryResolution::Ok { data } => {
                let violations = output_validator(&entry.method, &data);
                if !violations.is_empty() {
                    if entry.first_failure.is_none() {
                        entry.first_failure = Some(format!(
                            "Client Cordis inspect {}.{} returned invalid output: {}",
                            entry.request.provider,
                            entry.request.method,
                            violations.join("; ")
                        ));
                    }
                    return (CordisInspectResolveAck { accepted: false }, None);
                }
                self.pending.remove(request_id);
                self.pending_order.retain(|existing| existing != request_id);
                (
                    CordisInspectResolveAck { accepted: true },
                    Some(CordisInspectQueryResolution::Ok { data }),
                )
            }
        }
    }

    /// Cancel one pending Client inspect query (`inspect-registry.ts:266-272`).
    pub fn cancel_client_query(
        &mut self,
        request_id: &CordisInspectRequestId,
    ) -> Option<CordisInspectQueryResolution> {
        let entry = self.pending.remove(request_id)?;
        self.pending_order.retain(|existing| existing != request_id);
        Some(CordisInspectQueryResolution::Err {
            reason: CordisInspectQueryFailureReason::Cancelled,
            message: format!(
                "Client inspect query {}.{} was cancelled",
                entry.request.provider, entry.request.method
            ),
        })
    }

    /// Dispose the registry and settle every pending Client query as cancelled
    /// (`inspect-registry.ts:99-103`).
    pub fn dispose_all(&mut self) -> Vec<(CordisInspectRequestId, CordisInspectQueryResolution)> {
        let ids: Vec<CordisInspectRequestId> = self.pending_order.drain(..).collect();
        let mut settled = Vec::with_capacity(ids.len());
        for id in ids {
            if self.pending.remove(&id).is_some() {
                settled.push((
                    id,
                    CordisInspectQueryResolution::Err {
                        reason: CordisInspectQueryFailureReason::Cancelled,
                        message: "Client inspect registry was disposed".to_owned(),
                    },
                ));
            }
        }
        settled
    }

    /// Pure timeout evaluation for a pending Client query (`inspect-registry.ts:273-286`).
    ///
    /// Returns `None` while `elapsed_ms < timeout_ms` or when `request_id` is not pending.
    /// When `elapsed_ms >= timeout_ms`, removes the pending query and returns a
    /// `ProviderError` resolution carrying the first retained failure detail (if any).
    pub fn timeout_client_query(
        &mut self,
        request_id: &CordisInspectRequestId,
        elapsed_ms: u64,
        timeout_ms: u64,
    ) -> Option<CordisInspectQueryResolution> {
        if elapsed_ms < timeout_ms {
            return None;
        }
        let entry = self.pending.remove(request_id)?;
        self.pending_order.retain(|existing| existing != request_id);
        let detail = match entry.first_failure {
            Some(failure) => format!("Client failure: {failure}"),
            None => "Open or reconnect the Harness page, then retry.".to_owned(),
        };
        Some(CordisInspectQueryResolution::Err {
            reason: CordisInspectQueryFailureReason::ProviderError,
            message: format!(
                "Client inspect query {}.{} timed out after {}ms. {}",
                entry.request.provider, entry.request.method, timeout_ms, detail
            ),
        })
    }

    /// Number of currently pending Client inspect queries.
    pub fn pending_count(&self) -> usize {
        self.pending.len()
    }

    /// Whether `request_id` is currently pending.
    pub fn is_pending(&self, request_id: &CordisInspectRequestId) -> bool {
        self.pending.contains_key(request_id)
    }

    /// First retained failure diagnostic for a still-pending query, if any.
    pub fn retained_failure(&self, request_id: &CordisInspectRequestId) -> Option<&str> {
        self.pending
            .get(request_id)
            .and_then(|entry| entry.first_failure.as_deref())
    }
}

/// Map a locally settled failure resolution (timeout or registry disposal) into the upstream
/// [`InspectError`] (`inspect-registry.ts:292-297`).
pub fn settled_failure_to_inspect_error(
    provider: &str,
    method: &str,
    resolution: &CordisInspectQueryResolution,
) -> Option<InspectError> {
    match resolution {
        CordisInspectQueryResolution::Ok { .. } => None,
        CordisInspectQueryResolution::Err { reason, message } => {
            let code = if *reason == CordisInspectQueryFailureReason::Cancelled {
                InspectErrorCode::InspectClientUnavailable
            } else {
                InspectErrorCode::InspectTimeout
            };
            Some(InspectError::new(
                code,
                format!("{provider}.{method}: {message}"),
                "valid Client inspect response before deadline",
                format!("{}: {}", reason.as_str(), message),
                "harness-extensions::inspect::settled_failure_to_inspect_error (upstream: inspect-registry.ts:292-297)",
                "open or reconnect the Harness page and retry the query",
            ))
        }
    }
}

fn to_provider_view(
    platform: CordisInspectPlatform,
    manifest: &CordisInspectProviderManifest,
) -> CordisInspectProviderView {
    CordisInspectProviderView {
        platform,
        id: manifest.id.clone(),
        description: manifest.description.clone(),
        methods: manifest.methods.clone(),
    }
}

// ---------------------------------------------------------------------------
// inspect-config pure parts (`inspect-config.ts:18-115`)
// ---------------------------------------------------------------------------

/// Live plugin Config status projected from the Loader tree (`inspect-config.ts:18`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ConfigStatus {
    /// Running plugin declares a native Schemastery Config.
    Schema,
    /// Running plugin has no Config.
    Absent,
    /// Config is not a native Schemastery graph.
    Unsupported,
    /// Loader carrier (`cordis:group` / `cordis:include`).
    Tree,
    /// Disabled, never imported, or disposed fiber.
    Inactive,
}

impl ConfigStatus {
    /// Upstream wire string representation (`inspect-config.ts:18`).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Schema => "schema",
            Self::Absent => "absent",
            Self::Unsupported => "unsupported",
            Self::Tree => "tree",
            Self::Inactive => "inactive",
        }
    }
}

impl fmt::Display for ConfigStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Raw model-supplied `Config.listConfigs` query fields (`inspect-config.ts:49-55`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RawConfigQueryInput {
    /// Optional exact Loader entry ID.
    pub entry: Option<String>,
    /// Optional exact plugin package name filter.
    pub name: Option<String>,
    /// Optional zero-based offset (defaults to 0).
    pub offset: Option<i64>,
    /// Optional page size in `1..=100` (defaults to 25).
    pub limit: Option<i64>,
}

/// Validated `Config.listConfigs` query (`inspect-config.ts:49-78`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigQuery {
    /// Exact Loader entry ID, if requested.
    pub entry: Option<String>,
    /// Exact plugin package name filter, if requested.
    pub name: Option<String>,
    /// Validated zero-based offset.
    pub offset: usize,
    /// Validated page size in `1..=100`.
    pub limit: usize,
}

/// Validate `Config.listConfigs` query fields (`inspect-config.ts:60-78`).
pub fn parse_config_query(raw: &RawConfigQueryInput) -> Result<ConfigQuery, ExtensionsError> {
    let location =
        "harness-extensions::inspect::parse_config_query (upstream: inspect-config.ts:60-78)";
    let entry = match &raw.entry {
        None => None,
        Some(v) if v.is_empty() => {
            return Err(ExtensionsError::new(
                "EXT_INVALID_CONFIG_QUERY",
                "non-empty `entry` string",
                "entry must be a non-empty string",
                location,
                "omit `entry` or pass a non-empty Loader entry id",
            ));
        }
        Some(v) if v.len() > MAX_INSPECT_ID_BYTES => {
            return Err(ExtensionsError::new(
                "EXT_LIMIT_EXCEEDED",
                format!("`entry` <= {MAX_INSPECT_ID_BYTES} bytes"),
                format!("{} bytes", v.len()),
                location,
                "provide a valid Loader entry id within length cap",
            ));
        }
        Some(v) => Some(v.clone()),
    };

    let name = match &raw.name {
        None => None,
        Some(v) if v.is_empty() => {
            return Err(ExtensionsError::new(
                "EXT_INVALID_CONFIG_QUERY",
                "non-empty `name` string",
                "name must be a non-empty string",
                location,
                "omit `name` or pass a non-empty plugin package name",
            ));
        }
        Some(v) if v.len() > MAX_INSPECT_ID_BYTES => {
            return Err(ExtensionsError::new(
                "EXT_LIMIT_EXCEEDED",
                format!("`name` <= {MAX_INSPECT_ID_BYTES} bytes"),
                format!("{} bytes", v.len()),
                location,
                "provide a valid plugin package name within length cap",
            ));
        }
        Some(v) => Some(v.clone()),
    };

    let raw_offset = raw.offset.unwrap_or(0);
    if raw_offset < 0 {
        return Err(ExtensionsError::new(
            "EXT_INVALID_CONFIG_QUERY",
            "offset >= 0",
            "offset must be a non-negative integer",
            location,
            "pass a non-negative integer for offset",
        ));
    }
    let offset = usize::try_from(raw_offset).map_err(|_| {
        ExtensionsError::new(
            "EXT_INVALID_CONFIG_QUERY",
            "offset fitting in usize",
            format!("offset {raw_offset} overflows usize"),
            location,
            "pass a smaller non-negative integer for offset",
        )
    })?;

    let raw_limit = raw.limit.unwrap_or(DEFAULT_CONFIG_LIST_LIMIT as i64);
    if !(1..=(MAX_CONFIG_LIST_LIMIT as i64)).contains(&raw_limit) {
        return Err(ExtensionsError::new(
            "EXT_INVALID_CONFIG_QUERY",
            format!("limit in 1..={MAX_CONFIG_LIST_LIMIT}"),
            format!("limit must be an integer from 1 to {MAX_CONFIG_LIST_LIMIT}"),
            location,
            "set limit between 1 and 100 inclusive",
        ));
    }
    let limit = raw_limit as usize;

    Ok(ConfigQuery {
        entry,
        name,
        offset,
        limit,
    })
}

/// One paginated directory response (`inspect-config.ts:107-112`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigDirectoryPage<T> {
    /// Items on this page.
    pub entries: Vec<T>,
    /// Total matching items across all pages.
    pub total: usize,
    /// Offset of the next page, or `None` when on the last page.
    pub next_offset: Option<usize>,
}

/// Slice one directory page using checked `offset + limit` arithmetic (`inspect-config.ts:107-112`,
/// Acceptance Bar v2).
pub fn paginate_config_entries<T: Clone>(
    items: &[T],
    offset: usize,
    limit: usize,
) -> Result<ConfigDirectoryPage<T>, ExtensionsError> {
    let location =
        "harness-extensions::inspect::paginate_config_entries (upstream: inspect-config.ts:107-112)";
    if limit == 0 || limit > MAX_CONFIG_LIST_LIMIT {
        return Err(ExtensionsError::new(
            "EXT_INVALID_CONFIG_QUERY",
            format!("limit in 1..={MAX_CONFIG_LIST_LIMIT}"),
            format!("limit={limit}"),
            location,
            "use a limit between 1 and 100",
        ));
    }
    let end_limit = offset.checked_add(limit).ok_or_else(|| {
        ExtensionsError::new(
            "EXT_OFFSET_OVERFLOW",
            "offset + limit without overflow",
            format!("offset={offset}, limit={limit} overflows usize"),
            location,
            "use a smaller offset",
        )
    })?;
    let total = items.len();
    if offset >= total {
        return Ok(ConfigDirectoryPage {
            entries: Vec::new(),
            total,
            next_offset: None,
        });
    }
    let end = end_limit.min(total);
    let entries = items[offset..end].to_vec();
    let returned_end = offset.checked_add(entries.len()).ok_or_else(|| {
        ExtensionsError::new(
            "EXT_OFFSET_OVERFLOW",
            "offset + page.len() without overflow",
            format!("offset={offset}, page_len={}", entries.len()),
            location,
            "use a smaller offset",
        )
    })?;
    let next_offset = if returned_end < total {
        Some(returned_end)
    } else {
        None
    };
    Ok(ConfigDirectoryPage {
        entries,
        total,
        next_offset,
    })
}

// ---------------------------------------------------------------------------
// inspect-providers pure parts (`inspect-providers.ts:11-136`)
// ---------------------------------------------------------------------------

/// Build the exact-lookup JSON Schema text for one optional string field
/// (`inspect-providers.ts:128-130`).
pub fn exact_input_schema(field: &str, description: &str) -> String {
    format!(
        "{{\"type\":\"object\",\"properties\":{{{}:{{\"type\":\"string\",\"description\":{}}}}},\"additionalProperties\":false}}",
        json_escape(field),
        json_escape(description),
    )
}

/// First-party Host inspect provider manifest directory (`inspect-providers.ts:44-99`).
///
/// Pure static metadata only: `Service/listService`, `Event/listEvents`, `Config/listConfigs`,
/// `Runtime/getVersion`, and `Tool/listTools`. Live `api-catalog` query logic is deferred.
pub fn first_party_host_provider_manifests() -> Vec<CordisInspectProviderManifest> {
    let service_input = exact_input_schema(
        "service",
        "Exact Service key. Omit it for the compact Service and method-signature directory.",
    );
    let event_input = exact_input_schema(
        "event",
        "Exact Event name. Omit it for the compact Event and listener-signature directory.",
    );

    vec![
        CordisInspectProviderManifest {
            id: "Service".to_owned(),
            description: HOST_PROVIDER_SERVICE_DESC.to_owned(),
            methods: vec![CordisInspectMethodManifest {
                name: "listService".to_owned(),
                description: HOST_PROVIDER_SERVICE_DESC.to_owned(),
                input_schema: service_input,
                output_schema: SERVICE_OUTPUT_SCHEMA.to_owned(),
            }],
        },
        CordisInspectProviderManifest {
            id: "Event".to_owned(),
            description: HOST_PROVIDER_EVENT_DESC.to_owned(),
            methods: vec![CordisInspectMethodManifest {
                name: "listEvents".to_owned(),
                description: HOST_PROVIDER_EVENT_DESC.to_owned(),
                input_schema: event_input,
                output_schema: EVENT_OUTPUT_SCHEMA.to_owned(),
            }],
        },
        CordisInspectProviderManifest {
            id: "Config".to_owned(),
            description: HOST_PROVIDER_CONFIG_DESC.to_owned(),
            methods: vec![CordisInspectMethodManifest {
                name: "listConfigs".to_owned(),
                description: HOST_PROVIDER_CONFIG_DESC.to_owned(),
                input_schema: CONFIG_INPUT_SCHEMA.to_owned(),
                output_schema: CONFIG_OUTPUT_SCHEMA.to_owned(),
            }],
        },
        CordisInspectProviderManifest {
            id: "Runtime".to_owned(),
            description: HOST_PROVIDER_RUNTIME_DESC.to_owned(),
            methods: vec![CordisInspectMethodManifest {
                name: "getVersion".to_owned(),
                description: HOST_PROVIDER_RUNTIME_DESC.to_owned(),
                input_schema: EMPTY_INPUT_SCHEMA.to_owned(),
                output_schema: RUNTIME_OUTPUT_SCHEMA.to_owned(),
            }],
        },
        CordisInspectProviderManifest {
            id: "Tool".to_owned(),
            description: HOST_PROVIDER_TOOL_DESC.to_owned(),
            methods: vec![CordisInspectMethodManifest {
                name: "listTools".to_owned(),
                description: HOST_PROVIDER_TOOL_LIST_DESC.to_owned(),
                input_schema: EMPTY_INPUT_SCHEMA.to_owned(),
                output_schema: ANY_OUTPUT_SCHEMA.to_owned(),
            }],
        },
    ]
}

/// Extract a top-level string field `field` from an optional JSON object text payload, returning
/// `None` for non-objects, non-string values, missing keys, malformed JSON, or nesting exceeding
/// [`MAX_JSON_SCAN_DEPTH`] (`inspect-providers.ts:132-135`, pure-std depth-bounded scanner).
pub fn read_exact(input_json: Option<&str>, field: &str) -> Option<String> {
    let raw = input_json?;
    if raw.len() > MAX_INSPECT_INPUT_BYTES {
        return None;
    }
    let mut scanner = MiniJsonScanner {
        bytes: raw.as_bytes(),
        pos: 0,
        depth: 0,
    };
    scanner.ws();
    if scanner.peek()? != b'{' {
        return None;
    }
    scanner.pos += 1;
    scanner.ws();
    if scanner.peek() == Some(b'}') {
        scanner.pos += 1;
        scanner.ws();
        return None;
    }
    let mut found: Option<String> = None;
    loop {
        scanner.ws();
        let key = scanner.parse_string()?;
        scanner.ws();
        if scanner.peek() != Some(b':') {
            return None;
        }
        scanner.pos += 1;
        scanner.ws();
        if key == field {
            if scanner.peek() == Some(b'"') {
                found = Some(scanner.parse_string()?);
            } else {
                scanner.skip_value()?;
                found = None;
            }
        } else {
            scanner.skip_value()?;
        }
        scanner.ws();
        match scanner.peek()? {
            b',' => scanner.pos += 1,
            b'}' => {
                scanner.pos += 1;
                scanner.ws();
                if scanner.pos == scanner.bytes.len() {
                    return found;
                }
                return None;
            }
            _ => return None,
        }
    }
}

struct MiniJsonScanner<'a> {
    bytes: &'a [u8],
    pos: usize,
    depth: usize,
}

impl<'a> MiniJsonScanner<'a> {
    fn ws(&mut self) {
        while self.pos < self.bytes.len()
            && matches!(self.bytes[self.pos], b' ' | b'\t' | b'\n' | b'\r')
        {
            self.pos += 1;
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn skip_value(&mut self) -> Option<()> {
        if self.depth > MAX_JSON_SCAN_DEPTH {
            return None;
        }
        self.ws();
        match self.peek()? {
            b'"' => {
                let _ = self.parse_string()?;
                Some(())
            }
            b'{' => {
                self.pos += 1;
                self.ws();
                if self.peek() == Some(b'}') {
                    self.pos += 1;
                    return Some(());
                }
                self.depth += 1;
                let res = (|| {
                    loop {
                        self.ws();
                        let _ = self.parse_string()?;
                        self.ws();
                        if self.peek() != Some(b':') {
                            return None;
                        }
                        self.pos += 1;
                        self.skip_value()?;
                        self.ws();
                        match self.peek()? {
                            b',' => self.pos += 1,
                            b'}' => {
                                self.pos += 1;
                                return Some(());
                            }
                            _ => return None,
                        }
                    }
                })();
                self.depth -= 1;
                res
            }
            b'[' => {
                self.pos += 1;
                self.ws();
                if self.peek() == Some(b']') {
                    self.pos += 1;
                    return Some(());
                }
                self.depth += 1;
                let res = (|| {
                    loop {
                        self.skip_value()?;
                        self.ws();
                        match self.peek()? {
                            b',' => self.pos += 1,
                            b']' => {
                                self.pos += 1;
                                return Some(());
                            }
                            _ => return None,
                        }
                    }
                })();
                self.depth -= 1;
                res
            }
            b't' => self.consume_literal(b"true"),
            b'f' => self.consume_literal(b"false"),
            b'n' => self.consume_literal(b"null"),
            b'-' | b'0'..=b'9' => self.skip_number(),
            _ => None,
        }
    }

    fn consume_literal(&mut self, lit: &[u8]) -> Option<()> {
        if self.bytes.get(self.pos..)?.starts_with(lit) {
            self.pos += lit.len();
            Some(())
        } else {
            None
        }
    }

    fn skip_number(&mut self) -> Option<()> {
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        match self.peek()? {
            b'0' => self.pos += 1,
            b'1'..=b'9' => {
                while self.peek().is_some_and(|b| b.is_ascii_digit()) {
                    self.pos += 1;
                }
            }
            _ => return None,
        }
        if self.peek() == Some(b'.') {
            self.pos += 1;
            if !self.peek().is_some_and(|b| b.is_ascii_digit()) {
                return None;
            }
            while self.peek().is_some_and(|b| b.is_ascii_digit()) {
                self.pos += 1;
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            if !self.peek().is_some_and(|b| b.is_ascii_digit()) {
                return None;
            }
            while self.peek().is_some_and(|b| b.is_ascii_digit()) {
                self.pos += 1;
            }
        }
        Some(())
    }

    fn parse_string(&mut self) -> Option<String> {
        if self.peek() != Some(b'"') {
            return None;
        }
        self.pos += 1;
        let mut out = String::new();
        loop {
            let byte = self.peek()?;
            match byte {
                b'"' => {
                    self.pos += 1;
                    return Some(out);
                }
                b'\\' => {
                    self.pos += 1;
                    let esc = self.peek()?;
                    self.pos += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{0008}'),
                        b'f' => out.push('\u{000c}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let hi = self.hex4()?;
                            if (0xD800..0xDC00).contains(&hi) {
                                if self.peek() == Some(b'\\') {
                                    self.pos += 1;
                                    if self.peek() == Some(b'u') {
                                        self.pos += 1;
                                        let lo = self.hex4()?;
                                        if (0xDC00..0xE000).contains(&lo) {
                                            let cp = 0x10000
                                                + (((hi - 0xD800) as u32) << 10)
                                                + (lo - 0xDC00) as u32;
                                            out.push(char::from_u32(cp)?);
                                            continue;
                                        }
                                    }
                                }
                                return None;
                            }
                            out.push(char::from_u32(hi as u32)?);
                        }
                        _ => return None,
                    }
                }
                0x00..=0x1F => return None,
                _ => {
                    let rest = std::str::from_utf8(self.bytes.get(self.pos..)?).ok()?;
                    let ch = rest.chars().next()?;
                    out.push(ch);
                    self.pos += ch.len_utf8();
                }
            }
        }
    }

    fn hex4(&mut self) -> Option<u16> {
        let end = self.pos.checked_add(4)?;
        let slice = self.bytes.get(self.pos..end)?;
        let text = std::str::from_utf8(slice).ok()?;
        let value = u16::from_str_radix(text, 16).ok()?;
        self.pos = end;
        Some(value)
    }
}
