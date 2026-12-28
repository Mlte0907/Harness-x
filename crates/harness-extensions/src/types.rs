//! Client-safe wire vocabulary and branded identifiers for dynamic Cordis plugins and inspect
//! queries (`upstream/dsh/packages/extensions/cordis-host-runner/src/types.ts:1-403`).

use std::fmt;
use std::str::FromStr;

use harness_types::SessionId;

use crate::error::ExtensionsError;

/// Maximum byte length for any branded extension identifier (`own-design` DoS cap).
pub const MAX_ID_BYTES: usize = 256;

macro_rules! define_extension_id {
    (
        $(#[$meta:meta])*
        pub struct $name:ident;
        location = $loc:literal;
    ) => {
        $(#[$meta])*
        #[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct $name(String);

        impl $name {
            /// Construct a validated branded identifier, rejecting empty strings and oversized IDs.
            pub fn new(raw: impl Into<String>) -> Result<Self, ExtensionsError> {
                let value = raw.into();
                if value.is_empty() {
                    return Err(ExtensionsError::new(
                        "EXT_INVALID_ID",
                        concat!("non-empty ", stringify!($name)),
                        "empty string \"\"",
                        $loc,
                        concat!("provide a non-empty identifier for ", stringify!($name)),
                    ));
                }
                if value.len() > MAX_ID_BYTES {
                    return Err(ExtensionsError::new(
                        "EXT_ID_TOO_LONG",
                        format!("{} <= {} bytes", stringify!($name), MAX_ID_BYTES),
                        format!("{} bytes", value.len()),
                        $loc,
                        concat!("shorten ", stringify!($name), " to <= 256 bytes"),
                    ));
                }
                Ok(Self(value))
            }

            /// Borrow the underlying identifier string.
            pub fn as_str(&self) -> &str {
                &self.0
            }

            /// Consume the wrapper and return the owned `String`.
            pub fn into_inner(self) -> String {
                self.0
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.0)
            }
        }

        impl AsRef<str> for $name {
            fn as_ref(&self) -> &str {
                &self.0
            }
        }

        impl FromStr for $name {
            type Err = ExtensionsError;

            fn from_str(s: &str) -> Result<Self, Self::Err> {
                Self::new(s)
            }
        }

        impl TryFrom<String> for $name {
            type Error = ExtensionsError;

            fn try_from(value: String) -> Result<Self, Self::Error> {
                Self::new(value)
            }
        }

        impl TryFrom<&str> for $name {
            type Error = ExtensionsError;

            fn try_from(value: &str) -> Result<Self, Self::Error> {
                Self::new(value)
            }
        }
    };
}

define_extension_id! {
    /// Stable identity of one dynamic plugin instance (`types.ts:11`).
    pub struct CordisDynamicPluginId;
    location = "harness-extensions::types::CordisDynamicPluginId::new (upstream: types.ts:11)";
}

define_extension_id! {
    /// Identity of one immutable package version belonging to a dynamic plugin (`types.ts:14`).
    pub struct CordisDynamicPackageId;
    location = "harness-extensions::types::CordisDynamicPackageId::new (upstream: types.ts:14)";
}

define_extension_id! {
    /// Identity of one activation attempt (`types.ts:17`).
    pub struct CordisDynamicPluginRunId;
    location = "harness-extensions::types::CordisDynamicPluginRunId::new (upstream: types.ts:17)";
}

define_extension_id! {
    /// Identity of one human approval request (`types.ts:20`).
    pub struct ApprovalRequestId;
    location = "harness-extensions::types::ApprovalRequestId::new (upstream: types.ts:20)";
}

define_extension_id! {
    /// Identity of one cross-page inspect query (`types.ts:23`).
    pub struct CordisInspectRequestId;
    location = "harness-extensions::types::CordisInspectRequestId::new (upstream: types.ts:23)";
}

/// Runtime plane that owns an inspect provider (`types.ts:26`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CordisInspectPlatform {
    /// Host runtime plane (`"host"`).
    Host,
    /// Browser Client runtime plane (`"client"`).
    Client,
}

impl CordisInspectPlatform {
    /// Wire string representation (`"host"` or `"client"`).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Host => "host",
            Self::Client => "client",
        }
    }

    /// Parse `"host"` or `"client"`, rejecting all other strings fail-closed (`types.ts:26`).
    pub fn parse(raw: &str) -> Result<Self, ExtensionsError> {
        match raw {
            "host" => Ok(Self::Host),
            "client" => Ok(Self::Client),
            other => Err(ExtensionsError::new(
                "EXT_INVALID_PLATFORM",
                "\"host\" or \"client\"",
                format!("unsupported platform ({} bytes)", other.len()),
                "harness-extensions::types::CordisInspectPlatform::parse (upstream: types.ts:26)",
                "use platform \"host\" or \"client\"",
            )),
        }
    }
}

impl fmt::Display for CordisInspectPlatform {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for CordisInspectPlatform {
    type Err = ExtensionsError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

/// Persisted state of the latest activation attempt (`types.ts:110-119`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CordisRunStatus {
    /// Client-bearing package waiting for explicit user approval.
    AwaitingApproval,
    /// Host half is starting.
    StartingHost,
    /// Host half settled (or absent); waiting on Client half activation.
    ClientPending,
    /// All present halves are active with no missing `inject` services.
    Running,
    /// Activated, with at least one half parked waiting on missing `inject` services.
    Waiting,
    /// User declined activation approval (terminal).
    Rejected,
    /// Activation or post-activation render failed (terminal).
    Failed,
    /// Activation was cancelled prior to settlement (terminal).
    Cancelled,
    /// Activation was explicitly stopped (terminal).
    Stopped,
}

impl CordisRunStatus {
    /// Upstream kebab-case status string (`types.ts:110-119`).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AwaitingApproval => "awaiting-approval",
            Self::StartingHost => "starting-host",
            Self::ClientPending => "client-pending",
            Self::Running => "running",
            Self::Waiting => "waiting",
            Self::Rejected => "rejected",
            Self::Failed => "failed",
            Self::Cancelled => "cancelled",
            Self::Stopped => "stopped",
        }
    }

    /// Whether this status is terminal (no outgoing lifecycle transitions allowed).
    pub const fn is_terminal(self) -> bool {
        matches!(
            self,
            Self::Rejected | Self::Failed | Self::Cancelled | Self::Stopped
        )
    }
}

impl fmt::Display for CordisRunStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Lifecycle state of one platform half within an activation attempt (`types.ts:124`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HalfStatus {
    /// Package has no code for this platform half.
    Absent,
    /// Half has not completed startup yet.
    Pending,
    /// Half was stopped or declined before running.
    Stopped,
    /// Half is active with all declared services satisfied.
    Running,
    /// Half fiber is created and parked on missing `inject` services.
    Waiting,
    /// Half failed to load, apply, or render.
    Failed,
}

impl HalfStatus {
    /// Upstream string representation (`types.ts:124`).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Absent => "absent",
            Self::Pending => "pending",
            Self::Stopped => "stopped",
            Self::Running => "running",
            Self::Waiting => "waiting",
            Self::Failed => "failed",
        }
    }
}

impl fmt::Display for HalfStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One platform half within an activation attempt (`types.ts:122-129`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CordisHalfState {
    /// Lifecycle state of this half.
    pub status: HalfStatus,
    /// Services still needed by a successfully created Fiber.
    pub waiting_for: Vec<String>,
    /// Failure text for this half.
    pub error: Option<String>,
}

impl CordisHalfState {
    /// Half is absent (package has no code for this side).
    pub fn absent() -> Self {
        Self {
            status: HalfStatus::Absent,
            waiting_for: Vec::new(),
            error: None,
        }
    }

    /// Half is pending startup.
    pub fn pending() -> Self {
        Self {
            status: HalfStatus::Pending,
            waiting_for: Vec::new(),
            error: None,
        }
    }

    /// Half is stopped.
    pub fn stopped() -> Self {
        Self {
            status: HalfStatus::Stopped,
            waiting_for: Vec::new(),
            error: None,
        }
    }

    /// Half settled into `Running` (empty `waiting_for`) or `Waiting` (non-empty `waiting_for`).
    pub fn active(waiting_for: Vec<String>) -> Self {
        let status = if waiting_for.is_empty() {
            HalfStatus::Running
        } else {
            HalfStatus::Waiting
        };
        Self {
            status,
            waiting_for,
            error: None,
        }
    }

    /// Half failed with an error message.
    pub fn failed(message: impl Into<String>, waiting_for: Vec<String>) -> Self {
        Self {
            status: HalfStatus::Failed,
            waiting_for,
            error: Some(message.into()),
        }
    }
}

/// Stage that failed in a [`CordisRunDiagnostic`] (`types.ts:134`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DiagnosticPhase {
    /// Failure during approval or cancellation before activation.
    Approval,
    /// Failure while loading/evaluating the Host half.
    HostLoad,
    /// Failure while applying the Host half.
    HostApply,
    /// Failure while loading the Client half.
    ClientLoad,
    /// Failure while applying the Client half.
    ClientApply,
    /// Failure while rendering a Client UI slot after load.
    ClientRender,
}

impl DiagnosticPhase {
    /// Upstream kebab-case phase string (`types.ts:134`).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Approval => "approval",
            Self::HostLoad => "host-load",
            Self::HostApply => "host-apply",
            Self::ClientLoad => "client-load",
            Self::ClientApply => "client-apply",
            Self::ClientRender => "client-render",
        }
    }

    /// Whether this phase targets the Host half (`index.ts:1244`).
    pub const fn is_host(self) -> bool {
        matches!(self, Self::HostLoad | Self::HostApply)
    }

    /// Whether this phase targets the Client half.
    pub const fn is_client(self) -> bool {
        matches!(
            self,
            Self::ClientLoad | Self::ClientApply | Self::ClientRender
        )
    }
}

impl fmt::Display for DiagnosticPhase {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Structured failure associated with an exact activation attempt (`types.ts:132-145`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CordisRunDiagnostic {
    /// Stage that failed.
    pub phase: DiagnosticPhase,
    /// Original failure text.
    pub message: String,
    /// Original failure stack when available.
    pub stack: Option<String>,
    /// Stable Plugin identity.
    pub plugin_id: CordisDynamicPluginId,
    /// Immutable Package identity.
    pub package_id: CordisDynamicPackageId,
    /// Exact attempt identity.
    pub plugin_run_id: CordisDynamicPluginRunId,
}

/// Whether a package starts the current version or replaces it (`types.ts:95`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CordisDynamicRunMode {
    /// Start the initial or current version (`"run"`).
    Run,
    /// Replace the current version with a different immutable package (`"update"`).
    Update,
}

impl CordisDynamicRunMode {
    /// Wire string representation (`"run"` or `"update"`).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Run => "run",
            Self::Update => "update",
        }
    }

    /// Parse `"run"` or `"update"`, rejecting all other strings fail-closed.
    pub fn parse(raw: &str) -> Result<Self, ExtensionsError> {
        match raw {
            "run" => Ok(Self::Run),
            "update" => Ok(Self::Update),
            other => Err(ExtensionsError::new(
                "EXT_INVALID_RUN_MODE",
                "\"run\" or \"update\"",
                format!("unsupported mode ({} bytes)", other.len()),
                "harness-extensions::types::CordisDynamicRunMode::parse (upstream: types.ts:95)",
                "use mode \"run\" or \"update\"",
            )),
        }
    }
}

impl fmt::Display for CordisDynamicRunMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// How a model-driven Client activation request left the pending state (`types.ts:98`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RequestRunOutcome {
    /// User approved the request and activation succeeded.
    Approved,
    /// Pre-authorized Client activation completed.
    Completed,
    /// User declined the request.
    Rejected,
    /// Request was cancelled (e.g., stopped or undefined).
    Cancelled,
    /// Activation failed after approval/start.
    Failed,
}

impl RequestRunOutcome {
    /// Upstream string representation (`types.ts:98`).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Approved => "approved",
            Self::Completed => "completed",
            Self::Rejected => "rejected",
            Self::Cancelled => "cancelled",
            Self::Failed => "failed",
        }
    }
}

impl fmt::Display for RequestRunOutcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Error fields preserved across the Host/Client transport (`types.ts:101-106`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CordisErrorDetails {
    /// Original error message.
    pub message: String,
    /// Original stack when supplied.
    pub stack: Option<String>,
}

/// One model-callable read-only query exposed by an inspect provider (`types.ts:29-38`).
///
/// JSON Schema payloads are represented as JSON text (`String`) without `serde_json` (`own-design`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CordisInspectMethodManifest {
    /// Method name, unique within its provider.
    pub name: String,
    /// What the query returns and when to use it.
    pub description: String,
    /// JSON Schema accepted by the query (JSON text).
    pub input_schema: String,
    /// JSON Schema produced by the query (JSON text).
    pub output_schema: String,
}

/// Serializable directory entry for one inspect provider (`types.ts:41-48`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CordisInspectProviderManifest {
    /// Provider identity, unique within one platform.
    pub id: String,
    /// Capability described by this provider.
    pub description: String,
    /// Explicit read-only queries.
    pub methods: Vec<CordisInspectMethodManifest>,
}

/// Provider directory row returned by `cordis_inspect` (`types.ts:51-54`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CordisInspectProviderView {
    /// Runtime plane that executes these methods.
    pub platform: CordisInspectPlatform,
    /// Provider identity, unique within one platform.
    pub id: String,
    /// Capability described by this provider.
    pub description: String,
    /// Explicit read-only queries.
    pub methods: Vec<CordisInspectMethodManifest>,
}

/// Host broadcast requesting one live Client inspect result (`types.ts:57-68`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CordisInspectQueryRequest {
    /// Correlation identity.
    pub request_id: CordisInspectRequestId,
    /// Session whose model requested the query.
    pub agent_id: SessionId,
    /// Provider selected from the Client manifest.
    pub provider: String,
    /// Method selected from the provider manifest.
    pub method: String,
    /// JSON query input text, omitted when the method has no fields.
    pub input: Option<String>,
}

/// Failure reason for a [`CordisInspectQueryResolution`] (`types.ts:75`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CordisInspectQueryFailureReason {
    /// Provider is absent on the target runtime.
    ProviderMissing,
    /// Method is absent on the provider.
    MethodMissing,
    /// Input failed schema validation.
    InvalidInput,
    /// Provider threw an error or the query timed out.
    ProviderError,
    /// Query was cancelled or the registry was disposed.
    Cancelled,
}

impl CordisInspectQueryFailureReason {
    /// Upstream kebab-case failure reason string (`types.ts:75`).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ProviderMissing => "provider-missing",
            Self::MethodMissing => "method-missing",
            Self::InvalidInput => "invalid-input",
            Self::ProviderError => "provider-error",
            Self::Cancelled => "cancelled",
        }
    }
}

impl fmt::Display for CordisInspectQueryFailureReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Result sent from a Client provider to the waiting Host query (`types.ts:71-77`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CordisInspectQueryResolution {
    /// Provider returned JSON text data.
    Ok {
        /// Serialized JSON payload text.
        data: String,
    },
    /// Provider or local timeout/cancellation returned a failure.
    Err {
        /// Structured failure classification.
        reason: CordisInspectQueryFailureReason,
        /// Failure diagnostic message.
        message: String,
    },
}

/// Whether a Client answer claimed the still-pending query (`types.ts:87-92`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CordisInspectResolveAck {
    /// True only for a valid success that settles the query; false for retained failures and
    /// unknown, timed out, cancelled, or late answers.
    pub accepted: bool,
}

/// Latest activation attempt retained independently from the physical run (`types.ts:148-165`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DynamicCordisRunAttempt {
    /// Exact attempt identity.
    pub plugin_run_id: CordisDynamicPluginRunId,
    /// Target Package.
    pub package_id: CordisDynamicPackageId,
    /// Explicit run/update intent.
    pub mode: CordisDynamicRunMode,
    /// Current attempt state.
    pub status: CordisRunStatus,
    /// Pending Client activation request; represents approval only when `requires_approval == Some(true)`.
    pub approval_request_id: Option<ApprovalRequestId>,
    /// Whether the pending Client activation requires a user decision.
    pub requires_approval: Option<bool>,
    /// Host-half state.
    pub host: CordisHalfState,
    /// Client-half state.
    pub client: CordisHalfState,
    /// Most recent failure diagnostic.
    pub error: Option<CordisRunDiagnostic>,
}

/// Active run summary pointer (`types.ts:241-244`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DynamicCordisActiveRunRef {
    /// Exact active activation identity.
    pub plugin_run_id: CordisDynamicPluginRunId,
    /// Active package version.
    pub package_id: CordisDynamicPackageId,
}

/// Package metadata exposed by the inventory without source code (`types.ts:218-229`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DynamicCordisInventoryPackage {
    /// Immutable package version.
    pub package_id: CordisDynamicPackageId,
    /// Package label.
    pub name: String,
    /// User-facing purpose.
    pub purpose: String,
    /// Whether this version contains Host code.
    pub has_host_half: bool,
    /// Whether this version contains Client code.
    pub has_client_half: bool,
}

/// One stable plugin row in the frame-wide inventory (`types.ts:232-248`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DynamicCordisInventoryRow {
    /// Stable plugin instance.
    pub plugin_id: CordisDynamicPluginId,
    /// Session that owns this plugin.
    pub agent_id: SessionId,
    /// Immutable versions in define order.
    pub packages: Vec<DynamicCordisInventoryPackage>,
    /// Last package that completed activation successfully.
    pub current_package_id: Option<CordisDynamicPackageId>,
    /// Package selected for a failed or in-progress transition.
    pub next_package_id: Option<CordisDynamicPackageId>,
    /// Current activation, absent while stopped.
    pub active_run: Option<DynamicCordisActiveRunRef>,
    /// Latest activation attempt, including pending approval and diagnostics.
    pub latest_run: Option<DynamicCordisRunAttempt>,
}

/// Failure reason for [`DynamicCordisUndefineReceipt`] (`types.ts:253`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DynamicCordisUndefineFailureReason {
    /// Plugin does not exist or is not owned by the caller's session.
    PluginMissing,
}

impl DynamicCordisUndefineFailureReason {
    /// Wire string representation (`"plugin-missing"`).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PluginMissing => "plugin-missing",
        }
    }
}

/// Answer to removing a plugin and all of its package versions (`types.ts:251-253`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DynamicCordisUndefineReceipt {
    /// Removal succeeded.
    Ok {
        /// Whether an active run was stopped during removal.
        was_running: bool,
    },
    /// Removal refused because plugin is missing or not owned by the session.
    Err {
        /// Structured reason.
        reason: DynamicCordisUndefineFailureReason,
        /// Actionable message.
        message: String,
    },
}

/// Success status of [`DynamicCordisRunResponse`] (`types.ts:272`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DynamicCordisRunOkStatus {
    /// Waiting for explicit user approval before activating a Client-bearing package.
    AwaitingApproval,
    /// Starting in a Client without requiring fresh approval.
    Starting,
    /// Activation completed synchronously.
    Running,
}

impl DynamicCordisRunOkStatus {
    /// Upstream kebab-case status string (`types.ts:272`).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AwaitingApproval => "awaiting-approval",
            Self::Starting => "starting",
            Self::Running => "running",
        }
    }
}

/// Failure reason of [`DynamicCordisRunResponse`] (9 upstream variants, `types.ts:288-297`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DynamicCordisRunFailureReason {
    /// Plugin does not exist or is not owned by the session.
    PluginMissing,
    /// Package does not exist on the plugin.
    PackageMissing,
    /// Mode (`run`/`update`) conflicts with `current_package_id`.
    InvalidMode,
    /// Another activation or approval request is already in flight.
    TransitionInFlight,
    /// Host half failed to load or apply.
    HostHalfFailed,
    /// Client half failed to load or apply.
    ClientHalfFailed,
    /// User declined activation approval.
    Rejected,
    /// Activation was cancelled before completion.
    Cancelled,
    /// Plugin is not currently running.
    NotRunning,
}

impl DynamicCordisRunFailureReason {
    /// Upstream kebab-case failure reason string (`types.ts:288-297`).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PluginMissing => "plugin-missing",
            Self::PackageMissing => "package-missing",
            Self::InvalidMode => "invalid-mode",
            Self::TransitionInFlight => "transition-in-flight",
            Self::HostHalfFailed => "host-half-failed",
            Self::ClientHalfFailed => "client-half-failed",
            Self::Rejected => "rejected",
            Self::Cancelled => "cancelled",
            Self::NotRunning => "not-running",
        }
    }
}

/// Result shared by model-driven and panel-driven activation (`types.ts:268-301`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DynamicCordisRunResponse {
    /// Activation succeeded or entered a valid in-flight state.
    Ok {
        /// Synchronous completion, Client start, or awaiting approval.
        status: DynamicCordisRunOkStatus,
        /// Stable plugin identity.
        plugin_id: CordisDynamicPluginId,
        /// Target package version.
        package_id: CordisDynamicPackageId,
        /// Exact activation identity.
        plugin_run_id: CordisDynamicPluginRunId,
        /// Missing Host services.
        waiting_for: Vec<String>,
        /// Missing Client services reported by the approving page.
        client_waiting_for: Option<Vec<String>>,
        /// Last fully successful Package.
        current_package_id: Option<CordisDynamicPackageId>,
        /// Selected transition target.
        next_package_id: Option<CordisDynamicPackageId>,
        /// Explicit lifecycle intent.
        mode: CordisDynamicRunMode,
    },
    /// Activation failed or was refused.
    Err {
        /// Structured failure reason.
        reason: DynamicCordisRunFailureReason,
        /// Actionable message.
        message: String,
        /// Optional failure stack.
        stack: Option<String>,
    },
}

/// Failure reason for [`DynamicCordisStopResponse`] (`types.ts:306`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DynamicCordisStopFailureReason {
    /// Plugin does not exist or is not owned by the session.
    PluginMissing,
    /// Plugin has no active run or pending request.
    NotRunning,
}

impl DynamicCordisStopFailureReason {
    /// Wire string representation (`"plugin-missing"` or `"not-running"`).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PluginMissing => "plugin-missing",
            Self::NotRunning => "not-running",
        }
    }
}

/// Result of stopping a Plugin without deleting its Packages (`types.ts:304-306`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DynamicCordisStopResponse {
    /// Plugin stopped cleanly.
    Ok,
    /// Stop refused.
    Err {
        /// Structured reason.
        reason: DynamicCordisStopFailureReason,
        /// Actionable message.
        message: String,
    },
}

/// Host and Client source code container (`registry.ts:89, 134`).
///
/// Implements manual [`fmt::Debug`] that NEVER emits `host` or `client` source text — only
/// presence booleans and byte lengths (`own-design`, `docs/tasks/M2-batch14.yaml` hard constraint).
#[derive(Clone, PartialEq, Eq, Default)]
pub struct DynamicCordisCodeSource {
    /// Host function body source, when present.
    pub host: Option<String>,
    /// Client function body source, when present.
    pub client: Option<String>,
}

impl DynamicCordisCodeSource {
    /// Construct a host-only source payload.
    pub fn host_only(host: impl Into<String>) -> Self {
        Self {
            host: Some(host.into()),
            client: None,
        }
    }

    /// Construct a client-only source payload.
    pub fn client_only(client: impl Into<String>) -> Self {
        Self {
            host: None,
            client: Some(client.into()),
        }
    }

    /// Construct a dual-half source payload.
    pub fn both(host: impl Into<String>, client: impl Into<String>) -> Self {
        Self {
            host: Some(host.into()),
            client: Some(client.into()),
        }
    }
}

impl fmt::Debug for DynamicCordisCodeSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DynamicCordisCodeSource")
            .field("has_host", &self.host.is_some())
            .field("host_bytes", &self.host.as_ref().map(String::len).unwrap_or(0))
            .field("has_client", &self.client.is_some())
            .field(
                "client_bytes",
                &self.client.as_ref().map(String::len).unwrap_or(0),
            )
            .finish()
    }
}
