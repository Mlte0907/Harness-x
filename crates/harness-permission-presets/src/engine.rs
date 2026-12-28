//! Pure preset table engine: derivation, resolution, catalog, Auto integration lifecycle,
//! switch planning, initial session pinning, and `/permission` command evaluation.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/interaction/permission-presets/src/index.ts:166-566`
//!     (`failureMessage`, `PermissionPresetService`: constructor validation, `names`, `catalog`,
//!     `setPreset`, `registerAuto`, `defaultPreset`, `current`, `derive`, `resolve`, `optionOf`,
//!     `set`, `apply`, `pinInitialPermission`, `/permission` command handler)
//!   - Tests mirrored:
//!     - `upstream/dsh/packages/interaction/permission-presets/tests/permission-presets.spec.ts:112-558`
//!     - `upstream/dsh/packages/interaction/permission-presets/tests/projection.spec.ts:144-215`
//!     - `upstream/dsh/packages/interaction/permission-presets/tests/initialization.spec.ts:50-105`
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/effects.txt:5-23` (pure planning: emits [`PlannedKnobEvent`] values
//!     rather than performing direct session/Cordis I/O; never self-grants host capabilities)
//!   - `AGENTS.md` §4 Invariant #2 (deny-by-default: outputs preset decisions only, zero `Cap`s)

use std::collections::BTreeSet;
use std::fmt;

use harness_caps::ApprovalPolicy;

use crate::error::{PermissionPresetError, PermissionPresetErrorCode};
use crate::projection::{
    apply_permission_event, KnobState, PermissionProjectionEvent, PermissionProjectionState,
};
use crate::types::{
    auto_preset_spec, default_presets, validate_preset_key, PermissionCatalog,
    PermissionPresetSetRequest, PermissionSelection, PresetOption, PresetSpec, SandboxMode,
    AUTO_PRESET, CUSTOM_PRESET, MAX_COMMAND_INPUT_BYTES, MAX_PRESETS,
};

/// Configuration for [`PermissionPresetEngine`] (`index.ts:151-164, 211-232`).
#[derive(Clone, PartialEq, Eq)]
pub struct PermissionPresetConfig {
    /// Configured presets in declaration order (never contains `"custom"` or `"auto"`).
    pub presets: Vec<(String, PresetSpec)>,
    /// Mounted shell executor's sandbox confinement default (`None` => unconfined => rejected).
    pub composition_sandbox_default: Option<SandboxMode>,
    /// Mounted approval service's default policy (`None` falls back to `ApprovalPolicy::Ask`).
    pub composition_approval_default: Option<ApprovalPolicy>,
    /// Optional explicit default preset for new sessions.
    pub default_preset: Option<String>,
}

impl PermissionPresetConfig {
    /// Default DSH composition: shipped two-preset table, `workspace-write` sandbox, `ask`
    /// approval, inferred default preset.
    pub fn default_workspace() -> Self {
        Self {
            presets: default_presets(),
            composition_sandbox_default: Some(SandboxMode::WorkspaceWrite),
            composition_approval_default: Some(ApprovalPolicy::Ask),
            default_preset: None,
        }
    }
}

impl fmt::Debug for PermissionPresetConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PermissionPresetConfig")
            .field("presets_len", &self.presets.len())
            .field(
                "composition_sandbox_default",
                &self.composition_sandbox_default,
            )
            .field(
                "composition_approval_default",
                &self.composition_approval_default,
            )
            .field(
                "default_preset_bytes",
                &self.default_preset.as_ref().map(String::len),
            )
            .finish()
    }
}

/// One durable session event planned by [`PermissionPresetEngine::plan_set`] or
/// [`PermissionPresetEngine::plan_initial_permission`].
///
/// Pure data: the host wiring layer is responsible for appending these events through the
/// canonical `permission/preset`, `sandbox/mode`, and `approval/policy` setters.
#[derive(Clone, PartialEq, Eq)]
pub enum PlannedKnobEvent {
    /// Append `permission/preset { preset }`.
    PermissionPreset(String),
    /// Call `setSandboxMode(session, mode)`.
    SandboxMode(SandboxMode),
    /// Call `setApprovalPolicy(session, policy)` (or `approval.setPolicy` for interactive commands).
    ApprovalPolicy(ApprovalPolicy),
}

impl PlannedKnobEvent {
    /// Convert to the corresponding [`PermissionProjectionEvent`] for deterministic folding.
    pub fn to_projection_event(&self) -> PermissionProjectionEvent {
        match self {
            Self::PermissionPreset(preset) => PermissionProjectionEvent::PermissionPreset {
                preset: preset.clone(),
            },
            Self::SandboxMode(mode) => PermissionProjectionEvent::SandboxMode { mode: *mode },
            Self::ApprovalPolicy(policy) => {
                PermissionProjectionEvent::ApprovalPolicy { policy: *policy }
            }
        }
    }

    /// Canonical DSH event type string.
    pub const fn event_type(&self) -> &'static str {
        match self {
            Self::PermissionPreset(_) => "permission/preset",
            Self::SandboxMode(_) => "sandbox/mode",
            Self::ApprovalPolicy(_) => "approval/policy",
        }
    }
}

impl fmt::Debug for PlannedKnobEvent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PermissionPreset(p) => f
                .debug_struct("PlannedKnobEvent::PermissionPreset")
                .field("preset_bytes", &p.len())
                .finish(),
            Self::SandboxMode(mode) => f
                .debug_struct("PlannedKnobEvent::SandboxMode")
                .field("mode", mode)
                .finish(),
            Self::ApprovalPolicy(policy) => f
                .debug_struct("PlannedKnobEvent::ApprovalPolicy")
                .field("policy", policy)
                .finish(),
        }
    }
}

/// Result of planning a preset switch (`index.ts:313-358, 484-500`).
#[derive(Clone, PartialEq, Eq)]
pub struct SwitchPlan {
    /// Ordered knob events to commit (empty on no-op switch).
    pub events: Vec<PlannedKnobEvent>,
    /// Resulting folded projection state after committing `events`.
    pub resulting_state: PermissionProjectionState,
    /// Resulting `permissions` projection view after committing `events`.
    pub resulting_selection: PermissionSelection,
}

impl fmt::Debug for SwitchPlan {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SwitchPlan")
            .field("events_len", &self.events.len())
            .field("resulting_state", &self.resulting_state)
            .field("resulting_selection", &self.resulting_selection)
            .finish()
    }
}

/// Result of planning initial permission pinning during Agent creation (`index.ts:512-540`).
#[derive(Clone, PartialEq, Eq)]
pub struct InitialPermissionPlan {
    /// Ordered missing durable events to append (empty when nothing needs filling).
    pub events: Vec<PlannedKnobEvent>,
    /// Resulting folded projection state.
    pub resulting_state: PermissionProjectionState,
    /// Resulting `permissions` projection view.
    pub resulting_selection: PermissionSelection,
}

impl fmt::Debug for InitialPermissionPlan {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InitialPermissionPlan")
            .field("events_len", &self.events.len())
            .field("resulting_state", &self.resulting_state)
            .field("resulting_selection", &self.resulting_selection)
            .finish()
    }
}

/// Pure result of evaluating the `/permission` slash command (`index.ts:265-282`).
#[derive(Clone, PartialEq, Eq)]
pub enum PermissionCommandOutcome {
    /// Command succeeded (`kind: 'success'`); `plan` is `Some` when a switch was requested.
    Success {
        /// Rendered settlement text (follows DSH no-self-labeling rule).
        text: String,
        /// Planned knob writes, or `None` for bare status query `/permission`.
        plan: Option<SwitchPlan>,
    },
    /// Command failed (`kind: 'error'`), writing nothing.
    Error {
        /// Actionable error text.
        text: String,
    },
}

impl fmt::Debug for PermissionCommandOutcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Success { text, plan } => f
                .debug_struct("PermissionCommandOutcome::Success")
                .field("text_bytes", &text.len())
                .field("has_plan", &plan.is_some())
                .finish(),
            Self::Error { text } => f
                .debug_struct("PermissionCommandOutcome::Error")
                .field("text_bytes", &text.len())
                .finish(),
        }
    }
}

/// Join multiple listener veto messages using `"; "` (`failureMessage`, `index.ts:172-179`).
pub fn format_failure_messages(messages: &[&str]) -> String {
    messages.join("; ")
}

/// Pure permission-preset table, derivation, catalog, and switch planner mirroring
/// `PermissionPresetService` (`index.ts:187-566`) without Cordis or host I/O.
#[derive(Clone)]
pub struct PermissionPresetEngine {
    presets: Vec<(String, PresetSpec)>,
    composition_sandbox_default: SandboxMode,
    composition_approval_default: ApprovalPolicy,
    inferred_default: String,
    configured_default_preset: Option<String>,
    auto_registered: bool,
}

impl fmt::Debug for PermissionPresetEngine {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PermissionPresetEngine")
            .field("presets_len", &self.presets.len())
            .field(
                "composition_sandbox_default",
                &self.composition_sandbox_default,
            )
            .field(
                "composition_approval_default",
                &self.composition_approval_default,
            )
            .field("inferred_default_bytes", &self.inferred_default.len())
            .field(
                "configured_default_preset_bytes",
                &self.configured_default_preset.as_ref().map(String::len),
            )
            .field("auto_registered", &self.auto_registered)
            .finish()
    }
}

impl PermissionPresetEngine {
    /// Construct and validate a [`PermissionPresetEngine`] (`index.ts:206-232`).
    pub fn new(config: PermissionPresetConfig) -> Result<Self, PermissionPresetError> {
        let location = "harness-permission-presets::engine::PermissionPresetEngine::new (index.ts:206)";

        if config.presets.len() > MAX_PRESETS {
            return Err(PermissionPresetError::new(
                PermissionPresetErrorCode::LimitExceeded,
                "preset table exceeds MAX_PRESETS",
                format!("<= {MAX_PRESETS} presets"),
                format!("{} presets", config.presets.len()),
                location,
                "reduce the number of configured presets",
            ));
        }

        let mut seen = BTreeSet::new();
        for (name, spec) in &config.presets {
            validate_preset_key(name, location)?;
            if name == CUSTOM_PRESET {
                return Err(PermissionPresetError::new(
                    PermissionPresetErrorCode::ReservedPresetName,
                    format!(
                        "permission: \"{CUSTOM_PRESET}\" is reserved for the derived not-a-preset state and cannot name a table entry"
                    ),
                    "preset key other than \"custom\"",
                    "reserved key \"custom\"",
                    location,
                    "remove \"custom\" from presets table",
                ));
            }
            if name == AUTO_PRESET {
                return Err(PermissionPresetError::new(
                    PermissionPresetErrorCode::ReservedPresetName,
                    format!(
                        "permission: \"{AUTO_PRESET}\" is reserved and cannot name a configured preset"
                    ),
                    "preset key other than \"auto\"",
                    "reserved key \"auto\"",
                    location,
                    "register Auto dynamically via register_auto() instead of presets table",
                ));
            }
            if !seen.insert(name.as_str()) {
                return Err(PermissionPresetError::new(
                    PermissionPresetErrorCode::InvalidInput,
                    "duplicate preset name in table",
                    "unique preset keys",
                    "duplicate key",
                    location,
                    "deduplicate preset table keys",
                ));
            }
            spec.validate()?;
        }

        let Some(sandbox_default) = config.composition_sandbox_default else {
            return Err(PermissionPresetError::new(
                PermissionPresetErrorCode::UnconfinedExecutor,
                "permission: the mounted bash executor does not confine (no sandboxMode) — presets bundle a sandbox mode, so composing this plugin over an unconfined executor is a misconfiguration",
                "confining sandboxMode default",
                "None (unconfined executor)",
                location,
                "compose a confining sandbox executor before enabling permission presets",
            ));
        };
        let approval_default = config
            .composition_approval_default
            .unwrap_or(ApprovalPolicy::Ask);

        if let Some(ref def) = config.default_preset {
            validate_preset_key(def, location)?;
        }

        let mut engine = Self {
            presets: config.presets,
            composition_sandbox_default: sandbox_default,
            composition_approval_default: approval_default,
            inferred_default: String::new(),
            configured_default_preset: config.default_preset,
            auto_registered: false,
        };

        let inferred = engine.derive(&KnobState::empty());
        let initial_default = engine
            .configured_default_preset
            .as_deref()
            .unwrap_or(inferred.as_str())
            .to_owned();

        if initial_default == CUSTOM_PRESET {
            return Err(PermissionPresetError::new(
                PermissionPresetErrorCode::MissingDefaultPreset,
                "permission: composed sandbox and approval defaults match no preset; configure defaultPreset explicitly",
                "composed defaults matching a configured preset or explicit defaultPreset",
                "derived \"custom\"",
                location,
                "configure defaultPreset explicitly or add a matching preset",
            ));
        }

        // Validate that the initial default resolves in the configured table (`index.ts:224`).
        engine.resolve(&initial_default)?;
        engine.inferred_default = inferred;
        Ok(engine)
    }

    /// Advertised selectable preset names: configured entries in declaration order, followed by
    /// `"auto"` while its integration is live (`index.ts:291-293`).
    pub fn names(&self) -> Vec<String> {
        let mut out: Vec<String> = self.presets.iter().map(|(k, _)| k.clone()).collect();
        if self.auto_registered {
            out.push(AUTO_PRESET.to_owned());
        }
        out
    }

    /// Whether the session-only `"auto"` integration is currently active.
    pub const fn is_auto_registered(&self) -> bool {
        self.auto_registered
    }

    /// Publish the fixed current-session `"auto"` preset (`index.ts:378-386`).
    ///
    /// Rejects duplicate registration; returns `Ok(true)` indicating catalog changed.
    pub fn register_auto(&mut self) -> Result<bool, PermissionPresetError> {
        let location =
            "harness-permission-presets::engine::PermissionPresetEngine::register_auto (index.ts:378)";
        if self.auto_registered {
            return Err(PermissionPresetError::new(
                PermissionPresetErrorCode::AutoAlreadyRegistered,
                "permission: preset \"auto\" is already registered",
                "auto not yet registered",
                "auto already active",
                location,
                "unregister the existing Auto integration before registering another",
            ));
        }
        self.auto_registered = true;
        Ok(true)
    }

    /// Remove the `"auto"` integration (`index.ts:382-385`).
    ///
    /// Returns `true` if Auto was active (catalog changed).
    pub fn unregister_auto(&mut self) -> bool {
        let was = self.auto_registered;
        self.auto_registered = false;
        was
    }

    /// Resolve the default preset for future sessions (`index.ts:225-229, 396-398`).
    ///
    /// `volatile_override` models a live settings override; fails if it names anything outside
    /// the configured preset table (including `"auto"` or `"custom"`).
    pub fn default_preset(
        &self,
        volatile_override: Option<&str>,
    ) -> Result<String, PermissionPresetError> {
        let location =
            "harness-permission-presets::engine::PermissionPresetEngine::default_preset (index.ts:225)";
        let candidate = volatile_override
            .or(self.configured_default_preset.as_deref())
            .unwrap_or(self.inferred_default.as_str());
        if !self.presets.iter().any(|(k, _)| k == candidate) {
            return Err(PermissionPresetError::new(
                PermissionPresetErrorCode::UnknownPreset,
                format!("permission: unknown default preset \"{candidate}\""),
                "a preset key present in configured presets table",
                format!("<{} bytes>", candidate.len()),
                location,
                "repair defaultPreset to name one of the configured presets (never \"auto\" or \"custom\")",
            ));
        }
        Ok(candidate.to_owned())
    }

    /// Resolve an available preset's knob bundle (`index.ts:449-455`).
    pub fn resolve(&self, name: &str) -> Result<PresetSpec, PermissionPresetError> {
        let location =
            "harness-permission-presets::engine::PermissionPresetEngine::resolve (index.ts:449)";
        self.spec_of(name).ok_or_else(|| {
            PermissionPresetError::new(
                PermissionPresetErrorCode::UnknownPreset,
                format!(
                    "permission: unknown preset \"{name}\" (known: {})",
                    self.names().join(", ")
                ),
                "configured preset name or active \"auto\"",
                format!("<{} bytes>", name.len()),
                location,
                "select one of engine.names()",
            )
        })
    }

    /// Build the client presentation option for an available preset or `"custom"` (`index.ts:465-471`).
    pub fn option_of(&self, name: &str) -> Result<PresetOption, PermissionPresetError> {
        if name == CUSTOM_PRESET {
            return Ok(PresetOption {
                value: CUSTOM_PRESET.to_owned(),
                name: "Custom".to_owned(),
                description: Some(
                    "Current sandbox and approval settings do not match a preset.".to_owned(),
                ),
            });
        }
        let spec = self.resolve(name)?;
        Ok(PresetOption {
            value: name.to_owned(),
            name: spec.name.unwrap_or_else(|| name.to_owned()),
            description: spec.description,
        })
    }

    /// Read the complete process-level catalog (`index.ts:300-306`).
    pub fn catalog(
        &self,
        volatile_default_override: Option<&str>,
    ) -> Result<PermissionCatalog, PermissionPresetError> {
        let mut options = Vec::with_capacity(self.presets.len().saturating_add(1));
        for name in self.names() {
            options.push(self.option_of(&name)?);
        }
        let mut default_options = Vec::with_capacity(self.presets.len());
        for (name, _) in &self.presets {
            default_options.push(self.option_of(name)?);
        }
        let default_preset = self.default_preset(volatile_default_override)?;
        Ok(PermissionCatalog {
            options,
            default_options,
            default_preset,
        })
    }

    /// Resolve the preset matching a folded [`KnobState`] (`index.ts:429-441`).
    ///
    /// - A still-matching last selection wins shared-bundle ties.
    /// - A still-selected live `"auto"` also matches `ApprovalPolicy::Never` (delegated child pin).
    /// - Otherwise the first configured preset matching `(sandbox, approval)` wins.
    /// - Returns `"custom"` when no available preset matches.
    pub fn derive(&self, state: &KnobState) -> String {
        let sandbox = state.sandbox.unwrap_or(self.composition_sandbox_default);
        let approval = state.approval.unwrap_or(self.composition_approval_default);
        let matches = |spec: &PresetSpec| spec.sandbox == sandbox && spec.approval == approval;

        if let Some(ref preset_name) = state.preset {
            if let Some(spec) = self.spec_of(preset_name) {
                if matches(&spec) {
                    return preset_name.clone();
                }
                if preset_name == AUTO_PRESET
                    && spec.sandbox == sandbox
                    && approval == ApprovalPolicy::Never
                {
                    return AUTO_PRESET.to_owned();
                }
            }
        }
        for (name, spec) in &self.presets {
            if matches(spec) {
                return name.clone();
            }
        }
        CUSTOM_PRESET.to_owned()
    }

    /// Resolve the effective preset name for a [`PermissionProjectionState`] (`index.ts:424-426`).
    pub fn current(&self, state: &PermissionProjectionState) -> String {
        self.derive(&state.knobs)
    }

    /// Build the wire `permissions` projection view (`index.ts:247`).
    pub fn project_selection(&self, state: &PermissionProjectionState) -> PermissionSelection {
        PermissionSelection::new(self.current(state))
    }

    /// Plan one preset switch (`index.ts:484-500`).
    ///
    /// - Unknown names (including `"custom"` and inactive `"auto"`) fail before planning any event.
    /// - For `"auto"`, runs `admit_auto()` BEFORE any write — even for a no-op re-selection.
    /// - Selecting the already-effective preset with matching knobs produces an empty event list.
    /// - Re-selecting from a drifted `"custom"` state re-records `permission/preset` and repairs
    ///   only the drifted knob(s).
    pub fn plan_set<F>(
        &self,
        state: &PermissionProjectionState,
        name: &str,
        mut admit_auto: F,
    ) -> Result<SwitchPlan, PermissionPresetError>
    where
        F: FnMut() -> Result<(), PermissionPresetError>,
    {
        let spec = self.resolve(name)?;
        if name == AUTO_PRESET {
            admit_auto()?;
        }
        let current = self.current(state);
        let effective_sandbox = state
            .knobs
            .sandbox
            .unwrap_or(self.composition_sandbox_default);
        let effective_approval = state
            .knobs
            .approval
            .unwrap_or(self.composition_approval_default);

        let mut events = Vec::new();
        if current != name {
            events.push(PlannedKnobEvent::PermissionPreset(name.to_owned()));
        }
        if spec.sandbox != effective_sandbox {
            events.push(PlannedKnobEvent::SandboxMode(spec.sandbox));
        }
        if spec.approval != effective_approval {
            events.push(PlannedKnobEvent::ApprovalPolicy(spec.approval));
        }

        let mut next = state.clone();
        for ev in &events {
            let (folded, _) = apply_permission_event(&next, &ev.to_projection_event())?;
            next = folded;
        }
        let resulting_selection = self.project_selection(&next);
        Ok(SwitchPlan {
            events,
            resulting_state: next,
            resulting_selection,
        })
    }

    /// Plan a Remote `permissionPresets.set` call (`index.ts:327-372`).
    ///
    /// Refuses persisted-only (non-live) sessions before resolving or planning any write.
    pub fn plan_remote_set<F>(
        &self,
        live_session_state: Option<&PermissionProjectionState>,
        request: &PermissionPresetSetRequest,
        admit_auto: F,
    ) -> Result<SwitchPlan, PermissionPresetError>
    where
        F: FnMut() -> Result<(), PermissionPresetError>,
    {
        let location =
            "harness-permission-presets::engine::PermissionPresetEngine::plan_remote_set (index.ts:366)";
        let Some(state) = live_session_state else {
            return Err(PermissionPresetError::new(
                PermissionPresetErrorCode::SessionNotLive,
                format!("permission: no live session \"{}\"", request.session_id),
                "live session held by host",
                format!("absent session (<{} bytes>)", request.session_id.as_str().len()),
                location,
                "open or resume the session before switching its permission preset",
            ));
        };
        self.plan_set(state, &request.preset, admit_auto)
    }

    /// Plan initial durable permission pinning during Agent creation (`index.ts:512-540`).
    ///
    /// - Stored `"auto"` requires an active Auto integration and passes `admit_auto()` before
    ///   creation completes (fail-closed rollback on error).
    /// - Fresh unseeded session (`preset=None, sandbox=None, approval=None, !seeded`) pins the
    ///   current user default (`permission/preset`, `sandbox/mode`, `approval/policy`).
    /// - Seeded or partially initialized sessions preserve effective knob values and only fill
    ///   missing durable facts (omitting `permission/preset` when effective value is `"custom"`).
    pub fn plan_initial_permission<F>(
        &self,
        state: &PermissionProjectionState,
        volatile_default_override: Option<&str>,
        mut admit_auto: F,
    ) -> Result<InitialPermissionPlan, PermissionPresetError>
    where
        F: FnMut() -> Result<(), PermissionPresetError>,
    {
        let location = "harness-permission-presets::engine::PermissionPresetEngine::plan_initial_permission (index.ts:512)";
        if state.knobs.preset.as_deref() == Some(AUTO_PRESET) {
            if !self.auto_registered {
                return Err(PermissionPresetError::new(
                    PermissionPresetErrorCode::AutoUnavailable,
                    "permission: cannot restore preset \"auto\" without its active integration",
                    "active Auto integration",
                    "auto integration absent",
                    location,
                    "register Auto integration before restoring an Auto session",
                ));
            }
            admit_auto()?;
        }

        let mut events = Vec::new();
        if state.knobs.preset.is_none()
            && state.knobs.sandbox.is_none()
            && state.knobs.approval.is_none()
            && !state.seeded
        {
            let name = self.default_preset(volatile_default_override)?;
            let spec = self.resolve(&name)?;
            events.push(PlannedKnobEvent::PermissionPreset(name));
            events.push(PlannedKnobEvent::SandboxMode(spec.sandbox));
            events.push(PlannedKnobEvent::ApprovalPolicy(spec.approval));
        } else {
            let effective = self.derive(&state.knobs);
            if state.knobs.preset.is_none() && effective != CUSTOM_PRESET {
                events.push(PlannedKnobEvent::PermissionPreset(effective));
            }
            if state.knobs.sandbox.is_none() {
                events.push(PlannedKnobEvent::SandboxMode(
                    self.composition_sandbox_default,
                ));
            }
            if state.knobs.approval.is_none() {
                events.push(PlannedKnobEvent::ApprovalPolicy(
                    self.composition_approval_default,
                ));
            }
        }

        let mut next = state.clone();
        for ev in &events {
            let (folded, _) = apply_permission_event(&next, &ev.to_projection_event())?;
            next = folded;
        }
        let resulting_selection = self.project_selection(&next);
        Ok(InitialPermissionPlan {
            events,
            resulting_state: next,
            resulting_selection,
        })
    }

    /// Pure `/permission` slash command evaluation (`index.ts:265-282`).
    pub fn evaluate_command<F>(
        &self,
        state: &PermissionProjectionState,
        raw_input: &str,
        admit_auto: F,
    ) -> PermissionCommandOutcome
    where
        F: FnMut() -> Result<(), PermissionPresetError>,
    {
        if raw_input.len() > MAX_COMMAND_INPUT_BYTES {
            return PermissionCommandOutcome::Error {
                text: format!(
                    "command input exceeds {MAX_COMMAND_INPUT_BYTES} bytes"
                ),
            };
        }
        let name = raw_input.trim();
        let available = self.names();
        if name.is_empty() {
            return PermissionCommandOutcome::Success {
                text: format!(
                    "current preset {} (available: {})",
                    self.current(state),
                    available.join(", ")
                ),
                plan: None,
            };
        }
        if !available.iter().any(|n| n == name) {
            return PermissionCommandOutcome::Error {
                text: format!(
                    "unknown preset \"{name}\" (available: {})",
                    available.join(", ")
                ),
            };
        }
        match self.plan_set(state, name, admit_auto) {
            Ok(plan) => PermissionCommandOutcome::Success {
                text: format!("preset {name}"),
                plan: Some(plan),
            },
            Err(err) => PermissionCommandOutcome::Error { text: err.message },
        }
    }

    fn spec_of(&self, name: &str) -> Option<PresetSpec> {
        if let Some((_, spec)) = self.presets.iter().find(|(k, _)| k == name) {
            return Some(spec.clone());
        }
        if name == AUTO_PRESET && self.auto_registered {
            return Some(auto_preset_spec());
        }
        None
    }
}
