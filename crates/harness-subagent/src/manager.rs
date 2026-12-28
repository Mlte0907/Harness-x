//! Pure-`std` subagent runtime & activation manager: provider registry, child catalog, shared
//! per-tree capacity accounting, activation lifecycle state machine, and interrupt/drain logic.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/subagent/subagent/src/index.ts:164-654` (`SubagentRuntime`,
//!     `registerProvider`, `getProvider`, `startActivation`, `rootOf`, `capacityOf`, `namesOf`,
//!     `resolveName`, `interrupt`, `drainDescendants`, `listDescendants`, `assertCapabilities`)
//!   - `upstream/dsh/packages/subagent/subagent/src/manager.ts:1-1613` (`SubagentManager`,
//!     `startLocal`, `startExternal`, `rootOf`, `namesOf`, `capacityOf`, `interrupt`, `drain`,
//!     `drainDescendants`)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/ownership.txt:42-48` & `AGENTS.md` §4 Invariant #4 (`#[must_use]`
//!     [`ProviderRegistration`] and [`ManagedActivation`] handles with explicit consuming
//!     `unregister(self)` / `dispose(self)`)
//!   - `upstream/blood-guide/effects.txt:5-23` & `AGENTS.md` §4 Invariant #3 (pure in-memory
//!     coordination; zero ambient process spawning, network I/O, or direct `std::fs`)
//!   - `AGENTS.md` §4 Invariant #1 (every start/end/provider lifecycle transition appends to
//!     [`LifecycleLog`])

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};

use harness_types::SessionId;

use crate::catalog::{
    catalog_names, SubagentCatalogEntry, SubagentCatalogStore, SubagentDescendantListEntry,
};
use crate::depth::{resolve_child_depth, resolve_max_depth, MaxDepthPolicy, DEFAULT_MAX_DEPTH};
use crate::error::{SubagentError, SubagentErrorCode};
use crate::lifecycle::{
    ActivationState, CapacityPool, CapacitySlot, LifecycleLog, SubagentLifecycleEvent,
};
use crate::names::{
    agent_address, join_agent_path, parent_agent_path, SiblingNameReservations, ROOT_AGENT_NAME,
};
use crate::types::{
    AgentModelSelection, ResolvedSubagentStartRequest, SubagentActivationSpec, SubagentCapacity,
    SubagentDeliveryPolicy, SubagentInterruptAuthority, SubagentMemberNames, SubagentProvider,
    SubagentResult, SubagentRunHandle, SubagentRunId, SubagentRunInfo, SubagentRunEndInfo,
    SubagentStopReason,
};

/// Default shared active child limit per subagent tree (`index.ts:169`).
pub const DEFAULT_MAX_ACTIVE_SUBAGENTS: usize = 8;

/// Runtime configuration for [`SubagentRuntime`] (`index.ts:157-170`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SubagentRuntimeConfig {
    pub max_depth: u64,
    pub max_active_subagents: usize,
}

impl Default for SubagentRuntimeConfig {
    fn default() -> Self {
        Self {
            max_depth: DEFAULT_MAX_DEPTH,
            max_active_subagents: DEFAULT_MAX_ACTIVE_SUBAGENTS,
        }
    }
}

impl SubagentRuntimeConfig {
    pub fn validate(&self) -> Result<(), SubagentError> {
        if self.max_active_subagents < 1 {
            return Err(SubagentError::new(
                SubagentErrorCode::InvalidDepth,
                "max_active_subagents >= 1",
                "max_active_subagents == 0",
                "harness-subagent::manager::SubagentRuntimeConfig::validate (upstream: packages/subagent/subagent/src/index.ts:169)",
                "set max_active_subagents to at least 1",
            ));
        }
        Ok(())
    }
}

/// Live agent entry tracked by the pure in-memory runtime.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LiveAgentRecord {
    pub id: SessionId,
    pub root_id: SessionId,
    pub ancestors: Vec<SessionId>,
    /// `Some("")` for root, `Some("a/b")` for named descendant, `None` for unnamed history.
    pub path: Option<String>,
    pub header_depth: u64,
    pub runtime_depth: Option<i64>,
    pub cwd: String,
    pub is_running: bool,
    pub model_selection: Option<AgentModelSelection>,
}

struct ResidentActivation {
    child_id: SessionId,
    run_id: SubagentRunId,
    provider: String,
    root_id: SessionId,
    ancestors: Vec<SessionId>,
    path: Option<String>,
    local: bool,
    state: ActivationState,
    slot: Option<CapacitySlot>,
    external_handle: Option<Box<dyn SubagentRunHandle>>,
    interrupted: bool,
    result: Option<SubagentResult>,
}

struct RuntimeInner {
    config: SubagentRuntimeConfig,
    draining: bool,
    closing_roots: BTreeSet<SessionId>,
    providers: BTreeMap<String, Arc<dyn SubagentProvider>>,
    live_agents: BTreeMap<SessionId, LiveAgentRecord>,
    root_pools: BTreeMap<SessionId, CapacityPool>,
    resident: BTreeMap<SessionId, ResidentActivation>,
    catalog: SubagentCatalogStore,
    names: SiblingNameReservations,
    next_run_seq: u64,
    next_child_seq: u64,
}

/// Explicit registration handle returned by [`SubagentRuntime::register_provider`].
///
/// Consuming [`ProviderRegistration::unregister`] removes the provider cleanly and emits
/// `subagent/provider-removed` (Invariant #4).
#[must_use = "hold or explicitly call `.unregister()` to remove the provider"]
pub struct ProviderRegistration {
    name: String,
    runtime: Arc<SubagentRuntime>,
    unregistered: bool,
}

impl std::fmt::Debug for ProviderRegistration {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProviderRegistration")
            .field("name", &self.name)
            .field("unregistered", &self.unregistered)
            .finish()
    }
}

impl ProviderRegistration {
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Consume this handle, unregister the provider, and emit `subagent/provider-removed`.
    pub fn unregister(mut self) {
        self.unregistered = true;
        self.runtime.unregister_provider(&self.name);
    }
}

/// Managed activation handle returned by [`SubagentRuntime::start_activation`] (`types.ts:57-71`).
///
/// Consuming [`ManagedActivation::dispose`] or [`ManagedActivation::settle`] explicitly ends
/// this activation and releases its capacity slot (Invariant #4).
#[must_use = "explicitly call `.settle(...)` or `.dispose()` to release activation resources"]
pub struct ManagedActivation {
    child_id: SessionId,
    run_id: SubagentRunId,
    name: String,
    runtime: Arc<SubagentRuntime>,
    consumed: bool,
}

impl std::fmt::Debug for ManagedActivation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ManagedActivation")
            .field("child_id", &self.child_id)
            .field("run_id", &self.run_id)
            .field("name", &self.name)
            .field("consumed", &self.consumed)
            .finish()
    }
}

impl ManagedActivation {
    pub fn child_id(&self) -> &SessionId {
        &self.child_id
    }

    pub fn run_id(&self) -> &SubagentRunId {
        &self.run_id
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    /// Settle this activation with a terminal [`SubagentResult`], releasing its capacity slot.
    pub fn settle(mut self, result: SubagentResult) -> Result<SubagentResult, SubagentError> {
        self.consumed = true;
        self.runtime.settle_activation(&self.child_id, Some(result))
    }

    /// Explicitly stop and release this activation (`types.ts:70`).
    pub fn dispose(mut self) -> Result<SubagentResult, SubagentError> {
        self.consumed = true;
        self.runtime.dispose_activation(&self.child_id)
    }

    /// Hand ownership of the running activation back to the runtime (used by tool-subagent
    /// fire-and-return starts where settlement/drain occurs asynchronously via the runtime).
    pub fn detach(mut self) -> (SessionId, SubagentRunId, String) {
        self.consumed = true;
        (self.child_id, self.run_id, self.name)
    }
}

/// Pure-`std` subagent runtime owning provider registration, activation lifecycle, shared
/// capacity accounting, and parent-owned child catalog discovery.
pub struct SubagentRuntime {
    inner: Mutex<RuntimeInner>,
    lifecycle: LifecycleLog,
}

impl std::fmt::Debug for SubagentRuntime {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let (providers, resident) = self
            .inner
            .lock()
            .map(|g| (g.providers.len(), g.resident.len()))
            .unwrap_or((0, 0));
        f.debug_struct("SubagentRuntime")
            .field("provider_count", &providers)
            .field("resident_count", &resident)
            .finish()
    }
}

impl SubagentRuntime {
    /// Construct a new [`SubagentRuntime`] wrapped in `Arc` so handles can safely reference it.
    pub fn new(config: SubagentRuntimeConfig) -> Result<Arc<Self>, SubagentError> {
        config.validate()?;
        Ok(Arc::new(Self {
            inner: Mutex::new(RuntimeInner {
                config,
                draining: false,
                closing_roots: BTreeSet::new(),
                providers: BTreeMap::new(),
                live_agents: BTreeMap::new(),
                root_pools: BTreeMap::new(),
                resident: BTreeMap::new(),
                catalog: SubagentCatalogStore::new(),
                names: SiblingNameReservations::new(),
                next_run_seq: 0,
                next_child_seq: 0,
            }),
            lifecycle: LifecycleLog::new(),
        }))
    }

    /// Access the append-only [`LifecycleLog`].
    pub fn lifecycle(&self) -> &LifecycleLog {
        &self.lifecycle
    }

    /// Current configured max active subagents (`index.ts:209`).
    pub fn max_active_subagents(&self) -> usize {
        self.inner
            .lock()
            .map(|g| g.config.max_active_subagents)
            .unwrap_or(DEFAULT_MAX_ACTIVE_SUBAGENTS)
    }

    /// Dynamically adjust the tree concurrency limit (existing `running` may temporarily exceed it).
    pub fn set_max_active_subagents(&self, limit: usize) -> Result<(), SubagentError> {
        if limit < 1 {
            return Err(SubagentError::new(
                SubagentErrorCode::InvalidDepth,
                "max_active_subagents >= 1",
                "max_active_subagents == 0",
                "harness-subagent::manager::SubagentRuntime::set_max_active_subagents",
                "set limit to at least 1",
            ));
        }
        let mut g = self.lock_inner()?;
        g.config.max_active_subagents = limit;
        Ok(())
    }

    /// Resolve a tool's configured depth policy against the host default (`index.ts:219-224`).
    pub fn resolve_max_depth(&self, configured: MaxDepthPolicy) -> Option<u64> {
        let host_default = self
            .inner
            .lock()
            .map(|g| g.config.max_depth)
            .unwrap_or(DEFAULT_MAX_DEPTH);
        resolve_max_depth(configured, host_default)
    }

    /// Register a root agent in the live agent table.
    pub fn register_root(
        &self,
        root_id: SessionId,
        cwd: impl Into<String>,
        model_selection: Option<AgentModelSelection>,
    ) -> Result<(), SubagentError> {
        let mut g = self.lock_inner()?;
        g.live_agents.insert(
            root_id.clone(),
            LiveAgentRecord {
                id: root_id.clone(),
                root_id,
                ancestors: Vec::new(),
                path: Some(String::new()),
                header_depth: 0,
                runtime_depth: None,
                cwd: cwd.into(),
                is_running: false,
                model_selection,
            },
        );
        Ok(())
    }

    /// Update the running/idle status of a live agent (used by `list_agents` projection).
    pub fn set_agent_running(&self, id: &SessionId, running: bool) -> Result<(), SubagentError> {
        let mut g = self.lock_inner()?;
        let agent = g.live_agents.get_mut(id).ok_or_else(|| {
            SubagentError::new(
                SubagentErrorCode::Unauthorized,
                format!("live agent \"{id}\""),
                format!("agent \"{id}\" is not registered"),
                "harness-subagent::manager::SubagentRuntime::set_agent_running",
                "register the root or start the subagent first",
            )
        })?;
        agent.is_running = running;
        Ok(())
    }

    /// Inspect whether `id` is currently live and executing a turn.
    pub fn is_agent_running(&self, id: &SessionId) -> bool {
        self.inner
            .lock()
            .ok()
            .and_then(|g| g.live_agents.get(id).map(|a| a.is_running))
            .unwrap_or(false)
    }

    /// Register a named provider (`index.ts:591-610`).
    ///
    /// - Rejects providers that neither declare `continuable` nor `has_start` with `UNSUPPORTED_CAPABILITY`.
    /// - Rejects duplicate provider names with `DUPLICATE_PROVIDER`.
    pub fn register_provider(
        self: &Arc<Self>,
        provider: Arc<dyn SubagentProvider>,
    ) -> Result<ProviderRegistration, SubagentError> {
        let location =
            "harness-subagent::manager::SubagentRuntime::register_provider (upstream: packages/subagent/subagent/src/index.ts:591-610)";
        let name = provider.name().to_owned();
        if name.trim().is_empty() {
            return Err(SubagentError::new(
                SubagentErrorCode::InvalidAgentName,
                "non-empty provider name",
                "empty provider name",
                location,
                "give the provider a non-empty unique name",
            ));
        }
        if !provider.continuable() && !provider.has_start() {
            return Err(SubagentError::new(
                SubagentErrorCode::UnsupportedCapability,
                "provider declaring continuable or implementing start()",
                format!("subagent provider \"{name}\" must declare continuable or implement start"),
                location,
                "set continuable() = true or implement start()",
            ));
        }
        {
            let mut g = self.lock_inner()?;
            if g.providers.contains_key(&name) {
                return Err(SubagentError::new(
                    SubagentErrorCode::DuplicateProvider,
                    format!("unique subagent provider name \"{name}\""),
                    format!("a subagent provider named \"{name}\" is already registered"),
                    location,
                    "unregister the existing provider before registering a replacement",
                ));
            }
            g.providers.insert(name.clone(), provider);
        }
        self.lifecycle
            .emit(SubagentLifecycleEvent::ProviderAdded { name: name.clone() });
        Ok(ProviderRegistration {
            name,
            runtime: Arc::clone(self),
            unregistered: false,
        })
    }

    /// Unregister a provider by name and emit `subagent/provider-removed` if it existed.
    pub fn unregister_provider(&self, name: &str) -> bool {
        let removed = self
            .inner
            .lock()
            .ok()
            .and_then(|mut g| g.providers.remove(name))
            .is_some();
        if removed {
            self.lifecycle.emit(SubagentLifecycleEvent::ProviderRemoved {
                name: name.to_owned(),
            });
        }
        removed
    }

    /// Look up a registered provider by name (`index.ts:617-619`).
    pub fn get_provider(&self, name: &str) -> Option<Arc<dyn SubagentProvider>> {
        self.inner.lock().ok()?.providers.get(name).cloned()
    }

    /// List registered provider names in deterministic order.
    pub fn list_providers(&self) -> Vec<String> {
        self.inner
            .lock()
            .map(|g| g.providers.keys().cloned().collect())
            .unwrap_or_default()
    }

    /// Start a managed local or external activation (`index.ts:245-269`, `manager.ts:320-482`).
    pub fn start_activation(
        self: &Arc<Self>,
        spec: SubagentActivationSpec,
    ) -> Result<ManagedActivation, SubagentError> {
        let location =
            "harness-subagent::manager::SubagentRuntime::start_activation (upstream: packages/subagent/subagent/src/index.ts:245-269)";

        // Phase 1: validate provider, capabilities, caller, admission, depth, reserve name & slot
        let (
            provider,
            root_id,
            ancestors,
            child_depth,
            child_runtime_depth,
            child_cwd,
            reservation,
            path,
            slot,
            pre_child_id,
            run_id,
        ) = {
            let mut g = self.lock_inner()?;
            let provider = g.providers.get(&spec.provider).cloned().ok_or_else(|| {
                SubagentError::new(
                    SubagentErrorCode::NoProvider,
                    format!("registered subagent provider \"{}\"", spec.provider),
                    format!("no subagent provider registered for \"{}\"", spec.provider),
                    location,
                    "register the provider before starting an activation",
                )
            })?;

            if spec.child_id.is_some() && !provider.continuable() {
                return Err(SubagentError::new(
                    SubagentErrorCode::UnsupportedCapability,
                    "continuable local backend for reserved child_id",
                    "reserved child ids require a local backend",
                    location,
                    "omit child_id for external providers or select a continuable provider",
                ));
            }
            assert_provider_capabilities(provider.as_ref(), &spec)?;

            let parent = g.live_agents.get(&spec.parent_id).cloned().ok_or_else(|| {
                SubagentError::new(
                    SubagentErrorCode::Unauthorized,
                    "exact live parent agent",
                    format!("parent agent \"{}\" is not live", spec.parent_id),
                    location,
                    "start activations only from a live parent agent",
                )
            })?;
            assert_admitting_locked(&g, &parent.id, &parent.root_id)?;

            if !provider.continuable()
                && spec.delivery == SubagentDeliveryPolicy::Caller
                && spec.name.is_some()
            {
                return Err(SubagentError::new(
                    SubagentErrorCode::UnsupportedCapability,
                    "cataloged child for named subagent",
                    "agent names require a cataloged child; caller-delivered external runs are not cataloged",
                    location,
                    "omit `name` for caller-delivered external runs or use `delivery: Parent`",
                ));
            }

            let child_depth = resolve_child_depth(
                Some(parent.header_depth),
                parent.runtime_depth,
                spec.max_depth,
            )?;
            let child_runtime_depth = i64::try_from(child_depth).map_err(|_| {
                SubagentError::new(
                    SubagentErrorCode::InvalidDepth,
                    "child_depth representable as non-negative i64",
                    format!("child_depth {child_depth} overflows i64::MAX"),
                    location,
                    "keep delegation depth within i64::MAX",
                )
            })?;

            let needs_catalog =
                provider.continuable() || spec.delivery == SubagentDeliveryPolicy::Parent;
            let reservation = if needs_catalog {
                let committed = catalog_names(g.catalog.list_children(&parent.id)?);
                Some(g.names.reserve(&parent.id, &committed, spec.name.as_deref())?)
            } else {
                None
            };
            let path = join_agent_path(
                parent.path.as_deref(),
                reservation.as_ref().map(|r| r.name()),
            );

            let limit = g.config.max_active_subagents;
            let pool = g.root_pools.entry(parent.root_id.clone()).or_default();
            let slot = pool.reserve(limit)?;

            let mut ancestors = parent.ancestors.clone();
            ancestors.push(parent.id.clone());

            let child_cwd = spec.cwd.clone().unwrap_or_else(|| parent.cwd.clone());

            let pre_child_id = if provider.continuable() {
                let cid = match &spec.child_id {
                    Some(explicit) => explicit.clone(),
                    None => {
                        g.next_child_seq += 1;
                        SessionId::new(format!("subagent-child-{}", g.next_child_seq))
                            .expect("non-empty synthetic child id")
                    }
                };
                if g.resident.contains_key(&cid) || g.live_agents.contains_key(&cid) {
                    slot.release();
                    if let Some(r) = reservation {
                        r.release();
                    }
                    return Err(SubagentError::new(
                        SubagentErrorCode::DuplicateChild,
                        format!("unique child session id \"{cid}\""),
                        format!("subagent \"{cid}\" already exists"),
                        location,
                        "choose a fresh child_id or omit it to auto-generate",
                    ));
                }
                Some(cid)
            } else {
                None
            };

            g.next_run_seq += 1;
            let run_id = SubagentRunId::new(format!("run-{}", g.next_run_seq))
                .expect("non-empty synthetic run id");

            (
                provider,
                parent.root_id,
                ancestors,
                child_depth,
                child_runtime_depth,
                child_cwd,
                reservation,
                path,
                slot,
                pre_child_id,
                run_id,
            )
        };

        // Phase 2: start external provider outside the runtime mutex so provider callbacks cannot deadlock
        let external_handle = if provider.continuable() {
            None
        } else {
            let req = ResolvedSubagentStartRequest {
                cwd: child_cwd.clone(),
                agent_preset: spec.agent_preset.clone(),
                label: Some(spec.label.clone()),
                prompt: spec.prompt.clone(),
                parent_id: spec.parent_id.clone(),
                agent_options: spec.agent_options.clone(),
                max_depth: spec.max_depth,
            };
            match provider.start(&req) {
                Ok(handle) => Some(handle),
                Err(err) => {
                    slot.release();
                    if let Some(r) = reservation {
                        r.release();
                    }
                    return Err(err);
                }
            }
        };

        // Phase 3: verify provider unchanged, commit catalog, publish resident activation
        let (child_id, run_info, display_name) = {
            let mut g = self.lock_inner()?;
            let current_provider = g.providers.get(&spec.provider);
            let unchanged = current_provider.is_some_and(|p| Arc::ptr_eq(p, &provider));
            if !unchanged {
                if let Some(h) = external_handle {
                    let _ = h.dispose();
                }
                slot.release();
                if let Some(r) = reservation {
                    r.release();
                }
                return Err(SubagentError::new(
                    SubagentErrorCode::ProviderChanged,
                    format!("unchanged subagent provider \"{}\"", spec.provider),
                    format!(
                        "subagent provider \"{}\" changed during startup",
                        spec.provider
                    ),
                    location,
                    "retry the delegation against the current provider registration",
                ));
            }

            if let Err(err) = assert_admitting_locked(&g, &spec.parent_id, &root_id) {
                if let Some(h) = external_handle {
                    let _ = h.dispose();
                }
                slot.release();
                if let Some(r) = reservation {
                    r.release();
                }
                return Err(err);
            }

            let child_id = if let Some(ref h) = external_handle {
                let id = h.id().clone();
                if g.resident.contains_key(&id) || g.live_agents.contains_key(&id) {
                    let _ = h.dispose();
                    slot.release();
                    if let Some(r) = reservation {
                        r.release();
                    }
                    return Err(SubagentError::new(
                        SubagentErrorCode::DuplicateChild,
                        format!("unique external child id \"{id}\""),
                        format!("subagent \"{id}\" already exists"),
                        location,
                        "ensure external provider mints unique child ids",
                    ));
                }
                id
            } else {
                pre_child_id.expect("local child_id generated in phase 1")
            };

            let state = ActivationState::Starting.transition(ActivationState::Running)?;
            if let Some(ref res) = reservation {
                if provider.continuable() {
                    g.catalog.establish_continuable(
                        &spec.parent_id,
                        child_id.clone(),
                        spec.label.clone(),
                        res.name().to_owned(),
                    )?;
                } else {
                    g.catalog.establish_external(
                        &spec.parent_id,
                        child_id.clone(),
                        spec.label.clone(),
                        res.name().to_owned(),
                    )?;
                }
            }
            if let Some(res) = reservation {
                res.release();
            }

            if provider.continuable() {
                g.live_agents.insert(
                    child_id.clone(),
                    LiveAgentRecord {
                        id: child_id.clone(),
                        root_id: root_id.clone(),
                        ancestors: ancestors.clone(),
                        path: path.clone(),
                        header_depth: child_depth,
                        runtime_depth: Some(child_runtime_depth),
                        cwd: child_cwd,
                        is_running: true,
                        model_selection: None,
                    },
                );
            }

            let display_name = agent_address(path.as_deref(), &child_id);
            let run_info = SubagentRunInfo {
                run_id: run_id.clone(),
                provider: spec.provider.clone(),
                parent_session_id: spec.parent_id.clone(),
                id: child_id.clone(),
                local: provider.continuable(),
            };
            g.resident.insert(
                child_id.clone(),
                ResidentActivation {
                    child_id: child_id.clone(),
                    run_id: run_id.clone(),
                    provider: spec.provider,
                    root_id,
                    ancestors,
                    path,
                    local: provider.continuable(),
                    state,
                    slot: Some(slot),
                    external_handle,
                    interrupted: false,
                    result: None,
                },
            );
            (child_id, run_info, display_name)
        };

        self.lifecycle.emit(SubagentLifecycleEvent::Start(run_info));
        Ok(ManagedActivation {
            child_id,
            run_id,
            name: display_name,
            runtime: Arc::clone(self),
            consumed: false,
        })
    }

    /// Observe current lifecycle state of a resident activation.
    pub fn activation_state(&self, child_id: &SessionId) -> Option<ActivationState> {
        self.inner
            .lock()
            .ok()
            .and_then(|g| g.resident.get(child_id).map(|a| a.state))
    }

    /// Observe the slash-separated path of a resident (local or external) activation.
    pub fn activation_path(&self, child_id: &SessionId) -> Option<String> {
        self.inner
            .lock()
            .ok()
            .and_then(|g| g.resident.get(child_id).and_then(|a| a.path.clone()))
    }

    /// Transition an activation through `Stopping -> Settled`, releasing its slot and emitting `subagent/end`.
    pub fn settle_activation(
        &self,
        child_id: &SessionId,
        explicit_result: Option<SubagentResult>,
    ) -> Result<SubagentResult, SubagentError> {
        let (run_info, handle, slot, terminal) = {
            let mut g = self.lock_inner()?;
            let Some(act) = g.resident.get_mut(child_id) else {
                return Err(SubagentError::new(
                    SubagentErrorCode::ActivationClosing,
                    format!("resident activation \"{child_id}\""),
                    format!("activation \"{child_id}\" is already settled or not resident"),
                    "harness-subagent::manager::SubagentRuntime::settle_activation",
                    "settle each activation once",
                ));
            };
            act.state = act.state.transition(ActivationState::Stopping)?;
            let run_info = SubagentRunInfo {
                run_id: act.run_id.clone(),
                provider: act.provider.clone(),
                parent_session_id: act.ancestors.last().cloned().unwrap_or_else(|| act.root_id.clone()),
                id: act.child_id.clone(),
                local: act.local,
            };
            let handle = act.external_handle.take();
            let interrupted = act.interrupted;
            let prior = act.result.take();
            let slot = act.slot.take();
            act.state = act.state.transition(ActivationState::Settled)?;
            if let Some(agent) = g.live_agents.get_mut(child_id) {
                agent.is_running = false;
            }
            g.resident.remove(child_id);
            let terminal = explicit_result.or(prior).unwrap_or_else(|| {
                if interrupted {
                    SubagentResult {
                        output: Vec::new(),
                        diagnostic: Some("Interrupted.".to_owned()),
                        stop_reason: SubagentStopReason::Aborted,
                    }
                } else {
                    SubagentResult::completed(Vec::new())
                }
            });
            (run_info, handle, slot, terminal)
        };

        let mut teardown_err: Option<SubagentError> = None;
        let final_result = if let Some(h) = handle {
            let res = match h.result() {
                Ok(r) => r,
                Err(e) => {
                    teardown_err = Some(e);
                    SubagentResult {
                        output: Vec::new(),
                        diagnostic: None,
                        stop_reason: SubagentStopReason::Error,
                    }
                }
            };
            if let Err(e) = h.dispose() {
                if teardown_err.is_none() {
                    teardown_err = Some(e);
                }
            }
            res
        } else {
            terminal
        };

        if let Some(s) = slot {
            s.release();
        }

        let end_info = SubagentRunEndInfo {
            info: run_info,
            stop_reason: if teardown_err.is_some() {
                SubagentStopReason::Error
            } else {
                final_result.stop_reason.clone()
            },
            last_assistant_message: if teardown_err.is_none() && !final_result.output.is_empty() {
                Some(final_result.output.clone())
            } else {
                None
            },
        };
        self.lifecycle.emit(SubagentLifecycleEvent::End(end_info));

        if let Some(err) = teardown_err {
            return Err(SubagentError::new(
                SubagentErrorCode::ActivationTeardownFailed,
                format!("clean teardown for subagent \"{child_id}\""),
                err.found,
                "harness-subagent::manager::SubagentRuntime::settle_activation",
                "inspect provider teardown failure",
            ));
        }
        Ok(final_result)
    }

    /// Dispose an activation (idempotent if already settled).
    pub fn dispose_activation(&self, child_id: &SessionId) -> Result<SubagentResult, SubagentError> {
        let is_resident = self
            .inner
            .lock()
            .ok()
            .is_some_and(|g| g.resident.contains_key(child_id));
        if !is_resident {
            return Ok(SubagentResult {
                output: Vec::new(),
                diagnostic: None,
                stop_reason: SubagentStopReason::Aborted,
            });
        }
        self.settle_activation(child_id, None)
    }

    /// Interrupt one live child under user or exact live ancestor authority
    /// (`index.ts:361-363`, `manager.ts:201-238`).
    pub fn interrupt(
        &self,
        target_session_id: &SessionId,
        authority: &SubagentInterruptAuthority,
    ) -> Result<(), SubagentError> {
        let location =
            "harness-subagent::manager::SubagentRuntime::interrupt (upstream: packages/subagent/subagent/src/manager.ts:201-238)";
        let external_to_dispose = {
            let mut g = self.lock_inner()?;
            if let SubagentInterruptAuthority::Ancestor { agent_id } = authority {
                if !g.live_agents.contains_key(agent_id) {
                    return Err(SubagentError::new(
                        SubagentErrorCode::Unauthorized,
                        format!("live ancestor agent \"{agent_id}\""),
                        format!("interrupting \"{target_session_id}\" requires the exact live ancestor agent"),
                        location,
                        "interrupt only from a live ancestor agent",
                    ));
                }
                if agent_id == target_session_id {
                    return Err(SubagentError::new(
                        SubagentErrorCode::Unauthorized,
                        "descendant target distinct from caller",
                        format!("agent \"{agent_id}\" cannot interrupt itself"),
                        location,
                        "target a child or deeper descendant",
                    ));
                }
            }
            let caller_root = match authority {
                SubagentInterruptAuthority::Ancestor { agent_id } => Some(
                    g.live_agents
                        .get(agent_id)
                        .map(|a| a.root_id.clone())
                        .ok_or_else(|| {
                            SubagentError::new(
                                SubagentErrorCode::Unauthorized,
                                "live ancestor with active tree root",
                                format!("caller \"{agent_id}\" has no active root"),
                                location,
                                "use a live ancestor in the same subagent tree",
                            )
                        })?,
                ),
                SubagentInterruptAuthority::User => None,
            };
            let is_external = {
                let Some(act) = g.resident.get_mut(target_session_id) else {
                    // Absent target is an accepted no-op (`index.ts:355`).
                    return Ok(());
                };
                if let (SubagentInterruptAuthority::Ancestor { agent_id }, Some(c_root)) =
                    (authority, caller_root)
                {
                    if c_root != act.root_id || !act.ancestors.contains(agent_id) {
                        return Err(SubagentError::new(
                            SubagentErrorCode::Unauthorized,
                            format!("target \"{target_session_id}\" in creation lineage of \"{agent_id}\""),
                            format!("subagent \"{target_session_id}\" is not a live descendant of agent \"{agent_id}\""),
                            location,
                            "only an ancestor or trusted user may interrupt a subagent",
                        ));
                    }
                }
                act.interrupted = true;
                !act.local
            };
            if let Some(agent) = g.live_agents.get_mut(target_session_id) {
                agent.is_running = false;
            }
            is_external
        };

        // External backends stop their single execution on interrupt (`manager.ts:233-236`).
        // A2: propagate teardown errors instead of silently discarding them.
        if external_to_dispose {
            self.dispose_activation(target_session_id)?;
        }
        Ok(())
    }

    /// Close admission for one tree root and dispose all its resident activations (`manager.ts:281-285`).
    pub fn drain_descendants(&self, root_id: &SessionId) -> Result<(), SubagentError> {
        let targets: Vec<SessionId> = {
            let mut g = self.lock_inner()?;
            let is_root = g
                .live_agents
                .get(root_id)
                .is_some_and(|a| &a.root_id == root_id);
            if !is_root {
                return Ok(());
            }
            g.closing_roots.insert(root_id.clone());
            g.resident
                .values()
                .filter(|a| &a.root_id == root_id)
                .map(|a| a.child_id.clone())
                .collect()
        };
        let mut errors = Vec::new();
        for id in targets {
            if let Err(e) = self.dispose_activation(&id) {
                errors.push(e.found);
            }
        }
        if !errors.is_empty() {
            return Err(SubagentError::new(
                SubagentErrorCode::ActivationTeardownFailed,
                "clean teardown for all tree activations",
                errors.join("; "),
                "harness-subagent::manager::SubagentRuntime::drain_descendants",
                "inspect failing child disposal handlers",
            ));
        }
        Ok(())
    }

    /// Close global admission and dispose all resident activations (`manager.ts:244-249`).
    pub fn drain_all(&self) -> Result<(), SubagentError> {
        let targets: Vec<SessionId> = {
            let mut g = self.lock_inner()?;
            g.draining = true;
            g.resident.keys().cloned().collect()
        };
        let mut errors = Vec::new();
        for id in targets {
            if let Err(e) = self.dispose_activation(&id) {
                errors.push(e.found);
            }
        }
        if !errors.is_empty() {
            return Err(SubagentError::new(
                SubagentErrorCode::ActivationTeardownFailed,
                "clean teardown for all activations",
                errors.join("; "),
                "harness-subagent::manager::SubagentRuntime::drain_all",
                "inspect failing child disposal handlers",
            ));
        }
        Ok(())
    }

    /// Resolve the live root of `caller_id`'s subagent tree (`index.ts:277-279`, `manager.ts:498-509`).
    pub fn root_of(&self, caller_id: &SessionId) -> Result<SessionId, SubagentError> {
        let g = self.lock_inner()?;
        let agent = g.live_agents.get(caller_id).ok_or_else(|| {
            SubagentError::new(
                SubagentErrorCode::Unauthorized,
                format!("live caller \"{caller_id}\""),
                "subagent tree access requires the exact live caller",
                "harness-subagent::manager::SubagentRuntime::root_of (upstream: packages/subagent/subagent/src/manager.ts:498-509)",
                "use a live root or descendant session id",
            )
        })?;
        if !g.live_agents.contains_key(&agent.root_id) {
            return Err(SubagentError::new(
                SubagentErrorCode::Unauthorized,
                "active live subagent tree root",
                "agent has no active runtime owner",
                "harness-subagent::manager::SubagentRuntime::root_of",
                "ensure the root session remains live",
            ));
        }
        Ok(agent.root_id.clone())
    }

    /// Observe shared capacity `running/limit` of `caller_id`'s tree without reserving a slot
    /// (`index.ts:286-288`, `manager.ts:997-1002`).
    pub fn capacity_of(&self, caller_id: &SessionId) -> Result<SubagentCapacity, SubagentError> {
        let root_id = self.root_of(caller_id)?;
        let g = self.lock_inner()?;
        let running = g.root_pools.get(&root_id).map_or(0, CapacityPool::running);
        Ok(SubagentCapacity {
            running,
            limit: g.config.max_active_subagents,
        })
    }

    /// Report model-facing self and parent names (`index.ts:297-299`, `manager.ts:535-545`).
    pub fn names_of(&self, agent_id: &SessionId) -> Result<SubagentMemberNames, SubagentError> {
        let root_id = self.root_of(agent_id)?;
        if &root_id == agent_id {
            return Ok(SubagentMemberNames {
                self_name: ROOT_AGENT_NAME.to_owned(),
                parent: None,
            });
        }
        let g = self.lock_inner()?;
        let agent = g.live_agents.get(agent_id).ok_or_else(|| {
            SubagentError::new(
                SubagentErrorCode::Unauthorized,
                format!("live agent \"{agent_id}\""),
                "agent has no active runtime owner",
                "harness-subagent::manager::SubagentRuntime::names_of",
                "query names only for live tree members",
            )
        })?;
        let parent_id = agent.ancestors.last().unwrap_or(&root_id);
        let parent_path: Option<String> = match agent.path.as_deref() {
            Some(p) => Some(parent_agent_path(p).to_owned()),
            None => {
                if parent_id == &root_id {
                    Some(String::new())
                } else {
                    g.live_agents.get(parent_id).and_then(|a| a.path.clone())
                }
            }
        };
        Ok(SubagentMemberNames {
            self_name: agent_address(agent.path.as_deref(), agent_id),
            parent: Some(agent_address(parent_path.as_deref(), parent_id)),
        })
    }

    /// Resolve a model-supplied agent name (`"lead"`, slash-separated path, or raw SessionId)
    /// (`index.ts:315-327`).
    pub fn resolve_name(
        &self,
        caller_id: &SessionId,
        name: &str,
    ) -> Result<SessionId, SubagentError> {
        let root_id = self.root_of(caller_id)?;
        if name == ROOT_AGENT_NAME {
            return Ok(root_id);
        }
        let g = self.lock_inner()?;
        if let Some(found) = g.catalog.resolve_agent_path(&root_id, name)? {
            return Ok(found);
        }
        if name.contains('/') {
            return Err(SubagentError::new(
                SubagentErrorCode::AgentNameNotFound,
                format!("existing agent path under root \"{root_id}\""),
                format!("agent name \"{name}\" was not found in this subagent tree"),
                "harness-subagent::manager::SubagentRuntime::resolve_name (upstream: packages/subagent/subagent/src/index.ts:315-327)",
                "use list_agents to inspect valid agent names",
            ));
        }
        SessionId::new(name.to_owned()).map_err(|_| {
            SubagentError::new(
                SubagentErrorCode::AgentNameNotFound,
                "non-empty agent name or SessionId",
                "empty agent name",
                "harness-subagent::manager::SubagentRuntime::resolve_name",
                "pass `lead`, a valid child path, or a SessionId",
            )
        })
    }

    /// List direct children from `parent_id`'s catalog.
    pub fn catalog_children(
        &self,
        parent_id: &SessionId,
    ) -> Result<Vec<SubagentCatalogEntry>, SubagentError> {
        let g = self.lock_inner()?;
        Ok(g.catalog.list_children(parent_id)?.to_vec())
    }

    /// Remove a direct child entry from `parent_id`'s catalog.
    pub fn remove_catalog_child(
        &self,
        parent_id: &SessionId,
        child_id: &SessionId,
    ) -> Result<bool, SubagentError> {
        let mut g = self.lock_inner()?;
        Ok(g.catalog.remove_child(parent_id, child_id))
    }

    /// Recursively list descendants in stable pre-order (`index.ts:421-423`, `list-children.ts:82-149`).
    pub fn list_descendants(
        &self,
        root_session_id: &SessionId,
    ) -> Result<Vec<SubagentDescendantListEntry>, SubagentError> {
        let g = self.lock_inner()?;
        g.catalog
            .list_descendants(root_session_id, |id| g.resident.contains_key(id))
    }

    fn lock_inner(&self) -> Result<std::sync::MutexGuard<'_, RuntimeInner>, SubagentError> {
        self.inner.lock().map_err(|_| {
            SubagentError::new(
                SubagentErrorCode::ContinuationUnavailable,
                "unpoisoned subagent runtime mutex",
                "subagent runtime mutex poisoned",
                "harness-subagent::manager::SubagentRuntime::lock_inner",
                "reconstruct SubagentRuntime",
            )
        })
    }
}

fn assert_provider_capabilities(
    provider: &dyn SubagentProvider,
    spec: &SubagentActivationSpec,
) -> Result<(), SubagentError> {
    let location =
        "harness-subagent::manager::assert_provider_capabilities (upstream: packages/subagent/subagent/src/index.ts:640-652)";
    let caps = provider.capabilities();
    if spec.agent_preset.is_some() && (!caps.agent_preset || provider.inherits_parent_context()) {
        return Err(SubagentError::new(
            SubagentErrorCode::UnsupportedCapability,
            "provider with agentPreset capability and inheritsParentContext=false",
            format!(
                "subagent provider \"{}\" does not support independent agent preset selection",
                provider.name()
            ),
            location,
            "omit agentPreset or select a provider supporting independent presets",
        ));
    }
    if spec.agent_options.is_some() && !caps.agent_options {
        return Err(SubagentError::new(
            SubagentErrorCode::UnsupportedCapability,
            "provider supporting agentOptions capability",
            format!(
                "subagent provider \"{}\" does not support the \"agentOptions\" capability",
                provider.name()
            ),
            location,
            "omit agentOptions or use a provider with capabilities.agentOptions=true",
        ));
    }
    if spec.max_depth.is_some() && !caps.depth_limit {
        return Err(SubagentError::new(
            SubagentErrorCode::UnsupportedCapability,
            "provider supporting depthLimit capability",
            format!(
                "subagent provider \"{}\" does not support the \"depthLimit\" capability",
                provider.name()
            ),
            location,
            "use provider-managed maxDepth or select a provider with capabilities.depthLimit=true",
        ));
    }
    Ok(())
}

fn assert_admitting_locked(
    g: &RuntimeInner,
    caller_id: &SessionId,
    root_id: &SessionId,
) -> Result<(), SubagentError> {
    let location =
        "harness-subagent::manager::assert_admitting_locked (upstream: packages/subagent/subagent/src/manager.ts:893-908)";
    if g.draining {
        return Err(SubagentError::new(
            SubagentErrorCode::Draining,
            "active non-draining subagent runtime",
            "subagents are draining; the operation was not admitted",
            location,
            "do not start new subagents during runtime shutdown",
        ));
    }
    if g.closing_roots.contains(root_id) {
        return Err(SubagentError::new(
            SubagentErrorCode::Draining,
            format!("active tree root \"{root_id}\""),
            format!("subagent tree \"{root_id}\" is draining; the operation was not admitted"),
            location,
            "do not start new subagents under a draining tree root",
        ));
    }
    if let Some(act) = g.resident.get(caller_id) {
        if act.state == ActivationState::Stopping || act.state.is_terminal() {
            return Err(SubagentError::new(
                SubagentErrorCode::ActivationClosing,
                format!("running caller \"{caller_id}\""),
                format!("subagent \"{caller_id}\" is closing"),
                location,
                "do not spawn work from a closing activation",
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::SubagentCapabilities;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    struct MockLocalProvider {
        name: String,
        caps: SubagentCapabilities,
        inherits: bool,
    }

    impl SubagentProvider for MockLocalProvider {
        fn name(&self) -> &str {
            &self.name
        }
        fn capabilities(&self) -> SubagentCapabilities {
            self.caps
        }
        fn inherits_parent_context(&self) -> bool {
            self.inherits
        }
        fn continuable(&self) -> bool {
            true
        }
    }

    struct MockExternalRun {
        id: SessionId,
        disposed: Arc<AtomicBool>,
        output: String,
    }

    impl SubagentRunHandle for MockExternalRun {
        fn id(&self) -> &SessionId {
            &self.id
        }
        fn result(&self) -> Result<SubagentResult, SubagentError> {
            Ok(SubagentResult::completed(vec![self.output.clone()]))
        }
        fn dispose(&self) -> Result<(), SubagentError> {
            self.disposed.store(true, Ordering::SeqCst);
            Ok(())
        }
    }

    struct MockExternalProvider {
        name: String,
        counter: AtomicUsize,
        disposed: Arc<AtomicBool>,
    }

    impl SubagentProvider for MockExternalProvider {
        fn name(&self) -> &str {
            &self.name
        }
        fn capabilities(&self) -> SubagentCapabilities {
            SubagentCapabilities {
                agent_options: false,
                agent_preset: false,
                depth_limit: false,
            }
        }
        fn inherits_parent_context(&self) -> bool {
            false
        }
        fn start(
            &self,
            req: &ResolvedSubagentStartRequest,
        ) -> Result<Box<dyn SubagentRunHandle>, SubagentError> {
            let n = self.counter.fetch_add(1, Ordering::SeqCst) + 1;
            Ok(Box::new(MockExternalRun {
                id: SessionId::new(format!("ext-{n}")).unwrap(),
                disposed: Arc::clone(&self.disposed),
                output: format!("done: {}", req.prompt.join(" ")),
            }))
        }
    }

    #[test]
    fn provider_registry_rejects_duplicates_and_incapable_providers() {
        let rt = SubagentRuntime::new(SubagentRuntimeConfig::default()).unwrap();
        let spawn = Arc::new(MockLocalProvider {
            name: "spawn".to_owned(),
            caps: SubagentCapabilities {
                agent_options: true,
                agent_preset: true,
                depth_limit: true,
            },
            inherits: false,
        });
        let reg = rt.register_provider(spawn.clone()).unwrap();
        assert_eq!(rt.list_providers(), vec!["spawn"]);

        // Duplicate registration rejected
        assert_eq!(
            rt.register_provider(spawn).unwrap_err().code,
            SubagentErrorCode::DuplicateProvider
        );

        // Unregister frees name and emits ProviderRemoved
        reg.unregister();
        assert!(rt.get_provider("spawn").is_none());
        let events = rt.lifecycle().events();
        assert_eq!(events.len(), 2);
        assert!(matches!(events[0], SubagentLifecycleEvent::ProviderAdded { .. }));
        assert!(matches!(events[1], SubagentLifecycleEvent::ProviderRemoved { .. }));
    }

    #[test]
    fn manager_handles_capacity_depth_catalog_interrupt_and_mock_external_provider() {
        let rt = SubagentRuntime::new(SubagentRuntimeConfig {
            max_depth: 2,
            max_active_subagents: 2,
        })
        .unwrap();
        let root_id = SessionId::new("root-sess").unwrap();
        rt.register_root(root_id.clone(), "/workspace", None).unwrap();

        let _local_reg = rt
            .register_provider(Arc::new(MockLocalProvider {
                name: "spawn".to_owned(),
                caps: SubagentCapabilities {
                    agent_options: true,
                    agent_preset: true,
                    depth_limit: true,
                },
                inherits: false,
            }))
            .unwrap();

        let ext_disposed = Arc::new(AtomicBool::new(false));
        let _ext_reg = rt
            .register_provider(Arc::new(MockExternalProvider {
                name: "acp".to_owned(),
                counter: AtomicUsize::new(0),
                disposed: Arc::clone(&ext_disposed),
            }))
            .unwrap();

        // Start named local child 1
        let a1 = rt
            .start_activation(SubagentActivationSpec {
                provider: "spawn".to_owned(),
                label: "review changes".to_owned(),
                name: Some("reviewer".to_owned()),
                child_id: None,
                delivery: SubagentDeliveryPolicy::Parent,
                cwd: None,
                agent_preset: None,
                prompt: vec!["audit diff".to_owned()],
                parent_id: root_id.clone(),
                agent_options: None,
                max_depth: Some(2),
            })
            .unwrap();
        assert_eq!(a1.name(), "reviewer");
        assert_eq!(rt.capacity_of(&root_id).unwrap(), SubagentCapacity { running: 1, limit: 2 });

        // Start external child 2 (auto-named agent-1)
        let a2 = rt
            .start_activation(SubagentActivationSpec {
                provider: "acp".to_owned(),
                label: "external lint".to_owned(),
                name: None,
                child_id: None,
                delivery: SubagentDeliveryPolicy::Parent,
                cwd: None,
                agent_preset: None,
                prompt: vec!["run lint".to_owned()],
                parent_id: root_id.clone(),
                agent_options: None,
                max_depth: None,
            })
            .unwrap();
        assert_eq!(a2.name(), "agent-1");
        assert_eq!(rt.capacity_of(&root_id).unwrap(), SubagentCapacity { running: 2, limit: 2 });

        // Third activation hits capacity limit
        let over_cap = rt
            .start_activation(SubagentActivationSpec {
                provider: "spawn".to_owned(),
                label: "overflow".to_owned(),
                name: None,
                child_id: None,
                delivery: SubagentDeliveryPolicy::Parent,
                cwd: None,
                agent_preset: None,
                prompt: vec!["nope".to_owned()],
                parent_id: root_id.clone(),
                agent_options: None,
                max_depth: Some(2),
            })
            .unwrap_err();
        assert_eq!(over_cap.code, SubagentErrorCode::ActivationLimitReached);

        // Names & path resolution
        assert_eq!(
            rt.names_of(a1.child_id()).unwrap(),
            SubagentMemberNames {
                self_name: "reviewer".to_owned(),
                parent: Some("lead".to_owned()),
            }
        );
        assert_eq!(rt.resolve_name(&root_id, "lead").unwrap(), root_id);
        assert_eq!(
            rt.resolve_name(&root_id, "reviewer").unwrap(),
            a1.child_id().clone()
        );

        // Unauthorized self-interrupt rejected
        assert_eq!(
            rt.interrupt(
                a1.child_id(),
                &SubagentInterruptAuthority::Ancestor {
                    agent_id: a1.child_id().clone(),
                }
            )
            .unwrap_err()
            .code,
            SubagentErrorCode::Unauthorized
        );

        // Authorized ancestor interrupt succeeds
        rt.interrupt(
            a1.child_id(),
            &SubagentInterruptAuthority::Ancestor {
                agent_id: root_id.clone(),
            },
        )
        .unwrap();

        // Settle external activation releases capacity and disposes handle
        let ext_res = a2.settle(SubagentResult::completed(vec!["unused".to_owned()])).unwrap();
        assert_eq!(ext_res.output, vec!["done: run lint"]);
        assert!(ext_disposed.load(Ordering::SeqCst));
        assert_eq!(rt.capacity_of(&root_id).unwrap().running, 1);

        // Nested child from reviewer exceeds max_depth=1
        let depth_err = rt
            .start_activation(SubagentActivationSpec {
                provider: "spawn".to_owned(),
                label: "too deep".to_owned(),
                name: Some("checker".to_owned()),
                child_id: None,
                delivery: SubagentDeliveryPolicy::Parent,
                cwd: None,
                agent_preset: None,
                prompt: vec!["deep".to_owned()],
                parent_id: a1.child_id().clone(),
                agent_options: None,
                max_depth: Some(1),
            })
            .unwrap_err();
        assert_eq!(depth_err.code, SubagentErrorCode::DepthExceeded);

        // Drain root closes admission and settles remaining local activation
        rt.drain_descendants(&root_id).unwrap();
        assert_eq!(rt.capacity_of(&root_id).unwrap().running, 0);
        let _ = a1.dispose();

        // Starting under draining root fails closed with DRAINING
        let draining_err = rt
            .start_activation(SubagentActivationSpec {
                provider: "spawn".to_owned(),
                label: "after drain".to_owned(),
                name: None,
                child_id: None,
                delivery: SubagentDeliveryPolicy::Parent,
                cwd: None,
                agent_preset: None,
                prompt: vec!["nope".to_owned()],
                parent_id: root_id,
                agent_options: None,
                max_depth: None,
            })
            .unwrap_err();
        assert_eq!(draining_err.code, SubagentErrorCode::Draining);
    }

    #[test]
    fn a2_child_depth_i64_overflow_fails_closed() {
        let rt = SubagentRuntime::new(SubagentRuntimeConfig::default()).unwrap();
        let root_id = SessionId::new("root-overflow").unwrap();
        rt.register_root(root_id.clone(), "/workspace", None).unwrap();
        let _reg = rt
            .register_provider(Arc::new(MockLocalProvider {
                name: "spawn".to_owned(),
                caps: SubagentCapabilities {
                    agent_options: true,
                    agent_preset: true,
                    depth_limit: true,
                },
                inherits: false,
            }))
            .unwrap();

        // Simulate a persisted header depth at i64::MAX so child_depth = i64::MAX + 1 overflows i64.
        rt.inner
            .lock()
            .unwrap()
            .live_agents
            .get_mut(&root_id)
            .unwrap()
            .header_depth = i64::MAX as u64;

        let err = rt
            .start_activation(SubagentActivationSpec {
                provider: "spawn".to_owned(),
                label: "overflow child".to_owned(),
                name: Some("deep".to_owned()),
                child_id: None,
                delivery: SubagentDeliveryPolicy::Parent,
                cwd: None,
                agent_preset: None,
                prompt: vec!["hi".to_owned()],
                parent_id: root_id.clone(),
                agent_options: None,
                max_depth: None,
            })
            .unwrap_err();
        assert_eq!(err.code, SubagentErrorCode::InvalidDepth);
        assert!(err.found.contains("overflows i64::MAX"));
        assert_eq!(rt.capacity_of(&root_id).unwrap().running, 0);
        assert!(rt.catalog_children(&root_id).unwrap().is_empty());
    }

    struct FailingDisposeRun {
        id: SessionId,
    }

    impl SubagentRunHandle for FailingDisposeRun {
        fn id(&self) -> &SessionId {
            &self.id
        }
        fn result(&self) -> Result<SubagentResult, SubagentError> {
            Ok(SubagentResult::completed(Vec::new()))
        }
        fn dispose(&self) -> Result<(), SubagentError> {
            Err(SubagentError::new(
                SubagentErrorCode::ActivationTeardownFailed,
                "clean external handle disposal",
                "simulated external dispose failure",
                "test::FailingDisposeRun::dispose",
                "retry disposal",
            ))
        }
    }

    struct FailingDisposeExternalProvider;

    impl SubagentProvider for FailingDisposeExternalProvider {
        fn name(&self) -> &str {
            "failing-ext"
        }
        fn capabilities(&self) -> SubagentCapabilities {
            SubagentCapabilities::default()
        }
        fn inherits_parent_context(&self) -> bool {
            false
        }
        fn start(
            &self,
            _req: &ResolvedSubagentStartRequest,
        ) -> Result<Box<dyn SubagentRunHandle>, SubagentError> {
            Ok(Box::new(FailingDisposeRun {
                id: SessionId::new("ext-fail-1").unwrap(),
            }))
        }
    }

    #[test]
    fn a2_interrupt_propagates_external_dispose_error() {
        let rt = SubagentRuntime::new(SubagentRuntimeConfig::default()).unwrap();
        let root_id = SessionId::new("root-ext-err").unwrap();
        rt.register_root(root_id.clone(), "/workspace", None).unwrap();
        let _reg = rt
            .register_provider(Arc::new(FailingDisposeExternalProvider))
            .unwrap();

        let act = rt
            .start_activation(SubagentActivationSpec {
                provider: "failing-ext".to_owned(),
                label: "external task".to_owned(),
                name: None,
                child_id: None,
                delivery: SubagentDeliveryPolicy::Parent,
                cwd: None,
                agent_preset: None,
                prompt: vec!["work".to_owned()],
                parent_id: root_id,
                agent_options: None,
                max_depth: None,
            })
            .unwrap();
        let (child_id, _, _) = act.detach();

        let err = rt
            .interrupt(&child_id, &SubagentInterruptAuthority::User)
            .unwrap_err();
        assert_eq!(err.code, SubagentErrorCode::ActivationTeardownFailed);
        assert!(err.found.contains("simulated external dispose failure"));
    }
}
