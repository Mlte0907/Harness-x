//! Internal shared runtime state backing the `harness-cordis` context tree, service store,
//! fibers, plugin registry, and event bus.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/vendor/cordis/src/context.ts` (root-shared store, scope inheritance, isolation, intercepts)
//!   - `upstream/dsh/vendor/cordis/src/reflect.ts` (service registry, `locate` lookup chain)
//!   - `upstream/dsh/vendor/cordis/src/fiber.ts` (fiber table, LIFO disposable unwinding)
//!   - `upstream/dsh/vendor/cordis/src/registry.ts` (plugin runtime table)
//!   - `upstream/dsh/vendor/cordis/src/events.ts` (event hook registry & snapshot dispatch)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `docs/blood-design.md` §1 & §2 (deny-by-default `CapabilityGate`, explicit `HostCaps`)
//! - **Own design (`own-design`)**:
//!   - Arena-style `BTreeMap` storage (`ScopeNode` / `FiberRecord` / `PluginRuntimeRecord`) behind
//!     a `Mutex<RuntimeState>` plus a separate `Mutex<EventBusState>` avoids cyclic `Rc`/`Arc`
//!     memory leaks and guarantees deadlock-free reentrancy: **no internal mutex is ever held
//!     while invoking user/plugin closures, disposables, service checks, or event listeners**.

use std::any::Any;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};

use harness_caps::{CapabilityGate, Grant, HostCaps};
use harness_types::{ErrorCode, HarnessError};

use crate::context::{Context, ScopeId, ScopeLabel};
use crate::events::{EventBusState, PluginEvent, PluginLifecycle, ServiceChange, ServiceEvent, StatusChange, StatusEvent};
use crate::fiber::{
    aggregate_disposal_errors, inactive_effect_error, run_disposable, run_disposables_reverse,
    Disposable, EffectMeta, EffectScope, FiberHandle, FiberId, FiberState,
};
use crate::registry::{Plugin, PluginRuntimeInfo};
use crate::service::ServiceImpl;
use crate::utils::{normalize_service_name, DisposableList};

pub(crate) struct ScopeNode {
    pub(crate) parent: Option<ScopeId>,
    /// Services provided directly in this scope node (keyed by normalized service name).
    pub(crate) local_services: BTreeMap<String, ServiceImpl>,
    /// Per-service isolation overrides created by `Context::isolate` / `Context::isolate_with`.
    pub(crate) own_isolations: BTreeMap<String, ScopeLabel>,
    /// Namespace-prefix isolation barriers created by `Context::isolate_namespace`.
    pub(crate) own_isolated_namespaces: BTreeSet<String>,
    /// Intercept config entries attached directly to this scope node.
    pub(crate) own_intercepts: BTreeMap<String, String>,
}

impl ScopeNode {
    fn new(parent: Option<ScopeId>) -> Self {
        Self {
            parent,
            local_services: BTreeMap::new(),
            own_isolations: BTreeMap::new(),
            own_isolated_namespaces: BTreeSet::new(),
            own_intercepts: BTreeMap::new(),
        }
    }
}

pub(crate) struct FiberRecord {
    /// `Some(id)` while alive, `None` once disposed (matching `fiber.ts:221`).
    pub(crate) uid: Option<u64>,
    pub(crate) parent_fiber: Option<FiberId>,
    pub(crate) scope_id: ScopeId,
    pub(crate) name: Option<String>,
    pub(crate) state: FiberState,
    pub(crate) gate: CapabilityGate,
    pub(crate) inject: BTreeMap<String, Option<String>>,
    pub(crate) plugin: Option<Arc<dyn Plugin>>,
    pub(crate) plugin_key: Option<String>,
    /// Sequence key of this fiber's teardown disposer inside `parent_fiber.disposables`.
    pub(crate) parent_disposal_sn: Option<u64>,
    /// Effects/disposables owned by this fiber; drained in reverse order on unload/dispose.
    pub(crate) disposables: DisposableList<Disposable>,
}

pub(crate) struct PluginRuntimeRecord {
    pub(crate) name: String,
    pub(crate) provide: Vec<String>,
    pub(crate) fibers: BTreeSet<FiberId>,
}

pub(crate) struct RuntimeState {
    pub(crate) next_scope_id: u64,
    pub(crate) next_fiber_id: u64,
    pub(crate) next_impl_uid: u64,
    pub(crate) scopes: BTreeMap<ScopeId, ScopeNode>,
    /// Shared-label index enabling sibling contexts joined via `isolate_with(name, label)` to
    /// share isolated service bindings without leaking into ancestors.
    pub(crate) shared_isolated_services: BTreeMap<(ScopeLabel, String), ServiceImpl>,
    pub(crate) fibers: BTreeMap<FiberId, FiberRecord>,
    pub(crate) plugins: BTreeMap<String, PluginRuntimeRecord>,
}

impl RuntimeState {
    fn new(root_gate: CapabilityGate) -> Self {
        let mut scopes = BTreeMap::new();
        scopes.insert(ScopeId::ROOT, ScopeNode::new(None));

        let mut fibers = BTreeMap::new();
        fibers.insert(
            FiberId::ROOT,
            FiberRecord {
                uid: Some(0),
                parent_fiber: None,
                scope_id: ScopeId::ROOT,
                name: Some("root".to_owned()),
                state: FiberState::Active,
                gate: root_gate,
                inject: BTreeMap::new(),
                plugin: None,
                plugin_key: None,
                parent_disposal_sn: None,
                disposables: DisposableList::new(),
            },
        );

        Self {
            next_scope_id: 0,
            next_fiber_id: 0,
            next_impl_uid: 0,
            scopes,
            shared_isolated_services: BTreeMap::new(),
            fibers,
            plugins: BTreeMap::new(),
        }
    }

    fn effective_isolation(&self, start_scope: ScopeId, normalized_name: &str) -> Option<ScopeLabel> {
        let mut curr = Some(start_scope);
        while let Some(scope_id) = curr {
            let node = self.scopes.get(&scope_id)?;
            if let Some(&label) = node.own_isolations.get(normalized_name) {
                return Some(label);
            }
            curr = node.parent;
        }
        None
    }

    fn effective_namespace_isolation(&self, start_scope: ScopeId, ns: &str) -> Option<ScopeId> {
        let mut curr = Some(start_scope);
        while let Some(scope_id) = curr {
            let node = self.scopes.get(&scope_id)?;
            if node.own_isolated_namespaces.contains(ns) {
                return Some(scope_id);
            }
            curr = node.parent;
        }
        None
    }

    fn remove_service_impl_if_uid(
        &mut self,
        scope_id: ScopeId,
        isolate_label: Option<ScopeLabel>,
        normalized_name: &str,
        impl_uid: u64,
    ) {
        if let Some(node) = self.scopes.get_mut(&scope_id) {
            if node
                .local_services
                .get(normalized_name)
                .is_some_and(|e| e.uid == impl_uid)
            {
                node.local_services.remove(normalized_name);
            }
        }
        if let Some(iso) = isolate_label {
            let key = (iso, normalized_name.to_owned());
            if self
                .shared_isolated_services
                .get(&key)
                .is_some_and(|e| e.uid == impl_uid)
            {
                self.shared_isolated_services.remove(&key);
            }
        }
    }

    fn is_ancestor_or_same_fiber(&self, maybe_ancestor: FiberId, descendant: FiberId) -> bool {
        let mut curr = Some(descendant);
        while let Some(fid) = curr {
            if fid == maybe_ancestor {
                return true;
            }
            curr = self.fibers.get(&fid).and_then(|f| f.parent_fiber);
        }
        false
    }

    fn is_impl_visible(&self, entry: &ServiceImpl, caller_fiber: FiberId, strict: bool) -> bool {
        if !strict {
            return true;
        }
        let Some(owner) = self.fibers.get(&entry.owner_fiber) else {
            return false;
        };
        match owner.state {
            FiberState::Active => true,
            // Own fiber can access its own provisions while Loading or Unloading (reflect.ts:182,342).
            // A nested plugin mounted inside a Loading ancestor's `apply()` can also see that
            // ancestor's already-provided services synchronously.
            FiberState::Loading => self.is_ancestor_or_same_fiber(entry.owner_fiber, caller_fiber),
            FiberState::Unloading => entry.owner_fiber == caller_fiber,
            FiberState::Pending | FiberState::Failed | FiberState::Disposed => false,
        }
    }

    /// Walk up the scope tree from `start_scope` to resolve `normalized_name`, respecting
    /// child shadowing, per-service isolation barriers, joined `ScopeLabel`s, and namespace
    /// isolation barriers.
    fn find_service_impl(
        &self,
        start_scope: ScopeId,
        caller_fiber: FiberId,
        normalized_name: &str,
        strict: bool,
    ) -> Option<ServiceImpl> {
        let ns_prefix = normalized_name.split_once(':').map(|(ns, _)| ns);
        let mut curr = Some(start_scope);
        while let Some(scope_id) = curr {
            let node = self.scopes.get(&scope_id)?;

            if let Some(entry) = node.local_services.get(normalized_name) {
                if self.is_impl_visible(entry, caller_fiber, strict) {
                    return Some(entry.clone());
                }
            }

            // Per-service isolation boundary (`ctx.isolate` / `ctx.isolate_with`).
            if let Some(&label) = node.own_isolations.get(normalized_name) {
                if let Some(shared) = self
                    .shared_isolated_services
                    .get(&(label, normalized_name.to_owned()))
                {
                    if self.is_impl_visible(shared, caller_fiber, strict) {
                        return Some(shared.clone());
                    }
                }
                // Never cross an isolation barrier to parent scopes (`context.ts:130`).
                return None;
            }

            // Namespace-prefix isolation boundary (`ctx.isolate_namespace`).
            if let Some(ns) = ns_prefix {
                if node.own_isolated_namespaces.contains(ns) {
                    return None;
                }
            }

            curr = node.parent;
        }
        None
    }

    fn fiber_name(&self, fiber_id: FiberId) -> String {
        let mut curr = Some(fiber_id);
        while let Some(fid) = curr {
            if let Some(rec) = self.fibers.get(&fid) {
                if let Some(ref name) = rec.name {
                    if !name.is_empty() {
                        return name.clone();
                    }
                }
                curr = rec.parent_fiber;
            } else {
                break;
            }
        }
        "root".to_owned()
    }
}

pub(crate) struct CordisRuntime {
    pub(crate) state: Mutex<RuntimeState>,
    pub(crate) events: Mutex<EventBusState>,
    pub(crate) host: Option<Arc<dyn HostCaps>>,
}

impl CordisRuntime {
    pub(crate) fn new(host: Option<Arc<dyn HostCaps>>, root_gate: CapabilityGate) -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(RuntimeState::new(root_gate)),
            events: Mutex::new(EventBusState::new()),
            host,
        })
    }

    pub(crate) fn create_child_scope(&self, parent: ScopeId) -> ScopeId {
        let mut state = self.state.lock().expect("CordisRuntime state mutex poisoned");
        state.next_scope_id += 1;
        let id = ScopeId(state.next_scope_id);
        state.scopes.insert(id, ScopeNode::new(Some(parent)));
        id
    }

    pub(crate) fn create_isolated_scope(
        &self,
        parent: ScopeId,
        normalized_name: String,
        label: ScopeLabel,
    ) -> ScopeId {
        let mut state = self.state.lock().expect("CordisRuntime state mutex poisoned");
        state.next_scope_id += 1;
        let id = ScopeId(state.next_scope_id);
        let mut node = ScopeNode::new(Some(parent));
        node.own_isolations.insert(normalized_name, label);
        state.scopes.insert(id, node);
        id
    }

    pub(crate) fn create_isolated_namespace_scope(
        &self,
        parent: ScopeId,
        namespace: String,
    ) -> ScopeId {
        let mut state = self.state.lock().expect("CordisRuntime state mutex poisoned");
        state.next_scope_id += 1;
        let id = ScopeId(state.next_scope_id);
        let mut node = ScopeNode::new(Some(parent));
        node.own_isolated_namespaces.insert(namespace);
        state.scopes.insert(id, node);
        id
    }

    pub(crate) fn create_intercept_scope(
        &self,
        parent: ScopeId,
        normalized_name: String,
        config: String,
    ) -> ScopeId {
        let mut state = self.state.lock().expect("CordisRuntime state mutex poisoned");
        state.next_scope_id += 1;
        let id = ScopeId(state.next_scope_id);
        let mut node = ScopeNode::new(Some(parent));
        node.own_intercepts.insert(normalized_name, config);
        state.scopes.insert(id, node);
        id
    }

    pub(crate) fn parent_scope_id(&self, scope_id: ScopeId) -> Option<ScopeId> {
        let state = self.state.lock().expect("CordisRuntime state mutex poisoned");
        state.scopes.get(&scope_id).and_then(|s| s.parent)
    }

    /// Returns whether `scope_a` and `scope_b` resolve service `normalized_name` within the same
    /// isolation scope (matching `upstream/dsh/vendor/cordis/src/reflect.ts:395,412`).
    pub(crate) fn same_service_isolation(
        &self,
        scope_a: ScopeId,
        scope_b: ScopeId,
        normalized_name: &str,
    ) -> bool {
        let state = self.state.lock().expect("CordisRuntime state mutex poisoned");
        if state.effective_isolation(scope_a, normalized_name)
            != state.effective_isolation(scope_b, normalized_name)
        {
            return false;
        }
        if let Some((ns, _)) = normalized_name.split_once(':') {
            if state.effective_namespace_isolation(scope_a, ns)
                != state.effective_namespace_isolation(scope_b, ns)
            {
                return false;
            }
        }
        true
    }

    pub(crate) fn resolve_intercepts(
        &self,
        scope_id: ScopeId,
        fiber_id: FiberId,
        normalized_name: &str,
    ) -> Vec<String> {
        let state = self.state.lock().expect("CordisRuntime state mutex poisoned");
        let mut values = Vec::new();
        let mut curr = Some(scope_id);
        while let Some(sid) = curr {
            if let Some(node) = state.scopes.get(&sid) {
                if let Some(val) = node.own_intercepts.get(normalized_name) {
                    values.push(val.clone());
                }
                curr = node.parent;
            } else {
                break;
            }
        }
        // Reverse so root-most intercept comes first (lowest precedence -> highest precedence,
        // matching `upstream/dsh/vendor/cordis/src/service.ts:95-103`).
        values.reverse();
        // Prepend injected intercept metadata from the admitting fiber if present
        // (`upstream/dsh/vendor/cordis/src/service.ts:104-105`).
        if let Some(rec) = state.fibers.get(&fiber_id) {
            if let Some(Some(injected_cfg)) = rec.inject.get(normalized_name) {
                values.insert(0, injected_cfg.clone());
            }
        }
        values
    }

    pub(crate) fn fiber_uid(&self, fiber_id: FiberId) -> Option<u64> {
        let state = self.state.lock().expect("CordisRuntime state mutex poisoned");
        state.fibers.get(&fiber_id).and_then(|f| f.uid)
    }

    pub(crate) fn fiber_name(&self, fiber_id: FiberId) -> String {
        let state = self.state.lock().expect("CordisRuntime state mutex poisoned");
        state.fiber_name(fiber_id)
    }

    pub(crate) fn fiber_state(&self, fiber_id: FiberId) -> FiberState {
        let state = self.state.lock().expect("CordisRuntime state mutex poisoned");
        state
            .fibers
            .get(&fiber_id)
            .map(|f| f.state)
            .unwrap_or(FiberState::Disposed)
    }

    pub(crate) fn assert_fiber_active(&self, fiber_id: FiberId) -> Result<(), HarnessError> {
        let state = self.state.lock().expect("CordisRuntime state mutex poisoned");
        let rec = state.fibers.get(&fiber_id).ok_or_else(|| {
            inactive_effect_error(
                fiber_id,
                FiberState::Disposed,
                "harness-cordis::fiber::FiberHandle::assert_active (upstream: vendor/cordis/src/fiber.ts:375)",
            )
        })?;
        if rec.uid.is_none() || matches!(rec.state, FiberState::Unloading | FiberState::Disposed) {
            return Err(inactive_effect_error(
                fiber_id,
                rec.state,
                "harness-cordis::fiber::FiberHandle::assert_active (upstream: vendor/cordis/src/fiber.ts:375,465)",
            ));
        }
        Ok(())
    }

    pub(crate) fn transition_fiber_state(
        self: &Arc<Self>,
        fiber_id: FiberId,
        next: FiberState,
    ) -> Result<FiberState, HarnessError> {
        let (old_state, name) = {
            let mut state = self.state.lock().expect("CordisRuntime state mutex poisoned");
            let name = state.fiber_name(fiber_id);
            let rec = state.fibers.get_mut(&fiber_id).ok_or_else(|| {
                HarnessError::new(
                    ErrorCode::NotFound,
                    format!("existing fiber {fiber_id}"),
                    format!("fiber {fiber_id} not found"),
                    "harness-cordis::fiber::FiberHandle::transition",
                    "ensure the FiberHandle belongs to an initialized runtime",
                )
            })?;
            let old = rec.state;
            let validated = old.transition_to(next)?;
            rec.state = validated;
            if validated == FiberState::Disposed {
                rec.uid = None;
            }
            (old, name)
        };

        // Emit `internal/status` outside the runtime state lock.
        let _ = crate::events::emit_internal::<StatusEvent>(
            self,
            &StatusChange {
                fiber_id,
                name,
                old_state,
                new_state: next,
            },
        );

        Ok(next)
    }

    pub(crate) fn fiber_effects(&self, fiber_id: FiberId) -> Vec<EffectMeta> {
        let state = self.state.lock().expect("CordisRuntime state mutex poisoned");
        let Some(rec) = state.fibers.get(&fiber_id) else {
            return Vec::new();
        };
        rec.disposables.values().map(|d| d.meta()).collect()
    }

    /// Register a `Disposable` directly on `fiber_id`, returning an idempotent wrapper that also
    /// removes the entry from `fiber_id.disposables` when manually disposed.
    pub(crate) fn register_fiber_disposable(
        self: &Arc<Self>,
        fiber_id: FiberId,
        meta: EffectMeta,
        cleanup: impl FnOnce() -> Result<(), HarnessError> + Send + 'static,
    ) -> Result<Disposable, HarnessError> {
        self.assert_fiber_active(fiber_id)?;
        let sn_slot = Arc::new(Mutex::new(None::<u64>));
        let sn_for_cleanup = Arc::clone(&sn_slot);
        let rt_for_cleanup = Arc::clone(self);

        let wrapper = Disposable::with_meta(meta, move || {
            let maybe_sn = *sn_for_cleanup.lock().expect("sn_slot mutex poisoned");
            if let Some(sn) = maybe_sn {
                let mut state = rt_for_cleanup
                    .state
                    .lock()
                    .expect("CordisRuntime state mutex poisoned");
                if let Some(rec) = state.fibers.get_mut(&fiber_id) {
                    rec.disposables.remove(sn);
                }
            }
            cleanup()
        });

        {
            let mut state = self.state.lock().expect("CordisRuntime state mutex poisoned");
            let rec = state.fibers.get_mut(&fiber_id).ok_or_else(|| {
                inactive_effect_error(
                    fiber_id,
                    FiberState::Disposed,
                    "harness-cordis::runtime::register_fiber_disposable",
                )
            })?;
            if rec.uid.is_none() || matches!(rec.state, FiberState::Unloading | FiberState::Disposed) {
                return Err(inactive_effect_error(
                    fiber_id,
                    rec.state,
                    "harness-cordis::runtime::register_fiber_disposable",
                ));
            }
            let sn = rec.disposables.push(wrapper.clone());
            *sn_slot.lock().expect("sn_slot mutex poisoned") = Some(sn);
        }

        Ok(wrapper)
    }

    /// Register an effect body on `fiber_id`. Executes `setup` outside locks; if `setup` returns
    /// an error, rolls back any disposables already collected on `EffectScope` in reverse order.
    pub(crate) fn register_effect(
        self: &Arc<Self>,
        fiber_id: FiberId,
        label: impl Into<String>,
        setup: impl FnOnce(&mut EffectScope) -> Result<(), HarnessError>,
    ) -> Result<Disposable, HarnessError> {
        self.assert_fiber_active(fiber_id)?;
        let label_str = label.into();
        let mut scope = EffectScope::new();

        if let Err(setup_err) = setup(&mut scope) {
            let collected = scope.into_disposables();
            // Roll back partial resources in reverse order (matching `fiber.ts:539-550`).
            let _ = run_disposables_reverse(
                &collected,
                "harness-cordis::fiber::effect::rollback (upstream: vendor/cordis/src/fiber.ts:539)",
            );
            return Err(setup_err);
        }

        let collected = scope.into_disposables();
        let children: Vec<EffectMeta> = collected.iter().map(|d| d.meta()).collect();
        let meta = EffectMeta {
            label: label_str,
            children,
        };

        let result = self.register_fiber_disposable(fiber_id, meta, move || {
            run_disposables_reverse(
                &collected,
                "harness-cordis::fiber::effect::dispose (upstream: vendor/cordis/src/fiber.ts:475)",
            )
        });

        result
    }

    /// Provide a service implementation in `scope_id` owned by `fiber_id`.
    pub(crate) fn provide_service_impl(
        self: &Arc<Self>,
        scope_id: ScopeId,
        fiber_id: FiberId,
        name: &str,
        value: Arc<dyn Any + Send + Sync>,
        type_name: &'static str,
        check: Option<Arc<dyn Fn() -> bool + Send + Sync>>,
    ) -> Result<Disposable, HarnessError> {
        let normalized = normalize_service_name(name)?;
        self.assert_fiber_active(fiber_id)?;

        let (impl_uid, isolate_label) = {
            let mut state = self.state.lock().expect("CordisRuntime state mutex poisoned");
            let rec = state.fibers.get(&fiber_id).ok_or_else(|| {
                inactive_effect_error(
                    fiber_id,
                    FiberState::Disposed,
                    "harness-cordis::reflect::ReflectService::provide",
                )
            })?;
            if rec.uid.is_none() || matches!(rec.state, FiberState::Unloading | FiberState::Disposed) {
                return Err(inactive_effect_error(
                    fiber_id,
                    rec.state,
                    "harness-cordis::reflect::ReflectService::provide",
                ));
            }

            let isolate_label = state.effective_isolation(scope_id, &normalized);

            // Check duplicate in same scope node.
            if let Some(node) = state.scopes.get(&scope_id) {
                if let Some(existing) = node.local_services.get(&normalized) {
                    let owner_name = state.fiber_name(existing.owner_fiber);
                    return Err(HarnessError::new(
                        ErrorCode::InvalidInput,
                        format!("service `{normalized}` not yet registered in {scope_id}"),
                        format!("service `{normalized}` already registered in {scope_id} by <{owner_name}>"),
                        "harness-cordis::reflect::ReflectService::provide (upstream: vendor/cordis/src/reflect.ts:323)",
                        "create a child context (`ctx.child()` or `ctx.isolate(...)`) to shadow the service, or dispose the existing provider first",
                    ));
                }
            }

            // If inside an explicit shared isolation label, also prevent conflicting provider on the same label.
            if let Some(label) = isolate_label {
                if let Some(existing) = state
                    .shared_isolated_services
                    .get(&(label, normalized.clone()))
                {
                    let owner_name = state.fiber_name(existing.owner_fiber);
                    return Err(HarnessError::new(
                        ErrorCode::InvalidInput,
                        format!("service `{normalized}` not yet registered in isolation scope {label}"),
                        format!("service `{normalized}` already registered in {label} by <{owner_name}>"),
                        "harness-cordis::reflect::ReflectService::provide (upstream: vendor/cordis/src/reflect.ts:323)",
                        "use a distinct isolation label via `ctx.isolate(...)` or dispose the existing provider first",
                    ));
                }
            }

            state.next_impl_uid += 1;
            let uid = state.next_impl_uid;
            let entry = ServiceImpl {
                uid,
                name: normalized.clone(),
                owner_scope: scope_id,
                owner_fiber: fiber_id,
                isolate_label,
                value,
                type_name,
                check,
            };

            if let Some(node) = state.scopes.get_mut(&scope_id) {
                node.local_services.insert(normalized.clone(), entry.clone());
            }
            if let Some(label) = isolate_label {
                state
                    .shared_isolated_services
                    .insert((label, normalized.clone()), entry);
            }
            (uid, isolate_label)
        };

        let rt_for_dispose = Arc::clone(self);
        let name_for_dispose = normalized.clone();
        let label = format!("ctx.provide(\"{normalized}\")");
        let result = self.register_fiber_disposable(
            fiber_id,
            EffectMeta::leaf(label),
            move || {
                {
                    let mut state = rt_for_dispose
                        .state
                        .lock()
                        .expect("CordisRuntime state mutex poisoned");
                    state.remove_service_impl_if_uid(
                        scope_id,
                        isolate_label,
                        &name_for_dispose,
                        impl_uid,
                    );
                }
                let rt_for_filter = Arc::clone(&rt_for_dispose);
                let name_for_filter = name_for_dispose.clone();
                let _ = crate::events::emit_internal_filtered::<ServiceEvent>(
                    &rt_for_dispose,
                    &ServiceChange {
                        name: name_for_dispose,
                        scope_id,
                        provided: false,
                    },
                    move |owner_scope| {
                        rt_for_filter.same_service_isolation(
                            owner_scope,
                            scope_id,
                            &name_for_filter,
                        )
                    },
                );
                Ok(())
            },
        );

        let disposable = match result {
            Ok(disposable) => disposable,
            Err(err) => {
                // Roll back orphan local/shared service entries if the fiber concurrently became
                // inactive before disposable registration completed (uid-matched removal).
                let mut state = self.state.lock().expect("CordisRuntime state mutex poisoned");
                state.remove_service_impl_if_uid(scope_id, isolate_label, &normalized, impl_uid);
                return Err(err);
            }
        };

        let rt_for_filter = Arc::clone(self);
        let name_for_filter = normalized.clone();
        let _ = crate::events::emit_internal_filtered::<ServiceEvent>(
            self,
            &ServiceChange {
                name: normalized,
                scope_id,
                provided: true,
            },
            move |owner_scope| {
                rt_for_filter.same_service_isolation(owner_scope, scope_id, &name_for_filter)
            },
        );

        Ok(disposable)
    }

    /// Resolve a service entry visible from `(scope_id, fiber_id)`, running any `Service::check`
    /// predicate outside the runtime lock.
    pub(crate) fn locate_service_impl(
        &self,
        scope_id: ScopeId,
        caller_fiber: FiberId,
        name: &str,
        strict: bool,
    ) -> Result<Option<ServiceImpl>, HarnessError> {
        let normalized = normalize_service_name(name)?;
        let candidate = {
            let state = self.state.lock().expect("CordisRuntime state mutex poisoned");
            state.find_service_impl(scope_id, caller_fiber, &normalized, strict)
        };

        let Some(entry) = candidate else {
            return Ok(None);
        };

        // Evaluate `Service::check` outside any lock (`upstream/dsh/vendor/cordis/src/fiber.ts:681`).
        if strict {
            if let Some(ref check) = entry.check {
                if !check() {
                    return Ok(None);
                }
            }
        }

        Ok(Some(entry))
    }

    /// Overwrite an already-provided service value; only the owning fiber may mutate it
    /// (`upstream/dsh/vendor/cordis/src/reflect.ts:288-299`).
    pub(crate) fn set_service_impl(
        &self,
        scope_id: ScopeId,
        caller_fiber: FiberId,
        name: &str,
        value: Arc<dyn Any + Send + Sync>,
        type_name: &'static str,
    ) -> Result<(), HarnessError> {
        let normalized = normalize_service_name(name)?;
        let mut state = self.state.lock().expect("CordisRuntime state mutex poisoned");
        let existing = state.find_service_impl(scope_id, caller_fiber, &normalized, false);
        let Some(entry) = existing else {
            return Err(HarnessError::new(
                ErrorCode::NotFound,
                format!("provided service `{normalized}` in {scope_id}"),
                format!("service `{normalized}` is not provided"),
                "harness-cordis::reflect::ReflectService::set (upstream: vendor/cordis/src/reflect.ts:292)",
                "call `ctx.provide(...)` before overwriting a service with `ctx.set(...)`",
            ));
        };

        if entry.owner_fiber != caller_fiber {
            return Err(HarnessError::new(
                ErrorCode::InvalidState,
                format!("mutation from owning fiber {}", entry.owner_fiber),
                format!("cannot set property `{normalized}` from non-owning fiber {caller_fiber}"),
                "harness-cordis::reflect::ReflectService::set (upstream: vendor/cordis/src/reflect.ts:295)",
                "only the fiber that called `provide` may call `set`, or shadow the service in a child context",
            ));
        }

        let target_scope = entry.owner_scope;
        let iso_label = entry.isolate_label;
        let uid = entry.uid;

        if let Some(node) = state.scopes.get_mut(&target_scope) {
            if let Some(slot) = node.local_services.get_mut(&normalized) {
                if slot.uid == uid {
                    slot.value = Arc::clone(&value);
                    slot.type_name = type_name;
                }
            }
        }
        if let Some(label) = iso_label {
            if let Some(slot) = state
                .shared_isolated_services
                .get_mut(&(label, normalized))
            {
                if slot.uid == uid {
                    slot.value = value;
                    slot.type_name = type_name;
                }
            }
        }
        Ok(())
    }

    /// Mount a plugin in `parent_ctx`'s scope with an explicit `CapabilityGate`
    /// (deny-by-default `caps = []` when no grants are passed).
    pub(crate) fn mount_plugin(
        self: &Arc<Self>,
        parent_ctx: &Context,
        plugin: Arc<dyn Plugin>,
        grants: Vec<Grant>,
    ) -> Result<FiberHandle, HarnessError> {
        self.assert_fiber_active(parent_ctx.fiber_id())?;

        let plugin_name = plugin.name().trim().to_owned();
        if plugin_name.is_empty() {
            return Err(HarnessError::new(
                ErrorCode::InvalidInput,
                "non-empty plugin name",
                "empty plugin name",
                "harness-cordis::registry::RegistryService::plugin (upstream: vendor/cordis/src/registry.ts:297)",
                "return a non-empty identifier from `Plugin::name()`",
            ));
        }

        // 1. Validate monotonic capability attenuation against parent_ctx.gate() AND verify
        //    declared_caps against approved Grants (Invariant #2: deny-by-default & no escalation).
        let gate = CapabilityGate::from_grants(plugin_name.clone(), grants);
        for cap in gate.granted_caps() {
            parent_ctx.gate().check(cap).map_err(|_| {
                HarnessError::new(
                    ErrorCode::CapabilityDenied,
                    format!(
                        "parent context `{}` to hold Cap::{cap} before delegating it to plugin `{plugin_name}`",
                        parent_ctx.gate().subject()
                    ),
                    format!(
                        "parent context `{}` attempted to grant Cap::{cap} to `{plugin_name}` without holding it (parent granted caps: {:?})",
                        parent_ctx.gate().subject(),
                        parent_ctx.gate().granted_caps()
                    ),
                    "harness-cordis::registry::RegistryService::plugin_with_grants (Invariant #2 / monotonic capability attenuation)",
                    format!(
                        "only delegate capabilities already authorized on parent context `{}` (root_gate defines the upper bound)",
                        parent_ctx.gate().subject()
                    ),
                )
            })?;
        }

        for cap in plugin.declared_caps() {
            gate.check(cap).map_err(|_| {
                HarnessError::new(
                    ErrorCode::CapabilityDenied,
                    format!("approved Grant covering declared Cap::{cap} for plugin `{plugin_name}`"),
                    format!(
                        "plugin `{plugin_name}` declares Cap::{cap} without an approved Grant (granted caps: {:?})",
                        gate.granted_caps()
                    ),
                    "harness-cordis::registry::RegistryService::plugin (Invariant #2 / harness-caps)",
                    format!(
                        "mount via `ctx.plugin_with_grants(plugin, [Grant::direct([Cap::{cap}])])` after explicit user approval"
                    ),
                )
            })?;
        }

        // 2. Resolve and verify ALL declared Inject dependencies strictly (no silent degradation).
        let resolved_inject = plugin.inject().resolve()?;
        let mut missing_deps = Vec::new();
        for dep_name in resolved_inject.keys() {
            let found = self.locate_service_impl(
                parent_ctx.scope_id(),
                parent_ctx.fiber_id(),
                dep_name,
                true,
            )?;
            if found.is_none() {
                missing_deps.push(dep_name.clone());
            }
        }
        if !missing_deps.is_empty() {
            let expected_list: Vec<&str> = resolved_inject.keys().map(String::as_str).collect();
            return Err(HarnessError::new(
                ErrorCode::NotFound,
                format!("all injected dependencies available for plugin `{plugin_name}`: {expected_list:?}"),
                format!("missing required dependencies: {missing_deps:?}"),
                "harness-cordis::registry::RegistryService::plugin (upstream: vendor/cordis/src/registry.ts:19,297)",
                format!(
                    "provide missing service(s) {missing_deps:?} in this context or an ancestor context before mounting `{plugin_name}`"
                ),
            ));
        }

        let declared_provides: Vec<String> = plugin
            .provide()
            .into_iter()
            .map(|p| normalize_service_name(&p))
            .collect::<Result<_, _>>()?;

        // 3. Allocate fiber in `Pending` state and register under parent fiber + plugin registry.
        let fiber_id = {
            let mut state = self.state.lock().expect("CordisRuntime state mutex poisoned");
            state.next_fiber_id += 1;
            let fid = FiberId(state.next_fiber_id);
            let record = FiberRecord {
                uid: Some(fid.as_u64()),
                parent_fiber: Some(parent_ctx.fiber_id()),
                scope_id: parent_ctx.scope_id(),
                name: Some(plugin_name.clone()),
                state: FiberState::Pending,
                gate: gate.clone(),
                inject: resolved_inject,
                plugin: Some(Arc::clone(&plugin)),
                plugin_key: Some(plugin_name.clone()),
                parent_disposal_sn: None,
                disposables: DisposableList::new(),
            };
            state.fibers.insert(fid, record);

            let runtime_rec = state
                .plugins
                .entry(plugin_name.clone())
                .or_insert_with(|| PluginRuntimeRecord {
                    name: plugin_name.clone(),
                    provide: declared_provides,
                    fibers: BTreeSet::new(),
                });
            runtime_rec.fibers.insert(fid);
            fid
        };

        // Attach child fiber disposal to parent fiber so disposing the parent cascades to children.
        let rt_for_parent = Arc::clone(self);
        let child_disposer = Disposable::new(format!("ctx.plugin(\"{plugin_name}\")"), move || {
            rt_for_parent.dispose_fiber(fiber_id)
        });
        {
            let mut state = self.state.lock().expect("CordisRuntime state mutex poisoned");
            let parent_sn = state
                .fibers
                .get_mut(&parent_ctx.fiber_id())
                .map(|p| p.disposables.push(child_disposer));
            if let Some(child_rec) = state.fibers.get_mut(&fiber_id) {
                child_rec.parent_disposal_sn = parent_sn;
            }
        }

        let _ = crate::events::emit_internal::<PluginEvent>(
            self,
            &PluginLifecycle {
                fiber_id,
                name: plugin_name.clone(),
                disposed: false,
            },
        );

        let plugin_ctx = Context::from_parts(
            Arc::clone(self),
            parent_ctx.scope_id(),
            fiber_id,
            gate,
        );

        // 4. Transition `Pending -> Loading` and run `plugin.apply(&plugin_ctx)` outside all locks.
        self.transition_fiber_state(fiber_id, FiberState::Loading)?;

        match plugin.apply(&plugin_ctx) {
            Ok(()) => {
                // Only transition to `Active` if the plugin didn't already dispose itself during apply.
                if self.fiber_state(fiber_id) == FiberState::Loading {
                    self.transition_fiber_state(fiber_id, FiberState::Active)?;
                }
                Ok(FiberHandle {
                    runtime: Arc::clone(self),
                    fiber_id,
                    ctx: plugin_ctx,
                })
            }
            Err(apply_err) => {
                // Roll back any partial effects/services registered before the failure so context
                // returns cleanly to its pre-mount state.
                let _ = self.transition_fiber_state(fiber_id, FiberState::Failed);
                let _ = self.dispose_fiber(fiber_id);
                Err(apply_err)
            }
        }
    }

    /// Idempotently unload and dispose `fiber_id`: drains all disposables in reverse order (LIFO),
    /// removes from parent fiber and plugin registry, and transitions to [`FiberState::Disposed`].
    pub(crate) fn dispose_fiber(self: &Arc<Self>, fiber_id: FiberId) -> Result<(), HarnessError> {
        let (old_state, drained, plugin_name, should_emit_disposed) = {
            let mut state = self.state.lock().expect("CordisRuntime state mutex poisoned");
            let Some(rec) = state.fibers.get(&fiber_id) else {
                return Ok(());
            };
            if rec.state == FiberState::Disposed || rec.state == FiberState::Unloading {
                return Ok(());
            }

            let old_state = rec.state;
            let validated = old_state.transition_to(FiberState::Unloading)?;
            let parent_fiber = rec.parent_fiber;
            let parent_sn = rec.parent_disposal_sn;
            let plugin_key = rec.plugin_key.clone();
            let name = state.fiber_name(fiber_id);

            let drained = {
                let rec_mut = state.fibers.get_mut(&fiber_id).expect("fiber exists");
                rec_mut.state = validated;
                rec_mut.uid = None;
                rec_mut.parent_disposal_sn = None;
                rec_mut.disposables.drain_reverse()
            };

            // Detach from parent fiber's disposable list if still present.
            if let (Some(pfid), Some(sn)) = (parent_fiber, parent_sn) {
                if let Some(parent_rec) = state.fibers.get_mut(&pfid) {
                    parent_rec.disposables.remove(sn);
                }
            }

            // Detach from plugin registry.
            if let Some(ref key) = plugin_key {
                let remove_runtime = if let Some(rt_rec) = state.plugins.get_mut(key) {
                    rt_rec.fibers.remove(&fiber_id);
                    rt_rec.fibers.is_empty()
                } else {
                    false
                };
                if remove_runtime {
                    state.plugins.remove(key);
                }
            }

            (old_state, drained, name, plugin_key.is_some())
        };

        // Notify transition into `Unloading` outside any lock.
        let _ = crate::events::emit_internal::<StatusEvent>(
            self,
            &StatusChange {
                fiber_id,
                name: plugin_name.clone(),
                old_state,
                new_state: FiberState::Unloading,
            },
        );

        // Run all drained disposables outside any lock, without short-circuiting on error.
        let mut errors = Vec::new();
        for disposable in drained {
            if let Err(err) = run_disposable(&disposable) {
                errors.push((disposable.meta().label, err));
            }
        }

        // Transition `Unloading -> Disposed`.
        let _ = self.transition_fiber_state(fiber_id, FiberState::Disposed);

        if should_emit_disposed {
            let _ = crate::events::emit_internal::<PluginEvent>(
                self,
                &PluginLifecycle {
                    fiber_id,
                    name: plugin_name,
                    disposed: true,
                },
            );
        }

        aggregate_disposal_errors(
            errors,
            "harness-cordis::fiber::FiberHandle::dispose (upstream: vendor/cordis/src/fiber.ts:790)",
        )
    }

    /// Unload effects and immediately re-run a plugin fiber (`upstream/dsh/vendor/cordis/src/fiber.ts:836`).
    pub(crate) fn restart_fiber(self: &Arc<Self>, fiber_id: FiberId) -> Result<(), HarnessError> {
        self.assert_fiber_active(fiber_id)?;
        let (old_state, drained, plugin, scope_id, gate, inject_keys, name) = {
            let mut state = self.state.lock().expect("CordisRuntime state mutex poisoned");
            let name = state.fiber_name(fiber_id);
            let rec = state.fibers.get_mut(&fiber_id).ok_or_else(|| {
                inactive_effect_error(
                    fiber_id,
                    FiberState::Disposed,
                    "harness-cordis::fiber::FiberHandle::restart",
                )
            })?;
            let old_state = rec.state;
            let next = rec.state.transition_to(FiberState::Unloading)?;
            rec.state = next;
            let drained = rec.disposables.drain_reverse();
            let plugin = rec.plugin.clone();
            let scope_id = rec.scope_id;
            let gate = rec.gate.clone();
            let inject_keys: Vec<String> = rec.inject.keys().cloned().collect();
            (old_state, drained, plugin, scope_id, gate, inject_keys, name)
        };

        let _ = crate::events::emit_internal::<StatusEvent>(
            self,
            &StatusChange {
                fiber_id,
                name: name.clone(),
                old_state,
                new_state: FiberState::Unloading,
            },
        );

        let mut errors = Vec::new();
        for disposable in drained {
            if let Err(err) = run_disposable(&disposable) {
                errors.push((disposable.meta().label, err));
            }
        }
        if let Err(unload_err) = aggregate_disposal_errors(
            errors,
            "harness-cordis::fiber::FiberHandle::restart::unload",
        ) {
            // Leave `Unloading` via legal edge `Unloading -> Pending` (`FiberState::can_transition_to`)
            // so the fiber never gets stuck in `Unloading` and remains cleanly disposable/restartable.
            let _ = self.transition_fiber_state(fiber_id, FiberState::Pending);
            return Err(unload_err);
        }

        // Re-verify declared inject dependencies before reloading.
        let mut missing = Vec::new();
        for dep in &inject_keys {
            match self.locate_service_impl(scope_id, fiber_id, dep, true) {
                Ok(Some(_)) => {}
                Ok(None) => missing.push(dep.clone()),
                Err(err) => {
                    let _ = self.transition_fiber_state(fiber_id, FiberState::Pending);
                    return Err(err);
                }
            }
        }
        if !missing.is_empty() {
            let _ = self.transition_fiber_state(fiber_id, FiberState::Pending);
            return Err(HarnessError::new(
                ErrorCode::NotFound,
                format!("all injected dependencies available to restart `{name}`: {inject_keys:?}"),
                format!("missing dependencies during restart: {missing:?}"),
                "harness-cordis::fiber::FiberHandle::restart (upstream: vendor/cordis/src/fiber.ts:836)",
                format!("provide missing service(s) {missing:?} before restarting `{name}`"),
            ));
        }

        self.transition_fiber_state(fiber_id, FiberState::Loading)?;

        if let Some(plugin) = plugin {
            let plugin_ctx = Context::from_parts(Arc::clone(self), scope_id, fiber_id, gate);
            match plugin.apply(&plugin_ctx) {
                Ok(()) => {
                    if self.fiber_state(fiber_id) == FiberState::Loading {
                        self.transition_fiber_state(fiber_id, FiberState::Active)?;
                    }
                    Ok(())
                }
                Err(err) => {
                    // Roll back any partial disposables/services/listeners registered during the
                    // failed `apply()` in reverse order (LIFO) before transitioning to `Failed`.
                    let partial_disposables = {
                        let mut state = self
                            .state
                            .lock()
                            .expect("CordisRuntime state mutex poisoned");
                        state
                            .fibers
                            .get_mut(&fiber_id)
                            .map(|rec| rec.disposables.drain_reverse())
                            .unwrap_or_default()
                    };
                    for disposable in partial_disposables {
                        let _ = run_disposable(&disposable);
                    }
                    if self.fiber_state(fiber_id) == FiberState::Loading {
                        let _ = self.transition_fiber_state(fiber_id, FiberState::Failed);
                    }
                    Err(err)
                }
            }
        } else {
            // Root fiber has no plugin callback: transitions directly back to Active.
            self.transition_fiber_state(fiber_id, FiberState::Active)?;
            Ok(())
        }
    }

    pub(crate) fn registry_size(&self) -> usize {
        let state = self.state.lock().expect("CordisRuntime state mutex poisoned");
        state.plugins.len()
    }

    pub(crate) fn registry_has(&self, name: &str) -> bool {
        let state = self.state.lock().expect("CordisRuntime state mutex poisoned");
        state.plugins.contains_key(name)
    }

    pub(crate) fn registry_get(&self, name: &str) -> Option<PluginRuntimeInfo> {
        let state = self.state.lock().expect("CordisRuntime state mutex poisoned");
        state.plugins.get(name).map(|rec| PluginRuntimeInfo {
            name: rec.name.clone(),
            provide: rec.provide.clone(),
            fiber_ids: rec.fibers.iter().copied().collect(),
        })
    }

    pub(crate) fn registry_delete(self: &Arc<Self>, name: &str) -> Result<bool, HarnessError> {
        let fiber_ids: Vec<FiberId> = {
            let state = self.state.lock().expect("CordisRuntime state mutex poisoned");
            match state.plugins.get(name) {
                Some(rec) => rec.fibers.iter().copied().collect(),
                None => return Ok(false),
            }
        };
        let mut errors = Vec::new();
        for fid in fiber_ids {
            if let Err(err) = self.dispose_fiber(fid) {
                errors.push((format!("{fid}"), err));
            }
        }
        aggregate_disposal_errors(
            errors,
            "harness-cordis::registry::RegistryService::delete (upstream: vendor/cordis/src/registry.ts:249)",
        )?;
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::registry::FnPlugin;
    use std::sync::Barrier;
    use std::thread;

    #[test]
    fn remove_service_impl_if_uid_deletes_local_and_shared_only_on_uid_match() {
        let root = Context::root();
        let label = ScopeLabel::fresh();
        let iso = root.isolate_with("db", label).unwrap();
        let _d = iso.provide("db", "v1".to_owned()).unwrap();

        let (actual_uid, scope_id) = {
            let state = root.runtime().state.lock().unwrap();
            let entry = state
                .scopes
                .get(&iso.scope_id())
                .unwrap()
                .local_services
                .get("db")
                .unwrap();
            assert!(state
                .shared_isolated_services
                .contains_key(&(label, "db".to_owned())));
            (entry.uid, iso.scope_id())
        };

        // Non-matching uid must NOT remove either local or shared entry.
        {
            let mut state = root.runtime().state.lock().unwrap();
            state.remove_service_impl_if_uid(scope_id, Some(label), "db", actual_uid + 999);
            assert!(state
                .scopes
                .get(&scope_id)
                .unwrap()
                .local_services
                .contains_key("db"));
            assert!(state
                .shared_isolated_services
                .contains_key(&(label, "db".to_owned())));
        }

        // Matching uid removes BOTH local and shared isolated entries cleanly.
        {
            let mut state = root.runtime().state.lock().unwrap();
            state.remove_service_impl_if_uid(scope_id, Some(label), "db", actual_uid);
            assert!(!state
                .scopes
                .get(&scope_id)
                .unwrap()
                .local_services
                .contains_key("db"));
            assert!(!state
                .shared_isolated_services
                .contains_key(&(label, "db".to_owned())));
        }
    }

    #[test]
    fn concurrent_provide_and_dispose_leaves_no_orphan_local_or_shared_service() {
        for _ in 0..32 {
            let root = Context::root();
            let label = ScopeLabel::fresh();
            let iso = root.isolate_with("ephemeral", label).unwrap();
            let fiber = iso.plugin(FnPlugin::new("racer", |_| Ok(()))).unwrap();
            let plugin_ctx = fiber.ctx().clone();
            let barrier = Arc::new(Barrier::new(2));

            let b1 = Arc::clone(&barrier);
            let f1 = fiber.clone();
            let t_dispose = thread::spawn(move || {
                b1.wait();
                let _ = f1.dispose();
            });

            barrier.wait();
            let _ = plugin_ctx.provide("ephemeral", 123u64);
            t_dispose.join().unwrap();
            fiber.dispose().unwrap();

            // Regardless of interleaving, once disposed there must be zero orphan service entries.
            let state = root.runtime().state.lock().unwrap();
            assert!(!state
                .scopes
                .get(&iso.scope_id())
                .unwrap()
                .local_services
                .contains_key("ephemeral"));
            assert!(!state
                .shared_isolated_services
                .contains_key(&(label, "ephemeral".to_owned())));
        }
    }
}
