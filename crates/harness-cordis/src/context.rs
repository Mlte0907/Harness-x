//! Cordis context tree, namespace views, isolation scopes, and deny-by-default `HostCaps` gating.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/vendor/cordis/src/context.ts:13-15` (`Namespace<C, N>`)
//!   - `upstream/dsh/vendor/cordis/src/context.ts:24-165` (`Context`: root, `extend`, `isolate`,
//!     `intercept`, built-in `reflect`/`registry`/`events` accessors)
//!   - `upstream/dsh/vendor/cordis/src/reflect.ts:390-396` (`NamespaceHandler` prefix forwarding)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/packages.txt:15-30` (`caps = []` deny-by-default, `Grant`)
//!   - `upstream/blood-guide/effects.txt:11-23` (`provide { std.sys.Host }` root-only injection)
//!   - `docs/blood-design.md` §1 & §2; `AGENTS.md` §4 Invariants #2 & #3
//! - **Own design (`own-design`)**:
//!   - Each `Context` carries `(scope_id, fiber_id, gate)` so scope hierarchy (inheritance,
//!     child shadowing, isolation barriers), fiber effect ownership, and per-plugin `CapabilityGate`
//!     are strictly separated and never allow privilege escalation.
//!   - `GatedHostCaps` wraps `Arc<dyn HostCaps>` with a `CapabilityGate` and enforces
//!     `gate.check(Cap::...)` both when requesting host access (`host_caps`, `fs_cap`, `clock_cap`,
//!     `process_cap`, `request_host_caps`) AND on every trait method call.
//!   - `Namespace` replaces TS `NamespaceHandler` `Proxy` with a typed view validating single-level
//!     keys (rejecting keys containing `:` per `context.ts:14`).

use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use harness_caps::{
    Cap, CapabilityGate, ClockCap, FsCap, Grant, HostCaps, ProcessCap, ProcessOutput, ProcessSpec,
};
use harness_types::{ErrorCode, HarnessError, SafePath};

use crate::events::{Event, EventOptions, EventsService};
use crate::fiber::{Disposable, EffectScope, FiberHandle, FiberId};
use crate::reflect::ReflectService;
use crate::registry::{Inject, Plugin, RegistryService};
use crate::runtime::CordisRuntime;
use crate::service::Service;
use crate::utils::normalize_service_name;

/// Unique identifier for a scope node in the [`Context`] tree (`0` for root).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ScopeId(pub(crate) u64);

impl ScopeId {
    /// Root context scope id.
    pub const ROOT: Self = Self(0);

    /// Return the underlying numeric scope id.
    pub const fn as_u64(self) -> u64 {
        self.0
    }
}

impl fmt::Display for ScopeId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "scope#{}", self.0)
    }
}

static NEXT_SCOPE_LABEL: AtomicU64 = AtomicU64::new(1);

/// Opaque isolation scope label (Rust counterpart of JS `Symbol(name)` in
/// `upstream/dsh/vendor/cordis/src/context.ts:138`).
///
/// Passing the same `ScopeLabel` to two [`Context::isolate_with`] calls joins their scopes so
/// services provided in one are visible in the other without leaking into ancestors.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ScopeLabel(u64);

impl ScopeLabel {
    /// Allocate a fresh unique isolation scope label.
    pub fn fresh() -> Self {
        Self(NEXT_SCOPE_LABEL.fetch_add(1, Ordering::SeqCst))
    }

    /// Return the underlying unique numeric id.
    pub const fn as_u64(self) -> u64 {
        self.0
    }
}

impl fmt::Display for ScopeLabel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "isolate#{}", self.0)
    }
}

/// Capability-gated [`HostCaps`] handle returned to plugins whose [`CapabilityGate`] holds
/// approved [`Grant`]s (`own-design`, enforcing Invariant #2 & #3).
///
/// Every `FsCap`, `ClockCap`, and `ProcessCap` operation checks `self.gate` before delegating to
/// the underlying host, so least-privilege grants (e.g. only `Cap::Fs`) remain enforced even after
/// obtaining the wrapper.
#[derive(Clone)]
pub struct GatedHostCaps {
    host: Arc<dyn HostCaps>,
    gate: CapabilityGate,
}

impl fmt::Debug for GatedHostCaps {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GatedHostCaps")
            .field("subject", &self.gate.subject())
            .field("granted_caps", &self.gate.granted_caps())
            .finish()
    }
}

impl GatedHostCaps {
    /// Inspect the governing [`CapabilityGate`].
    pub fn gate(&self) -> &CapabilityGate {
        &self.gate
    }
}

impl FsCap for GatedHostCaps {
    fn read_bytes(&self, path: &SafePath) -> Result<Vec<u8>, HarnessError> {
        self.gate.check(Cap::Fs)?;
        self.host.read_bytes(path)
    }

    fn write_bytes(&self, path: &SafePath, data: &[u8]) -> Result<(), HarnessError> {
        self.gate.check(Cap::Fs)?;
        self.host.write_bytes(path, data)
    }

    fn append_line(&self, path: &SafePath, line: &str) -> Result<(), HarnessError> {
        self.gate.check(Cap::Fs)?;
        self.host.append_line(path, line)
    }

    fn exists(&self, path: &SafePath) -> Result<bool, HarnessError> {
        self.gate.check(Cap::Fs)?;
        self.host.exists(path)
    }

    fn list_dir(&self, prefix: Option<&SafePath>) -> Result<Vec<SafePath>, HarnessError> {
        self.gate.check(Cap::Fs)?;
        self.host.list_dir(prefix)
    }
}

impl ClockCap for GatedHostCaps {
    fn now_ms(&self) -> Result<u64, HarnessError> {
        self.gate.check(Cap::Clock)?;
        self.host.now_ms()
    }
}

impl ProcessCap for GatedHostCaps {
    fn run(&self, spec: &ProcessSpec) -> Result<ProcessOutput, HarnessError> {
        self.gate.check(Cap::Process)?;
        self.host.run(spec)
    }
}

/// Namespace view exposing `prefix:name` services as `name`.
///
/// Mirrors `type Namespace<C, N>` (`upstream/dsh/vendor/cordis/src/context.ts:13-15`) and
/// `NamespaceHandler` (`upstream/dsh/vendor/cordis/src/reflect.ts:103-118`).
/// Keys containing `:` (or `.` which normalizes to `:`) are rejected, matching upstream's
/// exclusion of nested colons (`R extends "${string}:${string}" ? never : R`).
#[derive(Clone)]
pub struct Namespace {
    ctx: Context,
    prefix: String,
}

impl Namespace {
    fn qualified_name(&self, key: &str) -> Result<String, HarnessError> {
        let normalized = normalize_service_name(key)?;
        if normalized.contains(':') {
            return Err(HarnessError::new(
                ErrorCode::InvalidInput,
                format!("single-level service key inside namespace `{}` (no ':' or '.')", self.prefix),
                format!("{key:?} (normalized to {normalized:?})"),
                "harness-cordis::context::Namespace::qualified_name (upstream: vendor/cordis/src/context.ts:14)",
                "use a single segment key within a Namespace, or access nested keys on Context directly",
            ));
        }
        Ok(format!("{}:{normalized}", self.prefix))
    }

    /// The namespace prefix (e.g. `"std"`).
    pub fn prefix(&self) -> &str {
        &self.prefix
    }

    /// Underlying [`Context`].
    pub fn context(&self) -> &Context {
        &self.ctx
    }

    /// Provide a service under `"{prefix}:{key}"`.
    pub fn provide<T: Send + Sync + 'static>(
        &self,
        key: &str,
        value: T,
    ) -> Result<Disposable, HarnessError> {
        let full = self.qualified_name(key)?;
        self.ctx.provide(&full, value)
    }

    /// Provide an `Arc<T>` service under `"{prefix}:{key}"`.
    pub fn provide_arc<T: Send + Sync + 'static>(
        &self,
        key: &str,
        value: Arc<T>,
    ) -> Result<Disposable, HarnessError> {
        let full = self.qualified_name(key)?;
        self.ctx.provide_arc(&full, value)
    }

    /// Locate a required service `T` under `"{prefix}:{key}"`.
    pub fn locate<T: Send + Sync + 'static>(&self, key: &str) -> Result<Arc<T>, HarnessError> {
        let full = self.qualified_name(key)?;
        self.ctx.locate::<T>(&full)
    }

    /// Read an optional service `T` under `"{prefix}:{key}"`.
    pub fn get<T: Send + Sync + 'static>(
        &self,
        key: &str,
        strict: bool,
    ) -> Result<Option<Arc<T>>, HarnessError> {
        let full = self.qualified_name(key)?;
        self.ctx.get::<T>(&full, strict)
    }

    /// Check whether `"{prefix}:{key}"` is currently active and visible.
    pub fn has(&self, key: &str) -> Result<bool, HarnessError> {
        let full = self.qualified_name(key)?;
        self.ctx.has(&full)
    }
}

/// Root and child dependency container for Cordis plugins.
///
/// Mirrors `class Context` (`upstream/dsh/vendor/cordis/src/context.ts:52-165`).
#[derive(Clone)]
pub struct Context {
    runtime: Arc<CordisRuntime>,
    scope_id: ScopeId,
    fiber_id: FiberId,
    gate: CapabilityGate,
}

impl fmt::Debug for Context {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Context")
            .field("scope_id", &self.scope_id)
            .field("fiber_id", &self.fiber_id)
            .field("fiber_name", &self.runtime.fiber_name(self.fiber_id))
            .field("granted_caps", &self.gate.granted_caps())
            .finish()
    }
}

impl Context {
    /// Create a fresh root [`Context`] with no attached `HostCaps` and a deny-all `CapabilityGate`.
    ///
    /// Mirrors `new Context()` (`upstream/dsh/vendor/cordis/src/context.ts:81`).
    pub fn root() -> Self {
        let gate = CapabilityGate::deny_all("root");
        let runtime = CordisRuntime::new(None, gate.clone());
        Self {
            runtime,
            scope_id: ScopeId::ROOT,
            fiber_id: FiberId::ROOT,
            gate,
        }
    }

    /// Create a root [`Context`] with an injected [`HostCaps`] provider (e.g. `SimHost` or
    /// `LiveHost`) and an explicit root [`CapabilityGate`].
    ///
    /// Root-only host wiring mirrors Blood `provide { std.sys.Host }` (`upstream/blood-guide/effects.txt:21`).
    /// Plugins mounted via [`Context::plugin`] still start with `caps = []` (deny-all) unless
    /// explicitly granted via [`Context::plugin_with_grants`].
    pub fn root_with_host(host: Arc<dyn HostCaps>, root_gate: CapabilityGate) -> Self {
        let runtime = CordisRuntime::new(Some(host), root_gate.clone());
        Self {
            runtime,
            scope_id: ScopeId::ROOT,
            fiber_id: FiberId::ROOT,
            gate: root_gate,
        }
    }

    /// Create a root [`Context`] carrying an injected [`HostCaps`] provider with a deny-all
    /// (`caps = []`) root gate.
    pub fn root_with_deny_all_host(host: Arc<dyn HostCaps>) -> Self {
        Self::root_with_host(host, CapabilityGate::deny_all("root"))
    }

    pub(crate) fn from_parts(
        runtime: Arc<CordisRuntime>,
        scope_id: ScopeId,
        fiber_id: FiberId,
        gate: CapabilityGate,
    ) -> Self {
        Self {
            runtime,
            scope_id,
            fiber_id,
            gate,
        }
    }

    pub(crate) fn runtime(&self) -> &Arc<CordisRuntime> {
        &self.runtime
    }

    /// Current scope node id in the context tree.
    pub const fn scope_id(&self) -> ScopeId {
        self.scope_id
    }

    /// Parent scope id, or `None` for the root context.
    pub fn parent_scope_id(&self) -> Option<ScopeId> {
        self.runtime.parent_scope_id(self.scope_id)
    }

    /// Returns `true` if this context sits at the root scope node.
    pub fn is_root(&self) -> bool {
        self.scope_id == ScopeId::ROOT
    }

    /// Owning fiber id for effects and services created via this context.
    pub const fn fiber_id(&self) -> FiberId {
        self.fiber_id
    }

    /// Handle to the owning [`FiberHandle`].
    pub fn fiber(&self) -> FiberHandle {
        FiberHandle {
            runtime: Arc::clone(&self.runtime),
            fiber_id: self.fiber_id,
            ctx: self.clone(),
        }
    }

    /// Capability gate governing `HostCaps` access from this context (defaults to `caps = []` on plugins).
    pub fn gate(&self) -> &CapabilityGate {
        &self.gate
    }

    /// Create a child context inheriting services from `self` without mutating `self`.
    ///
    /// Services provided on the returned child shadow parent services of the same name; disposing
    /// the child's service restores fallback to the parent scope.
    /// Mirrors `Context.extend()` (`upstream/dsh/vendor/cordis/src/context.ts:109`).
    pub fn child(&self) -> Self {
        let child_scope = self.runtime.create_child_scope(self.scope_id);
        Self {
            runtime: Arc::clone(&self.runtime),
            scope_id: child_scope,
            fiber_id: self.fiber_id,
            gate: self.gate.clone(),
        }
    }

    /// Alias for [`Context::child`] matching upstream `Context.extend()` (`context.ts:109`).
    pub fn extend(&self) -> Self {
        self.child()
    }

    /// Create a child context with an independent isolation scope for service `name`.
    ///
    /// Below the returned context, lookups for `name` never cross the isolation barrier into
    /// ancestor scopes (`upstream/dsh/vendor/cordis/src/context.ts:138`).
    pub fn isolate(&self, name: &str) -> Result<Self, HarnessError> {
        self.isolate_with(name, ScopeLabel::fresh())
    }

    /// Create a child context isolating `name` under an explicit [`ScopeLabel`].
    ///
    /// Passing the same `label` to two `isolate_with` calls joins their isolated scopes
    /// (`upstream/dsh/vendor/cordis/src/context.ts:129`).
    pub fn isolate_with(&self, name: &str, label: ScopeLabel) -> Result<Self, HarnessError> {
        let normalized = normalize_service_name(name)?;
        let child_scope =
            self.runtime
                .create_isolated_scope(self.scope_id, normalized, label);
        Ok(Self {
            runtime: Arc::clone(&self.runtime),
            scope_id: child_scope,
            fiber_id: self.fiber_id,
            gate: self.gate.clone(),
        })
    }

    /// Create a child context isolating all services under namespace `prefix:*` (`own-design`
    /// subtree namespace isolation barrier extending `Context::isolate`).
    pub fn isolate_namespace(&self, prefix: &str) -> Result<Self, HarnessError> {
        let normalized = normalize_service_name(prefix)?;
        if normalized.contains(':') {
            return Err(HarnessError::new(
                ErrorCode::InvalidInput,
                "single-segment namespace prefix (no ':' or '.')",
                format!("{prefix:?}"),
                "harness-cordis::context::Context::isolate_namespace",
                "pass a top-level namespace identifier such as \"std\" or \"alpha\"",
            ));
        }
        let child_scope = self
            .runtime
            .create_isolated_namespace_scope(self.scope_id, normalized);
        Ok(Self {
            runtime: Arc::clone(&self.runtime),
            scope_id: child_scope,
            fiber_id: self.fiber_id,
            gate: self.gate.clone(),
        })
    }

    /// Create a child context attaching intercept metadata for service `name` without mutating
    /// the parent (`upstream/dsh/vendor/cordis/src/context.ts:157`).
    pub fn intercept(
        &self,
        name: &str,
        config: impl Into<String>,
    ) -> Result<Self, HarnessError> {
        let normalized = normalize_service_name(name)?;
        let child_scope =
            self.runtime
                .create_intercept_scope(self.scope_id, normalized, config.into());
        Ok(Self {
            runtime: Arc::clone(&self.runtime),
            scope_id: child_scope,
            fiber_id: self.fiber_id,
            gate: self.gate.clone(),
        })
    }

    /// Resolve intercept metadata chain for `name` from root to this context
    /// (`upstream/dsh/vendor/cordis/src/service.ts:95`).
    pub fn resolve_intercepts(&self, name: &str) -> Result<Vec<String>, HarnessError> {
        let normalized = normalize_service_name(name)?;
        Ok(self
            .runtime
            .resolve_intercepts(self.scope_id, self.fiber_id, &normalized))
    }

    /// Obtain a [`Namespace`] accessor view for `prefix:*` services (`context.ts:14`, `reflect.ts:390`).
    pub fn namespace(&self, prefix: &str) -> Result<Namespace, HarnessError> {
        let normalized = normalize_service_name(prefix)?;
        if normalized.contains(':') {
            return Err(HarnessError::new(
                ErrorCode::InvalidInput,
                "single-segment namespace prefix (no ':' or '.')",
                format!("{prefix:?}"),
                "harness-cordis::context::Context::namespace (upstream: vendor/cordis/src/context.ts:14)",
                "pass a single-segment namespace prefix such as \"std\"",
            ));
        }
        Ok(Namespace {
            ctx: self.clone(),
            prefix: normalized,
        })
    }

    /// Obtain a capability-gated [`GatedHostCaps`] verifying that `self.gate` holds an approved
    /// [`Grant`] covering every capability in `required`.
    ///
    /// Fails closed with [`ErrorCode::CapabilityDenied`] whenever `self.gate` has `caps = []` or
    /// lacks any requested capability — even if no host is attached (never leaks host existence).
    pub fn request_host_caps(&self, required: &[Cap]) -> Result<GatedHostCaps, HarnessError> {
        if self.gate.granted_caps().is_empty() {
            return Err(HarnessError::new(
                ErrorCode::CapabilityDenied,
                format!(
                    "explicitly approved Grant for subject `{}`",
                    self.gate.subject()
                ),
                format!(
                    "subject `{}` has default caps=[] (no Grant approved); HostCaps access denied",
                    self.gate.subject()
                ),
                "harness-cordis::context::Context::request_host_caps (Invariant #2 / harness-caps)",
                format!(
                    "mount `{}` via `ctx.plugin_with_grants(plugin, [Grant::direct([...])])` after explicit approval",
                    self.gate.subject()
                ),
            ));
        }

        for &cap in required {
            self.gate.check(cap)?;
        }

        let host = self.runtime.host.as_ref().ok_or_else(|| {
            HarnessError::new(
                ErrorCode::NotFound,
                "HostCaps provider attached to root Context",
                "no HostCaps attached to this Cordis runtime",
                "harness-cordis::context::Context::request_host_caps",
                "construct the root context with `Context::root_with_host(...)` or `Context::root_with_deny_all_host(...)`",
            )
        })?;

        Ok(GatedHostCaps {
            host: Arc::clone(host),
            gate: self.gate.clone(),
        })
    }

    /// Obtain full [`GatedHostCaps`] (`Fs + Clock + Process`), failing closed with
    /// [`ErrorCode::CapabilityDenied`] unless all three capabilities are granted.
    pub fn host_caps(&self) -> Result<GatedHostCaps, HarnessError> {
        self.request_host_caps(&[Cap::Fs, Cap::Clock, Cap::Process])
    }

    /// Obtain a capability-gated [`FsCap`] handle (requires `Cap::Fs`).
    pub fn fs_cap(&self) -> Result<GatedHostCaps, HarnessError> {
        self.request_host_caps(&[Cap::Fs])
    }

    /// Obtain a capability-gated [`ClockCap`] handle (requires `Cap::Clock`).
    pub fn clock_cap(&self) -> Result<GatedHostCaps, HarnessError> {
        self.request_host_caps(&[Cap::Clock])
    }

    /// Obtain a capability-gated [`ProcessCap`] handle (requires `Cap::Process`).
    pub fn process_cap(&self) -> Result<GatedHostCaps, HarnessError> {
        self.request_host_caps(&[Cap::Process])
    }

    // -------------------------------------------------------------------------
    // Core services (`ctx.reflect`, `ctx.registry`, `ctx.events`)
    // -------------------------------------------------------------------------

    /// Access the reflection/service layer (`context.ts:36`).
    pub fn reflect(&self) -> ReflectService {
        ReflectService::new(self.clone())
    }

    /// Access the plugin registry (`context.ts:38`).
    pub fn registry(&self) -> RegistryService {
        RegistryService::new(self.clone())
    }

    /// Access the typed event bus (`context.ts:32`).
    pub fn events(&self) -> EventsService {
        EventsService::new(self.clone())
    }

    // -------------------------------------------------------------------------
    // Mixed-in convenience methods (mirroring `reflect.ts:253-256`)
    // -------------------------------------------------------------------------

    /// Register a service value owned by the current fiber (`ctx.reflect().provide`).
    pub fn provide<T: Send + Sync + 'static>(
        &self,
        name: &str,
        value: T,
    ) -> Result<Disposable, HarnessError> {
        self.reflect().provide(name, value)
    }

    /// Register an `Arc<T>` service owned by the current fiber (`ctx.reflect().provide_arc`).
    pub fn provide_arc<T: Send + Sync + 'static>(
        &self,
        name: &str,
        value: Arc<T>,
    ) -> Result<Disposable, HarnessError> {
        self.reflect().provide_arc(name, value)
    }

    /// Register a [`Service`] trait implementation (`ctx.reflect().provide_service`).
    pub fn provide_service<S: Service>(&self, service: S) -> Result<Disposable, HarnessError> {
        self.reflect().provide_service(service)
    }

    /// Locate a required service `T` (`ctx.reflect().locate`).
    pub fn locate<T: Send + Sync + 'static>(&self, name: &str) -> Result<Arc<T>, HarnessError> {
        self.reflect().locate::<T>(name)
    }

    /// Read an optional service `T` (`ctx.reflect().get`).
    pub fn get<T: Send + Sync + 'static>(
        &self,
        name: &str,
        strict: bool,
    ) -> Result<Option<Arc<T>>, HarnessError> {
        self.reflect().get::<T>(name, strict)
    }

    /// Overwrite an already-provided service owned by the current fiber (`ctx.reflect().set`).
    pub fn set<T: Send + Sync + 'static>(&self, name: &str, value: T) -> Result<(), HarnessError> {
        self.reflect().set(name, value)
    }

    /// Check whether an active service `name` is visible from this context (`ctx.reflect().has`).
    pub fn has(&self, name: &str) -> Result<bool, HarnessError> {
        self.reflect().has(name)
    }

    /// Register a reversible effect owning zero, one, or multiple disposables on the current fiber
    /// (`upstream/dsh/vendor/cordis/src/fiber.ts:460`).
    pub fn effect(
        &self,
        label: impl Into<String>,
        setup: impl FnOnce(&mut EffectScope) -> Result<(), HarnessError>,
    ) -> Result<Disposable, HarnessError> {
        self.runtime.register_effect(self.fiber_id, label, setup)
    }

    /// Shorthand for registering a single-cleanup reversible effect on the current fiber.
    pub fn effect_fn(
        &self,
        label: impl Into<String>,
        cleanup: impl FnOnce() -> Result<(), HarnessError> + Send + 'static,
    ) -> Result<Disposable, HarnessError> {
        let label_str = label.into();
        let inner_label = label_str.clone();
        self.effect(label_str, move |scope| {
            scope.defer(inner_label, cleanup);
            Ok(())
        })
    }

    /// Mount a plugin with default **`caps = []` (deny-all)** (`ctx.registry().plugin`).
    pub fn plugin<P: Plugin>(&self, plugin: P) -> Result<FiberHandle, HarnessError> {
        self.registry().plugin(plugin)
    }

    /// Mount a plugin with explicit [`Grant`]s (`ctx.registry().plugin_with_grants`).
    pub fn plugin_with_grants<P: Plugin>(
        &self,
        plugin: P,
        grants: impl IntoIterator<Item = Grant>,
    ) -> Result<FiberHandle, HarnessError> {
        self.registry().plugin_with_grants(plugin, grants)
    }

    /// Shorthand for mounting a callback plugin with required [`Inject`] dependencies (`ctx.registry().inject`).
    pub fn inject(
        &self,
        deps: Inject,
        name: impl Into<String>,
        callback: impl Fn(&Context) -> Result<(), HarnessError> + Send + Sync + 'static,
    ) -> Result<FiberHandle, HarnessError> {
        self.registry().inject(deps, name, callback)
    }

    /// Register an `emit` listener owned by the current fiber.
    pub fn on_emit<E: Event>(
        &self,
        listener: impl Fn(&E::Payload) -> Result<(), HarnessError> + Send + Sync + 'static,
    ) -> Result<Disposable, HarnessError> {
        self.events().on_emit::<E>(listener)
    }

    /// Register an `emit` listener with explicit [`EventOptions`].
    pub fn on_emit_with<E: Event>(
        &self,
        options: EventOptions,
        listener: impl Fn(&E::Payload) -> Result<(), HarnessError> + Send + Sync + 'static,
    ) -> Result<Disposable, HarnessError> {
        self.events().on_emit_with::<E>(options, listener)
    }

    /// Register a one-shot `emit` listener owned by the current fiber.
    pub fn once_emit<E: Event>(
        &self,
        listener: impl Fn(&E::Payload) -> Result<(), HarnessError> + Send + Sync + 'static,
    ) -> Result<Disposable, HarnessError> {
        self.events().once_emit::<E>(listener)
    }

    /// Register a `bail` / `serial` listener owned by the current fiber.
    pub fn on_bail<E: Event>(
        &self,
        listener: impl Fn(&E::Payload) -> Result<Option<E::Output>, HarnessError>
            + Send
            + Sync
            + 'static,
    ) -> Result<Disposable, HarnessError> {
        self.events().on_bail::<E>(listener)
    }

    /// Register a `bail` / `serial` listener with explicit [`EventOptions`].
    pub fn on_bail_with<E: Event>(
        &self,
        options: EventOptions,
        listener: impl Fn(&E::Payload) -> Result<Option<E::Output>, HarnessError>
            + Send
            + Sync
            + 'static,
    ) -> Result<Disposable, HarnessError> {
        self.events().on_bail_with::<E>(options, listener)
    }

    /// Register a one-shot `bail` / `serial` listener.
    pub fn once_bail<E: Event>(
        &self,
        listener: impl Fn(&E::Payload) -> Result<Option<E::Output>, HarnessError>
            + Send
            + Sync
            + 'static,
    ) -> Result<Disposable, HarnessError> {
        self.events().once_bail::<E>(listener)
    }

    /// Register a `serial` listener owned by the current fiber.
    pub fn on_serial<E: Event>(
        &self,
        listener: impl Fn(&E::Payload) -> Result<Option<E::Output>, HarnessError>
            + Send
            + Sync
            + 'static,
    ) -> Result<Disposable, HarnessError> {
        self.events().on_serial::<E>(listener)
    }

    /// Register a `waterfall` listener owned by the current fiber.
    pub fn on_waterfall<E: Event>(
        &self,
        listener: impl Fn(
                &E::Payload,
                &mut dyn FnMut() -> Result<E::Output, HarnessError>,
            ) -> Result<E::Output, HarnessError>
            + Send
            + Sync
            + 'static,
    ) -> Result<Disposable, HarnessError> {
        self.events().on_waterfall::<E>(listener)
    }

    /// Register a `waterfall` listener with explicit [`EventOptions`].
    pub fn on_waterfall_with<E: Event>(
        &self,
        options: EventOptions,
        listener: impl Fn(
                &E::Payload,
                &mut dyn FnMut() -> Result<E::Output, HarnessError>,
            ) -> Result<E::Output, HarnessError>
            + Send
            + Sync
            + 'static,
    ) -> Result<Disposable, HarnessError> {
        self.events().on_waterfall_with::<E>(options, listener)
    }

    /// Register a one-shot `waterfall` listener.
    pub fn once_waterfall<E: Event>(
        &self,
        listener: impl Fn(
                &E::Payload,
                &mut dyn FnMut() -> Result<E::Output, HarnessError>,
            ) -> Result<E::Output, HarnessError>
            + Send
            + Sync
            + 'static,
    ) -> Result<Disposable, HarnessError> {
        self.events().once_waterfall::<E>(listener)
    }

    /// Dispatch in `emit` mode (`ctx.events().emit`).
    pub fn emit<E: Event>(&self, payload: &E::Payload) -> Result<(), HarnessError> {
        self.events().emit::<E>(payload)
    }

    /// Dispatch in `bail` mode (`ctx.events().bail`).
    pub fn bail<E: Event>(&self, payload: &E::Payload) -> Result<Option<E::Output>, HarnessError> {
        self.events().bail::<E>(payload)
    }

    /// Dispatch in `serial` mode (`ctx.events().serial`).
    pub fn serial<E: Event>(&self, payload: &E::Payload) -> Result<Option<E::Output>, HarnessError> {
        self.events().serial::<E>(payload)
    }

    /// Dispatch in `waterfall` mode (`ctx.events().waterfall`).
    pub fn waterfall<E: Event>(
        &self,
        payload: &E::Payload,
        inner: impl FnOnce() -> Result<E::Output, HarnessError>,
    ) -> Result<E::Output, HarnessError> {
        self.events().waterfall::<E>(payload, inner)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::reflect::locate;
    use harness_caps::SimHost;

    #[test]
    fn context_tree_parent_chain_shadowing_and_fallback_on_unregister() {
        let root = Context::root();
        assert!(root.is_root());
        assert_eq!(root.parent_scope_id(), None);

        let child = root.child();
        assert!(!child.is_root());
        assert_eq!(child.parent_scope_id(), Some(root.scope_id()));

        let grandchild = child.extend();
        assert_eq!(grandchild.parent_scope_id(), Some(child.scope_id()));

        // Parent provides "db"; child and grandchild inherit it.
        let root_db = root.provide("db", "root-db".to_owned()).unwrap();
        assert_eq!(*root.locate::<String>("db").unwrap(), "root-db");
        assert_eq!(*child.locate::<String>("db").unwrap(), "root-db");
        assert_eq!(*locate::<String>(&grandchild, "db").unwrap(), "root-db");

        // Child shadows "db" without mutating root; grandchild inherits child's shadow.
        let child_db = child.provide("db", "child-db".to_owned()).unwrap();
        assert_eq!(*root.locate::<String>("db").unwrap(), "root-db");
        assert_eq!(*child.locate::<String>("db").unwrap(), "child-db");
        assert_eq!(*grandchild.locate::<String>("db").unwrap(), "child-db");

        // Unregistering child's shadow restores fallback to root's "db".
        child_db.dispose().unwrap();
        assert_eq!(*child.locate::<String>("db").unwrap(), "root-db");
        assert_eq!(*grandchild.locate::<String>("db").unwrap(), "root-db");

        // Unregistering root's "db" causes structured NotFound error everywhere.
        root_db.dispose().unwrap();
        for ctx in [&root, &child, &grandchild] {
            let err = ctx.locate::<String>("db").unwrap_err();
            assert_eq!(err.code, ErrorCode::NotFound);
            assert!(err.expected.contains("db"));
            assert!(!err.fix_hint.is_empty());
        }
    }

    #[test]
    fn namespace_prefix_and_isolation_barriers_prevent_cross_scope_leakage() {
        let root = Context::root();
        let alpha = root.namespace("alpha").unwrap();
        let beta = root.namespace("beta").unwrap();

        let _a = alpha.provide("cache", 100u32).unwrap();
        assert_eq!(*alpha.locate::<u32>("cache").unwrap(), 100);
        // Dot separator normalizes to colon, matching `alpha:cache`.
        assert_eq!(*root.locate::<u32>("alpha.cache").unwrap(), 100);
        assert_eq!(*root.locate::<u32>("alpha:cache").unwrap(), 100);

        // Distinct namespace and bare key cannot see `alpha:cache`.
        assert_eq!(
            beta.locate::<u32>("cache").unwrap_err().code,
            ErrorCode::NotFound
        );
        assert_eq!(
            root.locate::<u32>("cache").unwrap_err().code,
            ErrorCode::NotFound
        );

        // Nested colons are rejected in Namespace views (`context.ts:14`).
        assert_eq!(
            alpha.provide("nested:key", 1u32).unwrap_err().code,
            ErrorCode::InvalidInput
        );
        assert_eq!(
            alpha.locate::<u32>("nested.key").unwrap_err().code,
            ErrorCode::InvalidInput
        );

        // Subtree namespace isolation blocks `alpha:*` while keeping `beta:*` visible.
        let _b = beta.provide("store", 200u32).unwrap();
        let iso_alpha = root.isolate_namespace("alpha").unwrap();
        assert_eq!(
            iso_alpha.namespace("alpha").unwrap().locate::<u32>("cache").unwrap_err().code,
            ErrorCode::NotFound
        );
        assert_eq!(
            *iso_alpha.namespace("beta").unwrap().locate::<u32>("store").unwrap(),
            200
        );
    }

    #[test]
    fn service_isolate_and_joined_scope_labels_match_cordis_semantics() {
        let root = Context::root();
        let _root_db = root.provide("db", "root-v1".to_owned()).unwrap();
        let _root_log = root.provide("log", "root-log".to_owned()).unwrap();

        // Isolated child blocks `db` from parent while still inheriting `log`.
        let iso = root.isolate("db").unwrap();
        assert_eq!(iso.locate::<String>("db").unwrap_err().code, ErrorCode::NotFound);
        assert_eq!(*iso.locate::<String>("log").unwrap(), "root-log");

        // Providing `db` inside isolated scope does not affect root; disposing it does NOT
        // fall back across the isolation barrier (`context.ts:130`).
        let iso_db = iso.provide("db", "iso-v2".to_owned()).unwrap();
        assert_eq!(*iso.locate::<String>("db").unwrap(), "iso-v2");
        assert_eq!(*root.locate::<String>("db").unwrap(), "root-v1");
        iso_db.dispose().unwrap();
        assert_eq!(iso.locate::<String>("db").unwrap_err().code, ErrorCode::NotFound);

        // Two siblings joining the same `ScopeLabel` share their isolated service (`context.ts:129`).
        let shared = ScopeLabel::fresh();
        let peer_a = root.isolate_with("db", shared).unwrap();
        let peer_b = root.isolate_with("db", shared).unwrap();
        let peer_c = root.isolate("db").unwrap();

        let shared_db = peer_a.provide("db", "shared-v3".to_owned()).unwrap();
        assert_eq!(*peer_b.locate::<String>("db").unwrap(), "shared-v3");
        assert_eq!(peer_c.locate::<String>("db").unwrap_err().code, ErrorCode::NotFound);
        assert_eq!(*root.locate::<String>("db").unwrap(), "root-v1");

        shared_db.dispose().unwrap();
        assert_eq!(peer_b.locate::<String>("db").unwrap_err().code, ErrorCode::NotFound);
    }

    #[test]
    fn intercept_chain_resolves_root_to_leaf_without_mutating_parent() {
        let root = Context::root();
        let c1 = root.intercept("logger", "level=warn").unwrap();
        let c2 = c1.intercept("logger", "level=debug").unwrap();

        assert!(root.resolve_intercepts("logger").unwrap().is_empty());
        assert_eq!(c1.resolve_intercepts("logger").unwrap(), vec!["level=warn"]);
        assert_eq!(
            c2.resolve_intercepts("logger").unwrap(),
            vec!["level=warn", "level=debug"]
        );
    }

    #[test]
    fn root_host_caps_respects_capability_gate_fail_closed() {
        let sim = Arc::new(SimHost::new(1_000));
        let root_deny = Context::root_with_deny_all_host(Arc::clone(&sim) as Arc<dyn HostCaps>);
        assert_eq!(
            root_deny.host_caps().unwrap_err().code,
            ErrorCode::CapabilityDenied
        );
        assert_eq!(
            root_deny.fs_cap().unwrap_err().code,
            ErrorCode::CapabilityDenied
        );

        let gate = CapabilityGate::from_grants("root", [Grant::direct([Cap::Fs])]);
        let root_fs = Context::root_with_host(sim as Arc<dyn HostCaps>, gate);
        let fs = root_fs.fs_cap().unwrap();
        let path = SafePath::new("notes/test.txt").unwrap();
        fs.write_string(&path, "ok").unwrap();
        assert_eq!(fs.read_to_string(&path).unwrap(), "ok");

        // Even with a GatedHostCaps handle, ungranted ClockCap & ProcessCap fail closed!
        assert_eq!(fs.now_ms().unwrap_err().code, ErrorCode::CapabilityDenied);
        assert_eq!(
            fs.run(&ProcessSpec::new("echo")).unwrap_err().code,
            ErrorCode::CapabilityDenied
        );
        assert_eq!(
            root_fs.clock_cap().unwrap_err().code,
            ErrorCode::CapabilityDenied
        );
    }
}
