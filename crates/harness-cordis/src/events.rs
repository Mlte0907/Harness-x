//! Typed event bus supporting `emit`, `serial`, `bail`, and `waterfall` dispatch modes.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/vendor/cordis/src/events.ts:12-14` (`isBailed`)
//!   - `upstream/dsh/vendor/cordis/src/events.ts:16-20` (`aggregate` multi-listener error aggregation)
//!   - `upstream/dsh/vendor/cordis/src/events.ts:37` (`DispatchMode`)
//!   - `upstream/dsh/vendor/cordis/src/events.ts:124-136` (`EventOptions`, `Hook` with `removed` flag)
//!   - `upstream/dsh/vendor/cordis/src/events.ts:143-355` (`EventsService`: `emit`, `serial`,
//!     `bail`, `waterfall`, `on`, `once`)
//!   - `upstream/dsh/vendor/cordis/src/events.ts:373-424` (`Events` built-in lifecycle events)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/style.txt:36-46` (unimplemented `parallel` mode excluded from
//!     `DispatchMode` enum rather than faked; invalid states unrepresentable)
//! - **Own design (`own-design`)**:
//!   - `Event` trait (`NAME`, `Payload`, `Output`) replaces TypeScript declaration merging on
//!     `interface Events` (`events.ts:373`) with compile-time-typed Rust payloads and outputs, plus
//!     runtime `TypeId` verification guarding against accidental name collisions across event types.
//!   - `DispatchMode::Parallel` is intentionally **not implemented** in this synchronous `std`-only
//!     M0 subset because Rust sync code without an async runtime cannot provide genuine concurrent
//!     `Promise.allSettled` semantics; documented in `known_differences` and `docs/cordis-subset.md`.
//!   - `serial` executes listeners strictly sequentially in registration order with `is_bailed`
//!     short-circuiting (synchronous Rust counterpart of upstream `async serial`).

use std::any::{type_name, Any, TypeId};
use std::collections::BTreeMap;
use std::fmt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use harness_types::{ErrorCode, HarnessError};

use crate::context::{Context, ScopeId};
use crate::fiber::{Disposable, EffectMeta, FiberId, FiberState};
use crate::runtime::CordisRuntime;

/// Event dispatch strategy supported by the synchronous `harness-cordis` event bus.
///
/// Mirrors the synchronous subset of `DispatchMode` (`upstream/dsh/vendor/cordis/src/events.ts:37`):
/// - `Emit`: runs every active listener in registration order, ignoring return values and
///   aggregating any listener errors into one `HarnessError { code: ErrorCode::EffectFailed, .. }`.
/// - `Serial`: runs active listeners sequentially in order until one bails (returns `Some(v)`)
///   or fails.
/// - `Bail`: runs active listeners synchronously in order until one bails (returns `Some(v)`)
///   or fails.
/// - `Waterfall`: composes listeners outermost-first around an innermost `next` continuation;
///   omitting `next()` vetoes the rest of the chain, and calling `next()` twice returns a
///   structured error.
///
/// Note: upstream `'parallel'` is omitted (not faked) in M0 std-only sync Rust; see
/// `docs/cordis-subset.md` and `docs/tasks/M0-batch2.yaml` `known_differences`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DispatchMode {
    Emit,
    Serial,
    Bail,
    Waterfall,
}

impl DispatchMode {
    /// Canonical lowercase mode identifier matching upstream Cordis (`events.ts:37`).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Emit => "emit",
            Self::Serial => "serial",
            Self::Bail => "bail",
            Self::Waterfall => "waterfall",
        }
    }
}

impl fmt::Display for DispatchMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Rust counterpart of `isBailed(value)` (`upstream/dsh/vendor/cordis/src/events.ts:12-14`),
/// where `null`, `undefined`, and `false` do not bail, while any other value bails.
pub trait Bailable {
    /// Returns `true` when this value should stop a `bail` or `serial` dispatch.
    fn is_bailed(&self) -> bool;
}

impl<T> Bailable for Option<T> {
    fn is_bailed(&self) -> bool {
        self.is_some()
    }
}

impl Bailable for bool {
    fn is_bailed(&self) -> bool {
        *self
    }
}

/// Helper function mirroring `isBailed` (`upstream/dsh/vendor/cordis/src/events.ts:12`).
pub fn is_bailed<T: Bailable>(value: &T) -> bool {
    value.is_bailed()
}

/// Options accepted when registering an event listener.
///
/// Mirrors `interface EventOptions` (`upstream/dsh/vendor/cordis/src/events.ts:124-129`).
///
/// Subset semantics (`docs/cordis-subset.md` §6):
/// - `prepend`: inserts before existing listeners on the same event channel.
/// - `global`: in upstream `events.ts:190-192`, `global` bypasses `thisArg[Context.filter]`
///   (plain `ctx.emit(name, ...)` has no filter and delivers to all listeners). In M0, built-in
///   [`ServiceEvent`] (`internal/service`) applies upstream's isolation-scope filter
///   (`reflect.ts:395,412`), which `global: true` bypasses; custom `thisArg[Context.filter]` on
///   arbitrary user events is not yet ported.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct EventOptions {
    /// Insert the listener before existing listeners for the same event.
    pub prepend: bool,
    /// Receive filtered events (such as isolated `ServiceEvent`) regardless of scope filter checks.
    pub global: bool,
}

/// Typed event descriptor (`own-design` Rust equivalent of `interface Events` in
/// `upstream/dsh/vendor/cordis/src/events.ts:373`).
pub trait Event: 'static {
    /// Stable event channel name (e.g. `"internal/status"`, `"tool/before-run"`).
    const NAME: &'static str;
    /// Payload passed by shared reference to listeners.
    type Payload: Send + Sync + 'static;
    /// Output type returned by `bail`, `serial`, and `waterfall` listeners (use `()` for `emit`-only events).
    type Output: Send + 'static;
}

/// Payload for built-in `"internal/status"` lifecycle notifications (`events.ts:378`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatusChange {
    pub fiber_id: FiberId,
    pub name: String,
    pub old_state: FiberState,
    pub new_state: FiberState,
}

/// Built-in `"internal/status"` event (`upstream/dsh/vendor/cordis/src/events.ts:378`).
pub struct StatusEvent;
impl Event for StatusEvent {
    const NAME: &'static str = "internal/status";
    type Payload = StatusChange;
    type Output = ();
}

/// Payload for built-in `"internal/plugin"` lifecycle notifications (`events.ts:376`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PluginLifecycle {
    pub fiber_id: FiberId,
    pub name: String,
    pub disposed: bool,
}

/// Built-in `"internal/plugin"` event (`upstream/dsh/vendor/cordis/src/events.ts:376`).
pub struct PluginEvent;
impl Event for PluginEvent {
    const NAME: &'static str = "internal/plugin";
    type Payload = PluginLifecycle;
    type Output = ();
}

/// Payload for built-in `"internal/service"` notifications (`events.ts:380`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceChange {
    pub name: String,
    pub scope_id: ScopeId,
    pub provided: bool,
}

/// Built-in `"internal/service"` event (`upstream/dsh/vendor/cordis/src/events.ts:380`).
pub struct ServiceEvent;
impl Event for ServiceEvent {
    const NAME: &'static str = "internal/service";
    type Payload = ServiceChange;
    type Output = ();
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum HookChannel {
    Emit,
    BailSerial,
    Waterfall,
}

type EmitCallback<E> =
    Arc<dyn Fn(&<E as Event>::Payload) -> Result<(), HarnessError> + Send + Sync>;
type BailCallback<E> = Arc<
    dyn Fn(&<E as Event>::Payload) -> Result<Option<<E as Event>::Output>, HarnessError>
        + Send
        + Sync,
>;
type WaterfallCallback<E> = Arc<
    dyn Fn(
            &<E as Event>::Payload,
            &mut dyn FnMut() -> Result<<E as Event>::Output, HarnessError>,
        ) -> Result<<E as Event>::Output, HarnessError>
        + Send
        + Sync,
>;

struct HookEntry {
    id: u64,
    owner_scope: ScopeId,
    global: bool,
    removed: AtomicBool,
    callback: Arc<dyn Any + Send + Sync>,
}

/// Synchronizes single-shot listener firing with post-registration disposer installation so a
/// concurrent first-frame dispatch can never skip hook removal (`own-design`).
struct OnceDisposerGate {
    inner: Mutex<(bool, Option<Disposable>)>,
}

impl OnceDisposerGate {
    fn new() -> Self {
        Self {
            inner: Mutex::new((false, None)),
        }
    }

    /// Claim the single execution. Returns `None` if already fired; otherwise `Some(disposer)`
    /// where any installed `Disposable` should be disposed outside the lock.
    fn try_fire(&self) -> Option<Option<Disposable>> {
        let mut guard = self.inner.lock().expect("OnceDisposerGate mutex poisoned");
        if guard.0 {
            return None;
        }
        guard.0 = true;
        Some(guard.1.take())
    }

    /// Install the registered disposer; if the listener already fired concurrently before
    /// installation completed, immediately dispose it outside the lock.
    fn install(&self, disposer: Disposable) {
        let already_fired = {
            let mut guard = self.inner.lock().expect("OnceDisposerGate mutex poisoned");
            if guard.0 {
                true
            } else {
                guard.1 = Some(disposer.clone());
                false
            }
        };
        if already_fired {
            let _ = disposer.dispose();
        }
    }
}

struct EventBucket {
    payload_type: TypeId,
    payload_type_name: &'static str,
    output_type: TypeId,
    output_type_name: &'static str,
    hooks: Vec<Arc<HookEntry>>,
}

pub(crate) struct EventBusState {
    next_hook_id: u64,
    buckets: BTreeMap<(String, HookChannel), EventBucket>,
}

impl EventBusState {
    pub(crate) fn new() -> Self {
        Self {
            next_hook_id: 0,
            buckets: BTreeMap::new(),
        }
    }

    fn verify_or_create_bucket<E: Event>(
        &mut self,
        channel: HookChannel,
    ) -> Result<&mut EventBucket, HarnessError> {
        let key = (E::NAME.to_owned(), channel);
        let entry = self.buckets.entry(key).or_insert_with(|| EventBucket {
            payload_type: TypeId::of::<E::Payload>(),
            payload_type_name: type_name::<E::Payload>(),
            output_type: TypeId::of::<E::Output>(),
            output_type_name: type_name::<E::Output>(),
            hooks: Vec::new(),
        });

        if entry.payload_type != TypeId::of::<E::Payload>()
            || entry.output_type != TypeId::of::<E::Output>()
        {
            return Err(HarnessError::new(
                ErrorCode::InvalidInput,
                format!(
                    "event `{}` typed as ({}, {})",
                    E::NAME,
                    entry.payload_type_name,
                    entry.output_type_name
                ),
                format!(
                    "mismatched event type ({}, {}) for `{}`",
                    type_name::<E::Payload>(),
                    type_name::<E::Output>(),
                    E::NAME
                ),
                "harness-cordis::events::EventBusState",
                "use a unique `Event::NAME` for each distinct payload/output type pair",
            ));
        }

        Ok(entry)
    }

    fn snapshot_hooks<E: Event>(
        &self,
        channel: HookChannel,
    ) -> Result<Vec<Arc<HookEntry>>, HarnessError> {
        let key = (E::NAME.to_owned(), channel);
        let Some(bucket) = self.buckets.get(&key) else {
            return Ok(Vec::new());
        };
        if bucket.payload_type != TypeId::of::<E::Payload>()
            || bucket.output_type != TypeId::of::<E::Output>()
        {
            return Err(HarnessError::new(
                ErrorCode::InvalidInput,
                format!(
                    "event `{}` typed as ({}, {})",
                    E::NAME,
                    bucket.payload_type_name,
                    bucket.output_type_name
                ),
                format!(
                    "mismatched dispatch type ({}, {}) for `{}`",
                    type_name::<E::Payload>(),
                    type_name::<E::Output>(),
                    E::NAME
                ),
                "harness-cordis::events::EventBusState::snapshot_hooks",
                "dispatch with the exact `Event` type used when registering listeners",
            ));
        }
        Ok(bucket.hooks.clone())
    }

    fn unregister(&mut self, event_name: &str, channel: HookChannel, hook_id: u64) {
        let key = (event_name.to_owned(), channel);
        let remove_bucket = if let Some(bucket) = self.buckets.get_mut(&key) {
            if let Some(pos) = bucket.hooks.iter().position(|h| h.id == hook_id) {
                let hook = bucket.hooks.remove(pos);
                hook.removed.store(true, Ordering::SeqCst);
            }
            bucket.hooks.is_empty()
        } else {
            false
        };
        if remove_bucket {
            self.buckets.remove(&key);
        }
    }

    fn listener_count(&self, event_name: &str) -> usize {
        [HookChannel::Emit, HookChannel::BailSerial, HookChannel::Waterfall]
            .iter()
            .filter_map(|&ch| self.buckets.get(&(event_name.to_owned(), ch)))
            .map(|b| b.hooks.len())
            .sum()
    }
}

/// Internal helper allowing `CordisRuntime` to emit built-in lifecycle events without constructing
/// a full `Context`.
pub(crate) fn emit_internal<E: Event<Output = ()>>(
    runtime: &Arc<CordisRuntime>,
    payload: &E::Payload,
) -> Result<(), HarnessError> {
    let hooks = {
        let bus = runtime.events.lock().expect("EventBusState mutex poisoned");
        bus.snapshot_hooks::<E>(HookChannel::Emit)?
    };
    dispatch_emit::<E>(hooks, payload)
}

/// Internal helper emitting built-in events with an upstream-aligned scope filter
/// (`events.ts:190-192`: `hook.global || filter(hook.owner_scope)`), evaluating `filter` outside
/// the event bus lock to preserve strict lock ordering.
pub(crate) fn emit_internal_filtered<E: Event<Output = ()>>(
    runtime: &Arc<CordisRuntime>,
    payload: &E::Payload,
    mut filter: impl FnMut(ScopeId) -> bool,
) -> Result<(), HarnessError> {
    let hooks = {
        let bus = runtime.events.lock().expect("EventBusState mutex poisoned");
        bus.snapshot_hooks::<E>(HookChannel::Emit)?
    };
    let filtered: Vec<Arc<HookEntry>> = hooks
        .into_iter()
        .filter(|hook| hook.global || filter(hook.owner_scope))
        .collect();
    dispatch_emit::<E>(filtered, payload)
}

fn dispatch_emit<E: Event>(
    hooks: Vec<Arc<HookEntry>>,
    payload: &E::Payload,
) -> Result<(), HarnessError> {
    let mut errors: Vec<HarnessError> = Vec::new();
    for hook in hooks {
        if hook.removed.load(Ordering::SeqCst) {
            continue;
        }
        let cb = hook
            .callback
            .downcast_ref::<EmitCallback<E>>()
            .expect("verified EmitCallback type");
        if let Err(err) = cb(payload) {
            errors.push(err);
        }
    }
    if errors.is_empty() {
        return Ok(());
    }
    let count = errors.len();
    let rendered: Vec<String> = errors.into_iter().map(|e| e.to_string()).collect();
    Err(HarnessError::new(
        ErrorCode::EffectFailed,
        format!("all `emit` listeners for event `{}` to succeed", E::NAME),
        format!(
            "{count} listener(s) of event `{}` failed: [{}]",
            E::NAME,
            rendered.join("; ")
        ),
        "harness-cordis::events::EventsService::emit (upstream: vendor/cordis/src/events.ts:16,232)",
        "inspect each listener error in `found`; `emit` continues through all listeners before reporting aggregated failures",
    ))
}

fn dispatch_bail_or_serial<E: Event>(
    hooks: Vec<Arc<HookEntry>>,
    payload: &E::Payload,
) -> Result<Option<E::Output>, HarnessError> {
    for hook in hooks {
        if hook.removed.load(Ordering::SeqCst) {
            continue;
        }
        let cb = hook
            .callback
            .downcast_ref::<BailCallback<E>>()
            .expect("verified BailCallback type");
        let value = cb(payload)?;
        if is_bailed(&value) {
            return Ok(value);
        }
    }
    Ok(None)
}

fn dispatch_waterfall_chain<E: Event>(
    hooks: &[Arc<HookEntry>],
    index: usize,
    payload: &E::Payload,
    inner: &mut Option<Box<dyn FnOnce() -> Result<E::Output, HarnessError> + '_>>,
) -> Result<E::Output, HarnessError> {
    let mut idx = index;
    while idx < hooks.len() && hooks[idx].removed.load(Ordering::SeqCst) {
        idx += 1;
    }
    if idx >= hooks.len() {
        let f = inner.take().ok_or_else(|| {
            HarnessError::new(
                ErrorCode::InvalidInput,
                "waterfall inner continuation called at most once",
                "next() called multiple times",
                "harness-cordis::events::EventsService::waterfall (upstream: vendor/cordis/src/events.ts:302)",
                "invoke `next()` at most once inside each waterfall listener",
            )
        })?;
        return f();
    }
    let hook = &hooks[idx];
    let cb = hook
        .callback
        .downcast_ref::<WaterfallCallback<E>>()
        .expect("verified WaterfallCallback type");
    let mut called = false;
    let mut next = || {
        if called {
            return Err(HarnessError::new(
                ErrorCode::InvalidInput,
                "waterfall next() called at most once per listener",
                "next() called multiple times",
                "harness-cordis::events::EventsService::waterfall (upstream: vendor/cordis/src/events.ts:302)",
                "ensure each waterfall listener invokes `next()` zero or one time",
            ));
        }
        called = true;
        dispatch_waterfall_chain::<E>(hooks, idx + 1, payload, inner)
    };
    cb(payload, &mut next)
}

/// Typed event bus service bound to a [`Context`].
///
/// Mirrors `class EventsService` (`upstream/dsh/vendor/cordis/src/events.ts:143-355`).
/// All listeners registered through `EventsService` are owned by `ctx`'s [`crate::FiberHandle`]
/// and automatically unregistered when the fiber unloads.
#[derive(Clone)]
pub struct EventsService {
    ctx: Context,
}

impl EventsService {
    pub(crate) fn new(ctx: Context) -> Self {
        Self { ctx }
    }

    fn register_hook<E: Event>(
        &self,
        channel: HookChannel,
        options: EventOptions,
        callback: Arc<dyn Any + Send + Sync>,
    ) -> Result<Disposable, HarnessError> {
        let runtime = self.ctx.runtime();
        let fiber_id = self.ctx.fiber_id();
        let scope_id = self.ctx.scope_id();
        runtime.assert_fiber_active(fiber_id)?;

        let hook_entry = {
            let mut bus = runtime.events.lock().expect("EventBusState mutex poisoned");
            bus.next_hook_id += 1;
            let hook_id = bus.next_hook_id;
            let entry = Arc::new(HookEntry {
                id: hook_id,
                owner_scope: scope_id,
                global: options.global,
                removed: AtomicBool::new(false),
                callback,
            });
            let bucket = bus.verify_or_create_bucket::<E>(channel)?;
            if options.prepend {
                bucket.hooks.insert(0, Arc::clone(&entry));
            } else {
                bucket.hooks.push(Arc::clone(&entry));
            }
            entry
        };

        let hook_id = hook_entry.id;
        let rt_for_dispose = Arc::clone(runtime);
        let label = format!("ctx.on(\"{}\")", E::NAME);
        let result = runtime.register_fiber_disposable(fiber_id, EffectMeta::leaf(label), move || {
            hook_entry.removed.store(true, Ordering::SeqCst);
            let mut bus = rt_for_dispose
                .events
                .lock()
                .expect("EventBusState mutex poisoned");
            bus.unregister(E::NAME, channel, hook_id);
            Ok(())
        });

        // If fiber concurrently transitioned to unloading/disposed, roll back the hook immediately.
        if result.is_err() {
            let mut bus = runtime.events.lock().expect("EventBusState mutex poisoned");
            bus.unregister(E::NAME, channel, hook_id);
        }

        result
    }

    /// Register an `emit` listener owned by the current fiber (`events.ts:328`).
    pub fn on_emit<E: Event>(
        &self,
        listener: impl Fn(&E::Payload) -> Result<(), HarnessError> + Send + Sync + 'static,
    ) -> Result<Disposable, HarnessError> {
        self.on_emit_with::<E>(EventOptions::default(), listener)
    }

    /// Register an `emit` listener with explicit [`EventOptions`] (`prepend` / `global`).
    pub fn on_emit_with<E: Event>(
        &self,
        options: EventOptions,
        listener: impl Fn(&E::Payload) -> Result<(), HarnessError> + Send + Sync + 'static,
    ) -> Result<Disposable, HarnessError> {
        let cb: EmitCallback<E> = Arc::new(listener);
        self.register_hook::<E>(HookChannel::Emit, options, Arc::new(cb))
    }

    /// Register a one-shot `emit` listener that disposes itself before running (`events.ts:348`).
    pub fn once_emit<E: Event>(
        &self,
        listener: impl Fn(&E::Payload) -> Result<(), HarnessError> + Send + Sync + 'static,
    ) -> Result<Disposable, HarnessError> {
        self.once_emit_with::<E>(EventOptions::default(), listener)
    }

    /// Register a one-shot `emit` listener with explicit [`EventOptions`].
    pub fn once_emit_with<E: Event>(
        &self,
        options: EventOptions,
        listener: impl Fn(&E::Payload) -> Result<(), HarnessError> + Send + Sync + 'static,
    ) -> Result<Disposable, HarnessError> {
        let gate = Arc::new(OnceDisposerGate::new());
        let gate_for_cb = Arc::clone(&gate);
        let disposer = self.on_emit_with::<E>(options, move |payload| {
            let Some(maybe_d) = gate_for_cb.try_fire() else {
                return Ok(());
            };
            if let Some(d) = maybe_d {
                let _ = d.dispose();
            }
            listener(payload)
        })?;
        gate.install(disposer.clone());
        Ok(disposer)
    }

    /// Register a `bail` / `serial` listener owned by the current fiber.
    pub fn on_bail<E: Event>(
        &self,
        listener: impl Fn(&E::Payload) -> Result<Option<E::Output>, HarnessError>
            + Send
            + Sync
            + 'static,
    ) -> Result<Disposable, HarnessError> {
        self.on_bail_with::<E>(EventOptions::default(), listener)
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
        let cb: BailCallback<E> = Arc::new(listener);
        self.register_hook::<E>(HookChannel::BailSerial, options, Arc::new(cb))
    }

    /// Register a one-shot `bail` / `serial` listener.
    pub fn once_bail<E: Event>(
        &self,
        listener: impl Fn(&E::Payload) -> Result<Option<E::Output>, HarnessError>
            + Send
            + Sync
            + 'static,
    ) -> Result<Disposable, HarnessError> {
        let gate = Arc::new(OnceDisposerGate::new());
        let gate_for_cb = Arc::clone(&gate);
        let disposer = self.on_bail_with::<E>(EventOptions::default(), move |payload| {
            let Some(maybe_d) = gate_for_cb.try_fire() else {
                return Ok(None);
            };
            if let Some(d) = maybe_d {
                let _ = d.dispose();
            }
            listener(payload)
        })?;
        gate.install(disposer.clone());
        Ok(disposer)
    }

    /// Alias for [`EventsService::on_bail`] for callers explicitly using `serial` dispatch.
    pub fn on_serial<E: Event>(
        &self,
        listener: impl Fn(&E::Payload) -> Result<Option<E::Output>, HarnessError>
            + Send
            + Sync
            + 'static,
    ) -> Result<Disposable, HarnessError> {
        self.on_bail::<E>(listener)
    }

    /// Alias for [`EventsService::on_bail_with`] for callers explicitly using `serial` dispatch.
    pub fn on_serial_with<E: Event>(
        &self,
        options: EventOptions,
        listener: impl Fn(&E::Payload) -> Result<Option<E::Output>, HarnessError>
            + Send
            + Sync
            + 'static,
    ) -> Result<Disposable, HarnessError> {
        self.on_bail_with::<E>(options, listener)
    }

    /// Register a `waterfall` listener wrapping the `next` continuation (`events.ts:291`).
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
        self.on_waterfall_with::<E>(EventOptions::default(), listener)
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
        let cb: WaterfallCallback<E> = Arc::new(listener);
        self.register_hook::<E>(HookChannel::Waterfall, options, Arc::new(cb))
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
        let gate = Arc::new(OnceDisposerGate::new());
        let gate_for_cb = Arc::clone(&gate);
        let disposer = self.on_waterfall_with::<E>(EventOptions::default(), move |payload, next| {
            let Some(maybe_d) = gate_for_cb.try_fire() else {
                return next();
            };
            if let Some(d) = maybe_d {
                let _ = d.dispose();
            }
            listener(payload, next)
        })?;
        gate.install(disposer.clone());
        Ok(disposer)
    }

    /// Dispatch in [`DispatchMode::Emit`] mode (`events.ts:232`): runs all listeners and
    /// aggregates any listener errors into one `HarnessError { code: ErrorCode::EffectFailed, .. }`.
    pub fn emit<E: Event>(&self, payload: &E::Payload) -> Result<(), HarnessError> {
        let hooks = {
            let bus = self
                .ctx
                .runtime()
                .events
                .lock()
                .expect("EventBusState mutex poisoned");
            bus.snapshot_hooks::<E>(HookChannel::Emit)?
        };
        dispatch_emit::<E>(hooks, payload)
    }

    /// Dispatch in [`DispatchMode::Bail`] mode (`events.ts:272`): runs listeners in order and
    /// stops on the first `Some(value)` (bailed) or `Err`.
    pub fn bail<E: Event>(&self, payload: &E::Payload) -> Result<Option<E::Output>, HarnessError> {
        let hooks = {
            let bus = self
                .ctx
                .runtime()
                .events
                .lock()
                .expect("EventBusState mutex poisoned");
            bus.snapshot_hooks::<E>(HookChannel::BailSerial)?
        };
        dispatch_bail_or_serial::<E>(hooks, payload)
    }

    /// Dispatch in [`DispatchMode::Serial`] mode (`events.ts:257`): runs listeners sequentially
    /// in strict order and stops on the first `Some(value)` (bailed) or `Err`.
    pub fn serial<E: Event>(&self, payload: &E::Payload) -> Result<Option<E::Output>, HarnessError> {
        let hooks = {
            let bus = self
                .ctx
                .runtime()
                .events
                .lock()
                .expect("EventBusState mutex poisoned");
            bus.snapshot_hooks::<E>(HookChannel::BailSerial)?
        };
        dispatch_bail_or_serial::<E>(hooks, payload)
    }

    /// Dispatch in [`DispatchMode::Waterfall`] mode (`events.ts:291`): composes listeners
    /// outermost-first around `inner`; omitting `next()` vetoes the rest of the chain, and calling
    /// `next()` twice returns `ErrorCode::InvalidInput`.
    pub fn waterfall<E: Event>(
        &self,
        payload: &E::Payload,
        inner: impl FnOnce() -> Result<E::Output, HarnessError>,
    ) -> Result<E::Output, HarnessError> {
        let hooks = {
            let bus = self
                .ctx
                .runtime()
                .events
                .lock()
                .expect("EventBusState mutex poisoned");
            bus.snapshot_hooks::<E>(HookChannel::Waterfall)?
        };
        let mut inner_box: Option<Box<dyn FnOnce() -> Result<E::Output, HarnessError> + '_>> =
            Some(Box::new(inner));
        dispatch_waterfall_chain::<E>(&hooks, 0, payload, &mut inner_box)
    }

    /// Count currently active listeners registered for `event_name` across all dispatch channels.
    pub fn listener_count(&self, event_name: &str) -> usize {
        let bus = self
            .ctx
            .runtime()
            .events
            .lock()
            .expect("EventBusState mutex poisoned");
        bus.listener_count(event_name)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct PingEvent;
    impl Event for PingEvent {
        const NAME: &'static str = "test/ping";
        type Payload = String;
        type Output = ();
    }

    struct ResolveEvent;
    impl Event for ResolveEvent {
        const NAME: &'static str = "test/resolve";
        type Payload = i32;
        type Output = String;
    }

    struct TransformEvent;
    impl Event for TransformEvent {
        const NAME: &'static str = "test/transform";
        type Payload = String;
        type Output = String;
    }

    #[test]
    fn emit_runs_all_listeners_and_aggregates_errors() {
        let root = Context::root();
        let trace = Arc::new(Mutex::new(Vec::<&'static str>::new()));

        let t1 = Arc::clone(&trace);
        let _d1 = root
            .on_emit::<PingEvent>(move |_| {
                t1.lock().unwrap().push("first");
                Err(HarnessError::new(
                    ErrorCode::EffectFailed,
                    "ok",
                    "err-1",
                    "test::l1",
                    "fix l1",
                ))
            })
            .unwrap();

        let t2 = Arc::clone(&trace);
        let _d2 = root
            .on_emit::<PingEvent>(move |_| {
                t2.lock().unwrap().push("second");
                Ok(())
            })
            .unwrap();

        let t3 = Arc::clone(&trace);
        let _d3 = root
            .on_emit::<PingEvent>(move |_| {
                t3.lock().unwrap().push("third");
                Err(HarnessError::new(
                    ErrorCode::EffectFailed,
                    "ok",
                    "err-3",
                    "test::l3",
                    "fix l3",
                ))
            })
            .unwrap();

        let err = root.emit::<PingEvent>(&"hello".to_owned()).unwrap_err();
        assert_eq!(err.code, ErrorCode::EffectFailed);
        assert!(err.found.contains("2 listener(s)"));
        assert!(err.found.contains("err-1"));
        assert!(err.found.contains("err-3"));
        assert_eq!(*trace.lock().unwrap(), vec!["first", "second", "third"]);
    }

    #[test]
    fn bail_and_serial_stop_on_first_bailed_value() {
        let root = Context::root();
        let visited = Arc::new(Mutex::new(Vec::<i32>::new()));

        let v1 = Arc::clone(&visited);
        let _d1 = root
            .on_bail::<ResolveEvent>(move |n| {
                v1.lock().unwrap().push(1);
                if *n == 1 {
                    Ok(Some("from-1".into()))
                } else {
                    Ok(None)
                }
            })
            .unwrap();

        let v2 = Arc::clone(&visited);
        let _d2 = root
            .on_serial::<ResolveEvent>(move |n| {
                v2.lock().unwrap().push(2);
                if *n >= 2 {
                    Ok(Some("from-2".into()))
                } else {
                    Ok(None)
                }
            })
            .unwrap();

        let v3 = Arc::clone(&visited);
        let _d3 = root
            .on_bail::<ResolveEvent>(move |_| {
                v3.lock().unwrap().push(3);
                Ok(Some("from-3".into()))
            })
            .unwrap();

        assert_eq!(
            root.bail::<ResolveEvent>(&2).unwrap(),
            Some("from-2".to_owned())
        );
        assert_eq!(*visited.lock().unwrap(), vec![1, 2]);

        visited.lock().unwrap().clear();
        assert_eq!(
            root.serial::<ResolveEvent>(&1).unwrap(),
            Some("from-1".to_owned())
        );
        assert_eq!(*visited.lock().unwrap(), vec![1]);

        visited.lock().unwrap().clear();
        assert_eq!(root.serial::<ResolveEvent>(&0).unwrap(), Some("from-3".into()));
        assert_eq!(*visited.lock().unwrap(), vec![1, 2, 3]);
    }

    #[test]
    fn waterfall_wraps_in_order_supports_veto_and_rejects_double_next() {
        let root = Context::root();

        let _outer = root
            .on_waterfall::<TransformEvent>(|input, next| {
                let inner = next()?;
                Ok(format!("outer({input}:{inner})"))
            })
            .unwrap();

        let _inner = root
            .on_waterfall::<TransformEvent>(|_input, next| {
                let base = next()?;
                Ok(format!("inner({base})"))
            })
            .unwrap();

        let out = root
            .waterfall::<TransformEvent>(&"x".into(), || Ok("base".into()))
            .unwrap();
        assert_eq!(out, "outer(x:inner(base))");

        // Prepend a vetoing listener that does NOT call `next()`.
        let veto = root
            .on_waterfall_with::<TransformEvent>(
                EventOptions {
                    prepend: true,
                    global: false,
                },
                |_, _next| Ok("vetoed".into()),
            )
            .unwrap();
        let vetoed = root
            .waterfall::<TransformEvent>(&"x".into(), || Ok("unreachable".into()))
            .unwrap();
        assert_eq!(vetoed, "vetoed");
        veto.dispose().unwrap();

        // Calling `next()` twice returns structured `InvalidInput`.
        let bad = root
            .on_waterfall_with::<TransformEvent>(
                EventOptions {
                    prepend: true,
                    global: false,
                },
                |_, next| {
                    let _ = next()?;
                    next()
                },
            )
            .unwrap();
        let err = root
            .waterfall::<TransformEvent>(&"x".into(), || Ok("base".into()))
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::InvalidInput);
        assert!(err.found.contains("next() called multiple times"));
        bad.dispose().unwrap();
    }

    #[test]
    fn once_listener_disposes_itself_and_dynamic_removal_skips_later_listener() {
        let root = Context::root();
        let count = Arc::new(Mutex::new(0u32));

        let c = Arc::clone(&count);
        let _once = root
            .once_emit::<PingEvent>(move |_| {
                *c.lock().unwrap() += 1;
                Ok(())
            })
            .unwrap();
        assert_eq!(root.events().listener_count(PingEvent::NAME), 1);

        root.emit::<PingEvent>(&"a".into()).unwrap();
        root.emit::<PingEvent>(&"b".into()).unwrap();
        assert_eq!(*count.lock().unwrap(), 1);
        assert_eq!(root.events().listener_count(PingEvent::NAME), 0);

        // Dynamic removal during dispatch skips the removed listener immediately.
        let second_called = Arc::new(AtomicBool::new(false));
        let sc = Arc::clone(&second_called);
        let slot: Arc<Mutex<Option<Disposable>>> = Arc::new(Mutex::new(None));
        let slot_for_first = Arc::clone(&slot);

        let _first = root
            .on_emit::<PingEvent>(move |_| {
                if let Some(d) = slot_for_first.lock().unwrap().take() {
                    d.dispose()?;
                }
                Ok(())
            })
            .unwrap();
        let second = root
            .on_emit::<PingEvent>(move |_| {
                sc.store(true, Ordering::SeqCst);
                Ok(())
            })
            .unwrap();
        *slot.lock().unwrap() = Some(second);

        root.emit::<PingEvent>(&"trigger".into()).unwrap();
        assert!(!second_called.load(Ordering::SeqCst));
    }

    #[test]
    fn mismatched_event_types_sharing_name_return_structured_invalid_input() {
        struct ConflictingPing;
        impl Event for ConflictingPing {
            const NAME: &'static str = "test/ping";
            type Payload = u64;
            type Output = ();
        }

        let root = Context::root();
        let _d = root.on_emit::<PingEvent>(|_| Ok(())).unwrap();
        let err = root.on_emit::<ConflictingPing>(|_| Ok(())).unwrap_err();
        assert_eq!(err.code, ErrorCode::InvalidInput);
        assert!(err.found.contains("u64"));

        let dispatch_err = root.emit::<ConflictingPing>(&123).unwrap_err();
        assert_eq!(dispatch_err.code, ErrorCode::InvalidInput);
    }

    #[test]
    fn service_event_respects_isolation_scope_filter_and_global_override() {
        use crate::context::ScopeLabel;

        let root = Context::root();
        let child = root.child();
        let shared = ScopeLabel::fresh();
        let iso_a = root.isolate_with("db", shared).unwrap();
        let iso_b = root.isolate_with("db", shared).unwrap();
        let iso_ns = root.isolate_namespace("alpha").unwrap();

        let root_local = Arc::new(Mutex::new(Vec::<(String, bool)>::new()));
        let root_global = Arc::new(Mutex::new(Vec::<(String, bool)>::new()));
        let peer_local = Arc::new(Mutex::new(Vec::<(String, bool)>::new()));

        let rl = Arc::clone(&root_local);
        let _s1 = root
            .on_emit::<ServiceEvent>(move |ev| {
                rl.lock().unwrap().push((ev.name.clone(), ev.provided));
                Ok(())
            })
            .unwrap();

        let rg = Arc::clone(&root_global);
        let _s2 = root
            .on_emit_with::<ServiceEvent>(
                EventOptions {
                    prepend: false,
                    global: true,
                },
                move |ev| {
                    rg.lock().unwrap().push((ev.name.clone(), ev.provided));
                    Ok(())
                },
            )
            .unwrap();

        let pl = Arc::clone(&peer_local);
        let _s3 = iso_b
            .on_emit::<ServiceEvent>(move |ev| {
                pl.lock().unwrap().push((ev.name.clone(), ev.provided));
                Ok(())
            })
            .unwrap();

        // 1. Non-isolated child provision is visible to root_local, root_global, and peer_local
        //    (since peer_local only isolated "db", not "cache").
        let d_cache = child.provide("cache", 1u32).unwrap();
        assert_eq!(*root_local.lock().unwrap(), vec![("cache".into(), true)]);
        assert_eq!(*root_global.lock().unwrap(), vec![("cache".into(), true)]);
        assert_eq!(*peer_local.lock().unwrap(), vec![("cache".into(), true)]);
        d_cache.dispose().unwrap();

        root_local.lock().unwrap().clear();
        root_global.lock().unwrap().clear();
        peer_local.lock().unwrap().clear();

        // 2. Isolated "db" in iso_a: root_local (global=false) is filtered out;
        //    root_global (global=true) and joined peer iso_b receive both provide & dispose!
        let d_db = iso_a.provide("db", "iso-db".to_owned()).unwrap();
        d_db.dispose().unwrap();

        assert!(root_local.lock().unwrap().is_empty());
        assert_eq!(
            *root_global.lock().unwrap(),
            vec![("db".into(), true), ("db".into(), false)]
        );
        assert_eq!(
            *peer_local.lock().unwrap(),
            vec![("db".into(), true), ("db".into(), false)]
        );

        root_local.lock().unwrap().clear();
        root_global.lock().unwrap().clear();

        // 3. Namespace-isolated "alpha:svc": root_local filtered out, root_global receives it.
        let d_alpha = iso_ns.provide("alpha:svc", 7u32).unwrap();
        d_alpha.dispose().unwrap();
        assert!(root_local.lock().unwrap().is_empty());
        assert_eq!(
            *root_global.lock().unwrap(),
            vec![("alpha:svc".into(), true), ("alpha:svc".into(), false)]
        );
    }

    #[test]
    fn once_disposer_gate_disposes_when_fired_before_install() {
        let gate = OnceDisposerGate::new();
        let disposed_count = Arc::new(Mutex::new(0u32));
        let dc = Arc::clone(&disposed_count);
        let disposer = Disposable::new("once-hook", move || {
            *dc.lock().unwrap() += 1;
            Ok(())
        });

        // Simulate concurrent first-frame race: event fires BEFORE `install(disposer)` completes.
        let first = gate.try_fire();
        assert!(first.is_some());
        assert!(first.unwrap().is_none());

        // Second concurrent fire is rejected.
        assert!(gate.try_fire().is_none());

        // When registration installs the disposer, it immediately disposes the hook!
        gate.install(disposer.clone());
        assert!(disposer.is_disposed());
        assert_eq!(*disposed_count.lock().unwrap(), 1);
    }

    #[test]
    fn once_emit_concurrent_first_frame_always_unregisters_hook() {
        use std::sync::Barrier;
        use std::thread;

        for _ in 0..64 {
            let root = Context::root();
            let fired = Arc::new(Mutex::new(0u32));
            let barrier = Arc::new(Barrier::new(2));

            let b_emit = Arc::clone(&barrier);
            let ctx_emit = root.clone();
            let t_emit = thread::spawn(move || {
                b_emit.wait();
                ctx_emit.emit::<PingEvent>(&"race-1".into()).unwrap();
            });

            let f_cb = Arc::clone(&fired);
            barrier.wait();
            let _disp = root
                .once_emit::<PingEvent>(move |_| {
                    *f_cb.lock().unwrap() += 1;
                    Ok(())
                })
                .unwrap();

            t_emit.join().unwrap();

            // Trigger a second emit in case the concurrent emit ran before registration finished.
            root.emit::<PingEvent>(&"race-2".into()).unwrap();
            assert_eq!(*fired.lock().unwrap(), 1);
            assert_eq!(
                root.events().listener_count(PingEvent::NAME),
                0,
                "once_emit hook must never leak after firing"
            );
            assert!(
                root.fiber().get_effects().is_empty(),
                "once_emit fiber disposable must be removed after firing"
            );
        }
    }
}
