//! Fiber lifecycle state machine, reversible effects, and idempotent error-aggregating disposables.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/vendor/cordis/src/fiber.ts:104-135` (`Disposable`, `Effect`, `EffectMeta`)
//!   - `upstream/dsh/vendor/cordis/src/fiber.ts:149-152` (`runDisposable`)
//!   - `upstream/dsh/vendor/cordis/src/fiber.ts:182-209` (`FiberState`, `CordisError` / `INACTIVE_EFFECT`)
//!   - `upstream/dsh/vendor/cordis/src/fiber.ts:219-888` (`Fiber`: uid, state, `assertActive`,
//!     `effect`, `getEffects`, `dispose`, `restart`)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/effects.txt:52-63` (`defer` / `errdefer` LIFO unwinding on exit & error)
//!   - `upstream/blood-guide/ownership.txt:42-48` (linear resource explicit release)
//!   - `upstream/blood-guide/style.txt:36-46` (making invalid states unrepresentable via enum state machine)
//!   - `docs/blood-design.md` §4 & `AGENTS.md` §4 Invariant #4 (Explicit Resource Consumption)
//! - **Own design (`own-design`)**:
//!   - Explicit validated `FiberState::transition_to` state machine rejecting illegal state jumps
//!     with structured `HarnessError { code: ErrorCode::InvalidState, .. }`.
//!   - Synchronous `Disposable` backed by `AtomicBool` (idempotent at-most-once execution) and
//!     `Mutex<Option<FnOnce>>` (lock dropped before invoking callback to prevent reentrant deadlocks).
//!   - `run_disposables_reverse` guarantees a failing disposable never blocks cleanup of remaining
//!     disposables and aggregates all failures into one structured `HarnessError { code: ErrorCode::EffectFailed, .. }`.
//!   - `FiberHandle` is marked `#[must_use]` per Invariant #4 so callers explicitly retain or
//!     dispose mounted plugin fibers.

use std::fmt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use harness_types::{ErrorCode, HarnessError};

use crate::context::Context;
use crate::runtime::CordisRuntime;

/// Unique identifier for a [`FiberHandle`] within a Cordis runtime (`0` for the root fiber).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FiberId(pub(crate) u64);

impl FiberId {
    /// Root fiber identifier (`uid = 0`, matching `upstream/dsh/vendor/cordis/src/fiber.ts:344`).
    pub const ROOT: Self = Self(0);

    /// Return the underlying numeric fiber id.
    pub const fn as_u64(self) -> u64 {
        self.0
    }
}

impl fmt::Display for FiberId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "fiber#{}", self.0)
    }
}

/// Lifecycle state for one Cordis plugin fiber.
///
/// Mirrors `enum FiberState` (`upstream/dsh/vendor/cordis/src/fiber.ts:182-189`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FiberState {
    /// Waiting for required services before activation.
    Pending,
    /// Plugin entrypoint is currently executing.
    Loading,
    /// Loaded and actively providing services/effects.
    Active,
    /// Plugin activation or configuration failed.
    Failed,
    /// Disposers are currently tearing down owned effects and services.
    Unloading,
    /// Terminal state: fiber was removed and cannot restart.
    Disposed,
}

impl FiberState {
    /// All six lifecycle states in canonical declaration order.
    pub const ALL: [Self; 6] = [
        Self::Pending,
        Self::Loading,
        Self::Active,
        Self::Failed,
        Self::Unloading,
        Self::Disposed,
    ];

    /// Stable uppercase state name for structured diagnostics.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "PENDING",
            Self::Loading => "LOADING",
            Self::Active => "ACTIVE",
            Self::Failed => "FAILED",
            Self::Unloading => "UNLOADING",
            Self::Disposed => "DISPOSED",
        }
    }

    /// Returns whether transitioning from `self` to `next` is permitted by the Cordis fiber
    /// lifecycle state machine (`upstream/dsh/vendor/cordis/src/fiber.ts:175-189,310-330,700-815`).
    ///
    /// Legal transitions:
    /// - `Pending -> Loading` (dependencies satisfied, starting plugin)
    /// - `Pending -> Unloading` (disposed before activation, draining pre-activation effects)
    /// - `Loading -> Active` (plugin entrypoint succeeded)
    /// - `Loading -> Failed` (plugin entrypoint or config validation failed)
    /// - `Loading -> Unloading` (superseded or disposed mid-load)
    /// - `Active -> Unloading` (dependency lost, restart, or explicit dispose)
    /// - `Failed -> Loading` (explicit recovery via restart/update)
    /// - `Failed -> Unloading` (disposing a failed fiber)
    /// - `Unloading -> Pending` (dependency lost; fiber remains registered and awaits deps)
    /// - `Unloading -> Loading` (reloading/restarting with a new epoch)
    /// - `Unloading -> Disposed` (teardown finished after uid cleared; terminal)
    /// - `Disposed -> *` (none; terminal state)
    pub const fn can_transition_to(self, next: Self) -> bool {
        matches!(
            (self, next),
            (Self::Pending, Self::Loading)
                | (Self::Pending, Self::Unloading)
                | (Self::Loading, Self::Active)
                | (Self::Loading, Self::Failed)
                | (Self::Loading, Self::Unloading)
                | (Self::Active, Self::Unloading)
                | (Self::Failed, Self::Loading)
                | (Self::Failed, Self::Unloading)
                | (Self::Unloading, Self::Pending)
                | (Self::Unloading, Self::Loading)
                | (Self::Unloading, Self::Disposed)
        )
    }

    /// Validate and apply a state transition, returning a structured `HarnessError`
    /// (`ErrorCode::InvalidState`) when the transition is illegal.
    pub fn transition_to(self, next: Self) -> Result<Self, HarnessError> {
        if self.can_transition_to(next) {
            return Ok(next);
        }

        let allowed = match self {
            Self::Pending => "LOADING | UNLOADING",
            Self::Loading => "ACTIVE | FAILED | UNLOADING",
            Self::Active => "UNLOADING",
            Self::Failed => "LOADING | UNLOADING",
            Self::Unloading => "PENDING | LOADING | DISPOSED",
            Self::Disposed => "<none (terminal state)>",
        };

        Err(HarnessError::new(
            ErrorCode::InvalidState,
            format!("legal FiberState transition from {} (allowed: {allowed})", self.as_str()),
            format!("illegal transition {} -> {}", self.as_str(), next.as_str()),
            "harness-cordis::fiber::FiberState::transition_to (upstream: vendor/cordis/src/fiber.ts:182)",
            format!(
                "follow the Cordis FiberState lifecycle graph; from {} only {allowed} is valid",
                self.as_str()
            ),
        ))
    }
}

impl fmt::Display for FiberState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Tree node exposing nested effect labels for diagnostics.
///
/// Mirrors `interface EffectMeta` (`upstream/dsh/vendor/cordis/src/fiber.ts:127-132`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EffectMeta {
    /// Human-readable effect label, e.g. `ctx.provide("db")` or `ctx.on("ready")`.
    pub label: String,
    /// Metadata of nested effects collected while this effect ran.
    pub children: Vec<EffectMeta>,
}

impl EffectMeta {
    /// Construct a leaf `EffectMeta` with no nested children.
    pub fn leaf(label: impl Into<String>) -> Self {
        Self {
            label: label.into(),
            children: Vec::new(),
        }
    }
}

type CleanupFn = Box<dyn FnOnce() -> Result<(), HarnessError> + Send>;

struct DisposableInner {
    meta: EffectMeta,
    disposed: AtomicBool,
    cleanup: Mutex<Option<CleanupFn>>,
}

/// Idempotent cleanup handle returned by `ctx.effect()`, `ctx.provide()`, and `ctx.on_*()`.
///
/// Mirrors `type Disposable` (`upstream/dsh/vendor/cordis/src/fiber.ts:104`).
/// Calling [`Disposable::dispose`] more than once is guaranteed to execute the underlying cleanup
/// closure at most once; subsequent calls are no-ops returning `Ok(())`.
#[derive(Clone)]
pub struct Disposable {
    inner: Arc<DisposableInner>,
}

impl fmt::Debug for Disposable {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Disposable")
            .field("label", &self.inner.meta.label)
            .field("disposed", &self.is_disposed())
            .finish()
    }
}

impl Disposable {
    /// Create a new idempotent `Disposable` with a diagnostic label and cleanup closure.
    pub fn new(
        label: impl Into<String>,
        cleanup: impl FnOnce() -> Result<(), HarnessError> + Send + 'static,
    ) -> Self {
        Self::with_meta(EffectMeta::leaf(label), cleanup)
    }

    /// Create a new idempotent `Disposable` carrying full [`EffectMeta`].
    pub fn with_meta(
        meta: EffectMeta,
        cleanup: impl FnOnce() -> Result<(), HarnessError> + Send + 'static,
    ) -> Self {
        Self {
            inner: Arc::new(DisposableInner {
                meta,
                disposed: AtomicBool::new(false),
                cleanup: Mutex::new(Some(Box::new(cleanup))),
            }),
        }
    }

    /// Create a no-op disposable (useful for effects that allocate no teardown work).
    pub fn noop(label: impl Into<String>) -> Self {
        Self::new(label, || Ok(()))
    }

    /// Execute the underlying cleanup closure at most once.
    ///
    /// Subsequent invocations return `Ok(())` without re-running the closure.
    pub fn dispose(&self) -> Result<(), HarnessError> {
        if self.inner.disposed.swap(true, Ordering::SeqCst) {
            return Ok(());
        }
        // Extract the closure while holding the mutex briefly, then drop the lock before running
        // user code to guarantee reentrant disposers never deadlock.
        let maybe_fn = {
            let mut guard = self
                .inner
                .cleanup
                .lock()
                .expect("Disposable cleanup mutex poisoned");
            guard.take()
        };
        if let Some(cleanup) = maybe_fn {
            cleanup()
        } else {
            Ok(())
        }
    }

    /// Returns `true` if [`Disposable::dispose`] has already been initiated.
    pub fn is_disposed(&self) -> bool {
        self.inner.disposed.load(Ordering::SeqCst)
    }

    /// Diagnostic metadata associated with this disposable.
    pub fn meta(&self) -> EffectMeta {
        self.inner.meta.clone()
    }
}

/// Invoke a single [`Disposable`] idempotently.
///
/// Mirrors `runDisposable` (`upstream/dsh/vendor/cordis/src/fiber.ts:149-152`).
pub fn run_disposable(disposable: &Disposable) -> Result<(), HarnessError> {
    disposable.dispose()
}

/// Run a slice of [`Disposable`] handles in reverse registration order (LIFO), guaranteeing that
/// a failure in one disposable never blocks cleanup of the remaining disposables.
///
/// If one or more disposables fail, all failures are aggregated into a single structured
/// `HarnessError` with [`ErrorCode::EffectFailed`].
pub fn run_disposables_reverse(
    disposables: &[Disposable],
    location: &'static str,
) -> Result<(), HarnessError> {
    let mut errors: Vec<(String, HarnessError)> = Vec::new();
    for disposable in disposables.iter().rev() {
        if let Err(err) = run_disposable(disposable) {
            errors.push((disposable.inner.meta.label.clone(), err));
        }
    }
    aggregate_disposal_errors(errors, location)
}

pub(crate) fn aggregate_disposal_errors(
    errors: Vec<(String, HarnessError)>,
    location: &'static str,
) -> Result<(), HarnessError> {
    if errors.is_empty() {
        return Ok(());
    }
    let count = errors.len();
    let details: Vec<String> = errors
        .into_iter()
        .map(|(label, err)| format!("{label}: {err}"))
        .collect();
    Err(HarnessError::new(
        ErrorCode::EffectFailed,
        "all disposables to complete cleanly without error",
        format!("{count} disposable(s) failed: [{}]", details.join("; ")),
        location,
        "inspect each failed disposable listed in `found` and make cleanup handlers resilient",
    ))
}

/// Collector passed into `ctx.effect(label, |scope| { ... })` allowing an effect body to register
/// zero, one, or multiple [`Disposable`] cleanups (mirroring `SyncEffect` single disposer or
/// generator-yielded iterable in `upstream/dsh/vendor/cordis/src/fiber.ts:113-124`).
///
/// Disposables registered on `EffectScope` run in reverse registration order (LIFO) when the
/// effect is disposed or rolled back on setup failure.
#[derive(Default)]
pub struct EffectScope {
    disposables: Vec<Disposable>,
}

impl EffectScope {
    /// Create an empty `EffectScope`.
    pub(crate) fn new() -> Self {
        Self::default()
    }

    /// Register a cleanup closure to run in reverse order when this effect disposes.
    pub fn defer(
        &mut self,
        label: impl Into<String>,
        cleanup: impl FnOnce() -> Result<(), HarnessError> + Send + 'static,
    ) {
        self.disposables.push(Disposable::new(label, cleanup));
    }

    /// Register an existing [`Disposable`] handle under this effect.
    pub fn add(&mut self, disposable: Disposable) {
        self.disposables.push(disposable);
    }

    /// Number of disposables collected so far.
    pub fn len(&self) -> usize {
        self.disposables.len()
    }

    /// Returns `true` if no disposables have been collected yet.
    pub fn is_empty(&self) -> bool {
        self.disposables.is_empty()
    }

    pub(crate) fn into_disposables(self) -> Vec<Disposable> {
        self.disposables
    }
}

/// Build the structured `HarnessError` corresponding to `CordisError('INACTIVE_EFFECT')`
/// (`upstream/dsh/vendor/cordis/src/fiber.ts:192-209`).
pub(crate) fn inactive_effect_error(
    fiber_id: FiberId,
    state: FiberState,
    location: &'static str,
) -> HarnessError {
    HarnessError::new(
        ErrorCode::InvalidState,
        "active fiber (not UNLOADING or DISPOSED)",
        format!("INACTIVE_EFFECT: cannot create effect on {fiber_id} in state {state}"),
        location,
        "register effects and services only while the owning fiber is active (not unloading or disposed)",
    )
}

/// Handle to a Cordis [`Fiber`] controlling a mounted plugin's lifecycle.
///
/// Mirrors `class Fiber` (`upstream/dsh/vendor/cordis/src/fiber.ts:219-888`).
/// Marked `#[must_use]` per Invariant #4 (Explicit Resource Consumption) so callers retain the
/// handle or explicitly invoke [`FiberHandle::dispose`].
#[must_use = "FiberHandle controls plugin lifecycle; retain it or call dispose() explicitly"]
#[derive(Clone)]
pub struct FiberHandle {
    pub(crate) runtime: Arc<CordisRuntime>,
    pub(crate) fiber_id: FiberId,
    pub(crate) ctx: Context,
}

impl fmt::Debug for FiberHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FiberHandle")
            .field("fiber_id", &self.fiber_id)
            .field("name", &self.name())
            .field("state", &self.state())
            .finish()
    }
}

impl FiberHandle {
    /// Unique numeric fiber id while alive, or `None` once disposed
    /// (`upstream/dsh/vendor/cordis/src/fiber.ts:221`).
    pub fn uid(&self) -> Option<u64> {
        self.runtime.fiber_uid(self.fiber_id)
    }

    /// Stable internal [`FiberId`].
    pub const fn id(&self) -> FiberId {
        self.fiber_id
    }

    /// Display name inherited from the nearest named ancestor fiber, else `"root"`
    /// (`upstream/dsh/vendor/cordis/src/fiber.ts:360-367`).
    pub fn name(&self) -> String {
        self.runtime.fiber_name(self.fiber_id)
    }

    /// Current [`FiberState`].
    pub fn state(&self) -> FiberState {
        self.runtime.fiber_state(self.fiber_id)
    }

    /// The plugin's scoped [`Context`].
    pub fn ctx(&self) -> &Context {
        &self.ctx
    }

    /// Assert that this fiber has not been disposed or started unloading.
    ///
    /// Mirrors `Fiber.assertActive()` (`upstream/dsh/vendor/cordis/src/fiber.ts:375-378`).
    pub fn assert_active(&self) -> Result<(), HarnessError> {
        self.runtime.assert_fiber_active(self.fiber_id)
    }

    /// Explicitly validate and perform a [`FiberState`] transition on this fiber.
    ///
    /// Returns a structured `HarnessError { code: ErrorCode::InvalidState, .. }` on any illegal
    /// state transition.
    pub fn transition(&self, next: FiberState) -> Result<FiberState, HarnessError> {
        self.runtime.transition_fiber_state(self.fiber_id, next)
    }

    /// Return diagnostic [`EffectMeta`] for every live effect currently owned by this fiber.
    ///
    /// Mirrors `Fiber.getEffects()` (`upstream/dsh/vendor/cordis/src/fiber.ts:571-575`).
    pub fn get_effects(&self) -> Vec<EffectMeta> {
        self.runtime.fiber_effects(self.fiber_id)
    }

    /// Dispose this fiber: unload all owned services, listeners, child fibers, and effects in
    /// reverse registration order (LIFO), remove it from the registry, and transition to
    /// [`FiberState::Disposed`].
    ///
    /// Idempotent: calling `dispose()` on an already-disposed fiber is a no-op returning `Ok(())`.
    /// Single-disposable failures do not prevent remaining disposables from running; all errors are
    /// aggregated and returned as one structured `HarnessError { code: ErrorCode::EffectFailed, .. }`.
    pub fn dispose(&self) -> Result<(), HarnessError> {
        self.runtime.dispose_fiber(self.fiber_id)
    }

    /// Unload and immediately re-run this plugin fiber with its registered entrypoint.
    ///
    /// Mirrors `Fiber.restart()` (`upstream/dsh/vendor/cordis/src/fiber.ts:836-842`).
    pub fn restart(&self) -> Result<(), HarnessError> {
        self.runtime.restart_fiber(self.fiber_id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fiber_state_transition_matrix_allows_only_valid_edges() {
        let legal: &[(FiberState, FiberState)] = &[
            (FiberState::Pending, FiberState::Loading),
            (FiberState::Pending, FiberState::Unloading),
            (FiberState::Loading, FiberState::Active),
            (FiberState::Loading, FiberState::Failed),
            (FiberState::Loading, FiberState::Unloading),
            (FiberState::Active, FiberState::Unloading),
            (FiberState::Failed, FiberState::Loading),
            (FiberState::Failed, FiberState::Unloading),
            (FiberState::Unloading, FiberState::Pending),
            (FiberState::Unloading, FiberState::Loading),
            (FiberState::Unloading, FiberState::Disposed),
        ];

        for from in FiberState::ALL {
            for to in FiberState::ALL {
                let expected_ok = legal.contains(&(from, to));
                assert_eq!(
                    from.can_transition_to(to),
                    expected_ok,
                    "mismatch for {from} -> {to}"
                );
                let result = from.transition_to(to);
                if expected_ok {
                    assert_eq!(result.unwrap(), to);
                } else {
                    let err = result.unwrap_err();
                    assert_eq!(err.code, ErrorCode::InvalidState);
                    assert!(err.found.contains(from.as_str()));
                    assert!(err.found.contains(to.as_str()));
                }
            }
        }
    }

    #[test]
    fn disposable_is_idempotent_and_reverse_runner_aggregates_errors() {
        let log = Arc::new(Mutex::new(Vec::<&'static str>::new()));

        let l1 = Arc::clone(&log);
        let d1 = Disposable::new("step-1", move || {
            l1.lock().unwrap().push("step-1");
            Ok(())
        });

        let l2 = Arc::clone(&log);
        let d2 = Disposable::new("step-2-fail", move || {
            l2.lock().unwrap().push("step-2-fail");
            Err(HarnessError::new(
                ErrorCode::EffectFailed,
                "step-2 clean",
                "step-2 boom",
                "test::step2",
                "fix step-2",
            ))
        });

        let l3 = Arc::clone(&log);
        let d3 = Disposable::new("step-3", move || {
            l3.lock().unwrap().push("step-3");
            Ok(())
        });

        let l4 = Arc::clone(&log);
        let d4 = Disposable::new("step-4-fail", move || {
            l4.lock().unwrap().push("step-4-fail");
            Err(HarnessError::new(
                ErrorCode::EffectFailed,
                "step-4 clean",
                "step-4 boom",
                "test::step4",
                "fix step-4",
            ))
        });

        let disposables = vec![d1.clone(), d2.clone(), d3.clone(), d4.clone()];
        let err = run_disposables_reverse(&disposables, "test::reverse").unwrap_err();
        assert_eq!(err.code, ErrorCode::EffectFailed);
        assert!(err.found.contains("2 disposable(s) failed"));
        assert!(err.found.contains("step-4 boom"));
        assert!(err.found.contains("step-2 boom"));

        // Reverse order preserved and failures did NOT short-circuit step-3 or step-1!
        assert_eq!(
            *log.lock().unwrap(),
            vec!["step-4-fail", "step-3", "step-2-fail", "step-1"]
        );

        // Idempotency: running again executes nothing and returns Ok(()).
        run_disposables_reverse(&disposables, "test::reverse-again").unwrap();
        assert_eq!(
            *log.lock().unwrap(),
            vec!["step-4-fail", "step-3", "step-2-fail", "step-1"]
        );
        assert!(d1.is_disposed());
        assert!(d4.is_disposed());
    }

    #[test]
    fn effect_setup_error_rolls_back_collected_disposables_in_reverse_and_exposes_effect_meta() {
        let root = Context::root();
        let rollback = Arc::new(Mutex::new(Vec::<&'static str>::new()));

        let r1 = Arc::clone(&rollback);
        let r2 = Arc::clone(&rollback);
        let err = root
            .effect("failing-setup", move |scope| {
                scope.defer("res-1", move || {
                    r1.lock().unwrap().push("res-1");
                    Ok(())
                });
                scope.defer("res-2", move || {
                    r2.lock().unwrap().push("res-2");
                    Ok(())
                });
                Err(HarnessError::new(
                    ErrorCode::EffectFailed,
                    "setup ok",
                    "step-3 failed",
                    "test::failing_setup",
                    "fix step-3",
                ))
            })
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::EffectFailed);
        assert_eq!(*rollback.lock().unwrap(), vec!["res-2", "res-1"]);
        assert!(root.fiber().get_effects().is_empty());

        // Successful effect exposes nested EffectMeta and can be manually disposed idempotently.
        let disp = root
            .effect("outer-effect", |scope| {
                scope.defer("child-a", || Ok(()));
                scope.defer("child-b", || Ok(()));
                Ok(())
            })
            .unwrap();
        let metas = root.fiber().get_effects();
        assert_eq!(metas.len(), 1);
        assert_eq!(metas[0].label, "outer-effect");
        assert_eq!(metas[0].children.len(), 2);
        assert_eq!(metas[0].children[0].label, "child-a");
        assert_eq!(metas[0].children[1].label, "child-b");

        disp.dispose().unwrap();
        disp.dispose().unwrap();
        assert!(root.fiber().get_effects().is_empty());
    }
}
