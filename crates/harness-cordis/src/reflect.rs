//! Typed service reflection layer (`provide`, `locate`, `get`, `set`, `has`, `namespace`).
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/vendor/cordis/src/reflect.ts:179-198` (`locate(ctx, name)`)
//!   - `upstream/dsh/vendor/cordis/src/reflect.ts:207-449` (`ReflectService`: `get`, `set`,
//!     `provide`, `namespace`)
//!   - `upstream/dsh/vendor/cordis/src/service.ts:12-126` (`Service` registration & availability check)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/effects.txt:11-23` (explicit `provide` binding and lookup)
//! - **Own design (`own-design`)**:
//!   - TypeScript Cordis implements `Context` as a dynamic JS `Proxy` (`ReflectService.handler`,
//!     `reflect.ts:209-256`) intercepting arbitrary property reads (`ctx.foo`). Rust has no runtime
//!     property proxy; instead `ReflectService` provides strongly typed `provide<T>` / `locate<T>` /
//!     `get<T>` / `set<T>` over type-erased `Arc<dyn Any + Send + Sync>`, returning structured
//!     `HarnessError` on missing services (`ErrorCode::NotFound`) or concrete type mismatches
//!     (`ErrorCode::InvalidInput`).
//!   - Child context shadowing (`ctx.child().provide("x", v2)`) stores on the child scope node so
//!     unregistering cleanly falls back to the parent scope; explicit isolation barriers
//!     (`ctx.isolate("x")`) block parent fallback per `context.ts:130`.

use std::any::type_name;
use std::sync::Arc;

use harness_types::{ErrorCode, HarnessError};

use crate::context::{Context, Namespace};
use crate::fiber::Disposable;
use crate::service::{Service, ServiceMeta};

/// Locate a required service `T` visible from `ctx` (strict mode: provider fiber must be active
/// or the caller's own/loading ancestor fiber, and any `Service::check` must return `true`).
///
/// Mirrors `export function locate(ctx, name)` (`upstream/dsh/vendor/cordis/src/reflect.ts:179`).
/// Returns `ErrorCode::NotFound` if absent/unavailable, or `ErrorCode::InvalidInput` if the
/// registered service has a different concrete Rust type than `T`.
pub fn locate<T: Send + Sync + 'static>(ctx: &Context, name: &str) -> Result<Arc<T>, HarnessError> {
    ctx.reflect().locate::<T>(name)
}

/// Service reflection layer bound to a [`Context`].
///
/// Mirrors `class ReflectService` (`upstream/dsh/vendor/cordis/src/reflect.ts:207`).
#[derive(Clone)]
pub struct ReflectService {
    ctx: Context,
}

impl ReflectService {
    pub(crate) fn new(ctx: Context) -> Self {
        Self { ctx }
    }

    /// Register a service value owned by the current fiber in this context's scope.
    ///
    /// Mirrors `ReflectService.provide()` (`upstream/dsh/vendor/cordis/src/reflect.ts:313`).
    pub fn provide<T: Send + Sync + 'static>(
        &self,
        name: &str,
        value: T,
    ) -> Result<Disposable, HarnessError> {
        self.provide_arc(name, Arc::new(value))
    }

    /// Register an `Arc<T>` service implementation owned by the current fiber.
    pub fn provide_arc<T: Send + Sync + 'static>(
        &self,
        name: &str,
        value: Arc<T>,
    ) -> Result<Disposable, HarnessError> {
        self.ctx.runtime().provide_service_impl(
            self.ctx.scope_id(),
            self.ctx.fiber_id(),
            name,
            value,
            type_name::<T>(),
            None,
        )
    }

    /// Register a service implementation with a custom availability predicate
    /// (`upstream/dsh/vendor/cordis/src/reflect.ts:313` `check` argument).
    pub fn provide_checked<T: Send + Sync + 'static>(
        &self,
        name: &str,
        value: Arc<T>,
        check: impl Fn() -> bool + Send + Sync + 'static,
    ) -> Result<Disposable, HarnessError> {
        self.ctx.runtime().provide_service_impl(
            self.ctx.scope_id(),
            self.ctx.fiber_id(),
            name,
            value,
            type_name::<T>(),
            Some(Arc::new(check)),
        )
    }

    /// Register an instance implementing the [`Service`] trait using its declared
    /// [`Service::name`] and [`Service::check`] predicate (`upstream/dsh/vendor/cordis/src/service.ts:46-61`).
    pub fn provide_service<S: Service>(&self, service: S) -> Result<Disposable, HarnessError> {
        let name = service.name().to_owned();
        let arc = Arc::new(service);
        let arc_for_check = Arc::clone(&arc);
        self.ctx.runtime().provide_service_impl(
            self.ctx.scope_id(),
            self.ctx.fiber_id(),
            &name,
            arc,
            type_name::<S>(),
            Some(Arc::new(move || arc_for_check.check())),
        )
    }

    /// Resolve a service `T` by walking up the context scope chain (strict mode), returning a
    /// structured `HarnessError` when missing or mismatched in type.
    pub fn locate<T: Send + Sync + 'static>(&self, name: &str) -> Result<Arc<T>, HarnessError> {
        match self.get::<T>(name, true)? {
            Some(svc) => Ok(svc),
            None => Err(HarnessError::new(
                ErrorCode::NotFound,
                format!("active service `{name}` of type `{}`", type_name::<T>()),
                format!(
                    "service `{name}` not found in {} (or blocked by isolation / inactive provider)",
                    self.ctx.scope_id()
                ),
                "harness-cordis::reflect::ReflectService::locate (upstream: vendor/cordis/src/reflect.ts:179)",
                format!(
                    "provide `{name}` via `ctx.provide(\"{name}\", ...)` in this context or an unisolated ancestor"
                ),
            )),
        }
    }

    /// Read a service from the store without failing on absence (`Ok(None)` when missing).
    ///
    /// Mirrors `ReflectService.get(name, strict = true)` (`upstream/dsh/vendor/cordis/src/reflect.ts:269`).
    /// Still returns `Err(ErrorCode::InvalidInput)` if the service name is invalid or if a service
    /// exists under `name` with a different concrete Rust type than `T`.
    pub fn get<T: Send + Sync + 'static>(
        &self,
        name: &str,
        strict: bool,
    ) -> Result<Option<Arc<T>>, HarnessError> {
        let Some(entry) = self.ctx.runtime().locate_service_impl(
            self.ctx.scope_id(),
            self.ctx.fiber_id(),
            name,
            strict,
        )?
        else {
            return Ok(None);
        };

        let found_type = entry.type_name;
        let normalized = entry.name.clone();
        match Arc::downcast::<T>(entry.value) {
            Ok(typed) => Ok(Some(typed)),
            Err(_) => Err(HarnessError::new(
                ErrorCode::InvalidInput,
                format!("service `{normalized}` with concrete type `{}`", type_name::<T>()),
                format!("service `{normalized}` is registered with type `{found_type}`"),
                "harness-cordis::reflect::ReflectService::get (own-design typed downcast)",
                format!("call `locate::<{found_type}>(\"{normalized}\")` or register the expected type"),
            )),
        }
    }

    /// Inspect metadata for the service currently resolved at `name` (strict mode).
    pub fn locate_meta(&self, name: &str) -> Result<Option<ServiceMeta>, HarnessError> {
        let maybe = self.ctx.runtime().locate_service_impl(
            self.ctx.scope_id(),
            self.ctx.fiber_id(),
            name,
            true,
        )?;
        Ok(maybe.map(|entry| entry.meta()))
    }

    /// Overwrite an already-provided service's value (`upstream/dsh/vendor/cordis/src/reflect.ts:288`).
    ///
    /// Only the fiber that originally provided the service may overwrite it.
    pub fn set<T: Send + Sync + 'static>(&self, name: &str, value: T) -> Result<(), HarnessError> {
        self.ctx.runtime().set_service_impl(
            self.ctx.scope_id(),
            self.ctx.fiber_id(),
            name,
            Arc::new(value),
            type_name::<T>(),
        )
    }

    /// Check whether an active service `name` is currently visible from this context.
    pub fn has(&self, name: &str) -> Result<bool, HarnessError> {
        Ok(self
            .ctx
            .runtime()
            .locate_service_impl(self.ctx.scope_id(), self.ctx.fiber_id(), name, true)?
            .is_some())
    }

    /// Obtain a [`Namespace`] view exposing `prefix:key` services as `key`
    /// (`upstream/dsh/vendor/cordis/src/reflect.ts:390`).
    pub fn namespace(&self, prefix: &str) -> Result<Namespace, HarnessError> {
        self.ctx.namespace(prefix)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::registry::FnPlugin;
    use std::sync::atomic::{AtomicBool, Ordering};

    #[derive(Debug)]
    struct ToggleService {
        ready: Arc<AtomicBool>,
    }

    impl Service for ToggleService {
        fn name(&self) -> &str {
            "std.toggle"
        }

        fn check(&self) -> bool {
            self.ready.load(Ordering::SeqCst)
        }
    }

    #[test]
    fn duplicate_provide_type_mismatch_and_set_ownership_return_structured_errors() {
        let root = Context::root();
        let _d = root.provide("port", 8080u16).unwrap();

        // Duplicate provide on the same scope is rejected.
        let dup = root.provide("port", 9090u16).unwrap_err();
        assert_eq!(dup.code, ErrorCode::InvalidInput);
        assert!(dup.found.contains("already registered"));

        // Wrong concrete type returns structured InvalidInput with expected/found type names.
        let mismatch = root.locate::<String>("port").unwrap_err();
        assert_eq!(mismatch.code, ErrorCode::InvalidInput);
        assert!(mismatch.expected.contains("String"));
        assert!(mismatch.found.contains("u16"));

        // Owner fiber can overwrite with `set`.
        root.set("port", 8081u16).unwrap();
        assert_eq!(*root.locate::<u16>("port").unwrap(), 8081);

        // Non-owning plugin fiber cannot overwrite root's service via `set`.
        let err = root
            .plugin(FnPlugin::new("mutator", |ctx| ctx.set("port", 1234u16)))
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::InvalidState);

        // `set` on unprovided service returns NotFound.
        assert_eq!(
            root.set("missing", 1u8).unwrap_err().code,
            ErrorCode::NotFound
        );
    }

    #[test]
    fn service_trait_check_predicate_controls_strict_visibility() {
        let root = Context::root();
        let ready = Arc::new(AtomicBool::new(false));
        let _d = root
            .provide_service(ToggleService {
                ready: Arc::clone(&ready),
            })
            .unwrap();

        // Strict locate hides service while check() is false, non-strict get still finds it.
        assert_eq!(
            root.locate::<ToggleService>("std:toggle").unwrap_err().code,
            ErrorCode::NotFound
        );
        assert!(root.get::<ToggleService>("std:toggle", false).unwrap().is_some());

        // Flip check() to true -> strict locate succeeds.
        ready.store(true, Ordering::SeqCst);
        assert!(root.has("std:toggle").unwrap());
        assert!(root.locate::<ToggleService>("std:toggle").is_ok());
    }
}
