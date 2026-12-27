//! Service trait and concrete service implementation metadata.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/vendor/cordis/src/service.ts:12-126` (`Service` abstract base class,
//!     `Service.check` availability predicate, `name`, intercept resolution)
//!   - `upstream/dsh/vendor/cordis/src/reflect.ts:143-159` (`Impl` concrete service binding record)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/effects.txt:11-23` (open service interface, `provide` binding)
//! - **Own design (`own-design`)**:
//!   - Rust `Service` trait (`Send + Sync + 'static`) replaces JS class inheritance and prototype
//!     joining (`joinPrototype`, `createCallable`, `Symbol.hasInstance`).
//!   - Concrete implementations are stored as type-erased `Arc<dyn Any + Send + Sync>` paired with
//!     `std::any::type_name::<T>()` so type mismatches return structured `HarnessError` diagnostics
//!     instead of runtime panics.

use std::any::Any;
use std::sync::Arc;

use crate::context::{ScopeId, ScopeLabel};
use crate::fiber::FiberId;

/// Base trait for named services registered into a Cordis [`crate::Context`].
///
/// Mirrors `abstract class Service` (`upstream/dsh/vendor/cordis/src/service.ts:12-126`).
pub trait Service: Send + Sync + 'static {
    /// Service registration name (analogous to `Service.name` / static `provide` in
    /// `service.ts:34,47`). Dot separators are normalized to `:` on registration.
    fn name(&self) -> &str;

    /// Optional availability predicate consulted during strict `locate` and plugin dependency
    /// resolution (analogous to `Service.check` in `service.ts:15` and `reflect.ts:155`).
    fn check(&self) -> bool {
        true
    }
}

/// Diagnostic snapshot describing a registered service implementation.
///
/// Mirrors the inspectable identity fields of `Impl` (`upstream/dsh/vendor/cordis/src/reflect.ts:143`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceMeta {
    /// Monotonic provision identity.
    pub uid: u64,
    /// Normalized service name (`:`-separated).
    pub name: String,
    /// Context scope node holding this provision.
    pub owner_scope: ScopeId,
    /// Owning fiber responsible for cleaning up this provision.
    pub owner_fiber: FiberId,
    /// Rust concrete type name recorded at `provide` time for mismatch diagnostics.
    pub type_name: &'static str,
}

/// Internal concrete service implementation record stored in `CordisRuntime`.
///
/// Mirrors `interface Impl` (`upstream/dsh/vendor/cordis/src/reflect.ts:143-159`).
#[derive(Clone)]
pub(crate) struct ServiceImpl {
    pub(crate) uid: u64,
    pub(crate) name: String,
    pub(crate) owner_scope: ScopeId,
    pub(crate) owner_fiber: FiberId,
    pub(crate) isolate_label: Option<ScopeLabel>,
    pub(crate) value: Arc<dyn Any + Send + Sync>,
    pub(crate) type_name: &'static str,
    pub(crate) check: Option<Arc<dyn Fn() -> bool + Send + Sync>>,
}

impl ServiceImpl {
    pub(crate) fn meta(&self) -> ServiceMeta {
        ServiceMeta {
            uid: self.uid,
            name: self.name.clone(),
            owner_scope: self.owner_scope,
            owner_fiber: self.owner_fiber,
            type_name: self.type_name,
        }
    }
}
