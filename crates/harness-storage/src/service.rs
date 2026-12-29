//! Cordis storage hub service (`ctx.storage`): named backend registry plus
//! mounted data-form facilities. The hub itself performs zero I/O — backends
//! own media and data forms own semantics.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/storage/storage/src/index.ts:1-97`
//!     (`storageBackendServiceKey` :26-28, `StorageForms` :44, `Storage extends Service`
//!     `super(ctx, 'storage')` :50-58, `mount` :68-80, `form` :83-89)
//!   - `upstream/dsh/packages/storage/storage/src/registry.ts:14-62`
//!     (`BackendRegistry`: `register` :25-37 with duplicate-backend rejection and
//!     stale-disposer guard, disposal does NOT close backend :20-22, `get` :45-54
//!     with registered names diagnostic or `none`, `names` :58-61)
//!   - `upstream/dsh/packages/storage/storage/src/error.ts:7-36`
//!     (`StorageErrorCode`, `StorageError`)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/packages.txt:27-30` & `AGENTS.md` §4 Invariant #2
//!     (`declared_caps() -> vec![]`: hub performs zero I/O and mounts without Grants)
//!   - `upstream/blood-guide/effects.txt:5-23` & Invariant #3 (zero ambient I/O,
//!     env, cwd, or clock reads)
//!   - `upstream/blood-guide/ownership.txt:39-48` & Invariant #4 (`#[must_use]`
//!     consuming `close(self)` on [`StorageService`] plus explicit registration/mount
//!     guards)
//!   - `upstream/blood-guide/style.txt:36-46` & `traps.txt:19-28` (closed error enum,
//!     Bar v2 name/count limits, checked arithmetic, mutex poison recovery without
//!     panics, structured five-field errors per `AGENTS.md` §6)
//! - **Known differences** (`docs/tasks/M2-batch44.yaml`):
//!   - Backend/form registries store type-erased `Arc<dyn Any + Send + Sync>` with
//!     typed downcast on lookup instead of TS structural `StorageBackend` /
//!     declaration-merged `StorageForms` (`index.ts:38-48`).
//!   - Name length/charset validation (`[a-zA-Z0-9_-]`, `<= 128` bytes) and
//!     registration caps (`MAX_REGISTERED_BACKENDS`, `MAX_MOUNTED_FORMS`) are
//!     local Bar v2 hardening; upstream accepts arbitrary strings with no cap.
//!   - `names()` and `form_names()` return deterministic lexicographically sorted
//!     snapshots (`BTreeMap`) rather than JS `Map` insertion order (`registry.ts:58-61`).
//!   - `shutdown()` / `close(self)` project terminal lifecycle onto the hub
//!     (upstream relies on Cordis fiber teardown); `shutdown()` clears entries
//!     without closing registered backends (`registry.ts:20-22`: closing belongs to
//!     each owning backend plugin).
//!   - `storage-domain` `'domain'` form facility assembly is deferred to a later batch.

use std::any::{type_name, Any};
use std::collections::BTreeMap;
use std::fmt;
use std::sync::{Arc, Mutex, Weak};

use harness_caps::Cap;
use harness_cordis::{FnPlugin, Service};
use harness_types::{ErrorCode, HarnessError};

/// Cordis service name of the storage hub (`storage/src/index.ts:56`).
pub const STORAGE_SERVICE_NAME: &str = "storage";

/// Bar v2 cap on UTF-8 bytes accepted for a backend or form name.
pub const MAX_HUB_NAME_BYTES: usize = 128;

/// Bar v2 cap on simultaneously registered backends in one [`StorageService`].
pub const MAX_REGISTERED_BACKENDS: usize = 64;

/// Bar v2 cap on simultaneously mounted data forms in one [`StorageService`].
pub const MAX_MOUNTED_FORMS: usize = 64;

/// Derive the Cordis lifecycle service key provided by a named storage backend
/// plugin (`storage/src/index.ts:26-28`).
pub fn storage_backend_service_key(name: &str) -> String {
    format!("storage.backend.{name}")
}

/// Host capabilities required by the storage hub service (empty: zero I/O,
/// `storage/src/index.ts:2-4`, Invariant #2).
pub fn declared_caps() -> Vec<Cap> {
    Vec::new()
}

/// Closed machine-routable error codes for [`StorageService`]
/// (`storage/src/error.ts:7-15` subset + Bar v2 / typed-downcast local codes).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum StorageHubErrorCode {
    /// Backend name is already registered (`registry.ts:25-28`).
    DuplicateBackend,
    /// Backend name is not registered (`registry.ts:45-54`).
    BackendNotFound,
    /// Data form name is already mounted (`index.ts:70-73`).
    DuplicateMount,
    /// Data form name is not mounted (`index.ts:84-87`).
    FormNotMounted,
    /// Operation attempted after hub shutdown (`error.ts:15`).
    Closed,
    /// Backend or form name is empty, exceeds [`MAX_HUB_NAME_BYTES`], or contains disallowed characters.
    InvalidName,
    /// Registry capacity or internal monotonic token bound exceeded (Bar v2).
    LimitExceeded,
    /// Requested Rust type `T` does not match the registered backend or mounted form type.
    TypeMismatch,
}

impl StorageHubErrorCode {
    /// All error code variants in declaration order.
    pub const ALL: [Self; 8] = [
        Self::DuplicateBackend,
        Self::BackendNotFound,
        Self::DuplicateMount,
        Self::FormNotMounted,
        Self::Closed,
        Self::InvalidName,
        Self::LimitExceeded,
        Self::TypeMismatch,
    ];

    /// Stable wire string matching upstream `StorageErrorCode` for mirrored codes.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DuplicateBackend => "duplicate-backend",
            Self::BackendNotFound => "backend-not-found",
            Self::DuplicateMount => "duplicate-mount",
            Self::FormNotMounted => "form-not-mounted",
            Self::Closed => "closed",
            Self::InvalidName => "invalid-name",
            Self::LimitExceeded => "limit-exceeded",
            Self::TypeMismatch => "type-mismatch",
        }
    }

    /// Parse one wire error code string.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "duplicate-backend" => Some(Self::DuplicateBackend),
            "backend-not-found" => Some(Self::BackendNotFound),
            "duplicate-mount" => Some(Self::DuplicateMount),
            "form-not-mounted" => Some(Self::FormNotMounted),
            "closed" => Some(Self::Closed),
            "invalid-name" => Some(Self::InvalidName),
            "limit-exceeded" => Some(Self::LimitExceeded),
            "type-mismatch" => Some(Self::TypeMismatch),
            _ => None,
        }
    }
}

impl fmt::Display for StorageHubErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Structured five-field error emitted by [`StorageService`] (`AGENTS.md` §6;
/// `storage/src/error.ts:21-36`).
///
/// Never embeds filesystem paths or untrusted raw input payloads.
#[derive(Clone, PartialEq, Eq)]
pub struct StorageHubError {
    /// Machine-routable failure class.
    pub code: StorageHubErrorCode,
    /// Expected precondition or invariant.
    pub expected: String,
    /// Diagnostic observation (validated ASCII names or lengths only).
    pub found: String,
    /// Module/function and DSH upstream provenance.
    pub location: &'static str,
    /// Actionable remediation hint.
    pub fix_hint: &'static str,
}

impl StorageHubError {
    /// Construct a structured [`StorageHubError`].
    pub fn new(
        code: StorageHubErrorCode,
        expected: impl Into<String>,
        found: impl Into<String>,
        location: &'static str,
        fix_hint: &'static str,
    ) -> Self {
        Self {
            code,
            expected: expected.into(),
            found: found.into(),
            location,
            fix_hint,
        }
    }

    /// Convert into a workspace-standard five-field [`HarnessError`].
    pub fn into_harness_error(self) -> HarnessError {
        let err_code = match self.code {
            StorageHubErrorCode::BackendNotFound | StorageHubErrorCode::FormNotMounted => {
                ErrorCode::NotFound
            }
            StorageHubErrorCode::DuplicateBackend
            | StorageHubErrorCode::DuplicateMount
            | StorageHubErrorCode::Closed => ErrorCode::InvalidState,
            StorageHubErrorCode::InvalidName
            | StorageHubErrorCode::LimitExceeded
            | StorageHubErrorCode::TypeMismatch => ErrorCode::InvalidInput,
        };
        HarnessError::new(
            err_code,
            self.expected,
            self.found,
            self.location,
            self.fix_hint,
        )
    }
}

impl fmt::Debug for StorageHubError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StorageHubError")
            .field("code", &self.code)
            .field("expected_len", &self.expected.len())
            .field("found", &self.found)
            .field("location", &self.location)
            .finish()
    }
}

impl fmt::Display for StorageHubError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "[{}] at {}: expected {}, found {} (hint: {})",
            self.code, self.location, self.expected, self.found, self.fix_hint
        )
    }
}

impl std::error::Error for StorageHubError {}

fn validate_hub_name(
    name: &str,
    kind: &'static str,
    location: &'static str,
) -> Result<(), StorageHubError> {
    let valid_chars = !name.is_empty()
        && name.len() <= MAX_HUB_NAME_BYTES
        && name
            .as_bytes()
            .iter()
            .all(|&b| matches!(b, b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'_' | b'-'));
    if valid_chars {
        return Ok(());
    }
    Err(StorageHubError::new(
        StorageHubErrorCode::InvalidName,
        format!(
            "non-empty ASCII [a-zA-Z0-9_-] {kind} name with len <= {MAX_HUB_NAME_BYTES}"
        ),
        format!("{kind}_name_len={}", name.len()),
        location,
        "use a non-empty ASCII identifier containing only letters, digits, underscores, or hyphens within MAX_HUB_NAME_BYTES",
    ))
}

struct RegisteredEntry {
    token: u64,
    type_name: &'static str,
    value: Arc<dyn Any + Send + Sync>,
}

struct HubInner {
    closed: bool,
    next_token: u64,
    backends: BTreeMap<String, RegisteredEntry>,
    forms: BTreeMap<String, RegisteredEntry>,
}

impl HubInner {
    fn new() -> Self {
        Self {
            closed: false,
            next_token: 0,
            backends: BTreeMap::new(),
            forms: BTreeMap::new(),
        }
    }

    fn alloc_token(&mut self, location: &'static str) -> Result<u64, StorageHubError> {
        let next = self.next_token.checked_add(1).ok_or_else(|| {
            StorageHubError::new(
                StorageHubErrorCode::LimitExceeded,
                "monotonic registration token < u64::MAX",
                "registration_token=overflow",
                location,
                "create a fresh StorageService instance",
            )
        })?;
        self.next_token = next;
        Ok(next)
    }
}

/// Guard returned by [`StorageService::register_backend`] (`registry.ts:29-36`).
///
/// Calling [`Self::unregister`] removes only this exact registration (stale
/// guards never remove a later re-registration under the same name), is
/// idempotent, and does **not** close the backend (`registry.ts:20-22`).
#[must_use = "store BackendRegistrationGuard to unregister the backend on disposal"]
#[derive(Clone)]
pub struct BackendRegistrationGuard {
    inner: Weak<Mutex<HubInner>>,
    name: String,
    token: u64,
}

impl BackendRegistrationGuard {
    /// Registered backend name owned by this guard.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Unregister this backend entry if it is still the active entry for
    /// `self.name()` (`registry.ts:30-36`).
    ///
    /// Returns `true` if this call removed the entry, or `false` if already
    /// unregistered, superseded by a successor, or after hub shutdown.
    /// Does not close the backend itself (`registry.ts:20-22`).
    pub fn unregister(&self) -> bool {
        let Some(inner) = self.inner.upgrade() else {
            return false;
        };
        let removed = {
            let mut state = inner
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let matches = state
                .backends
                .get(&self.name)
                .is_some_and(|entry| entry.token == self.token);
            if matches {
                state.backends.remove(&self.name)
            } else {
                None
            }
        };
        removed.is_some()
    }
}

impl fmt::Debug for BackendRegistrationGuard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BackendRegistrationGuard")
            .field("name", &self.name)
            .field("token", &self.token)
            .finish()
    }
}

/// Guard returned by [`StorageService::mount_form`] (`index.ts:74-79`).
///
/// Calling [`Self::unmount`] removes only this exact mount (stale guards never
/// remove a later remount under the same name) and is idempotent.
#[must_use = "store FormMountGuard to unmount the data form on disposal"]
#[derive(Clone)]
pub struct FormMountGuard {
    inner: Weak<Mutex<HubInner>>,
    name: String,
    token: u64,
}

impl FormMountGuard {
    /// Mounted form name owned by this guard.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Unmount this form entry if it is still the active mount for
    /// `self.name()` (`index.ts:74-79`).
    ///
    /// Returns `true` if this call removed the mount, or `false` if already
    /// unmounted, superseded by a successor, or after hub shutdown.
    pub fn unmount(&self) -> bool {
        let Some(inner) = self.inner.upgrade() else {
            return false;
        };
        let removed = {
            let mut state = inner
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let matches = state
                .forms
                .get(&self.name)
                .is_some_and(|entry| entry.token == self.token);
            if matches {
                state.forms.remove(&self.name)
            } else {
                None
            }
        };
        removed.is_some()
    }
}

impl fmt::Debug for FormMountGuard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FormMountGuard")
            .field("name", &self.name)
            .field("token", &self.token)
            .finish()
    }
}

/// Cordis storage hub service (`storage/src/index.ts:50-97`,
/// `storage/src/registry.ts:14-62`).
///
/// Owns zero I/O; coordinates named storage backends and mounted data-form
/// facilities across Cordis plugins.
#[must_use = "StorageService must be explicitly closed via close(self) or Cordis fiber disposal"]
pub struct StorageService {
    inner: Arc<Mutex<HubInner>>,
}

impl Default for StorageService {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for StorageService {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let state = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        f.debug_struct("StorageService")
            .field("closed", &state.closed)
            .field("backends_len", &state.backends.len())
            .field("forms_len", &state.forms.len())
            .finish()
    }
}

impl Service for StorageService {
    fn name(&self) -> &str {
        STORAGE_SERVICE_NAME
    }

    fn check(&self) -> bool {
        !self.is_closed()
    }
}

impl StorageService {
    /// Construct a fresh, empty [`StorageService`].
    pub fn new() -> Self {
        Self {
            inner: Arc::new(Mutex::new(HubInner::new())),
        }
    }

    /// Build a Cordis [`FnPlugin`] providing `"storage"` (`Arc<StorageService>`),
    /// with empty `inject` (hub has no upstream dependencies), empty
    /// `declared_caps` (hub performs zero I/O, `index.ts:2-4`), and fiber
    /// disposal wired to [`Self::shutdown`].
    pub fn plugin(service: Arc<Self>) -> FnPlugin {
        let provide_svc = Arc::clone(&service);
        FnPlugin::new(STORAGE_SERVICE_NAME, move |ctx| {
            let check_svc = Arc::clone(&provide_svc);
            let _ = ctx.reflect().provide_checked(
                STORAGE_SERVICE_NAME,
                Arc::clone(&provide_svc),
                move || check_svc.check(),
            )?;
            let dispose_svc = Arc::clone(&provide_svc);
            let _ = ctx.effect_fn("storage:dispose", move || {
                dispose_svc.shutdown();
                Ok(())
            })?;
            Ok(())
        })
        .with_provide([STORAGE_SERVICE_NAME])
        .with_declared_caps(declared_caps())
    }

    /// Whether [`Self::shutdown`] (or Cordis fiber disposal) has closed this hub.
    pub fn is_closed(&self) -> bool {
        let state = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        state.closed
    }

    /// Register a named storage backend (`registry.ts:25-37`).
    ///
    /// Multiple backend types may coexist under distinct names (`registry.ts:8-12`).
    /// Fails closed on invalid name, closed hub, duplicate name
    /// (`duplicate-backend`), or exceeding [`MAX_REGISTERED_BACKENDS`].
    pub fn register_backend<T: Send + Sync + 'static>(
        &self,
        name: &str,
        backend: Arc<T>,
    ) -> Result<BackendRegistrationGuard, StorageHubError> {
        const LOC: &str =
            "harness-storage::service::StorageService::register_backend (storage/src/registry.ts:25-37)";
        validate_hub_name(name, "backend", LOC)?;

        let mut state = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if state.closed {
            return Err(StorageHubError::new(
                StorageHubErrorCode::Closed,
                "open StorageService",
                "closed=true",
                LOC,
                "register backends only on an active StorageService before shutdown",
            ));
        }
        if state.backends.contains_key(name) {
            return Err(StorageHubError::new(
                StorageHubErrorCode::DuplicateBackend,
                format!("unregistered storage backend name '{name}'"),
                format!("storage backend '{name}' is already registered"),
                LOC,
                "unregister the existing backend or use a distinct backend name",
            ));
        }
        if state.backends.len() >= MAX_REGISTERED_BACKENDS {
            return Err(StorageHubError::new(
                StorageHubErrorCode::LimitExceeded,
                format!("registered backend count < {MAX_REGISTERED_BACKENDS}"),
                format!("registered_backends={}", state.backends.len()),
                LOC,
                "unregister unused storage backends before registering more",
            ));
        }

        let token = state.alloc_token(LOC)?;
        state.backends.insert(
            name.to_owned(),
            RegisteredEntry {
                token,
                type_name: type_name::<T>(),
                value: backend,
            },
        );

        Ok(BackendRegistrationGuard {
            inner: Arc::downgrade(&self.inner),
            name: name.to_owned(),
            token,
        })
    }

    /// Resolve a registered storage backend by name and concrete Rust type `T`
    /// (`registry.ts:45-54`).
    ///
    /// Returns [`StorageHubErrorCode::BackendNotFound`] with a sorted list of
    /// registered backend names (or `none`) when absent, or
    /// [`StorageHubErrorCode::TypeMismatch`] when the stored backend has a
    /// different concrete Rust type.
    pub fn get_backend<T: Send + Sync + 'static>(
        &self,
        name: &str,
    ) -> Result<Arc<T>, StorageHubError> {
        const LOC: &str =
            "harness-storage::service::StorageService::get_backend (storage/src/registry.ts:45-54)";
        validate_hub_name(name, "backend", LOC)?;

        let (found_type, erased) = {
            let state = self
                .inner
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if state.closed {
                return Err(StorageHubError::new(
                    StorageHubErrorCode::Closed,
                    "open StorageService",
                    "closed=true",
                    LOC,
                    "resolve storage backends only while StorageService is open",
                ));
            }
            let Some(entry) = state.backends.get(name) else {
                let registered = if state.backends.is_empty() {
                    "none".to_owned()
                } else {
                    state
                        .backends
                        .keys()
                        .map(String::as_str)
                        .collect::<Vec<_>>()
                        .join(", ")
                };
                return Err(StorageHubError::new(
                    StorageHubErrorCode::BackendNotFound,
                    format!("registered storage backend '{name}'"),
                    format!(
                        "storage backend '{name}' is not registered (registered: {registered})"
                    ),
                    LOC,
                    "register the backend plugin before resolving it from StorageService",
                ));
            };
            (entry.type_name, Arc::clone(&entry.value))
        };

        Arc::downcast::<T>(erased).map_err(|_| {
            StorageHubError::new(
                StorageHubErrorCode::TypeMismatch,
                format!("storage backend '{name}' of type `{}`", type_name::<T>()),
                format!("storage backend '{name}' is registered with type `{found_type}`"),
                LOC,
                "pass the matching concrete backend type to get_backend::<T>",
            )
        })
    }

    /// Snapshot of registered backend names in deterministic sorted order
    /// (`registry.ts:58-61`; sorted order noted in `known_differences`).
    pub fn names(&self) -> Vec<String> {
        let state = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        state.backends.keys().cloned().collect()
    }

    /// Mount a data-form facility on the hub (`storage/src/index.ts:68-80`).
    ///
    /// Fails closed on invalid name, closed hub, duplicate mount
    /// (`duplicate-mount`), or exceeding [`MAX_MOUNTED_FORMS`].
    pub fn mount_form<T: Send + Sync + 'static>(
        &self,
        name: &str,
        facility: Arc<T>,
    ) -> Result<FormMountGuard, StorageHubError> {
        const LOC: &str =
            "harness-storage::service::StorageService::mount_form (storage/src/index.ts:68-80)";
        validate_hub_name(name, "form", LOC)?;

        let mut state = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if state.closed {
            return Err(StorageHubError::new(
                StorageHubErrorCode::Closed,
                "open StorageService",
                "closed=true",
                LOC,
                "mount storage forms only on an active StorageService before shutdown",
            ));
        }
        if state.forms.contains_key(name) {
            return Err(StorageHubError::new(
                StorageHubErrorCode::DuplicateMount,
                format!("unmounted storage form name '{name}'"),
                format!("storage form '{name}' is already mounted"),
                LOC,
                "unmount the existing form or use a distinct form name",
            ));
        }
        if state.forms.len() >= MAX_MOUNTED_FORMS {
            return Err(StorageHubError::new(
                StorageHubErrorCode::LimitExceeded,
                format!("mounted form count < {MAX_MOUNTED_FORMS}"),
                format!("mounted_forms={}", state.forms.len()),
                LOC,
                "unmount unused storage forms before mounting more",
            ));
        }

        let token = state.alloc_token(LOC)?;
        state.forms.insert(
            name.to_owned(),
            RegisteredEntry {
                token,
                type_name: type_name::<T>(),
                value: facility,
            },
        );

        Ok(FormMountGuard {
            inner: Arc::downgrade(&self.inner),
            name: name.to_owned(),
            token,
        })
    }

    /// Resolve a mounted data-form facility by name and concrete Rust type `T`
    /// (`storage/src/index.ts:83-89`).
    ///
    /// Returns [`StorageHubErrorCode::FormNotMounted`] when absent, or
    /// [`StorageHubErrorCode::TypeMismatch`] when the stored facility has a
    /// different concrete Rust type.
    pub fn form<T: Send + Sync + 'static>(&self, name: &str) -> Result<Arc<T>, StorageHubError> {
        const LOC: &str =
            "harness-storage::service::StorageService::form (storage/src/index.ts:83-89)";
        validate_hub_name(name, "form", LOC)?;

        let (found_type, erased) = {
            let state = self
                .inner
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if state.closed {
                return Err(StorageHubError::new(
                    StorageHubErrorCode::Closed,
                    "open StorageService",
                    "closed=true",
                    LOC,
                    "resolve storage forms only while StorageService is open",
                ));
            }
            let Some(entry) = state.forms.get(name) else {
                return Err(StorageHubError::new(
                    StorageHubErrorCode::FormNotMounted,
                    format!("mounted storage form '{name}'"),
                    format!("storage form '{name}' is not mounted"),
                    LOC,
                    "mount the data-form facility plugin before calling StorageService::form",
                ));
            };
            (entry.type_name, Arc::clone(&entry.value))
        };

        Arc::downcast::<T>(erased).map_err(|_| {
            StorageHubError::new(
                StorageHubErrorCode::TypeMismatch,
                format!("storage form '{name}' of type `{}`", type_name::<T>()),
                format!("storage form '{name}' is mounted with type `{found_type}`"),
                LOC,
                "pass the matching concrete form type to form::<T>",
            )
        })
    }

    /// Snapshot of mounted data-form names in deterministic sorted order.
    pub fn form_names(&self) -> Vec<String> {
        let state = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        state.forms.keys().cloned().collect()
    }

    /// Idempotently shut down the hub, marking it closed and clearing all
    /// registered backend and form tables.
    ///
    /// Does **not** close registered backends (`registry.ts:20-22`: closing is
    /// the owning backend plugin's responsibility). Existing guards remain safe
    /// and idempotent to call after shutdown.
    pub fn shutdown(&self) {
        let (cleared_backends, cleared_forms) = {
            let mut state = self
                .inner
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            state.closed = true;
            (
                std::mem::take(&mut state.backends),
                std::mem::take(&mut state.forms),
            )
        };
        drop(cleared_backends);
        drop(cleared_forms);
    }

    /// Explicitly close this hub, consuming `self` (Invariant #4;
    /// `upstream/blood-guide/ownership.txt:39-48`).
    pub fn close(self) {
        self.shutdown();
    }
}
