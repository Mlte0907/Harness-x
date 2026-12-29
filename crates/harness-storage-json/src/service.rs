//! Cordis JSON storage backend service (`JsonStorageService`) and `storage-json`
//! Cordis plugin assembly (`inject = ['storage']`, registers `'json'` on
//! `StorageService`, provides `'storage.backend.json'`).
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/storage/storage-json/src/index.ts:17-20`
//!     (`name = 'storage-json'`, `inject = ['storage']`)
//!   - `upstream/dsh/packages/storage/storage-json/src/index.ts:24-89`
//!     (`Config.root` explicit with no default, `JsonStorageBackend`: `open`,
//!     `openPerRecordUnit`, `close`, closed rejection :49-50,77)
//!   - `upstream/dsh/packages/storage/storage-json/src/index.ts:104-119`
//!     (`apply(ctx, config)`: register `'json'` on `ctx.storage.backend` inside
//!     `ctx.effect`, dispose unregisters first then closes backend, then
//!     `ctx.provide(storageBackendServiceKey('json'), backend)`)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/packages.txt:27-30` & `AGENTS.md` §4 Invariant #2
//!     (`declared_caps() == [Cap::Fs]`; plugin refuses mount without `Cap::Fs` Grant)
//!   - `upstream/blood-guide/effects.txt:5-23` & Invariant #3 (`root` explicitly
//!     injected; zero `env`/`cwd`/clock reads)
//!   - `upstream/blood-guide/ownership.txt:39-48` & Invariant #4 (`#[must_use]`
//!     consuming `close(self)` on [`JsonStorageService`] plus idempotent
//!     `shutdown()` wired into Cordis fiber disposal)
//!   - `upstream/blood-guide/style.txt:36-46` & `traps.txt:19-28` (mutex poison
//!     recovery without panics, redacted `Debug` with zero full path exposure,
//!     structured five-field errors per `AGENTS.md` §6)
//! - **Known differences** (`docs/tasks/M2-batch44.yaml`):
//!   - Synchronous API replaces upstream async/Promise `open`/`close` chains
//!     (`index.ts:49-89`); `Mutex<Option<JsonStorageBackend>>` serializes `open`
//!     / `open_per_record` / `shutdown` while preserving existing `&mut` and
//!     consuming `close(self)` semantics of [`JsonStorageBackend`].
//!   - Mounting a second `storage-json` plugin while `'json'` is already
//!     registered fails with `duplicate-backend` inside `ctx.effect` before the
//!     disposer is registered, leaving the first registration untouched and
//!     **not** closing the failing plugin's [`JsonStorageService`].

use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use harness_cordis::{FnPlugin, Inject};
use harness_storage::{
    storage_backend_service_key, StorageHubError, StorageService, STORAGE_SERVICE_NAME,
};
use harness_storage_domain::KvUnitDescriptor;

use crate::backend::{JsonStorageBackend, SingleJsonUnit};
use crate::declared_caps;
use crate::error::{StorageJsonError, StorageJsonErrorCode};
use crate::per_record::PerRecordJsonUnit;

/// Cordis plugin name (`storage-json/src/index.ts:18`).
pub const STORAGE_JSON_PLUGIN_NAME: &str = "storage-json";

/// Registry backend name registered on [`StorageService`]
/// (`storage-json/src/index.ts:111,118`).
pub const JSON_BACKEND_NAME: &str = "json";

/// Required Cordis service dependencies declared by `storage-json`
/// (`storage-json/src/index.ts:20`).
pub const STORAGE_JSON_INJECT: [&str; 1] = [STORAGE_SERVICE_NAME];

/// Shared, thread-safe Cordis service wrapper around [`JsonStorageBackend`]
/// (`storage-json/src/index.ts:24-89`).
///
/// Adapts [`JsonStorageBackend`]'s `&mut open`/`open_per_record` and consuming
/// `close(self)` semantics behind an internal `Mutex<Option<JsonStorageBackend>>`
/// so the service can be shared as `Arc<JsonStorageService>` across Cordis
/// `provide_arc` and [`StorageService::register_backend`].
///
/// `Debug` reports `root_bytes`, `open_units_len`, and `closed` only (never the
/// full filesystem path).
#[must_use = "JsonStorageService must be explicitly closed via close(self) or Cordis fiber disposal"]
pub struct JsonStorageService {
    root: PathBuf,
    backend: Mutex<Option<JsonStorageBackend>>,
}

impl fmt::Debug for JsonStorageService {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let guard = self
            .backend
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let (closed, open_units_len) = match guard.as_ref() {
            Some(backend) => (false, backend.open_unit_count()),
            None => (true, 0),
        };
        f.debug_struct("JsonStorageService")
            .field("root_bytes", &self.root.as_os_str().as_encoded_bytes().len())
            .field("open_units_len", &open_units_len)
            .field("closed", &closed)
            .finish()
    }
}

impl JsonStorageService {
    /// Construct a [`JsonStorageService`] anchored at an explicitly injected
    /// `root` directory (`storage-json/src/index.ts:24-35,45`).
    pub fn new(root: impl Into<PathBuf>) -> Result<Self, StorageJsonError> {
        let backend = JsonStorageBackend::new(root)?;
        Ok(Self::from_backend(backend))
    }

    /// Wrap an already-constructed (e.g. custom-limited) [`JsonStorageBackend`]
    /// in a [`JsonStorageService`].
    pub fn from_backend(backend: JsonStorageBackend) -> Self {
        let root = backend.root().to_path_buf();
        Self {
            root,
            backend: Mutex::new(Some(backend)),
        }
    }

    /// Build a Cordis [`FnPlugin`] for `storage-json`
    /// (`storage-json/src/index.ts:17-20,104-119`).
    ///
    /// - `name`: [`STORAGE_JSON_PLUGIN_NAME`] (`"storage-json"`)
    /// - `inject`: required [`STORAGE_JSON_INJECT`] (`["storage"]`)
    /// - `provide`: `[storage_backend_service_key("json")]` (`["storage.backend.json"]`)
    /// - `declared_caps`: `[Cap::Fs]` (Invariant #2: mount rejected without Grant)
    /// - `apply`: locates [`StorageService`], registers `"json"` inside
    ///   `ctx.effect` (disposal unregisters first, then shuts down the backend),
    ///   then calls `ctx.provide_arc("storage.backend.json", service)` in the
    ///   same order as upstream `index.ts:109-119`.
    /// - On `duplicate-backend`, registration fails before the disposer is
    ///   registered, so the existing registration stays intact and `service` is
    ///   not closed.
    pub fn plugin(service: Arc<Self>) -> FnPlugin {
        let service_key = storage_backend_service_key(JSON_BACKEND_NAME);
        let apply_svc = Arc::clone(&service);
        FnPlugin::new(STORAGE_JSON_PLUGIN_NAME, move |ctx| {
            const LOC: &str =
                "harness-storage-json::service::JsonStorageService::plugin (storage-json/src/index.ts:104-119)";
            if apply_svc.is_closed() {
                return Err(StorageJsonError::new(
                    StorageJsonErrorCode::Closed,
                    "open JsonStorageService when mounting storage-json plugin",
                    "closed=true",
                    LOC,
                    "construct a fresh JsonStorageService before mounting the storage-json plugin",
                )
                .into_harness_error());
            }

            let hub = ctx.locate::<StorageService>(STORAGE_SERVICE_NAME)?;
            let effect_svc = Arc::clone(&apply_svc);
            let _ = ctx.effect("storage-json:backend", move |scope| {
                let guard = hub
                    .register_backend(JSON_BACKEND_NAME, Arc::clone(&effect_svc))
                    .map_err(StorageHubError::into_harness_error)?;
                let dispose_svc = Arc::clone(&effect_svc);
                scope.defer("storage-json:unregister-and-shutdown", move || {
                    guard.unregister();
                    dispose_svc.shutdown();
                    Ok(())
                });
                Ok(())
            })?;

            let key = storage_backend_service_key(JSON_BACKEND_NAME);
            let _ = ctx.provide_arc(&key, Arc::clone(&apply_svc))?;
            Ok(())
        })
        .with_inject(Inject::required(STORAGE_JSON_INJECT))
        .with_provide([service_key])
        .with_declared_caps(declared_caps())
    }

    /// Borrow the configured backend root directory.
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Number of currently open unit handles on the underlying backend (`0`
    /// after shutdown).
    pub fn open_unit_count(&self) -> usize {
        let guard = self
            .backend
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard
            .as_ref()
            .map_or(0, JsonStorageBackend::open_unit_count)
    }

    /// Whether [`Self::shutdown`] (or Cordis fiber disposal) has closed this
    /// service.
    pub fn is_closed(&self) -> bool {
        let guard = self
            .backend
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.is_none()
    }

    /// Open (load or lazily create) one `single`-layout unit under `root`,
    /// delegating directly to [`JsonStorageBackend::open`]
    /// (`storage-json/src/index.ts:49-76`).
    pub fn open(
        &self,
        descriptor: KvUnitDescriptor,
    ) -> Result<SingleJsonUnit, StorageJsonError> {
        const LOC: &str =
            "harness-storage-json::service::JsonStorageService::open (storage-json/src/index.ts:49-77)";
        let mut guard = self
            .backend
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let Some(backend) = guard.as_mut() else {
            return Err(StorageJsonError::new(
                StorageJsonErrorCode::Closed,
                "open JsonStorageService",
                "closed=true",
                LOC,
                "open units only on an active JsonStorageService before shutdown",
            ));
        };
        backend.open(descriptor)
    }

    /// Open one `per-record`-layout unit under `root`, delegating directly to
    /// [`JsonStorageBackend::open_per_record`]
    /// (`storage-json/src/index.ts:49-76`).
    pub fn open_per_record(
        &self,
        descriptor: KvUnitDescriptor,
    ) -> Result<PerRecordJsonUnit, StorageJsonError> {
        const LOC: &str =
            "harness-storage-json::service::JsonStorageService::open_per_record (storage-json/src/index.ts:49-77)";
        let mut guard = self
            .backend
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let Some(backend) = guard.as_mut() else {
            return Err(StorageJsonError::new(
                StorageJsonErrorCode::Closed,
                "open JsonStorageService",
                "closed=true",
                LOC,
                "open per-record units only on an active JsonStorageService before shutdown",
            ));
        };
        backend.open_per_record(descriptor)
    }

    /// Idempotently close the underlying [`JsonStorageBackend`]
    /// (`storage-json/src/index.ts:80-89`).
    ///
    /// Any previously opened [`SingleJsonUnit`] or [`PerRecordJsonUnit`]
    /// handles observe [`StorageJsonErrorCode::Closed`] on subsequent
    /// operations, and subsequent `open` / `open_per_record` calls fail with
    /// [`StorageJsonErrorCode::Closed`].
    pub fn shutdown(&self) {
        let taken = {
            let mut guard = self
                .backend
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            guard.take()
        };
        if let Some(backend) = taken {
            backend.close();
        }
    }

    /// Explicitly close this service, consuming `self` (Invariant #4;
    /// `upstream/blood-guide/ownership.txt:39-48`).
    pub fn close(self) {
        self.shutdown();
    }
}
