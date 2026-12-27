//! Non-session `StorageHub` routing domain KV requests to registered `KvBackend` instances.
//!
//! Provenance:
//! - DSH: `upstream/dsh/packages/bundle/base/cordis.patch.yml:196-205` (`storage` hub +
//!   `storage-json` + `storage-domain` backend selection).
//! - Own design (`own-design`): Thread-safe hub supporting named backends and explicit default
//!   backend routing with fail-closed `ErrorCode::NotFound` when no backend is registered.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use harness_types::{ErrorCode, HarnessError};

use crate::kv::{KvBackend, StorageDomain, StorageKey};

struct HubState {
    default_backend: Option<String>,
    backends: BTreeMap<String, Arc<dyn KvBackend>>,
    domain_routes: BTreeMap<String, String>,
}

/// Non-session storage hub multiplexing named [`KvBackend`] implementations across domains.
#[derive(Clone)]
pub struct StorageHub {
    state: Arc<Mutex<HubState>>,
}

impl Default for StorageHub {
    fn default() -> Self {
        Self::new()
    }
}

impl StorageHub {
    /// Construct an empty [`StorageHub`] with no backends registered.
    pub fn new() -> Self {
        Self {
            state: Arc::new(Mutex::new(HubState {
                default_backend: None,
                backends: BTreeMap::new(),
                domain_routes: BTreeMap::new(),
            })),
        }
    }

    /// Construct a [`StorageHub`] with `backend` registered and set as default.
    pub fn with_default(backend: Arc<dyn KvBackend>) -> Result<Self, HarnessError> {
        let hub = Self::new();
        let name = backend.backend_name().to_owned();
        hub.register_backend(backend)?;
        hub.set_default_backend(&name)?;
        Ok(hub)
    }

    /// Register a named [`KvBackend`]; rejects empty or duplicate names.
    pub fn register_backend(&self, backend: Arc<dyn KvBackend>) -> Result<(), HarnessError> {
        let name = backend.backend_name().trim().to_owned();
        if name.is_empty() {
            return Err(HarnessError::new(
                ErrorCode::InvalidInput,
                "non-empty backend name",
                "empty backend name",
                "harness-storage::hub::StorageHub::register_backend",
                "return a non-empty identifier from KvBackend::backend_name()",
            ));
        }
        let mut guard = self.state.lock().expect("StorageHub mutex poisoned");
        if guard.backends.contains_key(&name) {
            return Err(HarnessError::new(
                ErrorCode::InvalidInput,
                format!("unique storage backend name `{name}`"),
                format!("storage backend `{name}` is already registered"),
                "harness-storage::hub::StorageHub::register_backend",
                "use a distinct backend name or unregister the existing backend",
            ));
        }
        guard.backends.insert(name.clone(), backend);
        if guard.default_backend.is_none() {
            guard.default_backend = Some(name);
        }
        Ok(())
    }

    /// Set the default backend name used for unrouted domains.
    pub fn set_default_backend(&self, name: &str) -> Result<(), HarnessError> {
        let mut guard = self.state.lock().expect("StorageHub mutex poisoned");
        if !guard.backends.contains_key(name) {
            return Err(HarnessError::new(
                ErrorCode::NotFound,
                format!("registered storage backend `{name}`"),
                format!("unknown storage backend `{name}`"),
                "harness-storage::hub::StorageHub::set_default_backend",
                "register the backend via StorageHub::register_backend first",
            ));
        }
        guard.default_backend = Some(name.to_owned());
        Ok(())
    }

    /// Pin a specific [`StorageDomain`] to a named registered backend.
    pub fn bind_domain(&self, domain: &StorageDomain, backend_name: &str) -> Result<(), HarnessError> {
        let mut guard = self.state.lock().expect("StorageHub mutex poisoned");
        if !guard.backends.contains_key(backend_name) {
            return Err(HarnessError::new(
                ErrorCode::NotFound,
                format!("registered storage backend `{backend_name}`"),
                format!("unknown storage backend `{backend_name}`"),
                "harness-storage::hub::StorageHub::bind_domain",
                "register the backend before binding a domain to it",
            ));
        }
        guard
            .domain_routes
            .insert(domain.as_str().to_owned(), backend_name.to_owned());
        Ok(())
    }

    /// List registered backend names in sorted order.
    pub fn backend_names(&self) -> Vec<String> {
        self.state
            .lock()
            .expect("StorageHub mutex poisoned")
            .backends
            .keys()
            .cloned()
            .collect()
    }

    fn resolve_backend(&self, domain: &StorageDomain) -> Result<Arc<dyn KvBackend>, HarnessError> {
        let guard = self.state.lock().expect("StorageHub mutex poisoned");
        let name = guard
            .domain_routes
            .get(domain.as_str())
            .or(guard.default_backend.as_ref())
            .ok_or_else(|| {
                HarnessError::new(
                    ErrorCode::NotFound,
                    format!("configured storage backend for domain `{domain}`"),
                    "no storage backend registered in StorageHub",
                    "harness-storage::hub::StorageHub::resolve_backend",
                    "register a backend via StorageHub::register_backend",
                )
            })?;
        guard.backends.get(name).cloned().ok_or_else(|| {
            HarnessError::new(
                ErrorCode::NotFound,
                format!("registered backend `{name}`"),
                format!("backend `{name}` missing from StorageHub"),
                "harness-storage::hub::StorageHub::resolve_backend",
                "register the backend referenced by the domain route",
            )
        })
    }

    /// Read a key from `domain`.
    pub fn get(
        &self,
        domain: &StorageDomain,
        key: &StorageKey,
    ) -> Result<Option<String>, HarnessError> {
        self.resolve_backend(domain)?.get(domain, key)
    }

    /// Write a key in `domain`.
    pub fn set(
        &self,
        domain: &StorageDomain,
        key: &StorageKey,
        value: &str,
    ) -> Result<(), HarnessError> {
        self.resolve_backend(domain)?.set(domain, key, value)
    }

    /// Delete a key from `domain`.
    pub fn delete(&self, domain: &StorageDomain, key: &StorageKey) -> Result<bool, HarnessError> {
        self.resolve_backend(domain)?.delete(domain, key)
    }

    /// List all keys currently stored in `domain`.
    pub fn list_keys(&self, domain: &StorageDomain) -> Result<Vec<StorageKey>, HarnessError> {
        self.resolve_backend(domain)?.list_keys(domain)
    }
}
