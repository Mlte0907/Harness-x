//! Cordis domain data-form facility (`DomainFacility`), open domain handles
//! (`Domain`, `DomainTable`, `DomainGlobal`), `DomainUnit` backend abstraction,
//! and the `storage-domain` Cordis plugin (`mount('domain')`, provide
//! `'storageDomain'`).
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/storage/storage-domain/src/index.ts:29-43`
//!     (`StorageForms.domain`, `Context.storageDomain`, `name = 'storage-domain'`,
//!     `inject = ['storage']`)
//!   - `upstream/dsh/packages/storage/storage-domain/src/index.ts:45-67`
//!     (`Config { backend, routes }`)
//!   - `upstream/dsh/packages/storage/storage-domain/src/index.ts:73-200`
//!     (`DomainFacility`: `reserved` set, `already-open`, route resolution :117,
//!     `facet-unsupported` :119-125, `loadAll` + declared table filtering :128-153,
//!     `backup-and-skip` fallback :137-146, global `null` -> serve `initial`
//!     without materializing :154-160, `onClosed` release :161-167, cleanup unit
//!     & reservation on open failure :168-175, `get` :183-185, `closeAll` :192-200)
//!   - `upstream/dsh/packages/storage/storage-domain/src/index.ts:210-237`
//!     (`apply`: dynamic `storage.backend.{name}` inject projection :217-221,
//!     `ctx.effect` mount `'domain'` & dispose `closeAll` BEFORE `unmount` :228-234,
//!     `ctx.provide('storageDomain', facility)` :235)
//!   - `upstream/dsh/packages/storage/storage-domain/src/domain.ts:1-408`
//!     (commit-before-memory :1-5, `DomainGlobal` :15-31, `KvTable` :38-105,
//!     `Domain` :112-137, `DomainImpl` :155-298, `KvTableImpl` :301-408:
//!     authoritative in-memory reads, `put`/`delete`/`deleteMany`/`update`,
//!     `missing-key`, no-op missing delete, `unknown-state` quarantine,
//!     post-commit listener containment, idempotent `close`)
//!   - `upstream/dsh/packages/storage/storage-domain/src/events.ts:11-48`
//!     (`DomainChanged` payload vocabulary)
//!   - `upstream/dsh/packages/storage/storage/src/index.ts:26-28,68-89`
//!     (`storageBackendServiceKey`, `Storage.mount`, `Storage.form`)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/packages.txt:27-30` & `AGENTS.md` §4 Invariant #2
//!     (`declared_caps() == []`: facility performs zero direct I/O; media I/O
//!     belongs exclusively to backend plugins holding `Cap::Fs`)
//!   - `upstream/blood-guide/effects.txt:5-23` & Invariant #3 (explicit config
//!     and opener injection; zero `env`/`cwd`/clock reads)
//!   - `upstream/blood-guide/ownership.txt:39-48` & Invariant #4 (`#[must_use]`
//!     consuming `close(self)` on [`DomainFacility`], [`Domain`], and
//!     [`DomainListenerGuard::dispose`], plus `DomainUnit::close(self: Box<Self>)`)
//!   - `upstream/blood-guide/style.txt:36-46` & `traps.txt:19-28` (Bar v2 bounds
//!     on route count, open domain count, listener count, key length, total
//!     records; checked arithmetic; mutex poison recovery without panics;
//!     panic isolation for caller closures; redacted `Debug`/errors never
//!     exposing record values or keys)
//! - **Known differences** (`docs/tasks/M2-batch45.yaml`):
//!   - Synchronous API replaces upstream async/Promise `open`/`close`/write
//!     chains (`index.ts:112`, `domain.ts`); write serialization is enforced by
//!     an internal per-domain `Mutex` rather than an async Promise chain.
//!   - Injected [`DomainUnitOpener`] replaces TS structural `backend.kv` facet
//!     lookup (`index.ts:118-125`), keeping `harness-storage-domain` independent
//!     of concrete backend crates such as `harness-storage-json` (preventing
//!     cyclic workspace dependencies); `facet-unsupported` is surfaced as a
//!     structured error returned by the opener.
//!   - No runtime Zod schema evaluator: [`DomainValidator`] is optionally
//!     injected via [`DomainFacility::open_with_validator`]. Without a validator,
//!     `open` performs structural projection (declared table filtering and
//!     unwritten-global `initial` serving); `invalid-record` / `backup-and-skip`
//!     executes only when an injected validator rejects a stored record and the
//!     unit supports [`DomainUnit::backup_record`] (`index.ts:131-152`).
//!   - Undeclared tables present in a unit's [`DomainSnapshot`] are silently
//!     ignored during `open`, matching `index.ts:128-153` iterating `spec.tables`.
//!   - `changed` notifications are delivered via bounded domain/facility listener
//!     registries rather than Cordis `ctx.emit('domain/changed')` (`events.ts:46`);
//!     cross-fiber event bus wiring is deferred.
//!   - [`Domain`] is a cloneable handle sharing one underlying open domain state
//!     so both the caller and [`DomainFacility::get`] can observe it; both
//!     consuming [`Domain::close`] and [`Domain::shutdown`] idempotently tear
//!     down the domain, close the underlying unit, and release the facility
//!     reservation.
//!   - Bounds on routes ([`MAX_DOMAIN_ROUTES`]), open domains
//!     ([`MAX_OPEN_DOMAINS`]), and listeners ([`MAX_CHANGED_LISTENERS`]) are
//!     local Bar v2 hardening; upstream imposes no hard limits.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::{Arc, Mutex, Weak};

use harness_cordis::{FnPlugin, Inject, Service};
use harness_storage::{
    storage_backend_service_key, StorageHubError, StorageService, STORAGE_SERVICE_NAME,
};
use harness_types::{ErrorCode, HarnessError, JsonValue};

use crate::{
    declared_caps, define_domain, descriptor_of, is_valid_unit_name, validate_unit_name,
    DomainChanged, DomainError, DomainErrorCode, DomainSpec, InvalidRecordDetail,
    InvalidRecordsPolicy, KvUnitDescriptor, MAX_BACKEND_NAME_BYTES, MAX_RECORD_KEY_BYTES,
    MAX_TOTAL_RECORDS,
};

/// Cordis plugin name for the domain data form (`storage-domain/src/index.ts:42`).
pub const STORAGE_DOMAIN_PLUGIN_NAME: &str = "storage-domain";

/// Storage hub data-form key mounted on [`StorageService`]
/// (`storage-domain/src/index.ts:29-33,228`).
pub const DOMAIN_FORM_NAME: &str = "domain";

/// Cordis service name provided for the mounted [`DomainFacility`]
/// (`storage-domain/src/index.ts:35-39,235`).
pub const STORAGE_DOMAIN_SERVICE_NAME: &str = "storageDomain";

/// Bar v2 cap on explicit per-domain routes in [`DomainFacilityConfig`].
pub const MAX_DOMAIN_ROUTES: usize = 256;

/// Bar v2 cap on simultaneously open (or opening) domains in one [`DomainFacility`].
pub const MAX_OPEN_DOMAINS: usize = 256;

/// Bar v2 cap on simultaneously registered `changed` listeners per domain or facility.
pub const MAX_CHANGED_LISTENERS: usize = 64;

fn validate_backend_name(name: &str, location: &'static str) -> Result<(), HarnessError> {
    let valid = !name.is_empty()
        && name.len() <= MAX_BACKEND_NAME_BYTES
        && name
            .as_bytes()
            .iter()
            .all(|&b| matches!(b, b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'_' | b'-'));
    if valid {
        return Ok(());
    }
    Err(HarnessError::new(
        ErrorCode::InvalidInput,
        format!("non-empty ASCII [a-zA-Z0-9_-] backend name with len <= {MAX_BACKEND_NAME_BYTES}"),
        format!("backend_name_len={}", name.len()),
        location,
        "supply a non-empty ASCII backend identifier matching StorageService backend names",
    ))
}

fn validate_record_key(key: &str, location: &'static str) -> Result<(), HarnessError> {
    if key.is_empty() || key.len() > MAX_RECORD_KEY_BYTES {
        return Err(HarnessError::new(
            ErrorCode::InvalidInput,
            format!("non-empty record key with len <= {MAX_RECORD_KEY_BYTES}"),
            format!("key_len={}", key.len()),
            location,
            "supply a non-empty record key within MAX_RECORD_KEY_BYTES",
        ));
    }
    Ok(())
}

fn is_unknown_state_error(err: &HarnessError) -> bool {
    err.code == ErrorCode::InvalidState && err.found.contains("unknown-state")
}

/// Construct a structured `unknown-state` [`HarnessError`] that causes
/// [`Domain`] to quarantine reads and writes until closed
/// (`storage-domain/src/domain.ts:1-5,279-297`).
pub fn domain_unknown_state_error(
    location: &'static str,
    fix_hint: &'static str,
) -> HarnessError {
    HarnessError::new(
        ErrorCode::InvalidState,
        "verifiable durable backend state",
        "storage_error=unknown-state",
        location,
        fix_hint,
    )
}

// ---------------------------------------------------------------------------
// DomainFacilityConfig (`storage-domain/src/index.ts:45-67,117,217-221`)
// ---------------------------------------------------------------------------

/// Configuration for [`DomainFacility`] (`storage-domain/src/index.ts:45-67`).
///
/// `backend` is the required default backend name; `routes` overrides it per
/// domain name.
#[derive(Clone, PartialEq, Eq)]
pub struct DomainFacilityConfig {
    /// Default backend name for any domain without an explicit route.
    pub backend: String,
    /// Per-domain overrides: domain name -> backend name.
    pub routes: BTreeMap<String, String>,
}

impl fmt::Debug for DomainFacilityConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DomainFacilityConfig")
            .field("backend", &self.backend)
            .field("routes_len", &self.routes.len())
            .finish()
    }
}

impl DomainFacilityConfig {
    /// Create a validated config with a required default `backend` and no
    /// per-domain overrides (`storage-domain/src/index.ts:52-66`).
    pub fn new(backend: impl Into<String>) -> Result<Self, HarnessError> {
        let cfg = Self {
            backend: backend.into(),
            routes: BTreeMap::new(),
        };
        cfg.validate()?;
        Ok(cfg)
    }

    /// Add one validated domain -> backend route override (`index.ts:55-66`).
    pub fn with_route(
        mut self,
        domain: impl Into<String>,
        backend: impl Into<String>,
    ) -> Result<Self, HarnessError> {
        self.routes.insert(domain.into(), backend.into());
        self.validate()?;
        Ok(self)
    }

    /// Validate `backend`, `routes` count, and every route's domain/backend
    /// names (`index.ts:52-66` + Bar v2 bounds).
    pub fn validate(&self) -> Result<(), HarnessError> {
        const LOC: &str =
            "harness-storage-domain::facility::DomainFacilityConfig::validate (storage-domain/src/index.ts:45-67)";
        validate_backend_name(&self.backend, LOC)?;
        if self.routes.len() > MAX_DOMAIN_ROUTES {
            return Err(HarnessError::new(
                ErrorCode::InvalidInput,
                format!("routes count <= {MAX_DOMAIN_ROUTES}"),
                format!("routes_len={}", self.routes.len()),
                LOC,
                "reduce the number of explicit domain routes within MAX_DOMAIN_ROUTES",
            ));
        }
        for (domain, backend) in &self.routes {
            validate_unit_name(domain)?;
            validate_backend_name(backend, LOC)?;
        }
        Ok(())
    }

    /// Resolve the backend name routed for `domain`: explicit route if present,
    /// otherwise the default `backend` (`storage-domain/src/index.ts:117`).
    pub fn route_for(&self, domain: &str) -> &str {
        self.routes
            .get(domain)
            .map(String::as_str)
            .unwrap_or(self.backend.as_str())
    }

    /// Deduplicated, deterministically sorted list of Cordis lifecycle service
    /// keys (`storage.backend.{name}`) required by this config
    /// (`storage-domain/src/index.ts:217-221`).
    pub fn backend_service_keys(&self) -> Vec<String> {
        let mut names = BTreeSet::new();
        names.insert(self.backend.as_str());
        for backend in self.routes.values() {
            names.insert(backend.as_str());
        }
        names
            .into_iter()
            .map(storage_backend_service_key)
            .collect()
    }
}

// ---------------------------------------------------------------------------
// DomainUnit & DomainValidator (`storage/src/backend.ts:88-168`, `index.ts:118-160`)
// ---------------------------------------------------------------------------

/// Snapshot loaded from a [`DomainUnit`] (`storage/src/backend.ts:94`,
/// `storage-domain/src/index.ts:127-160`).
///
/// `global == None` represents the medium's "never written" (`null`) sentinel.
/// `Debug` redacts all record keys, record values, and global values.
#[derive(Clone, PartialEq)]
pub struct DomainSnapshot {
    /// Stored table records keyed by table name then record key.
    pub tables: BTreeMap<String, BTreeMap<String, JsonValue>>,
    /// Stored global singleton, or `None` when never written (`null` on medium).
    pub global: Option<JsonValue>,
}

impl Default for DomainSnapshot {
    fn default() -> Self {
        Self {
            tables: BTreeMap::new(),
            global: None,
        }
    }
}

impl fmt::Debug for DomainSnapshot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let total_records = self
            .tables
            .values()
            .fold(0usize, |acc, m| acc.saturating_add(m.len()));
        f.debug_struct("DomainSnapshot")
            .field("tables_len", &self.tables.len())
            .field("total_records", &total_records)
            .field("has_global", &self.global.is_some())
            .field(
                "global_kind",
                &self.global.as_ref().map(JsonValue::kind_name),
            )
            .finish()
    }
}

/// Backend-agnostic KV unit consumed by [`DomainFacility`] and [`Domain`]
/// (`storage/src/backend.ts:88-168`, `storage-domain/src/index.ts:126-175`).
pub trait DomainUnit: Send {
    /// Load the full stored snapshot of this unit (`backend.ts:94`).
    fn load_all(&self) -> Result<DomainSnapshot, HarnessError>;

    /// Durably upsert one record (`backend.ts:104`).
    fn put_record(
        &mut self,
        table: &str,
        key: &str,
        value: JsonValue,
    ) -> Result<(), HarnessError>;

    /// Durably delete one record (`backend.ts:113`).
    fn delete_record(&mut self, table: &str, key: &str) -> Result<(), HarnessError>;

    /// Durably delete a batch of records (`backend.ts:139`).
    fn delete_records(&mut self, table: &str, keys: &[String]) -> Result<(), HarnessError>;

    /// Durably write the global singleton slot (`backend.ts:160`).
    fn set_global(&mut self, value: JsonValue) -> Result<(), HarnessError>;

    /// Optionally move one invalid record's stored document aside, returning
    /// its backup diagnostic location (`backend.ts:151`, `index.ts:137-146`).
    ///
    /// Default returns `Ok(None)` to indicate the unit does not support
    /// per-record backup (causing `backup-and-skip` to fall back to rejecting
    /// with `invalid-record`).
    fn backup_record(&mut self, _table: &str, _key: &str) -> Result<Option<String>, HarnessError> {
        Ok(None)
    }

    /// Consume and close this unit, releasing its backend slot (`backend.ts:167`,
    /// Invariant #4).
    fn close(self: Box<Self>);
}

/// Optional schema validator injected into [`DomainFacility::open_with_validator`]
/// (`storage-domain/src/index.ts:130-159`, replacing runtime zod schemas).
pub trait DomainValidator: Send + Sync {
    /// Validate (and optionally transform) one stored table record.
    fn validate_record(
        &self,
        table: &str,
        key: &str,
        value: JsonValue,
    ) -> Result<JsonValue, HarnessError> {
        let _ = (table, key);
        Ok(value)
    }

    /// Validate (and optionally transform) the stored global singleton.
    fn validate_global(&self, value: JsonValue) -> Result<JsonValue, HarnessError> {
        Ok(value)
    }
}

/// Injected unit-opening factory mapping `(backend_name, KvUnitDescriptor)` to
/// an opened [`DomainUnit`] (`storage-domain/src/index.ts:118-126`; replaces TS
/// structural `backend.kv` facet).
pub type DomainUnitOpener = Arc<
    dyn Fn(&str, KvUnitDescriptor) -> Result<Box<dyn DomainUnit>, HarnessError> + Send + Sync,
>;

// ---------------------------------------------------------------------------
// Listener registry (`storage-domain/src/events.ts`, `domain.ts:266-277`)
// ---------------------------------------------------------------------------

type ChangedListener = Arc<dyn Fn(&DomainChanged) -> Result<(), HarnessError> + Send + Sync>;

struct ListenerRegistry {
    next_token: u64,
    listeners: BTreeMap<u64, ChangedListener>,
}

impl ListenerRegistry {
    fn new() -> Self {
        Self {
            next_token: 0,
            listeners: BTreeMap::new(),
        }
    }

    fn register(
        &mut self,
        listener: ChangedListener,
        location: &'static str,
    ) -> Result<u64, HarnessError> {
        if self.listeners.len() >= MAX_CHANGED_LISTENERS {
            return Err(HarnessError::new(
                ErrorCode::InvalidState,
                format!("changed listeners count < {MAX_CHANGED_LISTENERS}"),
                format!("listeners_len={}", self.listeners.len()),
                location,
                "dispose unused DomainListenerGuard handles before registering more listeners",
            ));
        }
        let token = self.next_token.checked_add(1).ok_or_else(|| {
            HarnessError::new(
                ErrorCode::InvalidState,
                "listener token < u64::MAX",
                "listener_token=overflow",
                location,
                "open a fresh domain or facility instance",
            )
        })?;
        self.next_token = token;
        self.listeners.insert(token, listener);
        Ok(token)
    }

    fn unregister(&mut self, token: u64) -> bool {
        self.listeners.remove(&token).is_some()
    }

    fn snapshot(&self) -> Vec<ChangedListener> {
        self.listeners.values().cloned().collect()
    }

    fn len(&self) -> usize {
        self.listeners.len()
    }

    fn clear(&mut self) {
        self.listeners.clear();
    }
}

/// Guard returned by [`Domain::on_changed`] and [`DomainFacility::on_changed`].
///
/// Unregisters its listener on [`Self::dispose`] or drop (idempotent).
#[must_use = "DomainListenerGuard unregisters the listener when dropped; hold it while listening or call dispose(self)"]
pub struct DomainListenerGuard {
    registry: Weak<Mutex<ListenerRegistry>>,
    token: u64,
    disposed: bool,
}

impl DomainListenerGuard {
    /// Explicitly consume this guard and unregister the listener (Invariant #4).
    pub fn dispose(mut self) -> bool {
        self.unregister_inner()
    }

    fn unregister_inner(&mut self) -> bool {
        if self.disposed {
            return false;
        }
        self.disposed = true;
        let Some(reg) = self.registry.upgrade() else {
            return false;
        };
        let mut guard = reg
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.unregister(self.token)
    }
}

impl Drop for DomainListenerGuard {
    fn drop(&mut self) {
        let _ = self.unregister_inner();
    }
}

impl fmt::Debug for DomainListenerGuard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DomainListenerGuard")
            .field("token", &self.token)
            .field("disposed", &self.disposed)
            .finish()
    }
}

fn dispatch_changed(registry: &Mutex<ListenerRegistry>, change: &DomainChanged) {
    let listeners = {
        let guard = registry
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.snapshot()
    };
    // Containment (`domain.ts:266-277`): commit has already landed durably and
    // in memory, so listener errors or panics never roll back or reject the write.
    for listener in listeners {
        let _ = catch_unwind(AssertUnwindSafe(|| {
            let _ = listener(change);
        }));
    }
}

// ---------------------------------------------------------------------------
// Domain handle (`storage-domain/src/domain.ts:15-408`)
// ---------------------------------------------------------------------------

struct DomainInner {
    tables: BTreeMap<String, BTreeMap<String, JsonValue>>,
    global_value: Option<JsonValue>,
    unit: Option<Box<dyn DomainUnit>>,
    failure: Option<HarnessError>,
    closed: bool,
}

struct DomainState {
    name: String,
    has_global: bool,
    table_names: Vec<String>,
    inner: Mutex<DomainInner>,
    listeners: Arc<Mutex<ListenerRegistry>>,
    facility_listeners: Arc<Mutex<ListenerRegistry>>,
    on_closed: Mutex<Option<Box<dyn FnOnce() + Send>>>,
}

/// Handle to one open domain (`storage-domain/src/domain.ts:112-137,155-298`).
///
/// Reads serve from the authoritative in-memory snapshot; writes serialize on
/// the domain's internal mutex, commit to the backend [`DomainUnit`] before
/// updating memory, and emit [`DomainChanged`] after commit.
///
/// `Debug` redacts all record keys, record values, and global values.
#[must_use = "Domain must be explicitly closed via close(self), shutdown(), or DomainFacility::close_all()"]
#[derive(Clone)]
pub struct Domain {
    state: Arc<DomainState>,
}

impl fmt::Debug for Domain {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (tables_len, total_records, closed, quarantined) = {
            let inner = self
                .state
                .inner
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let total = inner
                .tables
                .values()
                .fold(0usize, |acc, m| acc.saturating_add(m.len()));
            (
                inner.tables.len(),
                total,
                inner.closed,
                inner.failure.is_some(),
            )
        };
        let listeners_len = {
            let reg = self
                .state
                .listeners
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            reg.len()
        };
        f.debug_struct("Domain")
            .field("name", &self.state.name)
            .field("has_global", &self.state.has_global)
            .field("tables_len", &tables_len)
            .field("total_records", &total_records)
            .field("closed", &closed)
            .field("quarantined", &quarantined)
            .field("listeners_len", &listeners_len)
            .finish()
    }
}

/// Handle on one declared table of an open [`Domain`]
/// (`storage-domain/src/domain.ts:38-105,301-408`).
#[derive(Clone)]
pub struct DomainTable {
    domain: Domain,
    table_name: String,
}

impl fmt::Debug for DomainTable {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DomainTable")
            .field("domain", &self.domain.name())
            .field("table_name", &self.table_name)
            .finish()
    }
}

/// Handle on an open [`Domain`]'s global singleton slot
/// (`storage-domain/src/domain.ts:15-31,206-229`).
#[derive(Clone)]
pub struct DomainGlobal {
    domain: Domain,
}

impl fmt::Debug for DomainGlobal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DomainGlobal")
            .field("domain", &self.domain.name())
            .finish()
    }
}

impl DomainGlobal {
    /// Read the current global value from authoritative in-memory state
    /// (`domain.ts:20-21,208-211`).
    pub fn get(&self) -> Result<JsonValue, HarnessError> {
        self.domain.get_global()
    }

    /// Durably replace the global value (`domain.ts:28-30,212-216`).
    pub fn set(&self, value: JsonValue) -> Result<(), HarnessError> {
        self.domain.set_global(value)
    }
}

impl DomainTable {
    /// Declared table name.
    pub fn name(&self) -> &str {
        &self.table_name
    }

    /// Read one record from authoritative in-memory state (`domain.ts:44,310-313`).
    pub fn get(&self, key: &str) -> Result<Option<JsonValue>, HarnessError> {
        self.domain.get(&self.table_name, key)
    }

    /// Snapshot of `(key, value)` pairs in deterministic sorted key order
    /// (`domain.ts:51,315-318`).
    pub fn entries(&self) -> Result<Vec<(String, JsonValue)>, HarnessError> {
        self.domain.entries(&self.table_name)
    }

    /// Snapshot of keys in deterministic sorted order (`domain.ts:57,320-323`).
    pub fn keys(&self) -> Result<Vec<String>, HarnessError> {
        self.domain.keys(&self.table_name)
    }

    /// Current record count (`domain.ts:60,325-328`).
    pub fn size(&self) -> Result<usize, HarnessError> {
        self.domain.size(&self.table_name)
    }

    /// Durably insert or overwrite one record (`domain.ts:68,330-336`).
    pub fn put(&self, key: &str, value: JsonValue) -> Result<(), HarnessError> {
        self.domain.put(&self.table_name, key, value)
    }

    /// Durably delete one record; returns `false` without backend write or
    /// event when already absent (`domain.ts:76,338-348`).
    pub fn delete(&self, key: &str) -> Result<bool, HarnessError> {
        self.domain.delete(&self.table_name, key)
    }

    /// Durably delete several records in one batch; returns the number of
    /// records that existed and were removed (`domain.ts:94,350-366`).
    pub fn delete_many<S: AsRef<str>>(&self, keys: &[S]) -> Result<usize, HarnessError> {
        self.domain.delete_many(&self.table_name, keys)
    }

    /// Atomic read-modify-write for an existing record (`domain.ts:104,368-383`).
    pub fn update<F>(&self, key: &str, f: F) -> Result<JsonValue, HarnessError>
    where
        F: FnOnce(&JsonValue) -> JsonValue,
    {
        self.domain.update(&self.table_name, key, f)
    }
}

impl Domain {
    /// Domain name from its spec (`domain.ts:114`).
    pub fn name(&self) -> &str {
        &self.state.name
    }

    /// Whether this domain declares a global singleton slot.
    pub fn has_global(&self) -> bool {
        self.state.has_global
    }

    /// Declared table names in deterministic sorted order.
    pub fn table_names(&self) -> Vec<String> {
        self.state.table_names.clone()
    }

    /// Whether this domain has been closed.
    pub fn is_closed(&self) -> bool {
        let inner = self
            .state
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        inner.closed
    }

    /// Whether this domain is quarantined due to an `unknown-state` backend error.
    pub fn is_quarantined(&self) -> bool {
        let inner = self
            .state
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        !inner.closed && inner.failure.is_some()
    }

    /// Resolve a handle to one declared table (`domain.ts:123,237-243`).
    ///
    /// Returns a structured error (never panics) if `name` is not declared.
    pub fn table(&self, name: &str) -> Result<DomainTable, HarnessError> {
        const LOC: &str =
            "harness-storage-domain::facility::Domain::table (storage-domain/src/domain.ts:237-243)";
        if self.state.table_names.iter().any(|t| t == name) {
            return Ok(DomainTable {
                domain: self.clone(),
                table_name: name.to_owned(),
            });
        }
        Err(HarnessError::new(
            ErrorCode::NotFound,
            format!("declared table in domain '{}'", self.state.name),
            format!("undeclared_table_len={}", name.len()),
            LOC,
            "declare the table in DomainSpec.tables before resolving its handle",
        ))
    }

    /// Resolve the global singleton handle (`domain.ts:116,224-229`).
    ///
    /// Returns a structured error (never panics) if this domain declares no global.
    pub fn global(&self) -> Result<DomainGlobal, HarnessError> {
        const LOC: &str =
            "harness-storage-domain::facility::Domain::global (storage-domain/src/domain.ts:224-229)";
        if !self.state.has_global {
            return Err(HarnessError::new(
                ErrorCode::InvalidInput,
                format!("domain '{}' with declared global singleton", self.state.name),
                "has_global=false",
                LOC,
                "declare global in DomainSpec before accessing the global handle",
            ));
        }
        Ok(DomainGlobal {
            domain: self.clone(),
        })
    }

    /// Read one record from authoritative in-memory state (`domain.ts:310-313`).
    pub fn get(&self, table: &str, key: &str) -> Result<Option<JsonValue>, HarnessError> {
        const LOC: &str =
            "harness-storage-domain::facility::Domain::get (storage-domain/src/domain.ts:310-313)";
        let inner = self
            .state
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        self.assert_readable(&inner, LOC)?;
        let records = self.table_ref(&inner, table, LOC)?;
        Ok(records.get(key).cloned())
    }

    /// Snapshot of `(key, value)` pairs for one table in deterministic sorted
    /// order (`domain.ts:315-318`).
    pub fn entries(&self, table: &str) -> Result<Vec<(String, JsonValue)>, HarnessError> {
        const LOC: &str =
            "harness-storage-domain::facility::Domain::entries (storage-domain/src/domain.ts:315-318)";
        let inner = self
            .state
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        self.assert_readable(&inner, LOC)?;
        let records = self.table_ref(&inner, table, LOC)?;
        Ok(records
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect())
    }

    /// Snapshot of keys for one table in deterministic sorted order
    /// (`domain.ts:320-323`).
    pub fn keys(&self, table: &str) -> Result<Vec<String>, HarnessError> {
        const LOC: &str =
            "harness-storage-domain::facility::Domain::keys (storage-domain/src/domain.ts:320-323)";
        let inner = self
            .state
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        self.assert_readable(&inner, LOC)?;
        let records = self.table_ref(&inner, table, LOC)?;
        Ok(records.keys().cloned().collect())
    }

    /// Current record count for one declared table (`domain.ts:325-328`).
    pub fn size(&self, table: &str) -> Result<usize, HarnessError> {
        const LOC: &str =
            "harness-storage-domain::facility::Domain::size (storage-domain/src/domain.ts:325-328)";
        let inner = self
            .state
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        self.assert_readable(&inner, LOC)?;
        let records = self.table_ref(&inner, table, LOC)?;
        Ok(records.len())
    }

    /// Durably insert or overwrite one record (`domain.ts:330-336`).
    ///
    /// Commits to the backend unit before mutating memory or emitting
    /// [`DomainChanged`].
    pub fn put(&self, table: &str, key: &str, value: JsonValue) -> Result<(), HarnessError> {
        const LOC: &str =
            "harness-storage-domain::facility::Domain::put (storage-domain/src/domain.ts:330-336)";
        validate_record_key(key, LOC)?;

        let event = {
            let mut inner = self
                .state
                .inner
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            self.assert_writable(&inner, LOC)?;
            let is_new = {
                let records = self.table_ref(&inner, table, LOC)?;
                !records.contains_key(key)
            };
            if is_new {
                let total = checked_total_records(&inner.tables, LOC)?;
                let next = total.checked_add(1).ok_or_else(|| {
                    HarnessError::new(
                        ErrorCode::InvalidState,
                        format!("total records <= {MAX_TOTAL_RECORDS}"),
                        "total_records=overflow",
                        LOC,
                        "delete unused records before inserting more",
                    )
                })?;
                if next > MAX_TOTAL_RECORDS {
                    return Err(HarnessError::new(
                        ErrorCode::InvalidState,
                        format!("total records <= {MAX_TOTAL_RECORDS}"),
                        format!("total_records={next}"),
                        LOC,
                        "delete unused records before inserting more",
                    ));
                }
            }

            let write_res = {
                let unit = inner.unit.as_mut().ok_or_else(|| self.closed_error(LOC))?;
                let val = value.clone();
                catch_unwind(AssertUnwindSafe(|| unit.put_record(table, key, val))).map_err(
                    |_| {
                        HarnessError::new(
                            ErrorCode::EffectFailed,
                            "non-panicking DomainUnit::put_record",
                            format!("domain='{}', table='{}', unit_panicked=true", self.state.name, table),
                            LOC,
                            "fix the DomainUnit implementation so put_record returns Result instead of panicking",
                        )
                    },
                )?
            };
            if let Err(err) = write_res {
                if is_unknown_state_error(&err) {
                    inner.failure = Some(err.clone());
                }
                return Err(err);
            }

            if let Some(records) = inner.tables.get_mut(table) {
                records.insert(key.to_owned(), value.clone());
            }
            DomainChanged::Put {
                domain: self.state.name.clone(),
                table: table.to_owned(),
                key: key.to_owned(),
                value,
            }
        };

        self.emit_changed(&event);
        Ok(())
    }

    /// Durably delete one record (`domain.ts:338-348`).
    ///
    /// Returns `Ok(false)` without calling the backend or emitting an event
    /// when `key` is already absent.
    pub fn delete(&self, table: &str, key: &str) -> Result<bool, HarnessError> {
        const LOC: &str =
            "harness-storage-domain::facility::Domain::delete (storage-domain/src/domain.ts:338-348)";
        if key.len() > MAX_RECORD_KEY_BYTES {
            return Err(HarnessError::new(
                ErrorCode::InvalidInput,
                format!("record key with len <= {MAX_RECORD_KEY_BYTES}"),
                format!("key_len={}", key.len()),
                LOC,
                "bound record key length within MAX_RECORD_KEY_BYTES",
            ));
        }

        let event = {
            let mut inner = self
                .state
                .inner
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            self.assert_writable(&inner, LOC)?;
            let exists = self.table_ref(&inner, table, LOC)?.contains_key(key);
            if !exists {
                return Ok(false);
            }

            let write_res = {
                let unit = inner.unit.as_mut().ok_or_else(|| self.closed_error(LOC))?;
                catch_unwind(AssertUnwindSafe(|| unit.delete_record(table, key))).map_err(|_| {
                    HarnessError::new(
                        ErrorCode::EffectFailed,
                        "non-panicking DomainUnit::delete_record",
                        format!("domain='{}', table='{}', unit_panicked=true", self.state.name, table),
                        LOC,
                        "fix the DomainUnit implementation so delete_record returns Result instead of panicking",
                    )
                })?
            };
            if let Err(err) = write_res {
                if is_unknown_state_error(&err) {
                    inner.failure = Some(err.clone());
                }
                return Err(err);
            }

            if let Some(records) = inner.tables.get_mut(table) {
                records.remove(key);
            }
            DomainChanged::Deleted {
                domain: self.state.name.clone(),
                table: table.to_owned(),
                key: key.to_owned(),
            }
        };

        self.emit_changed(&event);
        Ok(true)
    }

    /// Durably delete several records in one batch (`domain.ts:350-366`).
    ///
    /// Deduplicates `keys`, ignores absent keys, commits the batch to the unit
    /// before mutating memory, updates all removed keys in memory before the
    /// first listener runs, and returns the count of actually deleted records.
    pub fn delete_many<S: AsRef<str>>(
        &self,
        table: &str,
        keys: &[S],
    ) -> Result<usize, HarnessError> {
        const LOC: &str =
            "harness-storage-domain::facility::Domain::delete_many (storage-domain/src/domain.ts:350-366)";
        if keys.len() > MAX_TOTAL_RECORDS {
            return Err(HarnessError::new(
                ErrorCode::InvalidInput,
                format!("delete_many batch size <= {MAX_TOTAL_RECORDS}"),
                format!("keys_len={}", keys.len()),
                LOC,
                "split large deletions into smaller batches",
            ));
        }
        for key in keys {
            let k = key.as_ref();
            if k.len() > MAX_RECORD_KEY_BYTES {
                return Err(HarnessError::new(
                    ErrorCode::InvalidInput,
                    format!("record key with len <= {MAX_RECORD_KEY_BYTES}"),
                    format!("key_len={}", k.len()),
                    LOC,
                    "bound record key length within MAX_RECORD_KEY_BYTES",
                ));
            }
        }

        let events = {
            let mut inner = self
                .state
                .inner
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            self.assert_writable(&inner, LOC)?;

            let present: Vec<String> = {
                let records = self.table_ref(&inner, table, LOC)?;
                let mut seen = BTreeSet::new();
                let mut out = Vec::new();
                for raw in keys {
                    let k = raw.as_ref();
                    if seen.insert(k) && records.contains_key(k) {
                        out.push(k.to_owned());
                    }
                }
                out
            };

            if present.is_empty() {
                return Ok(0);
            }

            let write_res = {
                let unit = inner.unit.as_mut().ok_or_else(|| self.closed_error(LOC))?;
                catch_unwind(AssertUnwindSafe(|| unit.delete_records(table, &present))).map_err(
                    |_| {
                        HarnessError::new(
                            ErrorCode::EffectFailed,
                            "non-panicking DomainUnit::delete_records",
                            format!("domain='{}', table='{}', unit_panicked=true", self.state.name, table),
                            LOC,
                            "fix the DomainUnit implementation so delete_records returns Result instead of panicking",
                        )
                    },
                )?
            };
            if let Err(err) = write_res {
                if is_unknown_state_error(&err) {
                    inner.failure = Some(err.clone());
                }
                return Err(err);
            }

            // Memory reaches committed batch state before any listener runs (`domain.ts:363-366`).
            if let Some(records) = inner.tables.get_mut(table) {
                for key in &present {
                    records.remove(key);
                }
            }

            present
                .into_iter()
                .map(|key| DomainChanged::Deleted {
                    domain: self.state.name.clone(),
                    table: table.to_owned(),
                    key,
                })
                .collect::<Vec<_>>()
        };

        let removed = events.len();
        for event in &events {
            self.emit_changed(event);
        }
        Ok(removed)
    }

    /// Atomic read-modify-write for an existing record (`domain.ts:368-383`).
    ///
    /// Missing keys fail with [`DomainErrorCode::MissingKey`]. A panic inside
    /// `f` is isolated without poisoning the domain lock or mutating storage.
    pub fn update<F>(&self, table: &str, key: &str, f: F) -> Result<JsonValue, HarnessError>
    where
        F: FnOnce(&JsonValue) -> JsonValue,
    {
        const LOC: &str =
            "harness-storage-domain::facility::Domain::update (storage-domain/src/domain.ts:368-383)";
        validate_record_key(key, LOC)?;

        let (next_value, event) = {
            let mut inner = self
                .state
                .inner
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            self.assert_writable(&inner, LOC)?;
            let current = {
                let records = self.table_ref(&inner, table, LOC)?;
                records.get(key).cloned().ok_or_else(|| {
                    DomainError::new(
                        DomainErrorCode::MissingKey,
                        format!(
                            "domain '{}' table '{}' has no record to update",
                            self.state.name, table
                        ),
                        LOC,
                        "insert the record with put() before calling update()",
                    )
                    .into_harness_error()
                })?
            };

            let next = catch_unwind(AssertUnwindSafe(|| f(&current))).map_err(|_| {
                HarnessError::new(
                    ErrorCode::EffectFailed,
                    "pure non-panicking transform in Domain::update",
                    format!(
                        "domain='{}', table='{}', transform_panicked=true",
                        self.state.name, table
                    ),
                    LOC,
                    "fix the update transform closure so it cannot panic",
                )
            })?;

            let write_res = {
                let unit = inner.unit.as_mut().ok_or_else(|| self.closed_error(LOC))?;
                let val = next.clone();
                catch_unwind(AssertUnwindSafe(|| unit.put_record(table, key, val))).map_err(
                    |_| {
                        HarnessError::new(
                            ErrorCode::EffectFailed,
                            "non-panicking DomainUnit::put_record",
                            format!("domain='{}', table='{}', unit_panicked=true", self.state.name, table),
                            LOC,
                            "fix the DomainUnit implementation so put_record returns Result instead of panicking",
                        )
                    },
                )?
            };
            if let Err(err) = write_res {
                if is_unknown_state_error(&err) {
                    inner.failure = Some(err.clone());
                }
                return Err(err);
            }

            if let Some(records) = inner.tables.get_mut(table) {
                records.insert(key.to_owned(), next.clone());
            }

            let event = DomainChanged::Put {
                domain: self.state.name.clone(),
                table: table.to_owned(),
                key: key.to_owned(),
                value: next.clone(),
            };
            (next, event)
        };

        self.emit_changed(&event);
        Ok(next_value)
    }

    /// Read the domain's global singleton value from memory (`domain.ts:208-211`).
    pub fn get_global(&self) -> Result<JsonValue, HarnessError> {
        const LOC: &str =
            "harness-storage-domain::facility::Domain::get_global (storage-domain/src/domain.ts:208-211)";
        if !self.state.has_global {
            return Err(HarnessError::new(
                ErrorCode::InvalidInput,
                format!("domain '{}' with declared global singleton", self.state.name),
                "has_global=false",
                LOC,
                "declare global in DomainSpec before reading global state",
            ));
        }
        let inner = self
            .state
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        self.assert_readable(&inner, LOC)?;
        inner.global_value.clone().ok_or_else(|| {
            HarnessError::new(
                ErrorCode::InvalidState,
                "initialized global singleton value",
                "global_value=none",
                LOC,
                "reopen the domain with a valid DomainGlobalSpec",
            )
        })
    }

    /// Durably replace the domain's global singleton (`domain.ts:212-216`).
    pub fn set_global(&self, value: JsonValue) -> Result<(), HarnessError> {
        const LOC: &str =
            "harness-storage-domain::facility::Domain::set_global (storage-domain/src/domain.ts:212-216)";
        if !self.state.has_global {
            return Err(HarnessError::new(
                ErrorCode::InvalidInput,
                format!("domain '{}' with declared global singleton", self.state.name),
                "has_global=false",
                LOC,
                "declare global in DomainSpec before writing global state",
            ));
        }

        let event = {
            let mut inner = self
                .state
                .inner
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            self.assert_writable(&inner, LOC)?;

            let write_res = {
                let unit = inner.unit.as_mut().ok_or_else(|| self.closed_error(LOC))?;
                let val = value.clone();
                catch_unwind(AssertUnwindSafe(|| unit.set_global(val))).map_err(|_| {
                    HarnessError::new(
                        ErrorCode::EffectFailed,
                        "non-panicking DomainUnit::set_global",
                        format!("domain='{}', unit_panicked=true", self.state.name),
                        LOC,
                        "fix the DomainUnit implementation so set_global returns Result instead of panicking",
                    )
                })?
            };
            if let Err(err) = write_res {
                if is_unknown_state_error(&err) {
                    inner.failure = Some(err.clone());
                }
                return Err(err);
            }

            inner.global_value = Some(value.clone());
            DomainChanged::Put {
                domain: self.state.name.clone(),
                table: String::new(),
                key: String::new(),
                value,
            }
        };

        self.emit_changed(&event);
        Ok(())
    }

    /// Register a post-commit change listener on this domain
    /// (`storage-domain/src/events.ts:46`, `domain.ts:266-277`).
    ///
    /// Bounded by [`MAX_CHANGED_LISTENERS`]. Listener errors and panics are
    /// contained and never roll back committed writes.
    pub fn on_changed<F>(&self, listener: F) -> Result<DomainListenerGuard, HarnessError>
    where
        F: Fn(&DomainChanged) -> Result<(), HarnessError> + Send + Sync + 'static,
    {
        const LOC: &str =
            "harness-storage-domain::facility::Domain::on_changed (storage-domain/src/events.ts:46)";
        {
            let inner = self
                .state
                .inner
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if inner.closed {
                return Err(self.closed_error(LOC));
            }
        }
        let mut reg = self
            .state
            .listeners
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let token = reg.register(Arc::new(listener), LOC)?;
        Ok(DomainListenerGuard {
            registry: Arc::downgrade(&self.state.listeners),
            token,
            disposed: false,
        })
    }

    /// Idempotently close this domain: mark terminal closed, close the
    /// underlying [`DomainUnit`], clear domain listeners, and invoke the
    /// facility's `on_closed` hook to release the domain name reservation
    /// (`domain.ts:248-259`, `index.ts:161-167`).
    pub fn shutdown(&self) {
        let unit = {
            let mut inner = self
                .state
                .inner
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if inner.closed {
                return;
            }
            inner.closed = true;
            inner.tables.clear();
            inner.global_value = None;
            inner.unit.take()
        };

        // Close unit outside locks so backend/unit teardown cannot deadlock.
        if let Some(unit) = unit {
            let _ = catch_unwind(AssertUnwindSafe(move || {
                unit.close();
            }));
        }

        {
            let mut reg = self
                .state
                .listeners
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            reg.clear();
        }

        let hook = {
            let mut on_closed = self
                .state
                .on_closed
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            on_closed.take()
        };
        if let Some(cb) = hook {
            cb();
        }
    }

    /// Explicitly close this domain handle, consuming `self` (Invariant #4;
    /// `upstream/blood-guide/ownership.txt:39-48`).
    ///
    /// Idempotent when multiple clones exist: the first close tears down the
    /// underlying unit and frees the facility reservation; subsequent closes
    /// are no-ops.
    pub fn close(self) {
        self.shutdown();
    }

    fn emit_changed(&self, change: &DomainChanged) {
        dispatch_changed(&self.state.listeners, change);
        dispatch_changed(&self.state.facility_listeners, change);
    }

    fn closed_error(&self, location: &'static str) -> HarnessError {
        DomainError::new(
            DomainErrorCode::Closed,
            format!("domain '{}' is closed", self.state.name),
            location,
            "reopen the domain through DomainFacility::open before reading or writing",
        )
        .into_harness_error()
    }

    fn assert_readable(&self, inner: &DomainInner, location: &'static str) -> Result<(), HarnessError> {
        // Close wins (`domain.ts:294`).
        if inner.closed {
            return Err(self.closed_error(location));
        }
        if let Some(failure) = &inner.failure {
            return Err(failure.clone());
        }
        Ok(())
    }

    fn assert_writable(&self, inner: &DomainInner, location: &'static str) -> Result<(), HarnessError> {
        if inner.closed {
            return Err(self.closed_error(location));
        }
        if let Some(failure) = &inner.failure {
            return Err(failure.clone());
        }
        Ok(())
    }

    fn table_ref<'a>(
        &self,
        inner: &'a DomainInner,
        table: &str,
        location: &'static str,
    ) -> Result<&'a BTreeMap<String, JsonValue>, HarnessError> {
        inner.tables.get(table).ok_or_else(|| {
            HarnessError::new(
                ErrorCode::NotFound,
                format!("declared table in domain '{}'", self.state.name),
                format!("undeclared_table_len={}", table.len()),
                location,
                "declare the table in DomainSpec.tables before reading or writing it",
            )
        })
    }
}

fn checked_total_records(
    tables: &BTreeMap<String, BTreeMap<String, JsonValue>>,
    location: &'static str,
) -> Result<usize, HarnessError> {
    let mut total = 0usize;
    for records in tables.values() {
        total = total.checked_add(records.len()).ok_or_else(|| {
            HarnessError::new(
                ErrorCode::InvalidState,
                format!("total records <= {MAX_TOTAL_RECORDS}"),
                "total_records=overflow",
                location,
                "reduce total record count within MAX_TOTAL_RECORDS",
            )
        })?;
    }
    Ok(total)
}

// ---------------------------------------------------------------------------
// DomainFacility (`storage-domain/src/index.ts:73-237`)
// ---------------------------------------------------------------------------

struct FacilityInner {
    closed: bool,
    reserved: BTreeSet<String>,
    domains: BTreeMap<String, Domain>,
}

struct ReservationGuard {
    inner: Arc<Mutex<FacilityInner>>,
    name: String,
    active: bool,
}

impl ReservationGuard {
    fn disarm(&mut self) {
        self.active = false;
    }
}

impl Drop for ReservationGuard {
    fn drop(&mut self) {
        if self.active {
            let mut state = self
                .inner
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            state.reserved.remove(&self.name);
        }
    }
}

/// Mounted domain data-form facility (`storage-domain/src/index.ts:73-200`).
///
/// Opens declared domains over routed backend units, enforces single-open per
/// domain name via a reservation set, and exposes diagnostic lookup and
/// teardown. Performs zero direct I/O (`declared_caps() == []`).
///
/// `Debug` reports config summary, open domain count, listener count, and
/// closed state only — never record values or keys.
#[must_use = "DomainFacility must be explicitly closed via close(self), shutdown(), or Cordis fiber disposal"]
pub struct DomainFacility {
    config: DomainFacilityConfig,
    opener: DomainUnitOpener,
    inner: Arc<Mutex<FacilityInner>>,
    listeners: Arc<Mutex<ListenerRegistry>>,
}

impl fmt::Debug for DomainFacility {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (closed, open_domains_len, reserved_len) = {
            let state = self
                .inner
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            (state.closed, state.domains.len(), state.reserved.len())
        };
        let listeners_len = {
            let reg = self
                .listeners
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            reg.len()
        };
        f.debug_struct("DomainFacility")
            .field("backend", &self.config.backend)
            .field("routes_len", &self.config.routes.len())
            .field("open_domains_len", &open_domains_len)
            .field("reserved_len", &reserved_len)
            .field("listeners_len", &listeners_len)
            .field("closed", &closed)
            .finish()
    }
}

impl Service for DomainFacility {
    fn name(&self) -> &str {
        STORAGE_DOMAIN_SERVICE_NAME
    }

    fn check(&self) -> bool {
        !self.is_closed()
    }
}

impl DomainFacility {
    /// Construct a [`DomainFacility`] from a validated [`DomainFacilityConfig`]
    /// and an explicitly injected [`DomainUnitOpener`]
    /// (`storage-domain/src/index.ts:81-84`).
    pub fn new<F>(config: DomainFacilityConfig, opener: F) -> Result<Self, HarnessError>
    where
        F: Fn(&str, KvUnitDescriptor) -> Result<Box<dyn DomainUnit>, HarnessError>
            + Send
            + Sync
            + 'static,
    {
        config.validate()?;
        Ok(Self {
            config,
            opener: Arc::new(opener),
            inner: Arc::new(Mutex::new(FacilityInner {
                closed: false,
                reserved: BTreeSet::new(),
                domains: BTreeMap::new(),
            })),
            listeners: Arc::new(Mutex::new(ListenerRegistry::new())),
        })
    }

    /// Borrow the facility's routing configuration.
    pub fn config(&self) -> &DomainFacilityConfig {
        &self.config
    }

    /// Build a Cordis [`FnPlugin`] for `storage-domain`
    /// (`storage-domain/src/index.ts:42-43,210-237`).
    ///
    /// - `name`: [`STORAGE_DOMAIN_PLUGIN_NAME`] (`"storage-domain"`)
    /// - `inject`: required `["storage"]` + `facility.config().backend_service_keys()`
    ///   (deterministic deduplicated `storage.backend.{name}` projection, `index.ts:217-221`)
    /// - `provide`: `[STORAGE_DOMAIN_SERVICE_NAME]` (`["storageDomain"]`)
    /// - `declared_caps`: `[]` (zero direct I/O, Invariant #2)
    /// - `apply`: locates [`StorageService`], mounts `'domain'` inside
    ///   `ctx.effect` (dispose closes leftover domains via `close_all()` BEFORE
    ///   calling `guard.unmount()`, `index.ts:229-233`), and provides
    ///   `'storageDomain'` via `ctx.provide_arc` (`index.ts:235`).
    /// - On `duplicate-mount`, mounting fails before registering the disposer,
    ///   leaving the first mounted facility intact and **not** closing the
    ///   failing plugin's `facility`.
    pub fn plugin(facility: Arc<Self>) -> FnPlugin {
        let mut inject_names = Vec::with_capacity(
            facility
                .config
                .routes
                .len()
                .saturating_add(2),
        );
        inject_names.push(STORAGE_SERVICE_NAME.to_owned());
        inject_names.extend(facility.config.backend_service_keys());

        let apply_facility = Arc::clone(&facility);
        FnPlugin::new(STORAGE_DOMAIN_PLUGIN_NAME, move |ctx| {
            const LOC: &str =
                "harness-storage-domain::facility::DomainFacility::plugin (storage-domain/src/index.ts:210-237)";
            if apply_facility.is_closed() {
                return Err(DomainError::new(
                    DomainErrorCode::Closed,
                    "cannot mount closed DomainFacility",
                    LOC,
                    "construct a fresh DomainFacility before mounting the storage-domain plugin",
                )
                .into_harness_error());
            }

            let hub = ctx.locate::<StorageService>(STORAGE_SERVICE_NAME)?;
            let effect_facility = Arc::clone(&apply_facility);
            let _ = ctx.effect("storage-domain:form", move |scope| {
                let guard = hub
                    .mount_form(DOMAIN_FORM_NAME, Arc::clone(&effect_facility))
                    .map_err(StorageHubError::into_harness_error)?;
                let dispose_facility = Arc::clone(&effect_facility);
                scope.defer("storage-domain:close-and-unmount", move || {
                    // `index.ts:229-233`: close leftover domains BEFORE unmounting.
                    dispose_facility.close_all();
                    guard.unmount();
                    Ok(())
                });
                Ok(())
            })?;

            let _ = ctx.provide_arc(STORAGE_DOMAIN_SERVICE_NAME, Arc::clone(&apply_facility))?;
            Ok(())
        })
        .with_inject(Inject::required(inject_names))
        .with_provide([STORAGE_DOMAIN_SERVICE_NAME])
        .with_declared_caps(declared_caps())
    }

    /// Open one declared domain without a custom record/global validator
    /// (`storage-domain/src/index.ts:112-176`).
    pub fn open(&self, spec: DomainSpec) -> Result<Domain, HarnessError> {
        self.open_internal(spec, None)
    }

    /// Open one declared domain with an optional injected [`DomainValidator`]
    /// (`storage-domain/src/index.ts:112-176`).
    ///
    /// When `validator` rejects a stored table record and
    /// `spec.invalid_records == Some(InvalidRecordsPolicy::BackupAndSkip)`,
    /// calls `unit.backup_record(table, key)`; if supported (`Ok(Some(_))`),
    /// skips the bad record and continues opening; otherwise fails loud with
    /// `invalid-record`, closes the unit, and releases the reservation.
    /// Global validation failures always reject (`spec.ts:65`, `index.ts:159`).
    pub fn open_with_validator(
        &self,
        spec: DomainSpec,
        validator: &dyn DomainValidator,
    ) -> Result<Domain, HarnessError> {
        self.open_internal(spec, Some(validator))
    }

    fn open_internal(
        &self,
        spec: DomainSpec,
        validator: Option<&dyn DomainValidator>,
    ) -> Result<Domain, HarnessError> {
        const LOC: &str =
            "harness-storage-domain::facility::DomainFacility::open (storage-domain/src/index.ts:112-176)";
        let spec = define_domain(spec)?;

        // Reserve domain name atomically while checking closed state and Bar v2 limit.
        {
            let mut state = self
                .inner
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if state.closed {
                return Err(DomainError::new(
                    DomainErrorCode::Closed,
                    format!("facility is closed; cannot open domain '{}'", spec.name),
                    LOC,
                    "open domains only on an active DomainFacility before shutdown",
                )
                .into_harness_error());
            }
            if state.reserved.contains(&spec.name) {
                return Err(DomainError::new(
                    DomainErrorCode::AlreadyOpen,
                    format!("domain '{}' is already open", spec.name),
                    LOC,
                    "close the existing Domain handle before reopening the same domain",
                )
                .into_harness_error());
            }
            if state.reserved.len() >= MAX_OPEN_DOMAINS {
                return Err(HarnessError::new(
                    ErrorCode::InvalidState,
                    format!("open domain count < {MAX_OPEN_DOMAINS}"),
                    format!("open_domains={}", state.reserved.len()),
                    LOC,
                    "close unused domains before opening more",
                ));
            }
            state.reserved.insert(spec.name.clone());
        }

        let mut reservation = ReservationGuard {
            inner: Arc::clone(&self.inner),
            name: spec.name.clone(),
            active: true,
        };

        let backend_name = self.config.route_for(&spec.name);
        let descriptor = descriptor_of(&spec);
        let opener = Arc::clone(&self.opener);
        let open_res = catch_unwind(AssertUnwindSafe(move || opener(backend_name, descriptor)))
            .map_err(|_| {
                HarnessError::new(
                    ErrorCode::EffectFailed,
                    "non-panicking DomainUnitOpener",
                    format!("domain='{}', opener_panicked=true", spec.name),
                    LOC,
                    "fix the injected DomainUnitOpener so it returns Result instead of panicking",
                )
            })?;
        let mut unit = open_res?;

        // Once unit is open, any failure MUST close it before returning (`index.ts:168-175`).
        let loaded = catch_unwind(AssertUnwindSafe(|| {
            load_and_project_unit(&spec, unit.as_mut(), validator, LOC)
        }))
        .unwrap_or_else(|_| {
            Err(HarnessError::new(
                ErrorCode::EffectFailed,
                "non-panicking DomainUnit::load_all / backup_record",
                format!("domain='{}', unit_panicked=true", spec.name),
                LOC,
                "fix the DomainUnit implementation so load_all and backup_record do not panic",
            ))
        });
        let (tables, global_value) = match loaded {
            Ok(pair) => pair,
            Err(err) => {
                let _ = catch_unwind(AssertUnwindSafe(move || {
                    unit.close();
                }));
                return Err(err);
            }
        };

        let table_names: Vec<String> = tables.keys().cloned().collect();

        let weak_inner = Arc::downgrade(&self.inner);
        let domain_name_for_hook = spec.name.clone();
        let on_closed: Box<dyn FnOnce() + Send> = Box::new(move || {
            if let Some(inner) = weak_inner.upgrade() {
                let mut state = inner
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                state.domains.remove(&domain_name_for_hook);
                state.reserved.remove(&domain_name_for_hook);
            }
        });

        let domain = Domain {
            state: Arc::new(DomainState {
                name: spec.name.clone(),
                has_global: spec.global.is_some(),
                table_names,
                inner: Mutex::new(DomainInner {
                    tables,
                    global_value,
                    unit: Some(unit),
                    failure: None,
                    closed: false,
                }),
                listeners: Arc::new(Mutex::new(ListenerRegistry::new())),
                facility_listeners: Arc::clone(&self.listeners),
                on_closed: Mutex::new(Some(on_closed)),
            }),
        };

        // Re-check closed state before publishing the newly opened domain.
        {
            let mut state = self
                .inner
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if state.closed {
                drop(state);
                domain.shutdown();
                return Err(DomainError::new(
                    DomainErrorCode::Closed,
                    format!("facility closed while opening domain '{}'", spec.name),
                    LOC,
                    "do not open domains concurrently with DomainFacility::shutdown",
                )
                .into_harness_error());
            }
            state.domains.insert(spec.name.clone(), domain.clone());
            reservation.disarm();
        }

        Ok(domain)
    }

    /// Look up an open domain by name (`storage-domain/src/index.ts:183-185`).
    pub fn get(&self, name: &str) -> Option<Domain> {
        if !is_valid_unit_name(name) {
            return None;
        }
        let state = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        state.domains.get(name).cloned()
    }

    /// Snapshot of currently open domain names in deterministic sorted order.
    pub fn open_names(&self) -> Vec<String> {
        let state = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        state.domains.keys().cloned().collect()
    }

    /// Number of currently open domains.
    pub fn open_count(&self) -> usize {
        let state = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        state.domains.len()
    }

    /// Whether [`Self::shutdown`] has closed this facility.
    pub fn is_closed(&self) -> bool {
        let state = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        state.closed
    }

    /// Register a post-commit change listener observing all domains opened on
    /// this facility (`storage-domain/src/events.ts:46`).
    ///
    /// Bounded by [`MAX_CHANGED_LISTENERS`]. Listener errors and panics are
    /// contained and never roll back committed writes.
    pub fn on_changed<F>(&self, listener: F) -> Result<DomainListenerGuard, HarnessError>
    where
        F: Fn(&DomainChanged) -> Result<(), HarnessError> + Send + Sync + 'static,
    {
        const LOC: &str =
            "harness-storage-domain::facility::DomainFacility::on_changed (storage-domain/src/events.ts:46)";
        if self.is_closed() {
            return Err(DomainError::new(
                DomainErrorCode::Closed,
                "cannot register listener on closed DomainFacility",
                LOC,
                "register listeners only while DomainFacility is open",
            )
            .into_harness_error());
        }
        let mut reg = self
            .listeners
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let token = reg.register(Arc::new(listener), LOC)?;
        Ok(DomainListenerGuard {
            registry: Arc::downgrade(&self.listeners),
            token,
            disposed: false,
        })
    }

    /// Close every domain currently open on this facility and release their
    /// reservations (`storage-domain/src/index.ts:192-200`). Idempotent.
    pub fn close_all(&self) {
        // Snapshot open domains first so closing does not deadlock on `on_closed`.
        let open_domains: Vec<Domain> = {
            let state = self
                .inner
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            state.domains.values().cloned().collect()
        };
        for domain in open_domains {
            domain.shutdown();
        }
    }

    /// Idempotently shut down this facility: mark terminal closed so future
    /// [`Self::open`] calls reject with `closed`, close all open domains, and
    /// clear facility listeners.
    pub fn shutdown(&self) {
        {
            let mut state = self
                .inner
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            state.closed = true;
        }
        self.close_all();
        {
            let mut reg = self
                .listeners
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            reg.clear();
        }
    }

    /// Explicitly close this facility, consuming `self` (Invariant #4;
    /// `upstream/blood-guide/ownership.txt:39-48`).
    pub fn close(self) {
        self.shutdown();
    }
}

type LoadedDomainData = (BTreeMap<String, BTreeMap<String, JsonValue>>, Option<JsonValue>);

fn load_and_project_unit(
    spec: &DomainSpec,
    unit: &mut dyn DomainUnit,
    validator: Option<&dyn DomainValidator>,
    location: &'static str,
) -> Result<LoadedDomainData, HarnessError> {
    let mut snapshot = unit.load_all()?;

    let mut tables: BTreeMap<String, BTreeMap<String, JsonValue>> = BTreeMap::new();
    let mut total_records = 0usize;

    // Only keep tables declared by `spec.tables` (`index.ts:128-153`).
    // Undeclared tables present in `snapshot.tables` are ignored.
    for table in &spec.tables {
        let raw_records = snapshot.tables.remove(table).unwrap_or_default();
        let mut records = BTreeMap::new();
        for (key, raw_value) in raw_records {
            if key.is_empty() || key.len() > MAX_RECORD_KEY_BYTES {
                return Err(HarnessError::new(
                    ErrorCode::CorruptLog,
                    format!("stored record key with len in 1..={MAX_RECORD_KEY_BYTES}"),
                    format!("domain='{}', table='{}', key_len={}", spec.name, table, key.len()),
                    location,
                    "repair or remove the stored record with an invalid key",
                ));
            }

            let parsed = match validator {
                None => raw_value,
                Some(v) => {
                    let check = catch_unwind(AssertUnwindSafe(|| {
                        v.validate_record(table, &key, raw_value)
                    }));
                    let validated = match check {
                        Ok(Ok(val)) => Ok(val),
                        Ok(Err(_)) | Err(_) => Err(DomainError::invalid_record(
                            format!(
                                "domain '{}': stored record in table '{}' failed validation",
                                spec.name, table
                            ),
                            InvalidRecordDetail::new(table.as_str(), key.as_str())?,
                            location,
                            "repair the invalid stored record or use backup-and-skip on a per-record backend",
                        )
                        .into_harness_error()),
                    };
                    match validated {
                        Ok(val) => val,
                        Err(invalid_err) => {
                            if spec.invalid_records == Some(InvalidRecordsPolicy::BackupAndSkip) {
                                if let Some(_moved) = unit.backup_record(table, &key)? {
                                    continue;
                                }
                            }
                            return Err(invalid_err);
                        }
                    }
                }
            };

            total_records = total_records.checked_add(1).ok_or_else(|| {
                HarnessError::new(
                    ErrorCode::InvalidState,
                    format!("total records <= {MAX_TOTAL_RECORDS}"),
                    "total_records=overflow",
                    location,
                    "compact the unit so total records fit within MAX_TOTAL_RECORDS",
                )
            })?;
            if total_records > MAX_TOTAL_RECORDS {
                return Err(HarnessError::new(
                    ErrorCode::InvalidState,
                    format!("total records <= {MAX_TOTAL_RECORDS}"),
                    format!("total_records={total_records}"),
                    location,
                    "compact the unit so total records fit within MAX_TOTAL_RECORDS",
                ));
            }

            records.insert(key, parsed);
        }
        tables.insert(table.clone(), records);
    }

    // Global slot (`index.ts:154-160`): `None` or `JsonValue::Null` means never
    // written -> serve `initial` without materializing. Global validation
    // failures ALWAYS reject (`spec.ts:65`).
    let global_value = match &spec.global {
        None => None,
        Some(global_spec) => match snapshot.global {
            None | Some(JsonValue::Null) => Some(global_spec.initial.clone()),
            Some(raw_global) => match validator {
                None => Some(raw_global),
                Some(v) => {
                    let check =
                        catch_unwind(AssertUnwindSafe(|| v.validate_global(raw_global)));
                    match check {
                        Ok(Ok(val)) => Some(val),
                        Ok(Err(_)) | Err(_) => {
                            return Err(DomainError::invalid_record(
                                format!(
                                    "domain '{}': stored global failed validation",
                                    spec.name
                                ),
                                InvalidRecordDetail::global(),
                                location,
                                "repair or reset the stored global singleton document",
                            )
                            .into_harness_error());
                        }
                    }
                }
            },
        },
    };

    Ok((tables, global_value))
}
