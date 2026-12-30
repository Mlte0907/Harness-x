//! Cordis `CredentialsService`, typed `reference-updated` / `record-updated`
//! events, contained fan-out, pre-write disk reconcile, and watcher external
//! edit diffing.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/credentials/credentials/src/types.ts:77-101`
//!     (`credentials/reference-updated`, `credentials/record-updated` Cordis
//!     event declarations with disjoint `CredentialRef` / `CredentialKey` payloads)
//!   - `upstream/dsh/packages/credentials/credentials/src/index.ts:150-154,196-341`
//!     (`Context.credentials`, `CredentialProvider` abstract surface,
//!     `notifyUpdated`, `notifyRecordUpdated`, `fanOut` contained listener
//!     failure isolation)
//!   - `upstream/dsh/packages/credentials/credentials-local/src/index.ts:606-618`
//!     (`sameJsonValue`: object key-order independent, JS numeric equivalence
//!     `1 == 1.0` and `-0 == 0`)
//!   - `upstream/dsh/packages/credentials/credentials-local/src/index.ts:632-740`
//!     (`LocalCredentialProvider` with no `inject` dependencies, `Service.init`
//!     watcher setup + ready reconcile + dispose quiesce)
//!   - `upstream/dsh/packages/credentials/credentials-local/src/index.ts:760-895`
//!     (`set`/`unset`/`modifyRecord`/`deleteRecord` disposal rejection, pre-write
//!     `reconcileFromDisk`, no-op suppression on absent delete / `mutate -> None`,
//!     post-commit snapshot update followed by fan-out)
//!   - `upstream/dsh/packages/credentials/credentials-local/src/index.ts:897-1031`
//!     (`loadInitial` fail-closed on invalid document / ENOENT = empty +
//!     one-shot `migrateFlatDocument` under writer lock, `refresh` keep
//!     last-good on error without migrating, `reconcileFromDisk`
//!     refs-before-records diffing, `changedRefs` / `changedRecords`)
//!   - Precedent Cordis plugin assembly: `crates/harness-settings-forms/src/lib.rs:357-445`
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/packages.txt:27-30` & `AGENTS.md` §4 Invariant #2
//!     (`declared_caps() == [Cap::Fs]`; plugin requires explicit `Cap::Fs` Grant;
//!     zero new third-party dependencies)
//!   - `upstream/blood-guide/effects.txt:5-23` & Invariant #3 (explicit
//!     `CredentialsFileStore` and `env_fallback` injection; zero ambient `env`,
//!     `cwd`, or clock reads)
//!   - `upstream/blood-guide/ownership.txt:39-48` & Invariant #4 (`#[must_use]`
//!     consuming [`CredentialsService::close`] and [`ListenerGuard::dispose`];
//!     idempotent [`CredentialsService::shutdown`] quiesces watcher and blocks
//!     all late events)
//!   - `upstream/blood-guide/style.txt:36-46` & `traps.txt:19-28` (closed
//!     `WatcherSlot` state enum, `MAX_EVENT_LISTENERS` DoS cap, checked
//!     arithmetic, zero `unwrap`/`expect`/`panic`/`unsafe`, one-way SHA-256
//!     entry fingerprints so secret plaintext never resides in snapshots,
//!     redacted `Debug`/errors)
//! - **Known differences** (`docs/tasks/M2-batch43.yaml` M2-094):
//!   - Synchronous API replaces async `LocalCredentialProvider` + promise
//!     `enqueue` chain; in-process writes and watcher reconciles serialize via
//!     an internal operation mutex, and cross-process consistency relies on the
//!     sibling writer lock + pre-write reconcile (narrow race between reconcile
//!     and lock acquisition is folded and backstopped by watcher diff).
//!   - Snapshot retains per-entry one-way SHA-256 fingerprints (`[u8; 32]`)
//!     rather than upstream plaintext `values`/`records` Maps; secret plaintext
//!     never stays resident in service memory. Fingerprints are unsalted and
//!     process-local (never persisted or exposed via any API): they exist only
//!     for change detection, not as a secure storage or verification mechanism.
//!   - Read methods delegate to [`CredentialsFileStore`] (fresh disk read per
//!     call, no stale cache window) and fail closed with
//!     [`CredentialsHostErrorCode::ServiceClosed`] after [`Self::shutdown`] /
//!     disposal (upstream reads in-memory cache after dispose; because we retain
//!     no secret cache, failing closed guarantees zero post-dispose filesystem
//!     I/O and aligns with `harness-settings-forms`).
//!   - External diff emits all `reference-updated` events before `record-updated`
//!     events (matching `index.ts:993-994`), sorted deterministically in `BTree`
//!     key order within each group (upstream uses JS `Set` insertion order).
//!   - `start_watch` reuses [`CredentialsFileStore::watch_shape`] polling +
//!     debounce as change trigger and ignores `ShapeWatchEvent::Error` (keeping
//!     last-good snapshot, matching upstream `refresh` warn semantics). Calling
//!     `start_watch` while a watcher is already active fails closed with
//!     [`CredentialsHostErrorCode::WatchAlreadyActive`].
//!   - Cordis `ctx.emit` runs synchronously with contained `Err` and panic
//!     isolation (Rust has no async listeners; mirrors upstream sync throw +
//!     async rejection containment).
//!   - `write_shape` / `reset_aside` remain store-level APIs not wrapped on
//!     `CredentialsService`; external modifications observed via watcher diff.
//!   - Dotenv fallback (`project-env`/`user-env`) is wired via optional
//!     [`harness_launch_environment::LaunchEnvironmentSnapshot`] injection
//!     ([`CredentialsService::new_with_launch_environment`] /
//!     [`CredentialsService::new_with_optional_launch_environment`]) or Cordis
//!     `launchEnvironment` context slot lookup when no snapshot was explicitly
//!     injected (`M2-batch50` M2-101); `env_fallback` remains supported with
//!     zero regression when no snapshot is present. Legacy flat-layout
//!     auto-migration runs once during [`CredentialsService::new`] /
//!     `new_with_launch_environment` / `new_with_optional_launch_environment`
//!     (`loadInitial` + locked re-read `migrateFlatDocument`, `M2-batch51`
//!     M2-102); watcher and pre-write reconciles never trigger migration.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::Path;
use std::sync::{Arc, Mutex, Weak};

use harness_config::ConfigValue;
use harness_cordis::{Context, Event, FnPlugin, Service};
use harness_credentials::{
    CredentialInfo, CredentialKey, CredentialRecordEntry, CredentialRecordInfo, CredentialRef,
    DEFAULT_GRANT_JSON_LIMITS, EVENT_RECORD_UPDATED, EVENT_REFERENCE_UPDATED,
};
use harness_credentials_local::{validate_credentials_document, CredentialsDocumentIssue};
use harness_launch_environment::{LaunchEnvironmentSnapshot, DSH_LAUNCH_ENVIRONMENT_KEY};
use harness_types::JsonValue;

use crate::error::{CredentialsHostError, CredentialsHostErrorCode};
use crate::records::{parse_record_from_config, CredentialRecord};
use crate::secret::{ResolvedSecret, SecretValue};
use crate::watch::{
    ContentFingerprint, Sha256Hasher, ShapeWatchEvent, ShapeWatchHandle, ShapeWatchOptions,
};
use crate::{
    declared_caps, parse_bytes_to_config_and_json, probe_raw_bytes, CredentialsFileStore,
};

/// Cordis service registration name (`credentials/src/index.ts:150-154,196-198`).
pub const CREDENTIALS_SERVICE_NAME: &str = "credentials";

/// Cordis event name for committed reference updates (`credentials/src/types.ts:88`).
pub const REFERENCE_UPDATED_EVENT: &str = EVENT_REFERENCE_UPDATED;

/// Cordis event name for committed record updates (`credentials/src/types.ts:100`).
pub const RECORD_UPDATED_EVENT: &str = EVENT_RECORD_UPDATED;

/// Bar v2 DoS cap on simultaneously registered service-internal listeners per
/// event channel (`reference-updated` and `record-updated` each capped at 256).
pub const MAX_EVENT_LISTENERS: usize = 256;

/// Cordis `credentials/reference-updated` event (`credentials/src/types.ts:77-88`).
///
/// Payload carries ONLY the admitted [`CredentialRef`] identifier — never the
/// secret value.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ReferenceUpdatedEvent;

impl Event for ReferenceUpdatedEvent {
    const NAME: &'static str = REFERENCE_UPDATED_EVENT;
    type Payload = CredentialRef;
    type Output = ();
}

/// Cordis `credentials/record-updated` event (`credentials/src/types.ts:90-100`).
///
/// Payload carries ONLY the admitted [`CredentialKey`] identifier — never the
/// secret payload. Key grammar is disjoint from [`ReferenceUpdatedEvent`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RecordUpdatedEvent;

impl Event for RecordUpdatedEvent {
    const NAME: &'static str = RECORD_UPDATED_EVENT;
    type Payload = CredentialKey;
    type Output = ();
}

/// One-way 32-byte SHA-256 fingerprint of a single ref value or canonical record.
type EntryFingerprint = [u8; 32];

type RefListenerFn = dyn Fn(&CredentialRef) + Send + Sync;
type RecordListenerFn = dyn Fn(&CredentialKey) + Send + Sync;

#[derive(Clone, Default, PartialEq, Eq)]
struct DocumentSnapshot {
    doc_fp: Option<ContentFingerprint>,
    refs: BTreeMap<CredentialRef, EntryFingerprint>,
    records: BTreeMap<CredentialKey, EntryFingerprint>,
}

impl DocumentSnapshot {
    fn empty() -> Self {
        Self::default()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ListenerChannel {
    Reference,
    Record,
}

/// Explicit consuming guard returned by [`CredentialsService::on_reference_updated`]
/// and [`CredentialsService::on_record_updated`] (Invariant #4).
///
/// Hold the guard while the listener should remain active; call [`Self::dispose`]
/// (or drop the guard) to unregister the listener so no further events reach it.
#[must_use = "ListenerGuard unregisters the listener when dropped; hold it while listening or call dispose(self)"]
pub struct ListenerGuard {
    inner: Weak<ServiceInner>,
    channel: ListenerChannel,
    id: u64,
    active: bool,
}

impl ListenerGuard {
    /// Explicitly unregister the associated listener (consuming `self`, Invariant #4).
    pub fn dispose(mut self) {
        self.unregister();
    }

    fn unregister(&mut self) {
        if !self.active {
            return;
        }
        self.active = false;
        if let Some(inner) = self.inner.upgrade() {
            let mut state = inner.lock_state();
            match self.channel {
                ListenerChannel::Reference => {
                    state.ref_listeners.remove(&self.id);
                }
                ListenerChannel::Record => {
                    state.record_listeners.remove(&self.id);
                }
            }
        }
    }
}

impl Drop for ListenerGuard {
    fn drop(&mut self) {
        self.unregister();
    }
}

impl fmt::Debug for ListenerGuard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ListenerGuard")
            .field("channel", &self.channel)
            .field("id", &self.id)
            .field("active", &self.active)
            .finish()
    }
}

enum WatcherSlot {
    Idle,
    Starting,
    Active(ShapeWatchHandle),
}

struct ServiceState {
    closed: bool,
    snapshot: DocumentSnapshot,
    next_listener_id: u64,
    ref_listeners: BTreeMap<u64, Arc<RefListenerFn>>,
    record_listeners: BTreeMap<u64, Arc<RecordListenerFn>>,
    cordis_ctx: Option<Context>,
}

struct ServiceInner {
    store: CredentialsFileStore,
    env_fallback: BTreeMap<String, String>,
    launch_env: Option<Arc<LaunchEnvironmentSnapshot>>,
    /// Serializes pre-write reconcile, write commits, and watcher reconciles
    /// against `snapshot` updates. Never held while invoking user listeners.
    op_lock: Mutex<()>,
    state: Mutex<ServiceState>,
    watcher: Mutex<WatcherSlot>,
}

impl ServiceInner {
    fn lock_op(&self) -> std::sync::MutexGuard<'_, ()> {
        self.op_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn lock_state(&self) -> std::sync::MutexGuard<'_, ServiceState> {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn lock_watcher(&self) -> std::sync::MutexGuard<'_, WatcherSlot> {
        self.watcher
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn is_closed(&self) -> bool {
        self.lock_state().closed
    }

    fn ensure_open(&self, location: &'static str) -> Result<(), CredentialsHostError> {
        if self.is_closed() {
            return Err(service_closed_err(location));
        }
        Ok(())
    }

    fn effective_launch_env(&self) -> Option<Arc<LaunchEnvironmentSnapshot>> {
        if let Some(ref injected) = self.launch_env {
            return Some(Arc::clone(injected));
        }
        let cordis_ctx = self.lock_state().cordis_ctx.clone();
        cordis_ctx.and_then(|ctx| {
            ctx.get::<LaunchEnvironmentSnapshot>(DSH_LAUNCH_ENVIRONMENT_KEY, false)
                .ok()
                .flatten()
        })
    }

    /// Reconcile on-disk state against the stored fingerprint snapshot.
    ///
    /// On error: preserves `last_good` snapshot untouched and returns `Err`.
    /// Callers pick policy: pre-write fails loud (`index.ts:966-970`), watcher
    /// silently preserves `last_good` (`index.ts:959-967`).
    ///
    /// Releases ALL locks before returning `(changed_refs, changed_records)`.
    fn reconcile_from_disk_collect(
        &self,
        location: &'static str,
    ) -> Result<(Vec<CredentialRef>, Vec<CredentialKey>), CredentialsHostError> {
        let _op_guard = self.lock_op();
        let current_fp = {
            let state = self.lock_state();
            if state.closed {
                return Err(service_closed_err(location));
            }
            state.snapshot.doc_fp
        };

        let SnapshotProbe::Updated(next_snapshot) =
            read_document_snapshot(&self.store, Some(current_fp), location)?
        else {
            return Ok((Vec::new(), Vec::new()));
        };

        let mut state = self.lock_state();
        if state.closed {
            return Err(service_closed_err(location));
        }
        let (changed_refs, changed_records) = diff_snapshots(&state.snapshot, &next_snapshot);
        state.snapshot = next_snapshot;
        Ok((changed_refs, changed_records))
    }

    /// Watcher reload policy (`index.ts:950-970`): errors keep `last_good`
    /// snapshot and emit zero events; valid changes emit `refs` then `records`.
    fn reconcile_from_disk_silent(&self) {
        const LOC: &str = "harness-credentials-local-host::CredentialsService::watcher_reconcile (credentials-local/src/index.ts:950-1031)";
        if self.is_closed() {
            return;
        }
        let Ok((changed_refs, changed_records)) = self.reconcile_from_disk_collect(LOC) else {
            return;
        };
        self.fan_out_batch(&changed_refs, &changed_records);
    }

    fn fan_out_batch(&self, refs: &[CredentialRef], records: &[CredentialKey]) {
        for reference in refs {
            self.fan_out_ref(reference);
        }
        for key in records {
            self.fan_out_record(key);
        }
    }

    /// Contained fan-out for `credentials/reference-updated` (`credentials/src/index.ts:292-341`).
    ///
    /// Never holds any internal lock while executing listener callbacks or
    /// Cordis `ctx.emit`. Every listener runs inside independent `catch_unwind`
    /// isolation so a panic or Cordis `Err` never blocks subsequent listeners,
    /// alters a committed write's `Ok` result, or echoes panic payloads.
    fn fan_out_ref(&self, reference: &CredentialRef) {
        let (listeners, cordis_ctx) = {
            let state = self.lock_state();
            if state.closed {
                return;
            }
            let listeners: Vec<Arc<RefListenerFn>> =
                state.ref_listeners.values().cloned().collect();
            (listeners, state.cordis_ctx.clone())
        };

        for listener in listeners {
            if self.is_closed() {
                return;
            }
            let _ = catch_unwind(AssertUnwindSafe(|| {
                listener(reference);
            }));
        }

        if self.is_closed() {
            return;
        }
        if let Some(ctx) = cordis_ctx {
            let _ = catch_unwind(AssertUnwindSafe(|| {
                let _ = ctx.emit::<ReferenceUpdatedEvent>(reference);
            }));
        }
    }

    /// Contained fan-out for `credentials/record-updated` (`credentials/src/index.ts:305-341`).
    fn fan_out_record(&self, key: &CredentialKey) {
        let (listeners, cordis_ctx) = {
            let state = self.lock_state();
            if state.closed {
                return;
            }
            let listeners: Vec<Arc<RecordListenerFn>> =
                state.record_listeners.values().cloned().collect();
            (listeners, state.cordis_ctx.clone())
        };

        for listener in listeners {
            if self.is_closed() {
                return;
            }
            let _ = catch_unwind(AssertUnwindSafe(|| {
                listener(key);
            }));
        }

        if self.is_closed() {
            return;
        }
        if let Some(ctx) = cordis_ctx {
            let _ = catch_unwind(AssertUnwindSafe(|| {
                let _ = ctx.emit::<RecordUpdatedEvent>(key);
            }));
        }
    }

    fn shutdown(&self) {
        {
            let mut state = self.lock_state();
            state.closed = true;
            state.cordis_ctx = None;
            state.ref_listeners.clear();
            state.record_listeners.clear();
        }
        let active_handle = {
            let mut slot = self.lock_watcher();
            match std::mem::replace(&mut *slot, WatcherSlot::Idle) {
                WatcherSlot::Active(handle) => Some(handle),
                WatcherSlot::Idle => None,
                WatcherSlot::Starting => {
                    // Restore Starting so concurrent `start_watch` observes
                    // `closed == true` once `watch_shape` returns and closes
                    // the freshly spawned handle itself.
                    *slot = WatcherSlot::Starting;
                    None
                }
            }
        };
        if let Some(handle) = active_handle {
            handle.close();
        }
    }
}

/// Cordis-mountable local credentials service providing the `CredentialProvider`
/// surface, committed `reference-updated` / `record-updated` event fan-out,
/// pre-write disk reconcile, and watcher external-edit diffing
/// (`credentials/src/index.ts:196-341`, `credentials-local/src/index.ts:632-1031`).
///
/// - Explicitly injected [`CredentialsFileStore`] and `env_fallback` table (no
///   ambient `env`, `cwd`, or clock reads).
/// - Snapshot retains ONLY per-entry one-way SHA-256 fingerprints — never
///   plaintext secrets or raw document text.
/// - Implements [`harness_cordis::Service`] (`name() == "credentials"`,
///   `check() == !is_closed()`).
/// - `Debug` prints only entry counts, listener counts, context-bound flag,
///   and `closed` state — never filesystem paths or secrets.
#[must_use = "CredentialsService must be explicitly closed via close(self) or shutdown()"]
pub struct CredentialsService {
    inner: Arc<ServiceInner>,
}

impl fmt::Debug for CredentialsService {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut ds = f.debug_struct("CredentialsService");
        match self.inner.state.lock() {
            Ok(state) => {
                ds.field("refs_count", &state.snapshot.refs.len())
                    .field("records_count", &state.snapshot.records.len())
                    .field("ref_listeners_count", &state.ref_listeners.len())
                    .field("record_listeners_count", &state.record_listeners.len())
                    .field("context_bound", &state.cordis_ctx.is_some())
                    .field("launch_env_injected", &self.inner.launch_env.is_some())
                    .field("closed", &state.closed);
            }
            Err(_) => {
                ds.field("lock_poisoned", &true);
            }
        }
        ds.finish()
    }
}

impl Service for CredentialsService {
    fn name(&self) -> &str {
        CREDENTIALS_SERVICE_NAME
    }

    fn check(&self) -> bool {
        !self.is_closed()
    }
}

impl CredentialsService {
    /// Construct a new [`CredentialsService`] from an explicitly injected
    /// [`CredentialsFileStore`] and `env_fallback` table, running synchronous
    /// `loadInitial` (`credentials-local/src/index.ts:901-917`).
    ///
    /// - Missing or empty/comment-only file produces an empty snapshot (`Ok`).
    /// - Invalid YAML/JSON, invalid entries, symlink target/parent, oversize
    ///   file, or Unix group/other permissions (`mode & 0o077 != 0`) fail
    ///   closed with a redacted structured error and consume `store.close()`.
    /// - Initial load emits zero events.
    pub fn new(
        store: CredentialsFileStore,
        env_fallback: BTreeMap<String, String>,
    ) -> Result<Self, CredentialsHostError> {
        Self::new_with_optional_launch_environment(store, env_fallback, None)
    }

    /// Construct a new [`CredentialsService`] with an explicitly injected
    /// immutable [`LaunchEnvironmentSnapshot`] (`file > env(process) >
    /// project-env > user-env`, `credentials-local/src/index.ts:671-687,739-758`).
    pub fn new_with_launch_environment(
        store: CredentialsFileStore,
        launch_env: Arc<LaunchEnvironmentSnapshot>,
    ) -> Result<Self, CredentialsHostError> {
        Self::new_with_optional_launch_environment(store, BTreeMap::new(), Some(launch_env))
    }

    /// Construct a new [`CredentialsService`] with an explicit `env_fallback`
    /// map and an optional [`LaunchEnvironmentSnapshot`].
    ///
    /// Runs synchronous `loadInitial` (`credentials-local/src/index.ts:897-950`):
    /// if an existing owner-only file matches the recognized pre-release flat
    /// layout, upgrades it in place under the writer lock (re-reading under
    /// lock to yield to any concurrent migrator) before parsing as version 1.
    ///
    /// When `launch_env` is `Some`, `resolve_ref` / `describe_ref` resolve
    /// through the snapshot (`file > env(process) > project-env > user-env`).
    /// When `launch_env` is `None`, `resolve_ref` / `describe_ref` check any
    /// bound Cordis `Context`'s `launchEnvironment` service first and fall back
    /// to `env_fallback` when absent.
    pub fn new_with_optional_launch_environment(
        store: CredentialsFileStore,
        env_fallback: BTreeMap<String, String>,
        launch_env: Option<Arc<LaunchEnvironmentSnapshot>>,
    ) -> Result<Self, CredentialsHostError> {
        const LOC: &str = "harness-credentials-local-host::CredentialsService::new (credentials-local/src/index.ts:897-950)";
        let initial_snapshot = match read_initial_document_snapshot(&store, LOC) {
            Ok(snapshot) => snapshot,
            Err(err) => {
                store.close();
                return Err(err);
            }
        };

        Ok(Self {
            inner: Arc::new(ServiceInner {
                store,
                env_fallback,
                launch_env,
                op_lock: Mutex::new(()),
                state: Mutex::new(ServiceState {
                    closed: false,
                    snapshot: initial_snapshot,
                    next_listener_id: 0,
                    ref_listeners: BTreeMap::new(),
                    record_listeners: BTreeMap::new(),
                    cordis_ctx: None,
                }),
                watcher: Mutex::new(WatcherSlot::Idle),
            }),
        })
    }

    /// Build a Cordis [`FnPlugin`] providing `"credentials"`
    /// (`Arc<CredentialsService>`), declaring [`harness_caps::Cap::Fs`],
    /// binding the plugin [`Context`] for synchronous Cordis event emission,
    /// and wiring fiber disposal to [`Self::shutdown`]
    /// (precedent: `crates/harness-settings-forms/src/lib.rs:427-442`).
    ///
    /// # Upstream `inject` Basis
    /// Upstream `LocalCredentialProvider`
    /// (`upstream/dsh/packages/credentials/credentials-local/src/index.ts:632-670`)
    /// declares no `static inject` service dependencies (only `static Config`),
    /// so this plugin intentionally declares empty `inject` requirements.
    pub fn plugin(service: Arc<Self>) -> FnPlugin {
        let provide_svc = Arc::clone(&service);
        FnPlugin::new(CREDENTIALS_SERVICE_NAME, move |ctx| {
            let _ = ctx.provide_arc(CREDENTIALS_SERVICE_NAME, Arc::clone(&provide_svc))?;
            provide_svc
                .bind_context(ctx.clone())
                .map_err(CredentialsHostError::into_harness_error)?;
            let dispose_svc = Arc::clone(&provide_svc);
            if let Err(err) = ctx.effect_fn("credentials-local-host:dispose", move || {
                dispose_svc.shutdown();
                Ok(())
            }) {
                provide_svc.unbind_context();
                return Err(err);
            }
            Ok(())
        })
        .with_provide([CREDENTIALS_SERVICE_NAME])
        .with_declared_caps(declared_caps())
    }

    /// Borrow the underlying credentials document path.
    pub fn path(&self) -> &Path {
        self.inner.store.path()
    }

    /// Whether [`Self::shutdown`] (or Cordis fiber disposal) has closed this service.
    pub fn is_closed(&self) -> bool {
        self.inner.is_closed()
    }

    /// Whether an external-edit watcher started via [`Self::start_watch`] is active.
    pub fn is_watching(&self) -> bool {
        matches!(*self.inner.lock_watcher(), WatcherSlot::Active(_))
    }

    /// Number of currently registered service-internal listeners across both channels.
    pub fn listener_count(&self) -> usize {
        let state = self.inner.lock_state();
        state
            .ref_listeners
            .len()
            .saturating_add(state.record_listeners.len())
    }

    /// Bind a Cordis [`Context`] so committed changes and external diffs also
    /// synchronously emit [`ReferenceUpdatedEvent`] and [`RecordUpdatedEvent`]
    /// on `ctx` (contained: listener `Err` / panics never escape).
    pub fn bind_context(&self, ctx: Context) -> Result<(), CredentialsHostError> {
        const LOC: &str = "harness-credentials-local-host::CredentialsService::bind_context";
        let mut state = self.inner.lock_state();
        if state.closed {
            return Err(service_closed_err(LOC));
        }
        state.cordis_ctx = Some(ctx);
        Ok(())
    }

    /// Detach any bound Cordis [`Context`].
    pub fn unbind_context(&self) {
        self.inner.lock_state().cordis_ctx = None;
    }

    /// Register an in-service listener for `credentials/reference-updated`.
    ///
    /// Returns a [`ListenerGuard`] that unregisters the listener on
    /// [`ListenerGuard::dispose`] or drop. Fails closed with
    /// [`CredentialsHostErrorCode::ServiceClosed`] when closed or
    /// [`CredentialsHostErrorCode::LimitExceeded`] when [`MAX_EVENT_LISTENERS`]
    /// are already active on this channel.
    pub fn on_reference_updated<F>(
        &self,
        listener: F,
    ) -> Result<ListenerGuard, CredentialsHostError>
    where
        F: Fn(&CredentialRef) + Send + Sync + 'static,
    {
        const LOC: &str =
            "harness-credentials-local-host::CredentialsService::on_reference_updated";
        let mut state = self.inner.lock_state();
        if state.closed {
            return Err(service_closed_err(LOC));
        }
        if state.ref_listeners.len() >= MAX_EVENT_LISTENERS {
            return Err(CredentialsHostError::new(
                CredentialsHostErrorCode::LimitExceeded,
                format!("reference-updated listener count < {MAX_EVENT_LISTENERS}"),
                format!("listener_count={}", state.ref_listeners.len()),
                LOC,
                "dispose unused ListenerGuard handles before registering more listeners",
            ));
        }
        let id = state.next_listener_id.checked_add(1).ok_or_else(|| {
            CredentialsHostError::new(
                CredentialsHostErrorCode::LimitExceeded,
                "listener id < u64::MAX",
                "listener_id=overflow",
                LOC,
                "recreate CredentialsService after exhausting u64 listener ids",
            )
        })?;
        state.next_listener_id = id;
        state.ref_listeners.insert(id, Arc::new(listener));
        Ok(ListenerGuard {
            inner: Arc::downgrade(&self.inner),
            channel: ListenerChannel::Reference,
            id,
            active: true,
        })
    }

    /// Register an in-service listener for `credentials/record-updated`.
    ///
    /// Returns a [`ListenerGuard`] that unregisters the listener on
    /// [`ListenerGuard::dispose`] or drop. Fails closed with
    /// [`CredentialsHostErrorCode::ServiceClosed`] when closed or
    /// [`CredentialsHostErrorCode::LimitExceeded`] when [`MAX_EVENT_LISTENERS`]
    /// are already active on this channel.
    pub fn on_record_updated<F>(&self, listener: F) -> Result<ListenerGuard, CredentialsHostError>
    where
        F: Fn(&CredentialKey) + Send + Sync + 'static,
    {
        const LOC: &str = "harness-credentials-local-host::CredentialsService::on_record_updated";
        let mut state = self.inner.lock_state();
        if state.closed {
            return Err(service_closed_err(LOC));
        }
        if state.record_listeners.len() >= MAX_EVENT_LISTENERS {
            return Err(CredentialsHostError::new(
                CredentialsHostErrorCode::LimitExceeded,
                format!("record-updated listener count < {MAX_EVENT_LISTENERS}"),
                format!("listener_count={}", state.record_listeners.len()),
                LOC,
                "dispose unused ListenerGuard handles before registering more listeners",
            ));
        }
        let id = state.next_listener_id.checked_add(1).ok_or_else(|| {
            CredentialsHostError::new(
                CredentialsHostErrorCode::LimitExceeded,
                "listener id < u64::MAX",
                "listener_id=overflow",
                LOC,
                "recreate CredentialsService after exhausting u64 listener ids",
            )
        })?;
        state.next_listener_id = id;
        state.record_listeners.insert(id, Arc::new(listener));
        Ok(ListenerGuard {
            inner: Arc::downgrade(&self.inner),
            channel: ListenerChannel::Record,
            id,
            active: true,
        })
    }

    /// Start watching the credentials document for external edits by reusing
    /// [`CredentialsFileStore::watch_shape`] (`credentials-local/src/index.ts:688-740`).
    ///
    /// - Fails closed with [`CredentialsHostErrorCode::ServiceClosed`] if closed.
    /// - Fails closed with [`CredentialsHostErrorCode::WatchAlreadyActive`] if a
    ///   watcher is already active on this service (call [`Self::stop_watch`]
    ///   first to reconfigure).
    /// - Performs one ready reconcile pass after starting to close any gap
    ///   between [`Self::new`] and [`Self::start_watch`].
    /// - External edits fan out all changed `refs` first, then all changed
    ///   `records` (with `sameJsonValue` equivalence: field order ignored,
    ///   `1 == 1.0`, `-0 == 0`). Self-writes and unchanged documents emit zero
    ///   events; invalid documents preserve the last-good snapshot and emit zero
    ///   events until repaired; deletion emits removals for all prior entries.
    pub fn start_watch(&self, options: ShapeWatchOptions) -> Result<(), CredentialsHostError> {
        const LOC: &str = "harness-credentials-local-host::CredentialsService::start_watch (credentials-local/src/index.ts:688-740)";
        self.inner.ensure_open(LOC)?;

        {
            let mut slot = self.inner.lock_watcher();
            match &*slot {
                WatcherSlot::Idle => *slot = WatcherSlot::Starting,
                WatcherSlot::Starting | WatcherSlot::Active(_) => {
                    return Err(CredentialsHostError::new(
                        CredentialsHostErrorCode::WatchAlreadyActive,
                        "no active credentials watcher on this service",
                        "watcher_active=true",
                        LOC,
                        "call stop_watch() before starting a new watcher",
                    ));
                }
            }
        }

        let weak_inner = Arc::downgrade(&self.inner);
        let handle = match self.inner.store.watch_shape(options, move |event| {
            if let ShapeWatchEvent::Changed(_) = event {
                if let Some(inner) = weak_inner.upgrade() {
                    inner.reconcile_from_disk_silent();
                }
            }
        }) {
            Ok(h) => h,
            Err(err) => {
                *self.inner.lock_watcher() = WatcherSlot::Idle;
                return Err(err);
            }
        };

        // Re-check closed state before committing the handle so concurrent
        // `shutdown()` never leaves an orphaned watcher thread running.
        let orphan_handle = {
            let mut slot = self.inner.lock_watcher();
            if self.inner.is_closed() {
                *slot = WatcherSlot::Idle;
                Some(handle)
            } else {
                *slot = WatcherSlot::Active(handle);
                None
            }
        };

        if let Some(handle) = orphan_handle {
            handle.close();
            return Err(service_closed_err(LOC));
        }

        // Ready reconcile pass closes any gap between `loadInitial` and
        // watcher startup (`index.ts:710-715`).
        self.inner.reconcile_from_disk_silent();
        Ok(())
    }

    /// Stop and join any active watcher without closing the service.
    pub fn stop_watch(&self) {
        let active_handle = {
            let mut slot = self.inner.lock_watcher();
            match std::mem::replace(&mut *slot, WatcherSlot::Idle) {
                WatcherSlot::Active(handle) => Some(handle),
                WatcherSlot::Idle => None,
                WatcherSlot::Starting => {
                    *slot = WatcherSlot::Starting;
                    None
                }
            }
        };
        if let Some(handle) = active_handle {
            handle.close();
        }
    }

    /// Resolve one credential reference via the underlying store and either
    /// the injected / Cordis-bound [`LaunchEnvironmentSnapshot`] (`file >
    /// env(process) > project-env > user-env`) or `env_fallback` (`file > env`)
    /// (`credentials/src/index.ts:201-212`, `credentials-local/src/index.ts:671-687,739-747`).
    ///
    /// Fails closed with [`CredentialsHostErrorCode::ServiceClosed`] after
    /// [`Self::shutdown`].
    pub fn resolve_ref(
        &self,
        reference: &CredentialRef,
    ) -> Result<Option<ResolvedSecret>, CredentialsHostError> {
        const LOC: &str = "harness-credentials-local-host::CredentialsService::resolve_ref (credentials-local/src/index.ts:671-687,739-747)";
        self.inner.ensure_open(LOC)?;
        if let Some(snapshot) = self.inner.effective_launch_env() {
            return self
                .inner
                .store
                .resolve_ref_with_launch_env(reference, &snapshot);
        }
        self.inner
            .store
            .resolve_ref(reference, &self.inner.env_fallback)
    }

    /// Describe one credential reference without exposing its full secret
    /// (`credentials/src/index.ts:214-222`, `credentials-local/src/index.ts:671-687,749-758`).
    ///
    /// Fails closed with [`CredentialsHostErrorCode::ServiceClosed`] after
    /// [`Self::shutdown`].
    pub fn describe_ref(
        &self,
        reference: &CredentialRef,
    ) -> Result<CredentialInfo, CredentialsHostError> {
        const LOC: &str = "harness-credentials-local-host::CredentialsService::describe_ref (credentials-local/src/index.ts:671-687,749-758)";
        self.inner.ensure_open(LOC)?;
        if let Some(snapshot) = self.inner.effective_launch_env() {
            return self
                .inner
                .store
                .describe_ref_with_launch_env(reference, &snapshot);
        }
        self.inner
            .store
            .describe_ref(reference, &self.inner.env_fallback)
    }

    /// Read one stored credential record (`credentials/src/index.ts:246-251`).
    ///
    /// Fails closed with [`CredentialsHostErrorCode::ServiceClosed`] after
    /// [`Self::shutdown`].
    pub fn read_record(
        &self,
        key: &CredentialKey,
    ) -> Result<Option<CredentialRecord>, CredentialsHostError> {
        const LOC: &str = "harness-credentials-local-host::CredentialsService::read_record (credentials-local/src/index.ts:772-774)";
        self.inner.ensure_open(LOC)?;
        self.inner.store.read_record(key)
    }

    /// Describe one stored credential record without exposing its value
    /// (`credentials/src/index.ts:253-258`).
    ///
    /// Fails closed with [`CredentialsHostErrorCode::ServiceClosed`] after
    /// [`Self::shutdown`].
    pub fn describe_record(
        &self,
        key: &CredentialKey,
    ) -> Result<CredentialRecordInfo, CredentialsHostError> {
        const LOC: &str = "harness-credentials-local-host::CredentialsService::describe_record (credentials-local/src/index.ts:776-783)";
        self.inner.ensure_open(LOC)?;
        self.inner.store.describe_record(key)
    }

    /// List all stored records' addresses and kinds in deterministic order
    /// (`credentials/src/index.ts:260-268`).
    ///
    /// Fails closed with [`CredentialsHostErrorCode::ServiceClosed`] after
    /// [`Self::shutdown`].
    pub fn list_records(&self) -> Result<Vec<CredentialRecordEntry>, CredentialsHostError> {
        const LOC: &str = "harness-credentials-local-host::CredentialsService::list_records (credentials-local/src/index.ts:785-791)";
        self.inner.ensure_open(LOC)?;
        self.inner.store.list_records()
    }

    /// Store or overwrite one reference secret, reconciling external disk edits
    /// first and fanning out `credentials/reference-updated` once after commit
    /// (`credentials-local/src/index.ts:760-765,860-895`).
    ///
    /// Same-value rewrites still commit and emit once (matching upstream).
    pub fn set_ref(
        &self,
        reference: &CredentialRef,
        value: SecretValue,
    ) -> Result<(), CredentialsHostError> {
        const LOC: &str = "harness-credentials-local-host::CredentialsService::set_ref (credentials-local/src/index.ts:760-765,860-895)";
        if self.inner.is_closed() {
            drop(value);
            return Err(service_closed_err(LOC));
        }

        // Pre-write reconcile (`index.ts:873`): publish external edits first;
        // fail loud on invalid/insecure disk document without touching disk.
        let (ext_refs, ext_records) = match self.inner.reconcile_from_disk_collect(LOC) {
            Ok(diffs) => diffs,
            Err(err) => {
                drop(value);
                return Err(err);
            }
        };
        if !ext_refs.is_empty() || !ext_records.is_empty() {
            self.inner.fan_out_batch(&ext_refs, &ext_records);
        }

        let val_fp = fingerprint_ref(value.expose_secret());
        {
            let _op_guard = self.inner.lock_op();
            if self.inner.is_closed() {
                drop(value);
                return Err(service_closed_err(LOC));
            }
            let new_doc_fp = self.inner.store.set_ref_checked(reference, value)?;
            let mut state = self.inner.lock_state();
            state.snapshot.doc_fp = Some(new_doc_fp);
            state.snapshot.refs.insert(reference.clone(), val_fp);
        }

        self.inner.fan_out_ref(reference);
        Ok(())
    }

    /// Remove one reference secret, reconciling external disk edits first and
    /// fanning out `credentials/reference-updated` once iff the reference was
    /// present and removed (`credentials-local/src/index.ts:767-769,860-895`).
    ///
    /// Removing an absent reference is a no-op with zero writes and zero
    /// `reference-updated` emission for `reference`.
    pub fn unset_ref(&self, reference: &CredentialRef) -> Result<(), CredentialsHostError> {
        const LOC: &str = "harness-credentials-local-host::CredentialsService::unset_ref (credentials-local/src/index.ts:767-769,860-895)";
        self.inner.ensure_open(LOC)?;

        let (ext_refs, ext_records) = self.inner.reconcile_from_disk_collect(LOC)?;
        if !ext_refs.is_empty() || !ext_records.is_empty() {
            self.inner.fan_out_batch(&ext_refs, &ext_records);
        }

        let committed = {
            let _op_guard = self.inner.lock_op();
            self.inner.ensure_open(LOC)?;
            let maybe_fp = self.inner.store.unset_ref_checked(reference)?;
            if let Some(new_doc_fp) = maybe_fp {
                let mut state = self.inner.lock_state();
                state.snapshot.doc_fp = Some(new_doc_fp);
                state.snapshot.refs.remove(reference);
                true
            } else {
                false
            }
        };

        if committed {
            self.inner.fan_out_ref(reference);
        }
        Ok(())
    }

    /// Read-modify-write one credential record under the writer lock,
    /// reconciling external disk edits first and fanning out
    /// `credentials/record-updated` once iff `mutate` returned `Ok(Some(next))`
    /// and the write committed (`credentials-local/src/index.ts:793-824`).
    ///
    /// Same-value rewrites still commit and emit once; `mutate` returning
    /// `Ok(None)`, `Err`, or panicking emits zero events for `key`.
    pub fn modify_record<F>(
        &self,
        key: &CredentialKey,
        mutate: F,
    ) -> Result<Option<CredentialRecord>, CredentialsHostError>
    where
        F: FnOnce(Option<CredentialRecord>) -> Result<Option<CredentialRecord>, CredentialsHostError>,
    {
        const LOC: &str = "harness-credentials-local-host::CredentialsService::modify_record (credentials-local/src/index.ts:793-824)";
        self.inner.ensure_open(LOC)?;

        let (ext_refs, ext_records) = self.inner.reconcile_from_disk_collect(LOC)?;
        if !ext_refs.is_empty() || !ext_records.is_empty() {
            self.inner.fan_out_batch(&ext_refs, &ext_records);
        }

        let (result_rec, committed) = {
            let _op_guard = self.inner.lock_op();
            self.inner.ensure_open(LOC)?;
            let (rec_opt, maybe_fp) = self.inner.store.modify_record_checked(key, mutate)?;
            if let Some(new_doc_fp) = maybe_fp {
                if let Some(ref next_rec) = rec_opt {
                    let rec_fp = fingerprint_record(
                        next_rec,
                        self.inner
                            .store
                            .json_limits_value()
                            .max_depth
                            .max(DEFAULT_GRANT_JSON_LIMITS.max_depth),
                        LOC,
                    )?;
                    let mut state = self.inner.lock_state();
                    state.snapshot.doc_fp = Some(new_doc_fp);
                    state.snapshot.records.insert(key.clone(), rec_fp);
                }
                (rec_opt, true)
            } else {
                (rec_opt, false)
            }
        };

        if committed {
            self.inner.fan_out_record(key);
        }
        Ok(result_rec)
    }

    /// Delete one credential record under the writer lock, reconciling external
    /// disk edits first and fanning out `credentials/record-updated` once iff
    /// the record existed and was removed
    /// (`credentials-local/src/index.ts:826-845`).
    ///
    /// Deleting an absent record is a no-op with zero writes and zero
    /// `record-updated` emission for `key`.
    pub fn delete_record(&self, key: &CredentialKey) -> Result<(), CredentialsHostError> {
        const LOC: &str = "harness-credentials-local-host::CredentialsService::delete_record (credentials-local/src/index.ts:826-845)";
        self.inner.ensure_open(LOC)?;

        let (ext_refs, ext_records) = self.inner.reconcile_from_disk_collect(LOC)?;
        if !ext_refs.is_empty() || !ext_records.is_empty() {
            self.inner.fan_out_batch(&ext_refs, &ext_records);
        }

        let committed = {
            let _op_guard = self.inner.lock_op();
            self.inner.ensure_open(LOC)?;
            let maybe_fp = self.inner.store.delete_record_checked(key)?;
            if let Some(new_doc_fp) = maybe_fp {
                let mut state = self.inner.lock_state();
                state.snapshot.doc_fp = Some(new_doc_fp);
                state.snapshot.records.remove(key);
                true
            } else {
                false
            }
        };

        if committed {
            self.inner.fan_out_record(key);
        }
        Ok(())
    }

    /// Idempotent terminal shutdown: marks service closed, detaches Cordis
    /// context and listeners, stops and joins any active watcher, and prevents
    /// any subsequent operations or late event deliveries
    /// (`credentials-local/src/index.ts:690-694,724-740`).
    pub fn shutdown(&self) {
        self.inner.shutdown();
    }

    /// Explicitly consume and close this service (Blood `ownership.txt:39-48`
    /// Invariant #4).
    pub fn close(self) {
        self.inner.shutdown();
        if let Ok(inner) = Arc::try_unwrap(self.inner) {
            inner.store.close();
        }
    }
}

fn service_closed_err(location: &'static str) -> CredentialsHostError {
    CredentialsHostError::new(
        CredentialsHostErrorCode::ServiceClosed,
        "open CredentialsService",
        "service_closed=true",
        location,
        "do not invoke operations on CredentialsService after shutdown() or fiber disposal",
    )
}

enum SnapshotProbe {
    Unchanged,
    Updated(DocumentSnapshot),
}

/// Boot-time initial read (`loadInitial` + one-shot `migrateFlatDocument`,
/// `credentials-local/src/index.ts:897-950`) producing a secret-free
/// [`DocumentSnapshot`].
fn read_initial_document_snapshot(
    store: &CredentialsFileStore,
    location: &'static str,
) -> Result<DocumentSnapshot, CredentialsHostError> {
    let max_bytes = store.max_document_bytes_value();
    let json_limits = store.json_limits_value();

    let Some((bytes, fp)) = store.load_initial_bytes_with_migration(location)? else {
        return Ok(DocumentSnapshot::empty());
    };

    parse_snapshot_from_bytes(bytes, fp, max_bytes, json_limits, location)
}

/// Read, validate, and project the on-disk document into a secret-free
/// [`DocumentSnapshot`] of per-entry SHA-256 fingerprints. Never performs
/// flat-layout migration (watcher / pre-write reconcile path,
/// `credentials-local/src/index.ts:950-1031`).
///
/// When `skip_if_fp` is `Some(known_fp)` and disk matches `known_fp`, returns
/// [`SnapshotProbe::Unchanged`] without re-parsing.
fn read_document_snapshot(
    store: &CredentialsFileStore,
    skip_if_fp: Option<Option<ContentFingerprint>>,
    location: &'static str,
) -> Result<SnapshotProbe, CredentialsHostError> {
    let max_bytes = store.max_document_bytes_value();
    let json_limits = store.json_limits_value();

    let Some((mut bytes, fp)) = probe_raw_bytes(store.path(), max_bytes, location)? else {
        if skip_if_fp == Some(None) {
            return Ok(SnapshotProbe::Unchanged);
        }
        return Ok(SnapshotProbe::Updated(DocumentSnapshot::empty()));
    };

    if skip_if_fp == Some(Some(fp)) {
        bytes.fill(0);
        std::hint::black_box(&bytes);
        return Ok(SnapshotProbe::Unchanged);
    }

    let snapshot = parse_snapshot_from_bytes(bytes, fp, max_bytes, json_limits, location)?;
    Ok(SnapshotProbe::Updated(snapshot))
}

fn parse_snapshot_from_bytes(
    bytes: Vec<u8>,
    fp: ContentFingerprint,
    max_bytes: usize,
    json_limits: harness_types::JsonLimits,
    location: &'static str,
) -> Result<DocumentSnapshot, CredentialsHostError> {
    let Some((config_val, json_val)) =
        parse_bytes_to_config_and_json(bytes, max_bytes, json_limits, location)?
    else {
        return Ok(DocumentSnapshot {
            doc_fp: Some(fp),
            refs: BTreeMap::new(),
            records: BTreeMap::new(),
        });
    };

    validate_credentials_document(&json_val, None)
        .map_err(|err| CredentialsHostError::from_local_err(err, location))?;

    let root = match config_val {
        ConfigValue::Null => BTreeMap::new(),
        ConfigValue::Map(map) => map,
        _ => {
            return Err(CredentialsHostError::invalid_document(
                CredentialsDocumentIssue::Content,
                "top-level YAML mapping",
                "non-mapping root",
                location,
            ));
        }
    };

    let mut refs = BTreeMap::new();
    if let Some(refs_val) = root.get("refs") {
        match refs_val {
            ConfigValue::Null => {}
            ConfigValue::Map(refs_map) => {
                for (raw_ref, raw_val) in refs_map {
                    let key = CredentialRef::parse(raw_ref).map_err(|_| {
                        CredentialsHostError::invalid_document(
                            CredentialsDocumentIssue::Content,
                            "valid CredentialRef key in refs section",
                            format!("invalid_ref_len={}", raw_ref.len()),
                            location,
                        )
                    })?;
                    let ConfigValue::String(secret_str) = raw_val else {
                        return Err(CredentialsHostError::invalid_document(
                            CredentialsDocumentIssue::Content,
                            "string value in refs section",
                            "non-string ref value",
                            location,
                        ));
                    };
                    refs.insert(key, fingerprint_ref(secret_str));
                }
            }
            _ => {
                return Err(CredentialsHostError::invalid_document(
                    CredentialsDocumentIssue::Content,
                    "\"refs\" section must be a mapping",
                    "non-mapping \"refs\" section",
                    location,
                ));
            }
        }
    }

    let mut records = BTreeMap::new();
    if let Some(records_val) = root.get("records") {
        match records_val {
            ConfigValue::Null => {}
            ConfigValue::Map(records_map) => {
                for (raw_key, raw_record) in records_map {
                    let key = CredentialKey::parse(raw_key).map_err(|_| {
                        CredentialsHostError::invalid_document(
                            CredentialsDocumentIssue::Content,
                            "valid CredentialKey in records section",
                            format!("invalid_key_len={}", raw_key.len()),
                            location,
                        )
                    })?;
                    let record =
                        parse_record_from_config(&key, raw_record, json_limits, location)?;
                    let fp_entry = fingerprint_record(
                        &record,
                        json_limits.max_depth.max(DEFAULT_GRANT_JSON_LIMITS.max_depth),
                        location,
                    )?;
                    records.insert(key, fp_entry);
                }
            }
            _ => {
                return Err(CredentialsHostError::invalid_document(
                    CredentialsDocumentIssue::Content,
                    "\"records\" section must be a mapping",
                    "non-mapping \"records\" section",
                    location,
                ));
            }
        }
    }

    Ok(DocumentSnapshot {
        doc_fp: Some(fp),
        refs,
        records,
    })
}

fn diff_snapshots(
    prev: &DocumentSnapshot,
    next: &DocumentSnapshot,
) -> (Vec<CredentialRef>, Vec<CredentialKey>) {
    let mut changed_refs = Vec::new();
    let all_refs: BTreeSet<&CredentialRef> = prev.refs.keys().chain(next.refs.keys()).collect();
    for key in all_refs {
        if prev.refs.get(key) != next.refs.get(key) {
            changed_refs.push(key.clone());
        }
    }

    let mut changed_records = Vec::new();
    let all_records: BTreeSet<&CredentialKey> =
        prev.records.keys().chain(next.records.keys()).collect();
    for key in all_records {
        if prev.records.get(key) != next.records.get(key) {
            changed_records.push(key.clone());
        }
    }

    (changed_refs, changed_records)
}

/// Domain-separated SHA-256 fingerprint for one reference string value.
fn fingerprint_ref(value: &str) -> EntryFingerprint {
    let mut hasher = Sha256Hasher::new();
    hasher.update(b"ref\0");
    hasher.update(&(value.len() as u64).to_be_bytes());
    hasher.update(value.as_bytes());
    hasher.finalize()
}

/// Domain-separated canonical SHA-256 fingerprint for one [`CredentialRecord`],
/// implementing upstream `sameJsonValue` equivalence (`index.ts:606-618`):
/// - Object / `env` field order is irrelevant (`BTreeMap` canonical order).
/// - Numeric `1` and `1.0` (and any finite integer-valued `Float` within exact
///   `i64` range) hash identically; `-0.0`, `+0.0`, and `0` hash identically.
/// - `ApiKey` with `env: None` stays distinct from `env: Some({})`.
fn fingerprint_record(
    record: &CredentialRecord,
    max_depth: usize,
    location: &'static str,
) -> Result<EntryFingerprint, CredentialsHostError> {
    let mut hasher = Sha256Hasher::new();
    match record {
        CredentialRecord::ApiKey { key, env } => {
            hasher.update(b"rec:api-key\0");
            match key {
                Some(sv) => {
                    hasher.update(&[1u8]);
                    let s = sv.expose_secret();
                    hasher.update(&(s.len() as u64).to_be_bytes());
                    hasher.update(s.as_bytes());
                }
                None => hasher.update(&[0u8]),
            }
            match env {
                Some(map) => {
                    hasher.update(&[1u8]);
                    hasher.update(&(map.len() as u64).to_be_bytes());
                    for (k, v) in map {
                        let ks = k.as_str();
                        let vs = v.expose_secret();
                        hasher.update(&(ks.len() as u64).to_be_bytes());
                        hasher.update(ks.as_bytes());
                        hasher.update(&(vs.len() as u64).to_be_bytes());
                        hasher.update(vs.as_bytes());
                    }
                }
                None => hasher.update(&[0u8]),
            }
        }
        CredentialRecord::Grant { payload } => {
            hasher.update(b"rec:grant\0");
            hash_canonical_json(&mut hasher, payload, 0, max_depth, location)?;
        }
    }
    Ok(hasher.finalize())
}

fn hash_canonical_json(
    hasher: &mut Sha256Hasher,
    value: &JsonValue,
    depth: usize,
    max_depth: usize,
    location: &'static str,
) -> Result<(), CredentialsHostError> {
    if depth > max_depth {
        return Err(CredentialsHostError::new(
            CredentialsHostErrorCode::LimitExceeded,
            format!("JSON nesting depth <= {max_depth}"),
            format!("depth={depth}"),
            location,
            "reduce nesting depth in grant payload",
        ));
    }
    match value {
        JsonValue::Null => hasher.update(b"N"),
        JsonValue::Bool(false) => hasher.update(b"B0"),
        JsonValue::Bool(true) => hasher.update(b"B1"),
        JsonValue::Int(n) => {
            hasher.update(b"I");
            hasher.update(&n.to_be_bytes());
        }
        JsonValue::Float(f) => {
            // Canonicalize -0.0 -> +0.0 and any exact integer-valued f64 in
            // [i64::MIN, 2^63) to `I(i64)` so `1 == 1.0` and `-0 == 0` hold
            // identically to ECMAScript `sameJsonValue` (`index.ts:606-618`).
            const TWO_POW_63: f64 = 9_223_372_036_854_775_808.0;
            let norm = if *f == 0.0 { 0.0_f64 } else { *f };
            if norm.is_finite()
                && norm.fract() == 0.0
                && norm >= (i64::MIN as f64)
                && norm < TWO_POW_63
            {
                let as_int = norm as i64;
                hasher.update(b"I");
                hasher.update(&as_int.to_be_bytes());
            } else {
                hasher.update(b"F");
                hasher.update(&norm.to_bits().to_be_bytes());
            }
        }
        JsonValue::String(s) => {
            hasher.update(b"S");
            hasher.update(&(s.len() as u64).to_be_bytes());
            hasher.update(s.as_bytes());
        }
        JsonValue::Array(items) => {
            let next_depth = depth.checked_add(1).ok_or_else(|| {
                CredentialsHostError::new(
                    CredentialsHostErrorCode::LimitExceeded,
                    format!("JSON nesting depth <= {max_depth}"),
                    "depth=overflow",
                    location,
                    "reduce nesting depth in grant payload",
                )
            })?;
            if next_depth > max_depth {
                return Err(CredentialsHostError::new(
                    CredentialsHostErrorCode::LimitExceeded,
                    format!("JSON nesting depth <= {max_depth}"),
                    format!("depth={next_depth}"),
                    location,
                    "reduce nesting depth in grant payload",
                ));
            }
            hasher.update(b"A");
            hasher.update(&(items.len() as u64).to_be_bytes());
            for item in items {
                hash_canonical_json(hasher, item, next_depth, max_depth, location)?;
            }
        }
        JsonValue::Object(map) => {
            let next_depth = depth.checked_add(1).ok_or_else(|| {
                CredentialsHostError::new(
                    CredentialsHostErrorCode::LimitExceeded,
                    format!("JSON nesting depth <= {max_depth}"),
                    "depth=overflow",
                    location,
                    "reduce nesting depth in grant payload",
                )
            })?;
            if next_depth > max_depth {
                return Err(CredentialsHostError::new(
                    CredentialsHostErrorCode::LimitExceeded,
                    format!("JSON nesting depth <= {max_depth}"),
                    format!("depth={next_depth}"),
                    location,
                    "reduce nesting depth in grant payload",
                ));
            }
            hasher.update(b"O");
            hasher.update(&(map.len() as u64).to_be_bytes());
            for (k, v) in map {
                hasher.update(&(k.len() as u64).to_be_bytes());
                hasher.update(k.as_bytes());
                hash_canonical_json(hasher, v, next_depth, max_depth, location)?;
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use harness_credentials::credential_ref;

    #[test]
    fn event_constants_and_trait_names_match_upstream() {
        assert_eq!(CREDENTIALS_SERVICE_NAME, "credentials");
        assert_eq!(REFERENCE_UPDATED_EVENT, "credentials/reference-updated");
        assert_eq!(RECORD_UPDATED_EVENT, "credentials/record-updated");
        assert_eq!(ReferenceUpdatedEvent::NAME, "credentials/reference-updated");
        assert_eq!(RecordUpdatedEvent::NAME, "credentials/record-updated");
    }

    #[test]
    fn streaming_sha256_matches_chunked_and_same_json_value_canonical_fingerprints() {
        // Streaming SHA-256 across varying chunk sizes matches single-shot.
        let sample = b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq0123456789abcdefghijklmnopqrstuvwxyz";
        let mut single = Sha256Hasher::new();
        single.update(sample);
        let expected = single.finalize();
        for chunk_size in [1usize, 3, 7, 16, 55, 56, 63, 64, 65] {
            let mut h = Sha256Hasher::new();
            for chunk in sample.chunks(chunk_size) {
                h.update(chunk);
            }
            assert_eq!(h.finalize(), expected);
        }

        // sameJsonValue equivalence: 1 == 1.0, -0 == 0 == 0.0, field order independent.
        let mut obj_a = BTreeMap::new();
        obj_a.insert("alpha".to_string(), JsonValue::Int(1));
        obj_a.insert("zero".to_string(), JsonValue::Int(0));
        obj_a.insert("neg".to_string(), JsonValue::Int(-42));
        obj_a.insert("frac".to_string(), JsonValue::Float(1.5));

        let mut obj_b = BTreeMap::new();
        obj_b.insert("frac".to_string(), JsonValue::Float(1.50));
        obj_b.insert("neg".to_string(), JsonValue::Float(-42.0));
        obj_b.insert("zero".to_string(), JsonValue::Float(-0.0));
        obj_b.insert("alpha".to_string(), JsonValue::Float(1.0));

        let fp_a = fingerprint_record(
            &CredentialRecord::grant(JsonValue::Object(obj_a)).unwrap(),
            32,
            "unit",
        )
        .unwrap();
        let fp_b = fingerprint_record(
            &CredentialRecord::grant(JsonValue::Object(obj_b)).unwrap(),
            32,
            "unit",
        )
        .unwrap();
        assert_eq!(fp_a, fp_b);

        // Distinct values produce distinct fingerprints.
        let mut obj_c = BTreeMap::new();
        obj_c.insert("alpha".to_string(), JsonValue::Int(2));
        let fp_c = fingerprint_record(
            &CredentialRecord::grant(JsonValue::Object(obj_c)).unwrap(),
            32,
            "unit",
        )
        .unwrap();
        assert_ne!(fp_a, fp_c);

        // ApiKey env: None vs env: Some({}) remain distinct (upstream index.ts:421-428).
        let ambient_no_env = CredentialRecord::api_key(None, None).unwrap();
        let ambient_empty_env = CredentialRecord::api_key(None, Some(BTreeMap::new())).unwrap();
        assert_ne!(
            fingerprint_record(&ambient_no_env, 32, "unit").unwrap(),
            fingerprint_record(&ambient_empty_env, 32, "unit").unwrap()
        );

        // ApiKey env key insertion order is irrelevant.
        let mut env1 = BTreeMap::new();
        env1.insert(
            credential_ref("AAA").unwrap(),
            SecretValue::new("FAKE_VAL_1".to_string()).unwrap(),
        );
        env1.insert(
            credential_ref("ZZZ").unwrap(),
            SecretValue::new("FAKE_VAL_2".to_string()).unwrap(),
        );
        let mut env2 = BTreeMap::new();
        env2.insert(
            credential_ref("ZZZ").unwrap(),
            SecretValue::new("FAKE_VAL_2".to_string()).unwrap(),
        );
        env2.insert(
            credential_ref("AAA").unwrap(),
            SecretValue::new("FAKE_VAL_1".to_string()).unwrap(),
        );
        assert_eq!(
            fingerprint_record(&CredentialRecord::api_key(None, Some(env1)).unwrap(), 32, "unit")
                .unwrap(),
            fingerprint_record(&CredentialRecord::api_key(None, Some(env2)).unwrap(), 32, "unit")
                .unwrap()
        );
    }
}
