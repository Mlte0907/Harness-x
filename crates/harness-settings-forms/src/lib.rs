//! `harness-settings-forms` — Cordis `SettingsForms` service assembly for HarnessX:
//! `configure`, `describe`, `update`, `replace`, `mutate`, `import_legacy`,
//! `invalidate`, `on_config_reload`, `writable`, `document_path`, `prepare_document`,
//! `shutdown`, consuming `close(self)`, and Cordis `Service` / `FnPlugin` wiring.
//!
//! Pure form-schema/redaction/revision logic is reused from `harness-settings-form`
//! (`caps = []`); host-filesystem atomic JSON-subset persistence is delegated to
//! `harness-settings-host::SettingsDocumentStore` (`caps = [Cap::Fs]`).
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/settings/settings/src/index.ts:19-434`
//!     (`SettingsDescriptor`, `SettingsForms` service class 222-434: `static inject =
//!     ['configEditor', 'profileContext']` 224, `super(ownerContext, 'settings')` 231,
//!     `ctx.effect` close 233, `app-boot/config-reload` 234, `importLegacyDocument`
//!     240-257, `configure` 259-275, `invalidate` 277-287, `writable`/`documentPath`/
//!     `prepareDocument` 289-295, `describe` 297-340, `update`/`replace`/`mutate`/
//!     `write` 342-425)
//!   - `upstream/dsh/packages/settings/settings/src/schema.ts:6-79`
//!     (`plainConfig`, `plainSchema`, `volatileForm`, `projectForm`, `isVolatilePath`
//!     via `harness-settings-form`)
//!   - `upstream/dsh/packages/settings/settings/src/redact.ts:16-116`
//!     (`redactSecrets` via `harness-settings-form`)
//!   - `upstream/dsh/packages/settings/settings/src/types.ts:10-77`
//!     (`SettingsSecretView`, `applies: 'live'`, `settings/document-updated`)
//!   - `upstream/dsh/packages/boot/config-editor/src/index.ts:54-215`
//!     (unique profile entry ids and `configuration()` layer injection boundary)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/packages.txt:27-30` & `AGENTS.md` §4 Invariant #2
//!     (`declared_caps() -> vec![Cap::Fs]` because `SettingsForms` owns
//!     [`SettingsDocumentStore`]; Cordis plugin declares `[Cap::Fs]`)
//!   - `upstream/blood-guide/effects.txt:5-23` & Invariant #3 (explicitly injected
//!     [`SettingsDocumentStore`] and [`SettingsEntrySnapshot`] list; zero `env`,
//!     `cwd`, or wall-clock defaults)
//!   - `upstream/blood-guide/ownership.txt:39-48` & Invariant #4 (`#[must_use]`
//!     consuming `close(self)` on [`SettingsForms`] and `dispose(self)` on
//!     [`PresentationGuard`])
//!   - `upstream/blood-guide/style.txt:36-46` & `traps.txt:19-28` (closed error
//!     enum, Bar v2 limits, checked arithmetic, transactional `describe`, redacted
//!     `Debug`/errors, zero production `unwrap`/`expect`/`panic`)
//! - **Known differences** (`docs/tasks/M2-batch40.yaml`):
//!   - `configEditor`/`profileContext` real profile patch YAML editing and live
//!     Loader entries are projected as explicitly injected [`SettingsEntrySnapshot`]
//!     values plus [`SettingsDocumentStore`] JSON-subset persistence;
//!     `document_path` returns the store path.
//!   - `queueMicrotask` inside `invalidate` is projected as a synchronous pending
//!     invalidation flag consumed via [`SettingsForms::take_pending_invalidation`];
//!     `app-boot/config-reload` event subscription and automatic legacy import
//!     triggers are deferred to later host assembly batches.
//!   - `schema.toJSON()` is projected by [`schema_to_json`] into a bounded
//!     structured JSON representation (`type`, `meta`, `dict`, `inner`, `list`)
//!     rather than the native `@deepseek-ai/schemastery` envelope.
//!   - Synchronous Rust API + `close(self)` / `shutdown(&mut self)` replace async
//!     methods + Cordis JS effect disposal; `presentations` keys Fiber identity by
//!     an explicit `owner_key: String` (matching [`SettingsEntrySnapshot::fiber_uid`]).

#![forbid(unsafe_code)]

pub mod error;
pub mod schema_json;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};

use harness_caps::Cap;
use harness_cordis::{FnPlugin, Inject, Service};
pub use harness_settings_form::{
    DescribeEntryInput, DocumentUpdatedEvent, FormSchemaMeta, FormSchemaNode, FormSchemaType,
    FormValue, LegacyPlatform, SettingsConflict, SettingsPathOpView, SettingsSecretView,
    EVENT_DOCUMENT_UPDATED, MAX_KEY_BYTES, MAX_NAMESPACES, MAX_SCHEMA_DEPTH,
    SETTINGS_APPLIES_LIVE, SETTINGS_CONFLICT_CODE,
};
use harness_settings_form::{
    merge_form_layers, plain_config, project_form, redact_form_secrets, volatile_form,
    RevisionTracker,
};
pub use harness_settings_host::{
    LegacyImportReport, LegacyImportedSection, LegacySkipReason, LegacySkippedSection,
    SettingsDocumentStore,
};
pub use harness_types::JsonValue;

pub use error::{SettingsFormsError, SettingsFormsErrorCode};
pub use schema_json::schema_to_json;

/// Cordis service registration name (`upstream/dsh/packages/settings/settings/src/index.ts:40-41,231`).
pub const SETTINGS_SERVICE_NAME: &str = "settings";

/// Cordis `static inject` dependency vocabulary (`upstream/dsh/packages/settings/settings/src/index.ts:224`).
pub const SETTINGS_FORMS_INJECT: [&str; 2] = ["configEditor", "profileContext"];

/// Host capabilities required by `harness-settings-forms` (Invariant #2).
///
/// Owns a [`SettingsDocumentStore`], so it declares `[Cap::Fs]`.
pub fn declared_caps() -> Vec<Cap> {
    vec![Cap::Fs]
}

/// Injected snapshot of one profile Loader entry (`config-editor/src/index.ts:67-115`,
/// `settings/src/index.ts:305-332`).
///
/// `Debug` prints only structural lengths, flags, and value kinds — never raw
/// setting values, secrets, or key contents.
#[derive(Clone, PartialEq)]
pub struct SettingsEntrySnapshot {
    /// Unique Loader entry id (`entry.id`, key in `RevisionTracker`).
    pub entry_id: String,
    /// Unique profile namespace id (`entry.options.id as SettingsNamespace`).
    pub ns: String,
    /// Fiber identity (`entry.fiber.uid` in raw fingerprint and `owner_key` in `presentations`).
    pub fiber_uid: String,
    /// Whether the plugin fiber is currently `FiberState::Active` with a live runtime.
    pub active: bool,
    /// Optional plugin `Config` schema (`entry.fiber?.runtime?.Config`).
    pub schema: Option<FormSchemaNode>,
    /// Live effective configuration (`entry.fiber.effectiveConfig`; may contain `Volatile` wrappers).
    pub effective: FormValue,
    /// Inherited configuration beneath the profile override (may contain `Volatile` wrappers).
    pub inherited: FormValue,
    /// Explicit profile override section (`override` in `configEditor.configuration()`).
    pub override_config: FormValue,
    /// Raw entry config (`entry.options.config ?? {}`) folded into the `raw` fingerprint.
    pub config: FormValue,
}

impl SettingsEntrySnapshot {
    /// Construct an active entry snapshot with empty object config layers and no schema.
    pub fn new(
        entry_id: impl Into<String>,
        ns: impl Into<String>,
        fiber_uid: impl Into<String>,
    ) -> Self {
        Self {
            entry_id: entry_id.into(),
            ns: ns.into(),
            fiber_uid: fiber_uid.into(),
            active: true,
            schema: None,
            effective: FormValue::empty_object(),
            inherited: FormValue::empty_object(),
            override_config: FormValue::empty_object(),
            config: FormValue::empty_object(),
        }
    }

    /// Set whether this entry's fiber is active.
    pub fn with_active(mut self, active: bool) -> Self {
        self.active = active;
        self
    }

    /// Attach a `Config` schema to this snapshot.
    pub fn with_schema(mut self, schema: FormSchemaNode) -> Self {
        self.schema = Some(schema);
        self
    }

    /// Set the `effective` config layer.
    pub fn with_effective(mut self, effective: FormValue) -> Self {
        self.effective = effective;
        self
    }

    /// Set the `inherited` config layer.
    pub fn with_inherited(mut self, inherited: FormValue) -> Self {
        self.inherited = inherited;
        self
    }

    /// Set the `override_config` (user override) layer.
    pub fn with_override(mut self, override_config: FormValue) -> Self {
        self.override_config = override_config;
        self
    }

    /// Set the raw `config` layer (`entry.options.config`).
    pub fn with_config(mut self, config: FormValue) -> Self {
        self.config = config;
        self
    }
}

impl fmt::Debug for SettingsEntrySnapshot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SettingsEntrySnapshot")
            .field("entry_id_len", &self.entry_id.len())
            .field("ns_len", &self.ns.len())
            .field("fiber_uid_len", &self.fiber_uid.len())
            .field("active", &self.active)
            .field("has_schema", &self.schema.is_some())
            .field("effective", &self.effective)
            .field("inherited", &self.inherited)
            .field("override_config", &self.override_config)
            .field("config", &self.config)
            .finish()
    }
}

/// One active Loader entry's projected live configuration form descriptor
/// (`upstream/dsh/packages/settings/settings/src/index.ts:19-30,326-332`).
///
/// `Debug` prints only structural metadata and counts — never raw values or secrets.
#[derive(Clone, PartialEq)]
pub struct SettingsDescriptor {
    /// Profile namespace id.
    pub ns: String,
    /// Whether the UI may auto-generate a page when no custom page exists.
    pub auto_generate: bool,
    /// Bounded JSON projection of the entry's `volatile_form(schema)`.
    pub schema: JsonValue,
    /// Projected (and optionally redacted) effective value.
    pub value: Option<FormValue>,
    /// Projected (and optionally redacted) inherited base value.
    pub base: Option<FormValue>,
    /// Projected (and optionally redacted) user override value.
    pub user: Option<FormValue>,
    /// Monotonic descriptor revision tracked by [`RevisionTracker`].
    pub revision: u64,
    /// Always [`SETTINGS_APPLIES_LIVE`] (`"live"`).
    pub applies: &'static str,
    /// Secret slots extracted from `value` when `redact == true`; empty when `redact == false`.
    pub secrets: Vec<SettingsSecretView>,
}

impl fmt::Debug for SettingsDescriptor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SettingsDescriptor")
            .field("ns_len", &self.ns.len())
            .field("auto_generate", &self.auto_generate)
            .field("has_value", &self.value.is_some())
            .field("has_base", &self.base.is_some())
            .field("has_user", &self.user.is_some())
            .field("revision", &self.revision)
            .field("applies", &self.applies)
            .field("secrets_len", &self.secrets.len())
            .finish()
    }
}

/// Output returned by [`SettingsForms::describe`].
#[derive(Debug, Clone, PartialEq)]
pub struct DescribeOutput {
    /// Active descriptors with volatile fields.
    pub descriptors: Vec<SettingsDescriptor>,
    /// `settings/document-updated` events generated by this describe pass.
    pub events: Vec<DocumentUpdatedEvent>,
}

/// Outcome returned by [`SettingsForms::update`], [`SettingsForms::replace`],
/// and [`SettingsForms::mutate`] (`index.ts:342-373,424`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WriteOutcome {
    /// Persisted namespace revision returned by [`SettingsDocumentStore`].
    pub revision: u64,
    /// `settings/document-updated` events emitted by the automatic post-write `describe`.
    pub events: Vec<DocumentUpdatedEvent>,
}

/// Outcome returned by [`SettingsForms::import_legacy`] (`index.ts:240-257`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LegacyImportOutcome {
    /// Store-level legacy import report (`.imported` path, imported & skipped sections).
    pub report: LegacyImportReport,
    /// `settings/document-updated` events emitted by the post-import `describe`.
    pub events: Vec<DocumentUpdatedEvent>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct PresentationPolicy {
    auto: Option<bool>,
    generation: u64,
}

struct SettingsFormsInner {
    store: Option<SettingsDocumentStore>,
    entries: Vec<SettingsEntrySnapshot>,
    revisions: RevisionTracker,
    presentations: BTreeMap<String, PresentationPolicy>,
    next_generation: u64,
    pending_invalidation: bool,
    closed: bool,
}

/// Linear guard returned by [`SettingsForms::configure`] (`index.ts:259-275`).
///
/// Consuming [`Self::dispose`] removes the registered presentation policy only
/// if the owner still holds the exact same policy generation, and triggers an
/// invalidation mark when the service is still open.
#[must_use = "PresentationGuard must be explicitly disposed via dispose(self)"]
pub struct PresentationGuard {
    inner: Arc<Mutex<SettingsFormsInner>>,
    owner_key: String,
    generation: u64,
}

impl PresentationGuard {
    /// Borrow the owner key this guard belongs to.
    pub fn owner_key(&self) -> &str {
        &self.owner_key
    }

    /// Monotonic policy generation captured at `configure` time.
    pub const fn generation(&self) -> u64 {
        self.generation
    }

    /// Explicitly dispose this presentation policy (`index.ts:270-274`, Invariant #4).
    ///
    /// Removes the policy only if `presentations[owner_key]` still matches this
    /// guard's `generation`. Marks `pending_invalidation = true` when removed
    /// while the service is open.
    pub fn dispose(self) -> Result<(), SettingsFormsError> {
        const LOC: &str =
            "harness-settings-forms::PresentationGuard::dispose (settings/src/index.ts:270-274)";
        let mut inner = self.inner.lock().map_err(|_| {
            SettingsFormsError::new(
                SettingsFormsErrorCode::LockPoisoned,
                "unpoisoned SettingsForms state lock",
                "mutex_poisoned=true",
                LOC,
            )
        })?;
        let matches_generation = inner
            .presentations
            .get(&self.owner_key)
            .is_some_and(|policy| policy.generation == self.generation);
        if matches_generation {
            inner.presentations.remove(&self.owner_key);
            if !inner.closed {
                inner.pending_invalidation = true;
            }
        }
        Ok(())
    }
}

impl fmt::Debug for PresentationGuard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PresentationGuard")
            .field("owner_key_len", &self.owner_key.len())
            .field("generation", &self.generation)
            .finish()
    }
}

/// Cordis `SettingsForms` service (`upstream/dsh/packages/settings/settings/src/index.ts:222-434`).
///
/// - Explicitly injected [`SettingsDocumentStore`] and [`SettingsEntrySnapshot`] list
///   (zero `env`, `cwd`, or clock defaults).
/// - Implements [`harness_cordis::Service`] with `name() == "settings"`.
/// - Consumed via [`Self::close`] (Invariant #4) or marked terminal via
///   [`Self::shutdown`] / Cordis fiber disposal (`index.ts:233`).
/// - `Debug` never prints secret values, raw configs, or filesystem paths.
#[must_use = "SettingsForms must be explicitly closed via close(self)"]
pub struct SettingsForms {
    path: PathBuf,
    inner: Arc<Mutex<SettingsFormsInner>>,
}

impl fmt::Debug for SettingsForms {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut ds = f.debug_struct("SettingsForms");
        ds.field("path_bytes", &self.path.as_os_str().as_encoded_bytes().len());
        match self.inner.lock() {
            Ok(guard) => {
                ds.field("entries_count", &guard.entries.len())
                    .field("tracked_revisions", &guard.revisions.len())
                    .field("presentations_count", &guard.presentations.len())
                    .field("pending_invalidation", &guard.pending_invalidation)
                    .field("closed", &guard.closed);
            }
            Err(_) => {
                ds.field("lock_poisoned", &true);
            }
        }
        ds.finish()
    }
}

impl Service for SettingsForms {
    fn name(&self) -> &str {
        SETTINGS_SERVICE_NAME
    }

    fn check(&self) -> bool {
        !self.is_closed()
    }
}

impl SettingsForms {
    /// Construct a new [`SettingsForms`] service from an explicit
    /// [`SettingsDocumentStore`] and validated [`SettingsEntrySnapshot`] list
    /// (`settings/src/index.ts:222-235`, `config-editor/src/index.ts:67-80`).
    ///
    /// Fails closed if `entries.len() > MAX_NAMESPACES`, if any `entry_id` or `ns`
    /// is empty or exceeds [`MAX_KEY_BYTES`], if an active entry has an empty
    /// `fiber_uid`, or if duplicate `entry_id` or duplicate `ns` exist.
    pub fn new(
        store: SettingsDocumentStore,
        entries: Vec<SettingsEntrySnapshot>,
    ) -> Result<Self, SettingsFormsError> {
        const LOC: &str =
            "harness-settings-forms::SettingsForms::new (settings/src/index.ts:222-235)";
        if let Err(err) = validate_entries(&entries, LOC) {
            store.close();
            return Err(err);
        }
        let path = store.path().to_path_buf();
        Ok(Self {
            path,
            inner: Arc::new(Mutex::new(SettingsFormsInner {
                store: Some(store),
                entries,
                revisions: RevisionTracker::new(),
                presentations: BTreeMap::new(),
                next_generation: 0,
                pending_invalidation: false,
                closed: false,
            })),
        })
    }

    /// Build a Cordis [`FnPlugin`] providing `"settings"` (`Arc<SettingsForms>`),
    /// injecting [`SETTINGS_FORMS_INJECT`] (`["configEditor", "profileContext"]`),
    /// declaring [`Cap::Fs`], and wiring fiber disposal to close the service
    /// (`settings/src/index.ts:224,231-233`).
    pub fn plugin(service: Arc<Self>) -> FnPlugin {
        let provide_svc = Arc::clone(&service);
        FnPlugin::new(SETTINGS_SERVICE_NAME, move |ctx| {
            let _ = ctx.provide_arc(SETTINGS_SERVICE_NAME, Arc::clone(&provide_svc))?;
            let dispose_svc = Arc::clone(&provide_svc);
            let _ = ctx.effect_fn("settings-forms:dispose", move || {
                dispose_svc.shutdown_service();
                Ok(())
            })?;
            Ok(())
        })
        .with_inject(Inject::required(SETTINGS_FORMS_INJECT))
        .with_provide([SETTINGS_SERVICE_NAME])
        .with_declared_caps(declared_caps())
    }

    /// Atomically validate and replace the current entry snapshots
    /// (`config-editor/src/index.ts:67-80`).
    ///
    /// Transactional: if validation fails or the service is closed, existing
    /// snapshots remain untouched.
    pub fn with_entries(
        &self,
        entries: Vec<SettingsEntrySnapshot>,
    ) -> Result<(), SettingsFormsError> {
        const LOC: &str = "harness-settings-forms::SettingsForms::with_entries";
        let mut inner = self.lock_inner(LOC)?;
        ensure_open(&inner, LOC)?;
        validate_entries(&entries, LOC)?;
        inner.entries = entries;
        Ok(())
    }

    /// Whether the active profile accepts form edits (`settings/src/index.ts:290`).
    pub const fn writable(&self) -> bool {
        true
    }

    /// Configured settings document path (`settings/src/index.ts:291`).
    pub fn document_path(&self) -> &Path {
        &self.path
    }

    /// Synchronous projection of `prepareDocument()` returning the same path as
    /// [`Self::document_path`] (`settings/src/index.ts:292-295`).
    pub fn prepare_document(&self) -> Result<&Path, SettingsFormsError> {
        const LOC: &str =
            "harness-settings-forms::SettingsForms::prepare_document (settings/src/index.ts:292-295)";
        let inner = self.lock_inner(LOC)?;
        ensure_open(&inner, LOC)?;
        Ok(&self.path)
    }

    /// Whether this service has been shut down / closed.
    pub fn is_closed(&self) -> bool {
        match self.inner.lock() {
            Ok(guard) => guard.closed,
            Err(_) => true,
        }
    }

    /// Register a plugin instance's automatic-page presentation policy
    /// (`settings/src/index.ts:259-275`).
    ///
    /// Rejects duplicate configuration for the same `owner_key` until its
    /// [`PresentationGuard`] is disposed. Marks `pending_invalidation = true`.
    pub fn configure(
        &self,
        owner_key: impl Into<String>,
        auto: Option<bool>,
    ) -> Result<PresentationGuard, SettingsFormsError> {
        const LOC: &str =
            "harness-settings-forms::SettingsForms::configure (settings/src/index.ts:259-275)";
        let owner_key = owner_key.into();
        if owner_key.is_empty() {
            return Err(SettingsFormsError::new(
                SettingsFormsErrorCode::InvalidOwnerKey,
                "non-empty presentation owner_key",
                "owner_key_len=0",
                LOC,
            ));
        }
        if owner_key.len() > MAX_KEY_BYTES {
            return Err(SettingsFormsError::limit_exceeded(
                "owner_key_bytes",
                owner_key.len(),
                MAX_KEY_BYTES,
                LOC,
            ));
        }

        let mut inner = self.lock_inner(LOC)?;
        ensure_open(&inner, LOC)?;

        if inner.presentations.contains_key(&owner_key) {
            return Err(SettingsFormsError::new(
                SettingsFormsErrorCode::PresentationAlreadyConfigured,
                "unconfigured presentation owner_key",
                format!("owner_key_len={} already_configured=true", owner_key.len()),
                LOC,
            ));
        }

        let next_count = inner.presentations.len().checked_add(1).ok_or_else(|| {
            SettingsFormsError::limit_exceeded("presentations", usize::MAX, MAX_NAMESPACES, LOC)
        })?;
        if next_count > MAX_NAMESPACES {
            return Err(SettingsFormsError::limit_exceeded(
                "presentations",
                next_count,
                MAX_NAMESPACES,
                LOC,
            ));
        }

        let generation = inner.next_generation.checked_add(1).ok_or_else(|| {
            SettingsFormsError::new(
                SettingsFormsErrorCode::LimitExceeded,
                "presentation generation < u64::MAX",
                "generation=u64::MAX",
                LOC,
            )
        })?;
        inner.next_generation = generation;
        inner.presentations.insert(
            owner_key.clone(),
            PresentationPolicy { auto, generation },
        );
        inner.pending_invalidation = true;

        Ok(PresentationGuard {
            inner: Arc::clone(&self.inner),
            owner_key,
            generation,
        })
    }

    /// Mark the service as needing a descriptor refresh
    /// (`settings/src/index.ts:277-287`, synchronous pending-flag projection).
    ///
    /// Fails closed with [`SettingsFormsErrorCode::Closed`] once shut down and
    /// does not set the pending flag.
    pub fn invalidate(&self) -> Result<(), SettingsFormsError> {
        const LOC: &str =
            "harness-settings-forms::SettingsForms::invalidate (settings/src/index.ts:277-287)";
        let mut inner = self.lock_inner(LOC)?;
        ensure_open(&inner, LOC)?;
        inner.pending_invalidation = true;
        Ok(())
    }

    /// Synchronous projection of the `app-boot/config-reload` listener
    /// (`settings/src/index.ts:234`), equivalent to [`Self::invalidate`].
    pub fn on_config_reload(&self) -> Result<(), SettingsFormsError> {
        self.invalidate()
    }

    /// Consume and return the pending invalidation flag.
    pub fn take_pending_invalidation(&self) -> bool {
        match self.inner.lock() {
            Ok(mut guard) => {
                let pending = guard.pending_invalidation;
                guard.pending_invalidation = false;
                pending
            }
            Err(_) => false,
        }
    }

    /// Inspect whether an invalidation mark is currently pending without consuming it.
    pub fn has_pending_invalidation(&self) -> bool {
        match self.inner.lock() {
            Ok(guard) => guard.pending_invalidation,
            Err(_) => false,
        }
    }

    /// Project all active entries with volatile schemas, update revision state
    /// transactionally, and return descriptors + `settings/document-updated` events
    /// (`settings/src/index.ts:297-340`).
    ///
    /// Transactional: if projection of any entry fails, revision tracking state
    /// is left completely unchanged.
    pub fn describe(&self, redact: bool) -> Result<DescribeOutput, SettingsFormsError> {
        const LOC: &str =
            "harness-settings-forms::SettingsForms::describe (settings/src/index.ts:297-340)";
        let mut inner = self.lock_inner(LOC)?;
        ensure_open(&inner, LOC)?;
        describe_locked(&mut inner, redact, LOC)
    }

    /// Merge editable volatile fields into namespace `ns` (`settings/src/index.ts:342-345,424`).
    ///
    /// Delegates persistence to [`SettingsDocumentStore::update`], synchronizes the
    /// snapshot on success, and automatically invokes `describe` once. On failure,
    /// neither entries nor revisions are modified and no events are produced.
    pub fn update(
        &self,
        ns: &str,
        patch: FormValue,
        expected_revision: Option<u64>,
    ) -> Result<WriteOutcome, SettingsFormsError> {
        const LOC: &str =
            "harness-settings-forms::SettingsForms::update (settings/src/index.ts:342-345,375-425)";
        self.execute_write(ns, expected_revision, LOC, |store, schema, inherited, exp| {
            store.update(ns, Some(schema), patch, inherited, exp)
        })
    }

    /// Reset all volatile fields of namespace `ns` to `inherited + section`
    /// (`settings/src/index.ts:352-355,424`).
    ///
    /// Preserves non-volatile fields; on failure leaves entries and revisions unchanged.
    pub fn replace(
        &self,
        ns: &str,
        section: FormValue,
        expected_revision: Option<u64>,
    ) -> Result<WriteOutcome, SettingsFormsError> {
        const LOC: &str =
            "harness-settings-forms::SettingsForms::replace (settings/src/index.ts:352-355,375-425)";
        self.execute_write(ns, expected_revision, LOC, |store, schema, inherited, exp| {
            store.replace(ns, Some(schema), section, inherited, exp)
        })
    }

    /// Apply ordered path edits to namespace `ns` (`settings/src/index.ts:363-373,424`).
    ///
    /// Preserves non-volatile fields and redacted secrets; on failure leaves entries
    /// and revisions unchanged.
    pub fn mutate(
        &self,
        ns: &str,
        ops: Vec<SettingsPathOpView>,
        expected_revision: Option<u64>,
    ) -> Result<WriteOutcome, SettingsFormsError> {
        const LOC: &str =
            "harness-settings-forms::SettingsForms::mutate (settings/src/index.ts:363-373,375-425)";
        self.execute_write(ns, expected_revision, LOC, |store, schema, inherited, exp| {
            store.mutate(ns, Some(schema), ops, inherited, exp)
        })
    }

    /// Explicitly import a legacy settings JSON-subset document using schemas from
    /// the current active snapshots (`settings/src/index.ts:240-257`).
    ///
    /// Delegates file rename/read/per-section update to
    /// [`SettingsDocumentStore::import_legacy`], synchronizes imported snapshots,
    /// and runs `describe` once to produce update events.
    pub fn import_legacy(
        &self,
        legacy_path: impl AsRef<Path>,
        platform: LegacyPlatform,
    ) -> Result<LegacyImportOutcome, SettingsFormsError> {
        const LOC: &str =
            "harness-settings-forms::SettingsForms::import_legacy (settings/src/index.ts:240-257)";
        let mut inner = self.lock_inner(LOC)?;
        ensure_open(&inner, LOC)?;

        let mut schemas = BTreeMap::new();
        for entry in &inner.entries {
            if entry.active {
                if let Some(schema) = &entry.schema {
                    schemas.insert(entry.ns.clone(), schema.clone());
                }
            }
        }

        let report = {
            let store = inner
                .store
                .as_mut()
                .ok_or_else(|| SettingsFormsError::closed(LOC))?;
            store
                .import_legacy(legacy_path, platform, &schemas)
                .map_err(|e| SettingsFormsError::from_host_err(e, LOC))?
        };

        if !report.imported.is_empty() {
            let loaded = {
                let store = inner
                    .store
                    .as_mut()
                    .ok_or_else(|| SettingsFormsError::closed(LOC))?;
                store
                    .load()
                    .map_err(|e| SettingsFormsError::from_host_err(e, LOC))?
            };
            let imported_namespaces: BTreeSet<&str> = report
                .imported
                .iter()
                .map(|row| row.target_ns.as_str())
                .collect();
            for entry in &mut inner.entries {
                if imported_namespaces.contains(entry.ns.as_str()) {
                    if let Some(persisted) = loaded.section(&entry.ns) {
                        sync_entry_from_persisted(entry, persisted, LOC)?;
                    }
                }
            }
        }

        let described = describe_locked(&mut inner, false, LOC)?;
        Ok(LegacyImportOutcome {
            report,
            events: described.events,
        })
    }

    /// Mark the service closed and close the underlying store (`settings/src/index.ts:233`).
    ///
    /// Idempotent: calling `shutdown` repeatedly is a safe no-op. Subsequent
    /// `describe`, `update`, `replace`, `mutate`, `configure`, `invalidate`,
    /// `on_config_reload`, `with_entries`, `import_legacy`, and `prepare_document`
    /// calls fail closed with [`SettingsFormsErrorCode::Closed`].
    pub fn shutdown(&mut self) {
        self.shutdown_service();
    }

    /// Shared-reference shutdown used by Cordis fiber effect disposal (`index.ts:233`).
    ///
    /// Idempotent and fail-safe (never panics).
    pub fn shutdown_service(&self) {
        if let Ok(mut guard) = self.inner.lock() {
            guard.closed = true;
            guard.pending_invalidation = false;
            if let Some(store) = guard.store.take() {
                store.close();
            }
        }
    }

    /// Explicitly consume this service handle and close the underlying
    /// [`SettingsDocumentStore`] (Blood `ownership.txt:39-48`, Invariant #4).
    pub fn close(self) {
        self.shutdown_service();
    }

    fn execute_write<F>(
        &self,
        ns: &str,
        expected_revision: Option<u64>,
        location: &'static str,
        store_op: F,
    ) -> Result<WriteOutcome, SettingsFormsError>
    where
        F: FnOnce(
            &mut SettingsDocumentStore,
            &FormSchemaNode,
            &FormValue,
            Option<u64>,
        ) -> Result<u64, harness_settings_host::SettingsHostError>,
    {
        if ns.is_empty() {
            return Err(SettingsFormsError::new(
                SettingsFormsErrorCode::InvalidWriteInput,
                "non-empty namespace id",
                "ns_len=0",
                location,
            ));
        }
        if ns.len() > MAX_KEY_BYTES {
            return Err(SettingsFormsError::limit_exceeded(
                "ns_bytes",
                ns.len(),
                MAX_KEY_BYTES,
                location,
            ));
        }

        let mut inner = self.lock_inner(location)?;
        ensure_open(&inner, location)?;

        let idx = inner
            .entries
            .iter()
            .position(|entry| entry.ns == ns)
            .ok_or_else(|| {
                SettingsFormsError::new(
                    SettingsFormsErrorCode::EntryNotConfigurable,
                    "configurable plugin entry matching ns",
                    format!("ns_len={} found=false", ns.len()),
                    location,
                )
            })?;

        let (active, schema, inherited_plain) = {
            let entry = &inner.entries[idx];
            let schema = entry.schema.clone().ok_or_else(|| {
                SettingsFormsError::new(
                    SettingsFormsErrorCode::EntryNotConfigurable,
                    "plugin entry with Config schema",
                    format!("ns_len={} schema=None", ns.len()),
                    location,
                )
            })?;
            let inherited_plain = plain_config(&entry.inherited)
                .map_err(|e| SettingsFormsError::from_form_err(e, location))?;
            (entry.active, schema, inherited_plain)
        };

        // Match `index.ts:383-384` before `index.ts:390`: check volatile form then active state.
        let maybe_form = volatile_form(&schema)
            .map_err(|e| SettingsFormsError::from_form_err(e, location))?;
        if maybe_form.is_none() {
            return Err(SettingsFormsError::new(
                SettingsFormsErrorCode::NoVolatileFields,
                "plugin entry with at least one meta.volatile field",
                format!("ns_len={} volatile_form=None", ns.len()),
                location,
            ));
        }
        if !active {
            return Err(SettingsFormsError::new(
                SettingsFormsErrorCode::EntryNoLongerConfigurable,
                "active configurable plugin entry",
                format!("ns_len={} active=false", ns.len()),
                location,
            ));
        }

        let store_revision = {
            let store = inner
                .store
                .as_mut()
                .ok_or_else(|| SettingsFormsError::closed(location))?;
            store_op(store, &schema, &inherited_plain, expected_revision)
                .map_err(|e| SettingsFormsError::from_host_err(e, location))?
        };

        // Write succeeded on disk; synchronize snapshot and run automatic post-write describe.
        let persisted = {
            let store = inner
                .store
                .as_mut()
                .ok_or_else(|| SettingsFormsError::closed(location))?;
            let view = store
                .load()
                .map_err(|e| SettingsFormsError::from_host_err(e, location))?;
            view.section(ns).cloned()
        };

        if let Some(persisted_section) = persisted {
            if let Some(entry) = inner.entries.get_mut(idx) {
                sync_entry_from_persisted(entry, &persisted_section, location)?;
            }
        }

        let described = describe_locked(&mut inner, false, location)?;
        Ok(WriteOutcome {
            revision: store_revision,
            events: described.events,
        })
    }

    fn lock_inner(
        &self,
        location: &'static str,
    ) -> Result<MutexGuard<'_, SettingsFormsInner>, SettingsFormsError> {
        self.inner.lock().map_err(|_| {
            SettingsFormsError::new(
                SettingsFormsErrorCode::LockPoisoned,
                "unpoisoned SettingsForms state lock",
                "mutex_poisoned=true",
                location,
            )
        })
    }
}

struct StagedDescriptor {
    ns: String,
    schema: JsonValue,
    value: Option<FormValue>,
    base: Option<FormValue>,
    user: Option<FormValue>,
    secrets: Vec<SettingsSecretView>,
}

fn describe_locked(
    inner: &mut SettingsFormsInner,
    redact: bool,
    location: &'static str,
) -> Result<DescribeOutput, SettingsFormsError> {
    let mut rev_inputs: Vec<DescribeEntryInput> = Vec::new();
    let mut staged: Vec<StagedDescriptor> = Vec::new();

    // Phase 1: project every eligible entry completely before mutating RevisionTracker.
    for entry in &inner.entries {
        if !entry.active {
            continue;
        }
        let Some(schema) = entry.schema.as_ref() else {
            continue;
        };
        let Some(form) = volatile_form(schema)
            .map_err(|e| SettingsFormsError::from_form_err(e, location))?
        else {
            continue;
        };

        let raw = schema_json::encode_raw_fingerprint(
            &entry.fiber_uid,
            schema,
            &entry.config,
            location,
        )?;

        let auto_generate = inner
            .presentations
            .get(&entry.fiber_uid)
            .and_then(|policy| policy.auto)
            .unwrap_or(true);

        let form_schema_json = schema_to_json(&form)?;

        let effective_plain = plain_config(&entry.effective)
            .map_err(|e| SettingsFormsError::from_form_err(e, location))?;
        let value_projected = project_form(&form, &effective_plain)
            .map_err(|e| SettingsFormsError::from_form_err(e, location))?;

        let inherited_plain = plain_config(&entry.inherited)
            .map_err(|e| SettingsFormsError::from_form_err(e, location))?;
        let base_projected = project_form(&form, &inherited_plain)
            .map_err(|e| SettingsFormsError::from_form_err(e, location))?;

        let user_projected = project_form(&form, &entry.override_config)
            .map_err(|e| SettingsFormsError::from_form_err(e, location))?;

        let (value, base, user, secrets) = if redact {
            let redacted_value = redact_form_secrets(&form, Some(&value_projected))
                .map_err(|e| SettingsFormsError::from_form_err(e, location))?;
            let redacted_base = redact_form_secrets(&form, Some(&base_projected))
                .map_err(|e| SettingsFormsError::from_form_err(e, location))?;
            let redacted_user = redact_form_secrets(&form, Some(&user_projected))
                .map_err(|e| SettingsFormsError::from_form_err(e, location))?;
            let secret_views = redacted_value
                .secrets
                .into_iter()
                .map(SettingsSecretView::from)
                .collect();
            (
                redacted_value.value,
                redacted_base.value,
                redacted_user.value,
                secret_views,
            )
        } else {
            (
                Some(value_projected),
                Some(base_projected),
                Some(user_projected),
                Vec::new(),
            )
        };

        rev_inputs.push(
            DescribeEntryInput::new(entry.entry_id.clone(), entry.ns.clone(), raw)
                .with_auto_generate(auto_generate),
        );
        staged.push(StagedDescriptor {
            ns: entry.ns.clone(),
            schema: form_schema_json,
            value,
            base,
            user,
            secrets,
        });
    }

    // Phase 2: commit revisions transactionally.
    let decision = inner
        .revisions
        .describe(&rev_inputs)
        .map_err(|e| SettingsFormsError::from_form_err(e, location))?;

    let mut descriptors = Vec::with_capacity(staged.len());
    for (stage, rev_meta) in staged.into_iter().zip(decision.descriptors.into_iter()) {
        descriptors.push(SettingsDescriptor {
            ns: stage.ns,
            auto_generate: rev_meta.auto_generate,
            schema: stage.schema,
            value: stage.value,
            base: stage.base,
            user: stage.user,
            revision: rev_meta.revision,
            applies: SETTINGS_APPLIES_LIVE,
            secrets: stage.secrets,
        });
    }

    Ok(DescribeOutput {
        descriptors,
        events: decision.events,
    })
}

fn sync_entry_from_persisted(
    entry: &mut SettingsEntrySnapshot,
    persisted: &FormValue,
    location: &'static str,
) -> Result<(), SettingsFormsError> {
    let inherited_plain = plain_config(&entry.inherited)
        .map_err(|e| SettingsFormsError::from_form_err(e, location))?;
    let next_effective = merge_form_layers(&inherited_plain, persisted)
        .map_err(|e| SettingsFormsError::from_form_err(e, location))?;
    entry.config = persisted.clone();
    entry.override_config = persisted.clone();
    entry.effective = next_effective;
    Ok(())
}

fn ensure_open(
    inner: &SettingsFormsInner,
    location: &'static str,
) -> Result<(), SettingsFormsError> {
    if inner.closed {
        return Err(SettingsFormsError::closed(location));
    }
    Ok(())
}

fn validate_entries(
    entries: &[SettingsEntrySnapshot],
    location: &'static str,
) -> Result<(), SettingsFormsError> {
    if entries.len() > MAX_NAMESPACES {
        return Err(SettingsFormsError::limit_exceeded(
            "entries",
            entries.len(),
            MAX_NAMESPACES,
            location,
        ));
    }

    let mut seen_entry_ids = BTreeSet::new();
    let mut seen_namespaces = BTreeSet::new();

    for entry in entries {
        if entry.entry_id.is_empty() {
            return Err(SettingsFormsError::new(
                SettingsFormsErrorCode::InvalidSnapshot,
                "non-empty entry_id",
                "entry_id_len=0",
                location,
            ));
        }
        if entry.entry_id.len() > MAX_KEY_BYTES {
            return Err(SettingsFormsError::limit_exceeded(
                "entry_id_bytes",
                entry.entry_id.len(),
                MAX_KEY_BYTES,
                location,
            ));
        }
        if entry.ns.is_empty() {
            return Err(SettingsFormsError::new(
                SettingsFormsErrorCode::InvalidSnapshot,
                "non-empty ns",
                "ns_len=0",
                location,
            ));
        }
        if entry.ns.len() > MAX_KEY_BYTES {
            return Err(SettingsFormsError::limit_exceeded(
                "ns_bytes",
                entry.ns.len(),
                MAX_KEY_BYTES,
                location,
            ));
        }
        if entry.fiber_uid.len() > MAX_KEY_BYTES {
            return Err(SettingsFormsError::limit_exceeded(
                "fiber_uid_bytes",
                entry.fiber_uid.len(),
                MAX_KEY_BYTES,
                location,
            ));
        }
        if entry.active && entry.fiber_uid.is_empty() {
            return Err(SettingsFormsError::new(
                SettingsFormsErrorCode::InvalidSnapshot,
                "non-empty fiber_uid for active entry",
                "fiber_uid_len=0",
                location,
            ));
        }
        if !seen_entry_ids.insert(entry.entry_id.as_str()) {
            return Err(SettingsFormsError::new(
                SettingsFormsErrorCode::DuplicateEntryId,
                "unique entry_id across entries",
                format!("duplicate entry_id_len={}", entry.entry_id.len()),
                location,
            ));
        }
        if !seen_namespaces.insert(entry.ns.as_str()) {
            return Err(SettingsFormsError::new(
                SettingsFormsErrorCode::DuplicateNamespace,
                "unique ns across entries",
                format!("duplicate ns_len={}", entry.ns.len()),
                location,
            ));
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    use super::*;

    static UNIT_SEQ: AtomicU64 = AtomicU64::new(1);

    fn temp_unit_dir(label: &str) -> PathBuf {
        let pid = std::process::id();
        let seq = UNIT_SEQ.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "harness-settings-forms-unit-{label}-{pid}-{nanos:x}-{seq:x}"
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn declared_caps_and_service_constants_match_upstream() {
        assert_eq!(declared_caps(), vec![Cap::Fs]);
        assert_eq!(SETTINGS_SERVICE_NAME, "settings");
        assert_eq!(SETTINGS_FORMS_INJECT, ["configEditor", "profileContext"]);
    }

    #[test]
    fn stale_presentation_guard_generation_does_not_remove_newer_policy() {
        let dir = temp_unit_dir("stale-gen");
        let store = SettingsDocumentStore::new(dir.join("settings.json")).unwrap();
        let schema = FormSchemaNode::object([("flag", FormSchemaNode::boolean().volatile())]);
        let entry = SettingsEntrySnapshot::new("e1", "ns1", "fiber-1").with_schema(schema);
        let forms = SettingsForms::new(store, vec![entry]).unwrap();

        let g1 = forms.configure("fiber-1", Some(false)).unwrap();
        assert_eq!(g1.owner_key(), "fiber-1");
        assert_eq!(g1.generation(), 1);
        assert!(forms.take_pending_invalidation());

        // Simulate a newer policy generation replacing the slot directly to test guard generation check.
        {
            let mut inner = forms.inner.lock().unwrap();
            inner.presentations.insert(
                "fiber-1".to_owned(),
                PresentationPolicy {
                    auto: Some(false),
                    generation: 99,
                },
            );
        }

        // Disposing stale guard (gen=1) must NOT remove gen=99 and must NOT trigger invalidation.
        g1.dispose().unwrap();
        assert!(!forms.take_pending_invalidation());
        let out = forms.describe(false).unwrap();
        assert_eq!(out.descriptors.len(), 1);
        assert!(!out.descriptors[0].auto_generate);

        forms.close();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn schema_to_json_projects_structure_and_enforces_depth_limit() {
        let schema = FormSchemaNode::object([
            (
                "token",
                FormSchemaNode::string()
                    .volatile()
                    .secret()
                    .with_default(FormValue::String("sk-unit-secret".to_owned()))
                    .with_required(true),
            ),
            (
                "items",
                FormSchemaNode::array(FormSchemaNode::number()).volatile(),
            ),
            (
                "choice",
                FormSchemaNode::union([FormSchemaNode::string(), FormSchemaNode::boolean()])
                    .volatile(),
            ),
        ]);

        let form = volatile_form(&schema).unwrap().unwrap();
        let json = schema_to_json(&form).unwrap();
        let JsonValue::Object(root) = &json else {
            panic!("expected object");
        };
        assert_eq!(root.get("type"), Some(&JsonValue::String("object".to_owned())));
        let JsonValue::Object(dict) = root.get("dict").unwrap() else {
            panic!("expected dict");
        };
        let JsonValue::Object(token_node) = dict.get("token").unwrap() else {
            panic!("expected token");
        };
        let JsonValue::Object(token_meta) = token_node.get("meta").unwrap() else {
            panic!("expected token meta");
        };
        assert_eq!(token_meta.get("volatile"), Some(&JsonValue::Bool(false)));
        assert_eq!(
            token_meta.get("role"),
            Some(&JsonValue::String("secret".to_owned()))
        );
        // plain_schema strips default and required on secret nodes
        assert!(!token_meta.contains_key("default"));
        assert!(!token_meta.contains_key("required"));

        // Depth limit enforced fail-closed
        let mut deep = FormSchemaNode::string();
        for _ in 0..=MAX_SCHEMA_DEPTH {
            deep = FormSchemaNode::array(deep);
        }
        let err = schema_to_json(&deep).unwrap_err();
        assert_eq!(err.code, SettingsFormsErrorCode::LimitExceeded);
    }

    #[test]
    fn describe_is_transactional_when_entry_projection_fails() {
        let dir = temp_unit_dir("tx-describe");
        let store = SettingsDocumentStore::new(dir.join("settings.json")).unwrap();
        let schema = FormSchemaNode::object([("k", FormSchemaNode::string().volatile())]);

        let e_good = SettingsEntrySnapshot::new("e-good", "ns-good", "f-good")
            .with_schema(schema.clone())
            .with_config(FormValue::object([("k", FormValue::String("v1".to_owned()))]));
        let e_bad = SettingsEntrySnapshot::new("e-bad", "ns-bad", "f-bad")
            .with_schema(schema.clone())
            .with_config(FormValue::object([("k", FormValue::Float(f64::NAN))]));

        let forms = SettingsForms::new(store, vec![e_good.clone(), e_bad]).unwrap();

        // Projection fails on e-bad (non-finite float in config); RevisionTracker must remain untouched.
        let err = forms.describe(true).unwrap_err();
        assert_eq!(err.code, SettingsFormsErrorCode::InvalidWriteInput);
        {
            let inner = forms.inner.lock().unwrap();
            assert!(inner.revisions.is_empty());
        }

        // Replacing with valid entry starts cleanly at revision 0.
        forms.with_entries(vec![e_good]).unwrap();
        let out = forms.describe(true).unwrap();
        assert_eq!(out.descriptors.len(), 1);
        assert_eq!(out.descriptors[0].revision, 0);
        assert_eq!(out.events.len(), 1);
        assert_eq!(out.events[0].revision, 0);

        forms.close();
        let _ = fs::remove_dir_all(&dir);
    }
}
