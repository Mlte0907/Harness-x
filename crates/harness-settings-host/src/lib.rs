//! `harness-settings-host` — Host-filesystem JSON-subset settings document store
//! for HarnessX: [`SettingsDocumentStore`], `load`, `update`, `replace`, `mutate`,
//! `import_legacy`, and consuming `close(self)`.
//!
//! Pure form-write planning (`plan_update`, `plan_replace`, `plan_mutate`,
//! `plan_legacy_import`, volatile path validation, volatile key stripping, and
//! layer merging) is reused directly from `harness-settings-form` (`caps = []`).
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/settings/settings/src/index.ts:44-64,200-208,240-257,313-317,342-425`
//!     (`SettingsConflictError` / `SETTINGS_CONFLICT`, `LEGACY_SECTION_ENTRIES`,
//!     `importLegacyDocument` rename-before-read & per-section skip, revision
//!     monotonicity on raw content change, `update`/`replace`/`mutate`/`write`)
//!   - `upstream/dsh/packages/settings/settings/src/schema.ts:6-79`
//!     (`volatileForm`, `projectForm`, `isVolatilePath` via `harness-settings-form`)
//!   - `upstream/dsh/packages/settings/settings/src/types.ts:10-77`
//!     (redacted secret/wire boundary contract)
//!   - `upstream/dsh/packages/util/atomic-write/src/index.ts:47-84,87-287`
//!     (same-directory `O_EXCL` `0o600` tmp + `0o700` parent mkdir + atomic rename
//!     + sibling `<filename>.lock` `withFileLock`, shared via `harness-host-fs`
//!     in `docs/tasks/M2-batch37.yaml` M2-086 and `docs/tasks/M2-batch38.yaml` M2-088)
//!   - `upstream/dsh/packages/storage/storage-json/src/atomic.ts:18-51`
//!     (`sync_all` + POSIX parent directory fsync; Windows no-op, via `harness-host-fs`)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/packages.txt:27-30` & `AGENTS.md` §4 Invariant #2
//!     (`declared_caps() -> vec![Cap::Fs]`; pure logic crate
//!     `harness-settings-form` remains untouched with `caps = []`)
//!   - `upstream/blood-guide/effects.txt:5-23` & Invariant #3 (explicit `path`,
//!     `legacy_path`, `platform`, `schemas`, and `inherited` injection; zero
//!     `env`, `cwd`, or wall-clock reads)
//!   - `upstream/blood-guide/ownership.txt:39-48` & Invariant #4 (`#[must_use]`
//!     consuming `close(self)` on [`SettingsDocumentStore`], `TmpFileGuard`, and
//!     `FileLockGuard`)
//!   - `upstream/blood-guide/style.txt:36-46` & `traps.txt:19-28` (closed error
//!     enum, Bar v2 stat-before-read + `take(max+1)` size cap, checked
//!     arithmetic, duplicate-key rejection at any nesting level, redacted
//!     `Debug`/errors, zero panics on public APIs)
//! - **Known differences** (`docs/tasks/M2-batch36.yaml`, `docs/tasks/M2-batch37.yaml`, `docs/tasks/M2-batch38.yaml`):
//!   - Synchronous API + consuming `close(self)` replaces upstream async Cordis
//!     `SettingsForms` / `configEditor.edit`; persisted documents use the JSON
//!     subset (`namespace -> section` object). Full YAML profile patches,
//!     Cordis service/configEditor/profile wiring, and settings watchers are
//!     deferred to later host assembly batches; non-JSON YAML fails closed
//!     rather than being misread.
//!   - Own-design hardening (`M2-batch38` M2-088): write paths (`update`,
//!     `replace`, `mutate`) hold the sibling `<path>.lock` across the entire
//!     read-plan-write cycle (default wait `2_000ms`), and `import_legacy` holds
//!     `<legacy_path>.lock` across probe-rename-read then releases it before
//!     applying per-section `update`s (avoiding self-deadlock when
//!     `legacy_path == store.path()`). Upstream `settings/settings` does not use
//!     `withFileLock`; readers remain lock-free, and contention timeout surfaces
//!     as [`SettingsHostErrorCode::LockTimeout`] (`FILE_LOCK_TIMEOUT`).
//!   - `O_NOFOLLOW` open hardening applies on Linux/macOS via `harness-host-fs`;
//!     other Unix targets and Windows fall back to `lstat` symlink checks, and
//!     Windows `fsync_directory` is a no-op (deferred to cross-platform CI).
//!   - `import_legacy` renames to `<path>.imported` before reading (matching
//!     `index.ts:241-247`) but fails closed if `<path>.imported` already exists
//!     (upstream POSIX rename overwrites), supports JSON-subset legacy documents
//!     with duplicate-key rejection, and skips sections lacking a schema or
//!     failing section validation/write preconditions into [`LegacyImportReport`].

#![forbid(unsafe_code)]

pub mod atomic;
pub mod error;
mod json_doc;

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::fmt;
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use harness_caps::Cap;
pub use harness_host_fs::{
    DEFAULT_LOCK_WAIT_MS, FILE_LOCK_TIMEOUT_CODE, MAX_LOCK_WAIT_MS, MAX_TMP_CREATE_ATTEMPTS,
};
use harness_host_fs::FileLockOptions;
pub use harness_settings_form::{
    FormSchemaMeta, FormSchemaNode, FormSchemaType, FormValue, LegacyPlatform, SettingsConflict,
    SettingsFormErrorCode, SettingsPathOpView, MAX_KEY_BYTES, MAX_LEGACY_SECTIONS, MAX_NAMESPACES,
    SETTINGS_CONFLICT_CODE,
};
use harness_settings_form::{
    plan_legacy_import, plan_mutate, plan_replace, plan_update, LegacySectionDecision,
    SettingsFormError, WriteEntryContext,
};
pub use harness_types::{DEFAULT_MAX_JSON_BYTES, DEFAULT_MAX_JSON_DEPTH, DEFAULT_MAX_JSON_NODES};
use harness_types::JsonLimits;

pub use error::{SettingsHostError, SettingsHostErrorCode};

/// Bar v2 cap on explicit path length in bytes (`M2-085`).
pub const MAX_PATH_BYTES: usize = 4_096;

/// Default Bar v2 cap on settings or legacy document size in bytes (256 KiB).
pub const MAX_DOCUMENT_BYTES: usize = DEFAULT_MAX_JSON_BYTES;

/// Suffix appended when renaming a legacy settings file before import
/// (`upstream/dsh/packages/settings/settings/src/index.ts:243`).
pub const LEGACY_IMPORTED_SUFFIX: &str = ".imported";

/// Host capabilities required by this I/O-boundary crate (Invariant #2).
pub fn declared_caps() -> Vec<Cap> {
    vec![Cap::Fs]
}

/// Snapshot returned by [`SettingsDocumentStore::load`].
///
/// `Debug` prints only section and revision counts, never setting values or keys.
#[derive(Clone, PartialEq)]
pub struct SettingsDocumentView {
    /// Persisted namespace sections (`namespace -> plain object FormValue`).
    pub sections: BTreeMap<String, FormValue>,
    /// Store-tracked revision per loaded namespace.
    pub revisions: BTreeMap<String, u64>,
}

impl SettingsDocumentView {
    /// Construct an empty document view.
    pub fn empty() -> Self {
        Self {
            sections: BTreeMap::new(),
            revisions: BTreeMap::new(),
        }
    }

    /// Whether no namespace sections are present.
    pub fn is_empty(&self) -> bool {
        self.sections.is_empty()
    }

    /// Number of loaded namespace sections.
    pub fn len(&self) -> usize {
        self.sections.len()
    }

    /// Borrow one loaded namespace section.
    pub fn section(&self, ns: &str) -> Option<&FormValue> {
        self.sections.get(ns)
    }

    /// Look up the store-tracked revision for one loaded namespace.
    pub fn revision(&self, ns: &str) -> Option<u64> {
        self.revisions.get(ns).copied()
    }
}

impl fmt::Debug for SettingsDocumentView {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SettingsDocumentView")
            .field("sections_count", &self.sections.len())
            .field("revisions_count", &self.revisions.len())
            .finish()
    }
}

/// Closed reason enum for a skipped section in [`LegacyImportReport`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LegacySkipReason {
    /// Section value failed `plan_legacy_import` shape validation (e.g. non-object).
    InvalidSection(SettingsFormErrorCode),
    /// Caller supplied no schema for the mapped target namespace.
    NoSchema,
    /// Target schema or section write preconditions rejected the section (e.g. non-volatile).
    UpdateRejected(SettingsHostErrorCode),
}

/// Record of one legacy section successfully imported into the settings document.
#[derive(Clone, PartialEq, Eq)]
pub struct LegacyImportedSection {
    /// Original section key from the legacy document.
    pub source_section: String,
    /// Mapped target namespace written to the store.
    pub target_ns: String,
    /// Store revision after importing this section.
    pub revision: u64,
}

impl fmt::Debug for LegacyImportedSection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LegacyImportedSection")
            .field("source_section_len", &self.source_section.len())
            .field("target_ns_len", &self.target_ns.len())
            .field("revision", &self.revision)
            .finish()
    }
}

/// Record of one legacy section skipped without aborting remaining sections.
#[derive(Clone, PartialEq, Eq)]
pub struct LegacySkippedSection {
    /// Original section key from the legacy document.
    pub source_section: String,
    /// Mapped target namespace.
    pub target_ns: String,
    /// Structured reason this section was skipped.
    pub reason: LegacySkipReason,
}

impl fmt::Debug for LegacySkippedSection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LegacySkippedSection")
            .field("source_section_len", &self.source_section.len())
            .field("target_ns_len", &self.target_ns.len())
            .field("reason", &self.reason)
            .finish()
    }
}

/// Outcome report returned by [`SettingsDocumentStore::import_legacy`].
///
/// `Debug` prints counts only — never section names, values, or filesystem paths.
#[derive(Clone, PartialEq, Eq)]
pub struct LegacyImportReport {
    /// Renamed `<legacy_path>.imported` path when a legacy file existed (`None` when missing).
    pub imported_path: Option<PathBuf>,
    /// Sections successfully merged into the settings document.
    pub imported: Vec<LegacyImportedSection>,
    /// Sections skipped due to missing schema, invalid shape, or non-volatile preconditions.
    pub skipped: Vec<LegacySkippedSection>,
}

impl LegacyImportReport {
    /// Construct an empty report (legacy file did not exist).
    pub fn empty() -> Self {
        Self {
            imported_path: None,
            imported: Vec::new(),
            skipped: Vec::new(),
        }
    }

    /// Whether no legacy file was imported (file missing).
    pub fn is_empty(&self) -> bool {
        self.imported_path.is_none() && self.imported.is_empty() && self.skipped.is_empty()
    }
}

impl fmt::Debug for LegacyImportReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LegacyImportReport")
            .field("renamed", &self.imported_path.is_some())
            .field("imported_count", &self.imported.len())
            .field("skipped_count", &self.skipped.len())
            .finish()
    }
}

#[derive(Clone, PartialEq, Eq)]
struct TrackedNamespace {
    last_raw: Option<String>,
    revision: u64,
}

/// Host-filesystem store for JSON-subset settings documents (`namespace -> section`).
///
/// - Path is explicitly injected via [`Self::new`] (zero `env`, `cwd`, or clock reads).
/// - Reuses `harness-settings-form` pure write/legacy planners (`plan_update`,
///   `plan_replace`, `plan_mutate`, `plan_legacy_import`).
/// - Consumed explicitly via [`Self::close`] (Invariant #4).
/// - `Debug` prints only path byte length, tracked namespace count, and byte limit.
#[must_use = "SettingsDocumentStore must be explicitly closed via close(self)"]
pub struct SettingsDocumentStore {
    path: PathBuf,
    max_document_bytes: usize,
    json_limits: JsonLimits,
    lock_wait_ms: u64,
    revisions: BTreeMap<String, TrackedNamespace>,
}

impl fmt::Debug for SettingsDocumentStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SettingsDocumentStore")
            .field("path_bytes", &self.path.as_os_str().as_encoded_bytes().len())
            .field("tracked_namespaces", &self.revisions.len())
            .field("max_document_bytes", &self.max_document_bytes)
            .field("lock_wait_ms", &self.lock_wait_ms)
            .finish()
    }
}

impl SettingsDocumentStore {
    /// Construct a store targeting an explicitly injected settings file `path`.
    ///
    /// Rejects empty paths, NUL bytes, paths exceeding [`MAX_PATH_BYTES`], and
    /// paths without a filename or explicit parent directory.
    pub fn new(path: impl Into<PathBuf>) -> Result<Self, SettingsHostError> {
        let path = path.into();
        let location = "harness-settings-host::SettingsDocumentStore::new";
        validate_target_path(&path, location)?;
        Ok(Self {
            path,
            max_document_bytes: MAX_DOCUMENT_BYTES,
            json_limits: JsonLimits::default(),
            lock_wait_ms: DEFAULT_LOCK_WAIT_MS,
            revisions: BTreeMap::new(),
        })
    }

    /// Override the bounded writer lock wait duration (`0..=MAX_LOCK_WAIT_MS`,
    /// default [`DEFAULT_LOCK_WAIT_MS`]).
    pub fn with_lock_wait_ms(mut self, wait_ms: u64) -> Result<Self, SettingsHostError> {
        let location = "harness-settings-host::SettingsDocumentStore::with_lock_wait_ms";
        if wait_ms > MAX_LOCK_WAIT_MS {
            return Err(SettingsHostError::new(
                SettingsHostErrorCode::LimitExceeded,
                format!("lock_wait_ms <= {MAX_LOCK_WAIT_MS}"),
                format!("lock_wait_ms={wait_ms}"),
                location,
                "configure lock_wait_ms within 0..=MAX_LOCK_WAIT_MS",
            ));
        }
        self.lock_wait_ms = wait_ms;
        Ok(self)
    }

    /// Override Bar v2 document byte and JSON parsing limits.
    pub fn with_limits(
        mut self,
        max_document_bytes: usize,
        json_limits: JsonLimits,
    ) -> Result<Self, SettingsHostError> {
        let location = "harness-settings-host::SettingsDocumentStore::with_limits";
        if max_document_bytes == 0
            || json_limits.max_bytes == 0
            || json_limits.max_depth == 0
            || json_limits.max_nodes == 0
        {
            return Err(SettingsHostError::new(
                SettingsHostErrorCode::InvalidPath,
                "positive max_document_bytes and json_limits bounds",
                format!(
                    "max_document_bytes={max_document_bytes}, parse_max={}, depth={}, nodes={}",
                    json_limits.max_bytes, json_limits.max_depth, json_limits.max_nodes
                ),
                location,
                "configure strictly positive byte, depth, and node limits",
            ));
        }
        self.max_document_bytes = max_document_bytes;
        self.json_limits = json_limits;
        Ok(self)
    }

    /// Borrow the configured settings document path.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Return the store-tracked revision for `ns`, if observed by `load` or a write.
    pub fn revision(&self, ns: &str) -> Option<u64> {
        self.revisions.get(ns).map(|t| t.revision)
    }

    /// Load and validate the settings document, reconciling store-tracked
    /// per-namespace revisions (`index.ts:313-317`).
    ///
    /// - Missing file (`ENOENT`) or empty/whitespace-only content returns an
    ///   empty [`SettingsDocumentView`].
    /// - Target file symlinks and immediate parent-directory symlinks are
    ///   rejected fail-closed.
    /// - Enforces stat-before-read + `take(max + 1)` byte cap, UTF-8 validity,
    ///   JSON subset parsing, duplicate-key rejection at any nesting level, and
    ///   plain-object root and section requirements.
    /// - Transactional: any failure leaves tracked revisions unchanged.
    pub fn load(&mut self) -> Result<SettingsDocumentView, SettingsHostError> {
        let location = "harness-settings-host::SettingsDocumentStore::load (settings/src/index.ts:313-317)";
        let sections = self.read_document_sections(location)?;

        let mut next_revisions = self.revisions.clone();
        let mut active = BTreeSet::new();
        let mut view_revisions = BTreeMap::new();

        for (ns, section) in &sections {
            let canonical = json_doc::encode_section_canonical(
                section,
                self.json_limits.max_depth,
                self.max_document_bytes,
                location,
            )?;

            if !next_revisions.contains_key(ns) {
                let next_total = next_revisions.len().checked_add(1).ok_or_else(|| {
                    SettingsHostError::new(
                        SettingsHostErrorCode::LimitExceeded,
                        format!("tracked namespaces <= {MAX_NAMESPACES}"),
                        "tracked_namespaces=overflow",
                        location,
                        "reduce distinct namespaces within MAX_NAMESPACES",
                    )
                })?;
                if next_total > MAX_NAMESPACES {
                    return Err(SettingsHostError::new(
                        SettingsHostErrorCode::LimitExceeded,
                        format!("tracked namespaces <= {MAX_NAMESPACES}"),
                        format!("tracked_namespaces={next_total}"),
                        location,
                        "reduce distinct namespaces within MAX_NAMESPACES",
                    ));
                }
            }

            let rev = match next_revisions.get(ns) {
                None => 0u64,
                Some(prev) => {
                    if prev.last_raw.as_deref() == Some(canonical.as_str()) {
                        prev.revision
                    } else {
                        prev.revision.checked_add(1).ok_or_else(|| {
                            SettingsHostError::new(
                                SettingsHostErrorCode::RevisionOverflow,
                                "revision < u64::MAX",
                                "revision=u64::MAX",
                                location,
                                "recreate SettingsDocumentStore before revision overflow",
                            )
                        })?
                    }
                }
            };

            next_revisions.insert(
                ns.clone(),
                TrackedNamespace {
                    last_raw: Some(canonical),
                    revision: rev,
                },
            );
            active.insert(ns.clone());
            view_revisions.insert(ns.clone(), rev);
        }

        // Namespaces that disappeared from the document clear `last_raw` and bump once
        // (`index.ts:336-341`).
        let disappeared: Vec<String> = next_revisions
            .iter()
            .filter(|(ns, state)| !active.contains(*ns) && state.last_raw.is_some())
            .map(|(ns, _)| ns.clone())
            .collect();

        for ns in disappeared {
            if let Some(prev) = next_revisions.get_mut(&ns) {
                let next_rev = prev.revision.checked_add(1).ok_or_else(|| {
                    SettingsHostError::new(
                        SettingsHostErrorCode::RevisionOverflow,
                        "revision < u64::MAX",
                        "revision=u64::MAX",
                        location,
                        "recreate SettingsDocumentStore before revision overflow",
                    )
                })?;
                prev.last_raw = None;
                prev.revision = next_rev;
            }
        }

        self.revisions = next_revisions;
        Ok(SettingsDocumentView {
            sections,
            revisions: view_revisions,
        })
    }

    /// Merge editable volatile fields into namespace `ns` (`index.ts:342-345`),
    /// reusing [`harness_settings_form::plan_update`].
    ///
    /// Preserves non-volatile fields in `ns` and all other namespace sections.
    /// Rejected writes (missing schema, no volatile fields, non-volatile path,
    /// `SETTINGS_CONFLICT`, overflow) leave the file completely untouched.
    pub fn update(
        &mut self,
        ns: &str,
        schema: Option<&FormSchemaNode>,
        patch: FormValue,
        inherited: &FormValue,
        expected_revision: Option<u64>,
    ) -> Result<u64, SettingsHostError> {
        let location =
            "harness-settings-host::SettingsDocumentStore::update (settings/src/index.ts:342-345,375-425)";
        self.apply_write(
            ns,
            schema,
            inherited,
            expected_revision,
            location,
            move |ctx, expected| plan_update(ctx, patch, expected),
        )
    }

    /// Reset all volatile fields of namespace `ns` to `inherited` plus `section`
    /// (`index.ts:352-355`), reusing [`harness_settings_form::plan_replace`].
    ///
    /// Preserves non-volatile fields in `ns` and all other namespace sections.
    pub fn replace(
        &mut self,
        ns: &str,
        schema: Option<&FormSchemaNode>,
        section: FormValue,
        inherited: &FormValue,
        expected_revision: Option<u64>,
    ) -> Result<u64, SettingsHostError> {
        let location =
            "harness-settings-host::SettingsDocumentStore::replace (settings/src/index.ts:352-355,375-425)";
        self.apply_write(
            ns,
            schema,
            inherited,
            expected_revision,
            location,
            move |ctx, expected| plan_replace(ctx, section, expected),
        )
    }

    /// Apply ordered path edits to namespace `ns` with inherited-value fallback
    /// on object `unset` (`index.ts:363-373`), reusing [`harness_settings_form::plan_mutate`].
    ///
    /// Preserves non-volatile fields in `ns` and all other namespace sections.
    pub fn mutate(
        &mut self,
        ns: &str,
        schema: Option<&FormSchemaNode>,
        ops: Vec<SettingsPathOpView>,
        inherited: &FormValue,
        expected_revision: Option<u64>,
    ) -> Result<u64, SettingsHostError> {
        let location =
            "harness-settings-host::SettingsDocumentStore::mutate (settings/src/index.ts:363-373,375-425)";
        self.apply_write(
            ns,
            schema,
            inherited,
            expected_revision,
            location,
            move |ctx, expected| plan_mutate(ctx, ops, expected),
        )
    }

    /// Import a legacy JSON-subset settings file at explicit `legacy_path`
    /// (`index.ts:200-208,240-257`).
    ///
    /// - Missing file returns an empty [`LegacyImportReport`].
    /// - Rejects symlinks on `legacy_path` and its immediate parent directory.
    /// - Renames `legacy_path` to `<legacy_path>.imported` BEFORE reading; fails
    ///   closed with [`SettingsHostErrorCode::ImportedFileExists`] if
    ///   `<legacy_path>.imported` already exists.
    /// - Parses bounded JSON subset with duplicate-key rejection and delegates
    ///   section mapping to [`harness_settings_form::plan_legacy_import`].
    /// - Applies `update` for every `ApplyUpdate` section that has a schema in
    ///   `schemas`; skips sections without a schema or rejected by section/form
    ///   validation into [`LegacyImportReport::skipped`] without aborting the rest.
    pub fn import_legacy(
        &mut self,
        legacy_path: impl AsRef<Path>,
        platform: LegacyPlatform,
        schemas: &BTreeMap<String, FormSchemaNode>,
    ) -> Result<LegacyImportReport, SettingsHostError> {
        let location =
            "harness-settings-host::SettingsDocumentStore::import_legacy (settings/src/index.ts:200-208,240-257)";
        let legacy_path = legacy_path.as_ref();
        validate_target_path(legacy_path, location)?;

        let legacy_parent = legacy_path.parent().ok_or_else(|| {
            SettingsHostError::new(
                SettingsHostErrorCode::InvalidPath,
                "legacy path with explicit parent directory",
                "parent=none",
                location,
                "supply an explicit legacy file path with a parent directory",
            )
        })?;
        harness_host_fs::reject_symlink_parent(legacy_parent, location)
            .map_err(|err| SettingsHostError::from_host_fs_err(err, location))?;

        match fs::symlink_metadata(legacy_parent) {
            Ok(_) => {}
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(LegacyImportReport::empty()),
            Err(e) => {
                return Err(SettingsHostError::from_io(
                    "lstat legacy parent directory",
                    &e,
                    location,
                    "verify legacy parent directory permissions and filesystem health",
                ));
            }
        }

        // Hold the legacy writer lock across probe + rename + read, then release it
        // BEFORE per-section `self.update` calls (which acquire `self.path`'s lock),
        // preventing self-deadlock when `legacy_path == self.path`.
        let legacy_lock = harness_host_fs::acquire_file_lock(
            legacy_path,
            FileLockOptions::with_wait_ms(self.lock_wait_ms),
            location,
        )
        .map_err(|err| SettingsHostError::from_host_fs_err(err, location))?;

        let legacy_read_result: Result<Option<(PathBuf, Option<String>)>, SettingsHostError> =
            (|| {
                let lmeta = match fs::symlink_metadata(legacy_path) {
                    Ok(m) => m,
                    Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
                    Err(e) => {
                        return Err(SettingsHostError::from_io(
                            "lstat legacy settings file",
                            &e,
                            location,
                            "verify legacy parent directory permissions and filesystem health",
                        ));
                    }
                };

                if lmeta.file_type().is_symlink() {
                    return Err(SettingsHostError::new(
                        SettingsHostErrorCode::SymlinkRejected,
                        "regular non-symlink legacy settings file",
                        "is_symlink=true",
                        location,
                        "replace the symlinked legacy settings file with a regular file",
                    ));
                }
                if !lmeta.is_file() {
                    return Err(SettingsHostError::new(
                        SettingsHostErrorCode::IoError,
                        "regular legacy settings file",
                        "is_file=false",
                        location,
                        "ensure the legacy settings path points to a regular file",
                    ));
                }

                let imported_path = build_imported_path(legacy_path, location)?;
                match fs::symlink_metadata(&imported_path) {
                    Ok(_) => {
                        return Err(SettingsHostError::new(
                            SettingsHostErrorCode::ImportedFileExists,
                            "absent <legacy_path>.imported file",
                            "imported_file_exists=true",
                            location,
                            "inspect or remove the existing .imported file before retrying legacy import",
                        ));
                    }
                    Err(e) if e.kind() == ErrorKind::NotFound => {}
                    Err(e) => {
                        return Err(SettingsHostError::from_io(
                            "lstat legacy .imported target",
                            &e,
                            location,
                            "verify legacy parent directory permissions",
                        ));
                    }
                }

                // Rename BEFORE reading so partial imports never repeat (`index.ts:241-245`).
                fs::rename(legacy_path, &imported_path).map_err(|e| {
                    SettingsHostError::from_io(
                        "rename legacy settings file to .imported",
                        &e,
                        location,
                        "verify legacy parent directory is writable",
                    )
                })?;
                harness_host_fs::fsync_directory(legacy_parent, location)
                    .map_err(|err| SettingsHostError::from_host_fs_err(err, location))?;

                let text = self.read_bounded_utf8(&imported_path, location)?;
                Ok(Some((imported_path, text)))
            })();
        legacy_lock.release();

        let Some((imported_path, maybe_text)) = legacy_read_result? else {
            return Ok(LegacyImportReport::empty());
        };
        let Some(text) = maybe_text else {
            return Ok(LegacyImportReport {
                imported_path: Some(imported_path),
                imported: Vec::new(),
                skipped: Vec::new(),
            });
        };

        let parsed_sections = json_doc::parse_legacy_sections(&text, self.json_limits, location)?;
        let plan = plan_legacy_import(Some(&parsed_sections), platform)
            .map_err(|err| SettingsHostError::from_form_err(err, location))?;

        let empty_inherited = FormValue::empty_object();
        let mut imported = Vec::new();
        let mut skipped = Vec::new();

        for entry in plan.entries {
            match entry.decision {
                LegacySectionDecision::SkipInvalid(code) => {
                    skipped.push(LegacySkippedSection {
                        source_section: entry.source_section,
                        target_ns: entry.target_ns,
                        reason: LegacySkipReason::InvalidSection(code),
                    });
                }
                LegacySectionDecision::ApplyUpdate(patch) => {
                    let Some(schema) = schemas.get(&entry.target_ns) else {
                        skipped.push(LegacySkippedSection {
                            source_section: entry.source_section,
                            target_ns: entry.target_ns,
                            reason: LegacySkipReason::NoSchema,
                        });
                        continue;
                    };
                    match self.update(&entry.target_ns, Some(schema), patch, &empty_inherited, None)
                    {
                        Ok(revision) => {
                            imported.push(LegacyImportedSection {
                                source_section: entry.source_section,
                                target_ns: entry.target_ns,
                                revision,
                            });
                        }
                        Err(err) if is_skippable_legacy_update_error(err.code) => {
                            skipped.push(LegacySkippedSection {
                                source_section: entry.source_section,
                                target_ns: entry.target_ns,
                                reason: LegacySkipReason::UpdateRejected(err.code),
                            });
                        }
                        Err(fatal) => return Err(fatal),
                    }
                }
            }
        }

        Ok(LegacyImportReport {
            imported_path: Some(imported_path),
            imported,
            skipped,
        })
    }

    /// Explicitly consume this store handle (Blood `ownership.txt:39-48` Invariant #4).
    pub fn close(self) {}

    fn apply_write<F>(
        &mut self,
        ns: &str,
        schema: Option<&FormSchemaNode>,
        inherited: &FormValue,
        expected_revision: Option<u64>,
        location: &'static str,
        planner: F,
    ) -> Result<u64, SettingsHostError>
    where
        F: FnOnce(&WriteEntryContext, Option<u64>) -> Result<FormValue, SettingsFormError>,
    {
        let parent = self
            .path
            .parent()
            .ok_or_else(|| {
                SettingsHostError::new(
                    SettingsHostErrorCode::InvalidPath,
                    "settings path with explicit parent directory",
                    "parent=none",
                    location,
                    "construct SettingsDocumentStore with an explicit parent directory",
                )
            })?
            .to_path_buf();

        harness_host_fs::ensure_owner_only_dir(&parent, location)
            .map_err(|err| SettingsHostError::from_host_fs_err(err, location))?;

        let lock = harness_host_fs::acquire_file_lock(
            &self.path,
            FileLockOptions::with_wait_ms(self.lock_wait_ms),
            location,
        )
        .map_err(|err| SettingsHostError::from_host_fs_err(err, location))?;

        let result = self.apply_write_locked(
            &parent,
            ns,
            schema,
            inherited,
            expected_revision,
            location,
            planner,
        );
        lock.release();
        result
    }

    #[allow(clippy::too_many_arguments)]
    fn apply_write_locked<F>(
        &mut self,
        parent: &Path,
        ns: &str,
        schema: Option<&FormSchemaNode>,
        inherited: &FormValue,
        expected_revision: Option<u64>,
        location: &'static str,
        planner: F,
    ) -> Result<u64, SettingsHostError>
    where
        F: FnOnce(&WriteEntryContext, Option<u64>) -> Result<FormValue, SettingsFormError>,
    {
        let mut sections = self.read_document_sections(location)?;

        let existing_section = sections.get(ns);
        let disk_fingerprint = match existing_section {
            Some(sec) => Some(json_doc::encode_section_canonical(
                sec,
                self.json_limits.max_depth,
                self.max_document_bytes,
                location,
            )?),
            None => None,
        };

        let actual_revision = match self.revisions.get(ns) {
            None => 0u64,
            Some(tracked) => {
                if tracked.last_raw == disk_fingerprint {
                    tracked.revision
                } else {
                    tracked.revision.checked_add(1).ok_or_else(|| {
                        SettingsHostError::new(
                            SettingsHostErrorCode::RevisionOverflow,
                            "revision < u64::MAX",
                            "revision=u64::MAX",
                            location,
                            "recreate SettingsDocumentStore before revision overflow",
                        )
                    })?
                }
            }
        };

        let raw = existing_section
            .cloned()
            .unwrap_or_else(FormValue::empty_object);
        let ctx = WriteEntryContext {
            ns: ns.to_owned(),
            schema: schema.cloned(),
            current_revision: Some(actual_revision),
            raw,
            inherited: inherited.clone(),
        };

        let next_section = planner(&ctx, expected_revision)
            .map_err(|err| SettingsHostError::from_form_err(err, location))?;

        let new_raw = json_doc::encode_section_canonical(
            &next_section,
            self.json_limits.max_depth,
            self.max_document_bytes,
            location,
        )?;
        let old_effective_raw = disk_fingerprint.as_deref().unwrap_or("{}");
        let changed = new_raw.as_str() != old_effective_raw;

        let next_revision = if changed {
            actual_revision.checked_add(1).ok_or_else(|| {
                SettingsHostError::new(
                    SettingsHostErrorCode::RevisionOverflow,
                    "revision < u64::MAX",
                    "revision=u64::MAX",
                    location,
                    "recreate SettingsDocumentStore before revision overflow",
                )
            })?
        } else {
            actual_revision
        };

        if !sections.contains_key(ns) {
            let next_count = sections.len().checked_add(1).ok_or_else(|| {
                SettingsHostError::new(
                    SettingsHostErrorCode::LimitExceeded,
                    format!("namespaces <= {MAX_NAMESPACES}"),
                    "namespaces=overflow",
                    location,
                    "reduce settings namespaces within MAX_NAMESPACES",
                )
            })?;
            if next_count > MAX_NAMESPACES {
                return Err(SettingsHostError::new(
                    SettingsHostErrorCode::LimitExceeded,
                    format!("namespaces <= {MAX_NAMESPACES}"),
                    format!("namespaces={next_count}"),
                    location,
                    "reduce settings namespaces within MAX_NAMESPACES",
                ));
            }
        }

        if !self.revisions.contains_key(ns) {
            let next_tracked = self.revisions.len().checked_add(1).ok_or_else(|| {
                SettingsHostError::new(
                    SettingsHostErrorCode::LimitExceeded,
                    format!("tracked namespaces <= {MAX_NAMESPACES}"),
                    "tracked_namespaces=overflow",
                    location,
                    "reduce tracked namespaces within MAX_NAMESPACES",
                )
            })?;
            if next_tracked > MAX_NAMESPACES {
                return Err(SettingsHostError::new(
                    SettingsHostErrorCode::LimitExceeded,
                    format!("tracked namespaces <= {MAX_NAMESPACES}"),
                    format!("tracked_namespaces={next_tracked}"),
                    location,
                    "reduce tracked namespaces within MAX_NAMESPACES",
                ));
            }
        }

        sections.insert(ns.to_owned(), next_section);

        let rendered = json_doc::encode_document_json(
            &sections,
            self.json_limits.max_depth,
            self.max_document_bytes,
            location,
        )?;

        harness_host_fs::write_owner_only_atomic(
            &self.path,
            parent,
            rendered.as_bytes(),
            location,
        )
        .map_err(|err| SettingsHostError::from_host_fs_err(err, location))?;

        self.revisions.insert(
            ns.to_owned(),
            TrackedNamespace {
                last_raw: Some(new_raw),
                revision: next_revision,
            },
        );
        Ok(next_revision)
    }

    fn read_document_sections(
        &self,
        location: &'static str,
    ) -> Result<BTreeMap<String, FormValue>, SettingsHostError> {
        let Some(text) = self.read_bounded_utf8(&self.path, location)? else {
            return Ok(BTreeMap::new());
        };
        json_doc::parse_settings_sections(&text, self.json_limits, location)
    }

    fn read_bounded_utf8(
        &self,
        path: &Path,
        location: &'static str,
    ) -> Result<Option<String>, SettingsHostError> {
        let Some(bytes) = harness_host_fs::read_bounded_file(
            path,
            self.max_document_bytes,
            location,
        )
        .map_err(|err| SettingsHostError::from_host_fs_err(err, location))?
        else {
            return Ok(None);
        };

        let text = String::from_utf8(bytes).map_err(|e| {
            SettingsHostError::new(
                SettingsHostErrorCode::DocumentInvalid,
                "valid UTF-8 settings document",
                format!("invalid_utf8_at={}", e.utf8_error().valid_up_to()),
                location,
                "save settings file using valid UTF-8 encoding",
            )
        })?;
        Ok(Some(text))
    }
}

fn is_skippable_legacy_update_error(code: SettingsHostErrorCode) -> bool {
    matches!(
        code,
        SettingsHostErrorCode::EntryNotConfigurable
            | SettingsHostErrorCode::NoVolatileFields
            | SettingsHostErrorCode::NonVolatilePath
            | SettingsHostErrorCode::InvalidWriteInput
    )
}

fn validate_target_path(path: &Path, location: &'static str) -> Result<(), SettingsHostError> {
    let bytes = path.as_os_str().as_encoded_bytes();
    if bytes.is_empty() {
        return Err(SettingsHostError::new(
            SettingsHostErrorCode::InvalidPath,
            "explicit non-empty settings path",
            "path_bytes=0",
            location,
            "supply an explicit non-empty file path without relying on env or cwd",
        ));
    }
    if bytes.len() > MAX_PATH_BYTES {
        return Err(SettingsHostError::new(
            SettingsHostErrorCode::InvalidPath,
            format!("path <= {MAX_PATH_BYTES} bytes"),
            format!("path_bytes={}", bytes.len()),
            location,
            "shorten the settings file path within MAX_PATH_BYTES",
        ));
    }
    if bytes.contains(&0) {
        return Err(SettingsHostError::new(
            SettingsHostErrorCode::InvalidPath,
            "path without NUL bytes",
            "contains_nul=true",
            location,
            "remove NUL bytes from the settings file path",
        ));
    }
    if path.file_name().is_none() {
        return Err(SettingsHostError::new(
            SettingsHostErrorCode::InvalidPath,
            "settings file path with a filename component",
            "file_name=none",
            location,
            "pass a file path rather than a root or trailing-dot directory path",
        ));
    }
    let Some(parent) = path.parent() else {
        return Err(SettingsHostError::new(
            SettingsHostErrorCode::InvalidPath,
            "settings file path with an explicit parent directory",
            "parent=none",
            location,
            "join the settings filename onto an explicit directory path",
        ));
    };
    if parent.as_os_str().is_empty() {
        return Err(SettingsHostError::new(
            SettingsHostErrorCode::InvalidPath,
            "settings file path with an explicit parent directory (no implicit cwd)",
            "parent_bytes=0",
            location,
            "join the settings filename onto an explicit directory path",
        ));
    }
    Ok(())
}

fn build_imported_path(
    legacy_path: &Path,
    location: &'static str,
) -> Result<PathBuf, SettingsHostError> {
    let total_len = legacy_path
        .as_os_str()
        .as_encoded_bytes()
        .len()
        .checked_add(LEGACY_IMPORTED_SUFFIX.len())
        .ok_or_else(|| {
            SettingsHostError::new(
                SettingsHostErrorCode::LimitExceeded,
                format!("imported path <= {MAX_PATH_BYTES} bytes"),
                "imported_path_bytes=overflow",
                location,
                "shorten the legacy settings path",
            )
        })?;
    if total_len > MAX_PATH_BYTES {
        return Err(SettingsHostError::new(
            SettingsHostErrorCode::LimitExceeded,
            format!("imported path <= {MAX_PATH_BYTES} bytes"),
            format!("imported_path_bytes={total_len}"),
            location,
            "shorten the legacy settings path so <path>.imported fits within MAX_PATH_BYTES",
        ));
    }
    let mut os = OsString::from(legacy_path.as_os_str());
    os.push(LEGACY_IMPORTED_SUFFIX);
    Ok(PathBuf::from(os))
}

#[cfg(test)]
mod tests {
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
            "harness-settings-host-unit-{label}-{pid}-{nanos:x}-{seq:x}"
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn duplicate_key_scanner_handles_escapes_surrogates_and_nested_containers() {
        let lim = JsonLimits::default();
        // Distinct keys + JSON-like string literal + array nested inside a section object are valid.
        assert!(json_doc::parse_settings_sections(
            r#"{"a":{"b":1,"c":"{\"b\":1,\"b\":2}","d":"\\","arr":[{"x":1},{"x":2}]}}"#,
            lim,
            "test",
        )
        .is_ok());

        // Distinct literal backslash-escaped key is NOT a duplicate of "a".
        assert!(
            json_doc::parse_settings_sections(r#"{"a":{},"\\u0061":{}}"#, lim, "test").is_ok()
        );

        // Top-level duplicate key and Unicode-escaped duplicate key rejected.
        let err_top = json_doc::parse_settings_sections(r#"{"a":{},"a":{}}"#, lim, "test")
            .unwrap_err();
        assert_eq!(err_top.code, SettingsHostErrorCode::DuplicateKey);

        let err_top_unicode =
            json_doc::parse_settings_sections(r#"{"a":{},"\u0061":{}}"#, lim, "test")
                .unwrap_err();
        assert_eq!(err_top_unicode.code, SettingsHostErrorCode::DuplicateKey);

        // Section-level Unicode-escaped duplicate key rejected.
        let err_esc = json_doc::parse_settings_sections(r#"{"ns":{"a":1,"\u0061":2}}"#, lim, "test")
            .unwrap_err();
        assert_eq!(err_esc.code, SettingsHostErrorCode::DuplicateKey);

        // Surrogate-pair duplicate key rejected.
        let err_emoji = json_doc::parse_settings_sections(
            r#"{"ns":{"\uD83D\uDE80":1,"🚀":2}}"#,
            lim,
            "test",
        )
        .unwrap_err();
        assert_eq!(err_emoji.code, SettingsHostErrorCode::DuplicateKey);

        // Nested duplicate inside object inside array inside section rejected.
        let err_arr = json_doc::parse_settings_sections(
            r#"{"ns":{"items":[{"k":1,"k":2}]}}"#,
            lim,
            "test",
        )
        .unwrap_err();
        assert_eq!(err_arr.code, SettingsHostErrorCode::DuplicateKey);
        assert!(err_arr.found.contains("line=1"));
        assert!(err_arr.found.contains("column="));
    }

    #[test]
    fn revision_overflow_at_u64_max_fails_closed_without_writing_or_mutating() {
        let dir = temp_unit_dir("rev-overflow");
        let path = dir.join("settings.json");
        let original = "{\"ns\":{\"live\":\"v1\"}}\n";
        fs::write(&path, original).unwrap();

        let schema = FormSchemaNode::object([("live", FormSchemaNode::string().volatile())]);
        let mut store = SettingsDocumentStore::new(&path).unwrap();
        store.revisions.insert(
            "ns".to_owned(),
            TrackedNamespace {
                last_raw: Some("{\"live\":\"v1\"}".to_owned()),
                revision: u64::MAX,
            },
        );

        // Unchanged write does NOT overflow and stays at u64::MAX.
        let rev_same = store
            .update(
                "ns",
                Some(&schema),
                FormValue::object([("live", FormValue::String("v1".to_owned()))]),
                &FormValue::empty_object(),
                Some(u64::MAX),
            )
            .unwrap();
        assert_eq!(rev_same, u64::MAX);

        // Changing content at u64::MAX fails closed and leaves file bytes unchanged.
        let err = store
            .update(
                "ns",
                Some(&schema),
                FormValue::object([("live", FormValue::String("v2".to_owned()))]),
                &FormValue::empty_object(),
                Some(u64::MAX),
            )
            .unwrap_err();
        assert_eq!(err.code, SettingsHostErrorCode::RevisionOverflow);
        assert_eq!(fs::read_to_string(&path).unwrap(), original);
        assert_eq!(store.revision("ns"), Some(u64::MAX));

        // External file change loaded at u64::MAX also fails closed transactionally.
        fs::write(&path, "{\"ns\":{\"live\":\"v3\"}}\n").unwrap();
        let load_err = store.load().unwrap_err();
        assert_eq!(load_err.code, SettingsHostErrorCode::RevisionOverflow);
        assert_eq!(store.revision("ns"), Some(u64::MAX));

        store.close();
        let _ = fs::remove_dir_all(&dir);
    }
}
