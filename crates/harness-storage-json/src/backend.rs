//! Host-filesystem `JsonStorageBackend` and `single`-layout `SingleJsonUnit`.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/storage/storage-json/src/index.ts:24-103`
//!     (`Config.root` explicit without default, `JsonStorageBackend`, `open`,
//!     duplicate-open rejection, `mkdir(root, { recursive: true, mode: 0o700 })`,
//!     `onClose`, `close`, `validateDescriptor`)
//!   - `upstream/dsh/packages/storage/storage-json/src/single-unit.ts:26-155`
//!     (`openSingleUnit` lazy materialization on `ENOENT`, `state.version = descriptor.version`,
//!     `SingleJsonUnit`: `loadAll`, `putRecord`, `deleteRecord`, `deleteRecords`,
//!     `setGlobal`, `close`, memory rollback on publish failure, no-op delete skip)
//!   - `upstream/dsh/packages/storage/storage-json/src/format.ts:15-96`
//!     (reused via `harness_storage_domain::{UnitState, parse, serialize}`)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/effects.txt:5-23` & Invariant #3 (explicit `root`
//!     injection; zero `env`/`cwd` defaults)
//!   - `upstream/blood-guide/ownership.txt:39-48` & Invariant #4 (`#[must_use]`
//!     consuming `close(self)` on both [`JsonStorageBackend`] and [`SingleJsonUnit`])
//!   - `upstream/blood-guide/traps.txt:19-28` (Bar v2 stat-before-read size cap,
//!     checked arithmetic, record/key/batch/open-unit bounds, redacted `Debug`,
//!     no mutex `.expect()` panics)

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs::{DirBuilder, File};
use std::io::{ErrorKind, Read};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

#[cfg(unix)]
use std::os::unix::fs::DirBuilderExt;

use harness_storage_domain::{
    parse, serialize, validate_unit_descriptor, DomainSnapshot, DomainUnit, KvUnitDescriptor,
    UnitLayout, UnitState, MAX_RECORD_KEY_BYTES, MAX_TOTAL_RECORDS,
};
use harness_types::{HarnessError, JsonEncodeOptions, JsonLimits, JsonValue};

use crate::atomic::{validate_path_basic, write_atomic_with_limit, DEFAULT_MAX_FILE_BYTES};
use crate::error::{StorageJsonError, StorageJsonErrorCode};
use crate::per_record::{open_per_record_unit, PerRecordJsonUnit};

/// Bar v2 cap on simultaneously open units tracked by one [`JsonStorageBackend`].
pub const MAX_OPEN_UNITS: usize = 256;

/// Bar v2 cap on keys accepted in a single [`SingleJsonUnit::delete_records`] batch.
pub const MAX_DELETE_BATCH_KEYS: usize = MAX_TOTAL_RECORDS;

pub(crate) struct BackendState {
    open_units: Mutex<BTreeSet<String>>,
    closed: AtomicBool,
}

impl BackendState {
    fn new() -> Self {
        Self {
            open_units: Mutex::new(BTreeSet::new()),
            closed: AtomicBool::new(false),
        }
    }

    pub(crate) fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    fn mark_closed(&self) {
        self.closed.store(true, Ordering::Release);
        let mut guard = self
            .open_units
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.clear();
    }

    pub(crate) fn release_unit(&self, name: &str) {
        let mut guard = self
            .open_units
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.remove(name);
    }

    fn open_count(&self) -> usize {
        let guard = self
            .open_units
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.len()
    }
}

/// Snapshot returned by [`SingleJsonUnit::load_all`] (`single-unit.ts:63-69`).
///
/// `Debug` redacts all record keys, record values, and global values to counts
/// and JSON kinds only.
#[derive(Clone, PartialEq)]
pub struct UnitSnapshot {
    /// Declared tables mapped to their key/value records.
    pub tables: BTreeMap<String, BTreeMap<String, JsonValue>>,
    /// Global singleton value (`JsonValue::Null` when unset).
    pub global: JsonValue,
}

impl fmt::Debug for UnitSnapshot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let total_records: usize = self
            .tables
            .values()
            .fold(0usize, |acc, m| acc.saturating_add(m.len()));
        f.debug_struct("UnitSnapshot")
            .field("tables_len", &self.tables.len())
            .field("total_records", &total_records)
            .field("global_kind", &self.global.kind_name())
            .finish()
    }
}

/// Host-filesystem JSON storage backend owning a configured `root` directory
/// (`index.ts:39-89`).
///
/// `root` is explicitly injected with no default (`env` and `cwd` are never read).
/// Consumed on [`JsonStorageBackend::close`] so post-close `open` calls are
/// impossible at compile time (Invariant #4).
#[must_use = "JsonStorageBackend must be explicitly closed via close(self)"]
pub struct JsonStorageBackend {
    root: PathBuf,
    state: Arc<BackendState>,
    max_file_bytes: usize,
    json_limits: JsonLimits,
    encode_options: JsonEncodeOptions,
}

impl fmt::Debug for JsonStorageBackend {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("JsonStorageBackend")
            .field("root_bytes", &self.root.as_os_str().as_encoded_bytes().len())
            .field("open_units_len", &self.state.open_count())
            .field("max_file_bytes", &self.max_file_bytes)
            .finish()
    }
}

impl JsonStorageBackend {
    /// Construct a [`JsonStorageBackend`] anchored at an explicitly injected `root`
    /// directory (`index.ts:24-35,45`).
    pub fn new(root: impl Into<PathBuf>) -> Result<Self, StorageJsonError> {
        let root = root.into();
        let location =
            "harness-storage-json::backend::JsonStorageBackend::new (storage-json/src/index.ts:24-45)";
        validate_path_basic(&root, location)?;
        Ok(Self {
            root,
            state: Arc::new(BackendState::new()),
            max_file_bytes: DEFAULT_MAX_FILE_BYTES,
            json_limits: JsonLimits::default(),
            encode_options: JsonEncodeOptions::default(),
        })
    }

    /// Override Bar v2 file/JSON resource limits for this backend.
    pub fn with_limits(
        mut self,
        max_file_bytes: usize,
        json_limits: JsonLimits,
        encode_options: JsonEncodeOptions,
    ) -> Result<Self, StorageJsonError> {
        let location = "harness-storage-json::backend::JsonStorageBackend::with_limits";
        if max_file_bytes == 0 || json_limits.max_bytes == 0 || encode_options.max_bytes == 0 {
            return Err(StorageJsonError::new(
                StorageJsonErrorCode::InvalidInput,
                "positive max_file_bytes, json_limits.max_bytes, and encode_options.max_bytes",
                format!(
                    "max_file_bytes={max_file_bytes}, parse_max={}, encode_max={}",
                    json_limits.max_bytes, encode_options.max_bytes
                ),
                location,
                "supply non-zero byte limits",
            ));
        }
        self.max_file_bytes = max_file_bytes;
        self.json_limits = json_limits;
        self.encode_options = encode_options;
        Ok(self)
    }

    /// Borrow the configured backend root directory.
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Number of currently open unit handles on this backend.
    pub fn open_unit_count(&self) -> usize {
        self.state.open_count()
    }

    /// Open (load or lazily create) one `single`-layout unit under `root`
    /// (`index.ts:49-76`, `single-unit.ts:26-47`).
    ///
    /// - Validates `descriptor` via `harness_storage_domain::validate_unit_descriptor`.
    /// - Explicitly rejects `UnitLayout::PerRecord` (deferred to a later host batch).
    /// - Rejects opening a unit whose name is already open on this backend.
    /// - Ensures `root` exists (`mkdir recursive`, mode `0o700` on Unix).
    /// - Does NOT materialize `<root>/<name>.json` until the first write.
    pub fn open(
        &mut self,
        descriptor: KvUnitDescriptor,
    ) -> Result<SingleJsonUnit, StorageJsonError> {
        let location =
            "harness-storage-json::backend::JsonStorageBackend::open (storage-json/src/index.ts:49-76)";
        if validate_unit_descriptor(&descriptor).is_err() {
            return Err(StorageJsonError::new(
                StorageJsonErrorCode::MalformedMedium,
                "valid KvUnitDescriptor (UNIT_NAME_RE names, valid versions, distinct tables)",
                format!(
                    "unit_name_len={}, tables_len={}",
                    descriptor.name.len(),
                    descriptor.tables.len()
                ),
                location,
                "fix unit/table names, version bounds, or duplicate entries before opening",
            ));
        }
        if descriptor.layout == Some(UnitLayout::PerRecord) {
            return Err(StorageJsonError::new(
                StorageJsonErrorCode::UnsupportedLayout,
                "layout None or Some(UnitLayout::Single) for open()",
                "layout=per-record",
                location,
                "call JsonStorageBackend::open_per_record for per-record layout units",
            ));
        }

        {
            let guard = self
                .state
                .open_units
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if guard.contains(&descriptor.name) {
                return Err(StorageJsonError::new(
                    StorageJsonErrorCode::AlreadyOpen,
                    "unit name not already open on this backend",
                    format!("open_units_len={}", guard.len()),
                    location,
                    "close the existing SingleJsonUnit handle before reopening the same unit",
                ));
            }
            if guard.len() >= MAX_OPEN_UNITS {
                return Err(StorageJsonError::new(
                    StorageJsonErrorCode::LimitExceeded,
                    format!("open unit count < {MAX_OPEN_UNITS}"),
                    format!("open_units_len={}", guard.len()),
                    location,
                    "close unused SingleJsonUnit handles before opening more units",
                ));
            }
        }

        // Ensure backend root exists with owner-only permissions on Unix (`index.ts:65`).
        let mut builder = DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        builder.mode(0o700);
        builder.create(&self.root).map_err(|e| {
            StorageJsonError::from_io(
                "create backend root directory",
                &e,
                location,
                "ensure backend root path is writable and not blocked by a file",
            )
        })?;

        let unit = open_single_unit(
            descriptor,
            &self.root,
            Arc::clone(&self.state),
            self.max_file_bytes,
            self.json_limits,
            self.encode_options,
        )?;

        {
            let mut guard = self
                .state
                .open_units
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            guard.insert(unit.descriptor.name.clone());
        }

        Ok(unit)
    }

    /// Open one `per-record`-layout unit under `root` (`index.ts:49-76`,
    /// `per-record-unit.ts:31-37`).
    ///
    /// - Validates `descriptor` via `harness_storage_domain::validate_unit_descriptor`.
    /// - Requires `descriptor.layout == Some(UnitLayout::PerRecord)` (`None` /
    ///   `Some(UnitLayout::Single)` are rejected with a hint to call [`Self::open`]).
    /// - Rejects opening a unit whose name is already open on this backend.
    /// - Ensures `root` exists (`mkdir recursive`, mode `0o700` on Unix).
    /// - Does NOT materialize `<root>/<name>/` until the first write or legacy bootstrap.
    pub fn open_per_record(
        &mut self,
        descriptor: KvUnitDescriptor,
    ) -> Result<PerRecordJsonUnit, StorageJsonError> {
        let location =
            "harness-storage-json::backend::JsonStorageBackend::open_per_record (storage-json/src/index.ts:49-76, per-record-unit.ts:31-37)";
        if validate_unit_descriptor(&descriptor).is_err() {
            return Err(StorageJsonError::new(
                StorageJsonErrorCode::MalformedMedium,
                "valid KvUnitDescriptor (UNIT_NAME_RE names, valid versions, distinct tables)",
                format!(
                    "unit_name_len={}, tables_len={}",
                    descriptor.name.len(),
                    descriptor.tables.len()
                ),
                location,
                "fix unit/table names, version bounds, or duplicate entries before opening",
            ));
        }
        if descriptor.layout != Some(UnitLayout::PerRecord) {
            let found = match descriptor.layout {
                None => "layout=none",
                Some(UnitLayout::Single) => "layout=single",
                Some(UnitLayout::PerRecord) => "layout=per-record",
            };
            return Err(StorageJsonError::new(
                StorageJsonErrorCode::UnsupportedLayout,
                "layout Some(UnitLayout::PerRecord) for open_per_record()",
                found,
                location,
                "call JsonStorageBackend::open for single-layout units",
            ));
        }

        {
            let guard = self
                .state
                .open_units
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if guard.contains(&descriptor.name) {
                return Err(StorageJsonError::new(
                    StorageJsonErrorCode::AlreadyOpen,
                    "unit name not already open on this backend",
                    format!("open_units_len={}", guard.len()),
                    location,
                    "close the existing unit handle before reopening the same unit",
                ));
            }
            if guard.len() >= MAX_OPEN_UNITS {
                return Err(StorageJsonError::new(
                    StorageJsonErrorCode::LimitExceeded,
                    format!("open unit count < {MAX_OPEN_UNITS}"),
                    format!("open_units_len={}", guard.len()),
                    location,
                    "close unused unit handles before opening more units",
                ));
            }
        }

        // Ensure backend root exists with owner-only permissions on Unix (`index.ts:65`).
        let mut builder = DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        builder.mode(0o700);
        builder.create(&self.root).map_err(|e| {
            StorageJsonError::from_io(
                "create backend root directory",
                &e,
                location,
                "ensure backend root path is writable and not blocked by a file",
            )
        })?;

        let unit = open_per_record_unit(
            descriptor,
            &self.root,
            Arc::clone(&self.state),
            self.max_file_bytes,
            self.json_limits,
            self.encode_options,
        );

        {
            let mut guard = self
                .state
                .open_units
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            guard.insert(unit.descriptor().name.clone());
        }

        Ok(unit)
    }

    /// Explicitly close this backend, consuming `self` so no further `open`
    /// calls can occur (`index.ts:80-89`; Blood `ownership.txt:39-48` Invariant #4).
    ///
    /// Any previously opened [`SingleJsonUnit`] or [`PerRecordJsonUnit`] handles
    /// that were not yet closed observe [`StorageJsonErrorCode::Closed`] on
    /// subsequent operations.
    pub fn close(self) {
        self.state.mark_closed();
    }
}

fn open_single_unit(
    descriptor: KvUnitDescriptor,
    root: &Path,
    backend_state: Arc<BackendState>,
    max_file_bytes: usize,
    json_limits: JsonLimits,
    encode_options: JsonEncodeOptions,
) -> Result<SingleJsonUnit, StorageJsonError> {
    let location =
        "harness-storage-json::backend::open_single_unit (storage-json/src/single-unit.ts:26-47)";
    // `descriptor.name` is validated against `^[a-z][a-z0-9_]*$`, preventing path escape.
    let path = root.join(format!("{}.json", descriptor.name));

    let maybe_text = read_unit_file_bounded(&path, max_file_bytes, location)?;
    let mut state = match maybe_text {
        None => {
            // Missing file = empty unit; materialization defers to the first write (`single-unit.ts:34-43`).
            let mut tables = BTreeMap::new();
            for table in &descriptor.tables {
                tables.insert(table.clone(), BTreeMap::new());
            }
            UnitState {
                version: descriptor.version,
                global: JsonValue::Null,
                tables,
            }
        }
        Some(text) => parse(&text, &descriptor, json_limits)
            .map_err(|err| StorageJsonError::from_storage_error(err, location))?,
    };

    // Opening leaves the file untouched; the next atomic publish uses the current stamp (`single-unit.ts:45-46`).
    state.version = descriptor.version;

    Ok(SingleJsonUnit {
        descriptor,
        path,
        state,
        backend_state,
        encode_options,
        max_file_bytes,
        closed: false,
    })
}

fn read_unit_file_bounded(
    path: &Path,
    max_file_bytes: usize,
    location: &'static str,
) -> Result<Option<String>, StorageJsonError> {
    let file = match File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(StorageJsonError::from_io(
                "open unit file",
                &e,
                location,
                "check file permissions and ensure target path is a readable file",
            ));
        }
    };

    // Stat BEFORE reading to fail closed on oversized or non-regular files (Bar v2).
    let meta = file.metadata().map_err(|e| {
        StorageJsonError::from_io(
            "stat unit file",
            &e,
            location,
            "verify unit file metadata is readable",
        )
    })?;
    if !meta.is_file() {
        return Err(StorageJsonError::new(
            StorageJsonErrorCode::IoError,
            "regular unit JSON file",
            "is_file=false",
            location,
            "ensure the unit file path is a regular file, not a directory or special file",
        ));
    }
    let max_u64 = max_file_bytes as u64;
    if meta.len() > max_u64 {
        return Err(StorageJsonError::new(
            StorageJsonErrorCode::LimitExceeded,
            format!("unit file size <= {max_file_bytes} bytes"),
            format!("file_bytes={}", meta.len()),
            location,
            "compact the unit file or raise max_file_bytes",
        ));
    }

    let read_cap = max_u64.saturating_add(1);
    let initial_cap = usize::try_from(meta.len()).unwrap_or(max_file_bytes).min(max_file_bytes);
    let mut bytes = Vec::with_capacity(initial_cap);
    file.take(read_cap).read_to_end(&mut bytes).map_err(|e| {
        StorageJsonError::from_io(
            "read unit file",
            &e,
            location,
            "verify the unit file is readable",
        )
    })?;
    if bytes.len() > max_file_bytes {
        return Err(StorageJsonError::new(
            StorageJsonErrorCode::LimitExceeded,
            format!("unit file size <= {max_file_bytes} bytes"),
            format!("file_bytes>{max_file_bytes}"),
            location,
            "compact the unit file or raise max_file_bytes",
        ));
    }

    let text = String::from_utf8(bytes).map_err(|e| {
        StorageJsonError::new(
            StorageJsonErrorCode::MalformedMedium,
            "valid UTF-8 JSON unit file",
            format!("invalid_utf8_at={}", e.utf8_error().valid_up_to()),
            location,
            "restore or repair the corrupted non-UTF-8 unit file",
        )
    })?;
    Ok(Some(text))
}

/// Live handle to one `single`-layout JSON KV unit (`single-unit.ts:49-155`).
///
/// Consumed on [`SingleJsonUnit::close`] to release its backend open slot
/// (Invariant #4). `Debug` redacts all record keys, record values, and global
/// values.
#[must_use = "SingleJsonUnit must be explicitly closed via close(self) to release its backend slot"]
pub struct SingleJsonUnit {
    descriptor: KvUnitDescriptor,
    path: PathBuf,
    state: UnitState,
    backend_state: Arc<BackendState>,
    encode_options: JsonEncodeOptions,
    max_file_bytes: usize,
    closed: bool,
}

impl fmt::Debug for SingleJsonUnit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let total_records: usize = self
            .state
            .tables
            .values()
            .fold(0usize, |acc, m| acc.saturating_add(m.len()));
        f.debug_struct("SingleJsonUnit")
            .field("unit_name", &self.descriptor.name)
            .field("version", &self.state.version)
            .field("has_global", &self.descriptor.has_global)
            .field("global_kind", &self.state.global.kind_name())
            .field("tables_len", &self.state.tables.len())
            .field("total_records", &total_records)
            .field("closed", &self.closed)
            .finish()
    }
}

impl SingleJsonUnit {
    /// Static descriptor for this unit.
    pub fn descriptor(&self) -> &KvUnitDescriptor {
        &self.descriptor
    }

    /// On-disk path `<root>/<name>.json` for this unit.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Return a cloned snapshot of all declared tables and the global slot
    /// (`single-unit.ts:63-69`).
    pub fn load_all(&self) -> Result<UnitSnapshot, StorageJsonError> {
        self.assert_open(
            "harness-storage-json::backend::SingleJsonUnit::load_all (storage-json/src/single-unit.ts:63-69)",
        )?;
        Ok(UnitSnapshot {
            tables: self.state.tables.clone(),
            global: self.state.global.clone(),
        })
    }

    /// Insert or overwrite one record and atomically publish the whole unit
    /// (`single-unit.ts:71-84`).
    ///
    /// If atomic publication fails, in-memory state rolls back to its exact
    /// pre-call state (new key removed, existing key restored).
    pub fn put_record(
        &mut self,
        table: &str,
        key: &str,
        value: JsonValue,
    ) -> Result<(), StorageJsonError> {
        let location =
            "harness-storage-json::backend::SingleJsonUnit::put_record (storage-json/src/single-unit.ts:71-84)";
        self.assert_open(location)?;
        if key.len() > MAX_RECORD_KEY_BYTES {
            return Err(StorageJsonError::new(
                StorageJsonErrorCode::LimitExceeded,
                format!("record key <= {MAX_RECORD_KEY_BYTES} bytes"),
                format!("key_bytes={}", key.len()),
                location,
                "shorten the record key within MAX_RECORD_KEY_BYTES",
            ));
        }

        let current_total = self.checked_total_records(location)?;
        let records = self.table_mut(table, location)?;
        let is_new_key = !records.contains_key(key);
        if is_new_key {
            let next_total = current_total.checked_add(1).ok_or_else(|| {
                StorageJsonError::new(
                    StorageJsonErrorCode::LimitExceeded,
                    format!("total records <= {MAX_TOTAL_RECORDS}"),
                    "total_records=overflow",
                    location,
                    "delete unused records before inserting new ones",
                )
            })?;
            if next_total > MAX_TOTAL_RECORDS {
                return Err(StorageJsonError::new(
                    StorageJsonErrorCode::LimitExceeded,
                    format!("total records <= {MAX_TOTAL_RECORDS}"),
                    format!("total_records={next_total}"),
                    location,
                    "delete unused records before inserting new ones",
                ));
            }
        }

        let previous = records.insert(key.to_string(), value);
        if let Err(err) = self.publish() {
            // Roll back memory on failed publish (`single-unit.ts:77-83`).
            if let Some(records_rollback) = self.state.tables.get_mut(table) {
                match previous {
                    Some(prev) => {
                        records_rollback.insert(key.to_string(), prev);
                    }
                    None => {
                        records_rollback.remove(key);
                    }
                }
            }
            return Err(err);
        }
        Ok(())
    }

    /// Delete one record by key; delegates to [`Self::delete_records`]
    /// (`single-unit.ts:86-88`). No-op without publishing when absent.
    pub fn delete_record(&mut self, table: &str, key: &str) -> Result<(), StorageJsonError> {
        self.delete_records(table, &[key])
    }

    /// Delete a batch of keys in one atomic publish (`single-unit.ts:90-105`).
    ///
    /// - Absent keys are ignored; if no listed key existed, returns `Ok(())`
    ///   without publishing to disk.
    /// - If atomic publication fails, every removed key is restored in memory.
    pub fn delete_records<S: AsRef<str>>(
        &mut self,
        table: &str,
        keys: &[S],
    ) -> Result<(), StorageJsonError> {
        let location =
            "harness-storage-json::backend::SingleJsonUnit::delete_records (storage-json/src/single-unit.ts:90-105)";
        self.assert_open(location)?;
        if keys.len() > MAX_DELETE_BATCH_KEYS {
            return Err(StorageJsonError::new(
                StorageJsonErrorCode::LimitExceeded,
                format!("delete batch size <= {MAX_DELETE_BATCH_KEYS}"),
                format!("keys_len={}", keys.len()),
                location,
                "split large deletions into smaller batches",
            ));
        }
        for key in keys {
            let k = key.as_ref();
            if k.len() > MAX_RECORD_KEY_BYTES {
                return Err(StorageJsonError::new(
                    StorageJsonErrorCode::LimitExceeded,
                    format!("record key <= {MAX_RECORD_KEY_BYTES} bytes"),
                    format!("key_bytes={}", k.len()),
                    location,
                    "bound record key length within MAX_RECORD_KEY_BYTES",
                ));
            }
        }

        let records = self.table_mut(table, location)?;
        let mut removed: Vec<(String, JsonValue)> = Vec::new();
        for key in keys {
            let k = key.as_ref();
            if let Some(prev) = records.remove(k) {
                removed.push((k.to_string(), prev));
            }
        }
        if removed.is_empty() {
            return Ok(());
        }

        if let Err(err) = self.publish() {
            // Restore all removed entries in memory on publish failure (`single-unit.ts:101-104`).
            if let Some(records_rollback) = self.state.tables.get_mut(table) {
                for (k, v) in removed {
                    records_rollback.insert(k, v);
                }
            }
            return Err(err);
        }
        Ok(())
    }

    /// Set the unit's global singleton slot and atomically publish
    /// (`single-unit.ts:107-118`).
    ///
    /// Fails with [`StorageJsonErrorCode::GlobalNotDeclared`] if
    /// `descriptor.has_global` is `false`. Rolls back `state.global` on publish failure.
    pub fn set_global(&mut self, value: JsonValue) -> Result<(), StorageJsonError> {
        let location =
            "harness-storage-json::backend::SingleJsonUnit::set_global (storage-json/src/single-unit.ts:107-118)";
        self.assert_open(location)?;
        if !self.descriptor.has_global {
            return Err(StorageJsonError::new(
                StorageJsonErrorCode::GlobalNotDeclared,
                "unit descriptor with has_global=true",
                "has_global=false",
                location,
                "declare has_global=true on the unit descriptor before calling set_global",
            ));
        }
        let previous = std::mem::replace(&mut self.state.global, value);
        if let Err(err) = self.publish() {
            self.state.global = previous;
            return Err(err);
        }
        Ok(())
    }

    /// Consume this unit handle and release its open slot on the owning
    /// [`JsonStorageBackend`] (`single-unit.ts:121-130`, `index.ts:71`;
    /// Blood `ownership.txt:39-48` Invariant #4).
    pub fn close(mut self) {
        if !self.closed {
            self.backend_state.release_unit(&self.descriptor.name);
            self.closed = true;
        }
    }

    fn assert_open(&self, location: &'static str) -> Result<(), StorageJsonError> {
        if self.closed || self.backend_state.is_closed() {
            return Err(StorageJsonError::new(
                StorageJsonErrorCode::Closed,
                "open SingleJsonUnit and owning JsonStorageBackend",
                "closed=true",
                location,
                "open a fresh unit handle on an open JsonStorageBackend",
            ));
        }
        Ok(())
    }

    fn table_mut(
        &mut self,
        table: &str,
        location: &'static str,
    ) -> Result<&mut BTreeMap<String, JsonValue>, StorageJsonError> {
        self.state.tables.get_mut(table).ok_or_else(|| {
            StorageJsonError::new(
                StorageJsonErrorCode::UndeclaredTable,
                "table declared in KvUnitDescriptor.tables",
                format!("table_name_len={}", table.len()),
                location,
                "declare the table in KvUnitDescriptor.tables before reading or writing it",
            )
        })
    }

    fn checked_total_records(&self, location: &'static str) -> Result<usize, StorageJsonError> {
        let mut total = 0usize;
        for records in self.state.tables.values() {
            total = total.checked_add(records.len()).ok_or_else(|| {
                StorageJsonError::new(
                    StorageJsonErrorCode::LimitExceeded,
                    format!("total records <= {MAX_TOTAL_RECORDS}"),
                    "total_records=overflow",
                    location,
                    "reduce total record count within MAX_TOTAL_RECORDS",
                )
            })?;
        }
        Ok(total)
    }

    fn publish(&self) -> Result<(), StorageJsonError> {
        let location =
            "harness-storage-json::backend::SingleJsonUnit::publish (storage-json/src/single-unit.ts:147-155)";
        let encoded = serialize(&self.descriptor.name, &self.state, self.encode_options)
            .map_err(|err| StorageJsonError::from_storage_error(err, location))?;
        write_atomic_with_limit(&self.path, encoded.as_bytes(), self.max_file_bytes)
    }
}

impl DomainUnit for SingleJsonUnit {
    fn load_all(&self) -> Result<DomainSnapshot, HarnessError> {
        let snap = SingleJsonUnit::load_all(self).map_err(StorageJsonError::into_harness_error)?;
        let global = match snap.global {
            JsonValue::Null => None,
            other => Some(other),
        };
        Ok(DomainSnapshot {
            tables: snap.tables,
            global,
        })
    }

    fn put_record(&mut self, table: &str, key: &str, value: JsonValue) -> Result<(), HarnessError> {
        SingleJsonUnit::put_record(self, table, key, value)
            .map_err(StorageJsonError::into_harness_error)
    }

    fn delete_record(&mut self, table: &str, key: &str) -> Result<(), HarnessError> {
        SingleJsonUnit::delete_record(self, table, key)
            .map_err(StorageJsonError::into_harness_error)
    }

    fn delete_records(&mut self, table: &str, keys: &[String]) -> Result<(), HarnessError> {
        SingleJsonUnit::delete_records(self, table, keys)
            .map_err(StorageJsonError::into_harness_error)
    }

    fn set_global(&mut self, value: JsonValue) -> Result<(), HarnessError> {
        SingleJsonUnit::set_global(self, value).map_err(StorageJsonError::into_harness_error)
    }

    fn close(self: Box<Self>) {
        SingleJsonUnit::close(*self);
    }
}

impl Drop for SingleJsonUnit {
    fn drop(&mut self) {
        if !self.closed {
            self.backend_state.release_unit(&self.descriptor.name);
            self.closed = true;
        }
    }
}
