//! Host-filesystem `per-record`-layout `PerRecordJsonUnit`.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/storage/storage-json/src/per-record-unit.ts:18-353`
//!     (`SAFE_KEY_RE`, `openPerRecordUnit`, `loadPerRecordState`, `acceptedStamps`,
//!     `bootstrapLegacyUnit`, `loadTableRecords`, `readRecord`, `PerRecordJsonUnit`:
//!     `loadAll`, `putRecord`, `deleteRecord`, `deleteRecords`, staged rename +
//!     fsync + restore / `unknown-state` quarantine + cleanup, `backupRecord`,
//!     `setGlobal`, `close`, `assertOpen`, `tableDir`, `writeDocument`, `assertSafeKey`)
//!   - `upstream/dsh/packages/storage/storage-json/src/format.ts:101-129`
//!     (reused via `harness_storage_domain::{serialize_record, parse_record, is_valid_per_record_key}`)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/effects.txt:5-23` & Invariant #3 (explicit `root`
//!     inherited from [`crate::JsonStorageBackend`]; caller-injected 12-digit
//!     `stamp` for [`PerRecordJsonUnit::backup_record`] so no clock is read and
//!     `declared_caps()` remains `[Cap::Fs]`)
//!   - `upstream/blood-guide/ownership.txt:39-48` & Invariant #4 (`#[must_use]`
//!     consuming `close(self)` releases backend open slot even when quarantined in
//!     `unknown-state`)
//!   - `upstream/blood-guide/traps.txt:19-28` (Bar v2 stat-before-read size caps,
//!     checked arithmetic, [`MAX_DIR_SCAN_ENTRIES`] and `MAX_TOTAL_RECORDS` caps,
//!     redacted `Debug` and errors, zero panics on public APIs)
//! - **Known differences** (`docs/tasks/M2-batch35.yaml`):
//!   - Synchronous pure-`std` API with `close(self)` typestate instead of upstream
//!     async/Promise + `inFlight` drain.
//!   - [`PerRecordJsonUnit::backup_record`] takes an explicit 12-digit
//!     `YYYYMMDDHHmm` stamp instead of reading local wall-clock time (`new Date()`),
//!     preserving `declared_caps() == [Cap::Fs]`.
//!   - Legacy bootstrap skips records whose keys fail `is_valid_per_record_key`
//!     instead of joining arbitrary keys into filesystem paths (Bar v2 hardening).
//!   - Symlink hardening (batch34 Advisory A2): record, `global.json`, and legacy
//!     `<name>.json` symlinks read as absent (never followed); unit and declared
//!     table directories that are symlinks fail closed on load/write/delete/backup;
//!     `put_record`/`set_global` atomic rename replaces a symlink target itself
//!     without writing through to its referent.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs::{self, DirBuilder, File};
use std::io::{self, ErrorKind, Read};
use std::path::{Path, PathBuf};
use std::sync::Arc;

#[cfg(unix)]
use std::os::unix::fs::DirBuilderExt;

use harness_storage_domain::{
    is_valid_per_record_key, parse_record, serialize_record, DomainSnapshot, DomainUnit,
    KvUnitDescriptor, MAX_SAFE_INTEGER_I64, MAX_TOTAL_RECORDS,
};
use harness_types::{parse_json_with_limits, HarnessError, JsonEncodeOptions, JsonLimits, JsonValue};

use crate::atomic::{fsync_directory, write_atomic_with_limit};
use crate::backend::{BackendState, UnitSnapshot, MAX_DELETE_BATCH_KEYS};
use crate::error::{StorageJsonError, StorageJsonErrorCode};

/// Exact byte length of a `YYYYMMDDHHmm` backup stamp (`per-record-unit.ts:342-345`).
pub const BACKUP_STAMP_LEN: usize = 12;

/// Deterministic placeholder backup stamp used by [`DomainUnit::backup_record`]
/// when no caller stamp has been configured via [`PerRecordJsonUnit::set_backup_stamp`]
/// (zero wall-clock read, Invariant #3).
const DEFAULT_DOMAIN_BACKUP_STAMP: &str = "000000000000";

/// Bar v2 cap on total directory entries scanned during one [`PerRecordJsonUnit::load_all`].
pub const MAX_DIR_SCAN_ENTRIES: usize = 65_536;

/// Live stateless handle to one `per-record`-layout JSON KV unit
/// (`per-record-unit.ts:163-339`).
///
/// The directory tree `<root>/<name>/` is the authoritative medium:
/// - Opening touches nothing on disk (`open_per_record` defers materialization).
/// - Every [`Self::load_all`] re-reads the tree from disk.
/// - Consumed on [`Self::close`] to release its backend open slot (Invariant #4).
/// - `Debug` redacts paths, record keys, and record values.
#[must_use = "PerRecordJsonUnit must be explicitly closed via close(self) to release its backend slot"]
pub struct PerRecordJsonUnit {
    descriptor: KvUnitDescriptor,
    dir: PathBuf,
    backend_state: Arc<BackendState>,
    max_file_bytes: usize,
    json_limits: JsonLimits,
    encode_options: JsonEncodeOptions,
    closed: bool,
    unusable: Option<StorageJsonError>,
    backup_stamp: String,
}

impl fmt::Debug for PerRecordJsonUnit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PerRecordJsonUnit")
            .field("unit_name", &self.descriptor.name)
            .field("version", &self.descriptor.version)
            .field("has_global", &self.descriptor.has_global)
            .field("tables_len", &self.descriptor.tables.len())
            .field("closed", &self.closed)
            .field("unusable", &self.unusable.is_some())
            .finish()
    }
}

pub(crate) fn open_per_record_unit(
    descriptor: KvUnitDescriptor,
    root: &Path,
    backend_state: Arc<BackendState>,
    max_file_bytes: usize,
    json_limits: JsonLimits,
    encode_options: JsonEncodeOptions,
) -> PerRecordJsonUnit {
    let dir = root.join(&descriptor.name);
    PerRecordJsonUnit {
        descriptor,
        dir,
        backend_state,
        max_file_bytes,
        json_limits,
        encode_options,
        closed: false,
        unusable: None,
        backup_stamp: DEFAULT_DOMAIN_BACKUP_STAMP.to_owned(),
    }
}

impl PerRecordJsonUnit {
    /// Static descriptor for this unit.
    pub fn descriptor(&self) -> &KvUnitDescriptor {
        &self.descriptor
    }

    /// On-disk unit directory `<root>/<name>`.
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Whether this unit has been quarantined in `unknown-state` after an
    /// unrecoverable staged batch-delete restoration failure (`per-record-unit.ts:166`).
    pub fn is_unusable(&self) -> bool {
        self.unusable.is_some()
    }

    /// Re-read the per-record tree from disk (`per-record-unit.ts:49-83,181-189`).
    ///
    /// - Missing unit directory yields an empty snapshot (or bootstraps from a
    ///   matching `<root>/<name>.json` legacy single-unit document).
    /// - Malformed, oversized, non-UTF-8, symlinked, or unaccepted-version
    ///   record files read as absent rather than bricking the unit.
    /// - Even an empty declared table directory or present `global.json`
    ///   suppresses legacy bootstrap.
    /// - Unit or declared table directories that are symlinks fail closed.
    pub fn load_all(&self) -> Result<UnitSnapshot, StorageJsonError> {
        let location =
            "harness-storage-json::per_record::PerRecordJsonUnit::load_all (storage-json/src/per-record-unit.ts:49-83,181-189)";
        self.assert_open(location)?;

        let versions = accepted_stamps(&self.descriptor);
        let mut tables: BTreeMap<String, BTreeMap<String, JsonValue>> = BTreeMap::new();
        for table in &self.descriptor.tables {
            tables.insert(table.clone(), BTreeMap::new());
        }
        let mut global = JsonValue::Null;
        let mut has_new_state = false;
        let mut scanned_entries = 0usize;
        let mut total_records = 0usize;

        if ensure_not_symlink_dir(&self.dir, location)?.is_some() {
            let entries = fs::read_dir(&self.dir).map_err(|e| {
                StorageJsonError::from_io(
                    "read per-record unit directory",
                    &e,
                    location,
                    "verify unit directory permissions and filesystem health",
                )
            })?;

            for entry_res in entries {
                bump_scan_count(&mut scanned_entries, location)?;
                let entry = entry_res.map_err(|e| {
                    StorageJsonError::from_io(
                        "iterate per-record unit directory",
                        &e,
                        location,
                        "verify unit directory is readable",
                    )
                })?;
                let file_name = entry.file_name();
                let Some(name) = file_name.to_str() else {
                    continue;
                };
                let ft = entry.file_type().map_err(|e| {
                    StorageJsonError::from_io(
                        "inspect unit directory entry type",
                        &e,
                        location,
                        "verify unit directory entry metadata is readable",
                    )
                })?;

                if let Some(records) = tables.get_mut(name) {
                    if ft.is_symlink() {
                        return Err(StorageJsonError::new(
                            StorageJsonErrorCode::IoError,
                            "non-symlink declared table directory",
                            "is_symlink=true",
                            location,
                            "replace symlinked table directory with a regular directory",
                        ));
                    }
                    if ft.is_dir() {
                        let table_path = self.dir.join(name);
                        load_table_records(
                            &table_path,
                            &versions,
                            self.max_file_bytes,
                            self.json_limits,
                            records,
                            &mut scanned_entries,
                            &mut total_records,
                            location,
                        )?;
                        has_new_state = true;
                        continue;
                    }
                }

                if name == "global.json" && self.descriptor.has_global {
                    // Presence of `global.json` marks the new tree as materialized even if
                    // the document is foreign or symlinked (`per-record-unit.ts:74-78`).
                    if !ft.is_symlink() && ft.is_file() {
                        if let Some(val) = read_record_bounded(
                            &self.dir.join(name),
                            &versions,
                            self.max_file_bytes,
                            self.json_limits,
                        ) {
                            global = val;
                        }
                    }
                    has_new_state = true;
                }
            }
        }

        if !has_new_state {
            bootstrap_legacy_unit(
                &self.descriptor,
                &self.dir,
                &versions,
                &mut tables,
                self.max_file_bytes,
                self.json_limits,
                self.encode_options,
                &mut total_records,
            )?;
        }

        Ok(UnitSnapshot { tables, global })
    }

    /// Durably replace one record as its own compact JSON document
    /// (`per-record-unit.ts:192-196`).
    pub fn put_record(
        &mut self,
        table: &str,
        key: &str,
        value: JsonValue,
    ) -> Result<(), StorageJsonError> {
        let location =
            "harness-storage-json::per_record::PerRecordJsonUnit::put_record (storage-json/src/per-record-unit.ts:192-196)";
        self.assert_open(location)?;
        let table_dir = self.table_dir(table, location)?;
        assert_safe_key(key, location)?;

        let encoded = serialize_record(self.descriptor.version, &value, self.encode_options)
            .map_err(|err| StorageJsonError::from_storage_error(err, location))?;
        if encoded.len() > self.max_file_bytes {
            return Err(StorageJsonError::new(
                StorageJsonErrorCode::LimitExceeded,
                format!("serialized record <= {} bytes", self.max_file_bytes),
                format!("record_bytes={}", encoded.len()),
                location,
                "reduce record payload size or raise max_file_bytes",
            ));
        }

        ensure_dir_exists_not_symlink(&self.dir, location)?;
        ensure_dir_exists_not_symlink(&table_dir, location)?;
        let record_path = table_dir.join(format!("{key}.json"));
        write_atomic_with_limit(&record_path, encoded.as_bytes(), self.max_file_bytes)
    }

    /// Durably delete one record; delegates to [`Self::delete_records`]
    /// (`per-record-unit.ts:199-201`). Missing key is a no-op.
    pub fn delete_record(&mut self, table: &str, key: &str) -> Result<(), StorageJsonError> {
        self.delete_records(table, &[key])
    }

    /// Durably delete a batch of records via staged rename -> fsync -> unlink
    /// (`per-record-unit.ts:214-275`).
    ///
    /// - Deduplicates keys and validates every key before mutating disk.
    /// - Missing records are skipped (no-op).
    /// - On staging failure, restores every staged file and re-syncs the table
    ///   directory. If restoration succeeds, returns the original error; if
    ///   restoration fails, quarantines the unit with
    ///   [`StorageJsonErrorCode::UnknownState`] so all future operations reject
    ///   while [`Self::close`] still releases the backend slot.
    pub fn delete_records<S: AsRef<str>>(
        &mut self,
        table: &str,
        keys: &[S],
    ) -> Result<(), StorageJsonError> {
        let location =
            "harness-storage-json::per_record::PerRecordJsonUnit::delete_records (storage-json/src/per-record-unit.ts:214-275)";
        self.delete_records_with_ops(
            table,
            keys,
            location,
            |from, to| fs::rename(from, to),
            |dir| fsync_directory(dir),
        )
    }

    fn delete_records_with_ops<S, R, F>(
        &mut self,
        table: &str,
        keys: &[S],
        location: &'static str,
        mut rename_op: R,
        mut fsync_op: F,
    ) -> Result<(), StorageJsonError>
    where
        S: AsRef<str>,
        R: FnMut(&Path, &Path) -> io::Result<()>,
        F: FnMut(&Path) -> Result<(), StorageJsonError>,
    {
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

        let table_dir = self.table_dir(table, location)?;

        let mut seen: BTreeSet<&str> = BTreeSet::new();
        let mut unique: Vec<&str> = Vec::new();
        for raw_key in keys {
            let k = raw_key.as_ref();
            assert_safe_key(k, location)?;
            if seen.insert(k) {
                unique.push(k);
            }
        }

        if unique.is_empty() {
            return Ok(());
        }

        // Reject symlinked unit/table dirs fail-closed; absent dirs mean all keys are absent.
        if ensure_not_symlink_dir(&self.dir, location)?.is_none() {
            return Ok(());
        }
        if ensure_not_symlink_dir(&table_dir, location)?.is_none() {
            return Ok(());
        }

        let mut staged: Vec<(PathBuf, PathBuf)> = Vec::new();
        let mut stage_err: Option<StorageJsonError> = None;

        for key in unique {
            let from = table_dir.join(format!("{key}.json"));
            let to = table_dir.join(format!("{key}.json.deleting"));
            match rename_op(&from, &to) {
                Ok(()) => staged.push((from, to)),
                Err(e) if e.kind() == ErrorKind::NotFound => continue,
                Err(e) => {
                    stage_err = Some(StorageJsonError::from_io(
                        "stage record for deletion",
                        &e,
                        location,
                        "verify table directory permissions and ensure no directory blocks .deleting",
                    ));
                    break;
                }
            }
        }

        if stage_err.is_none() && !staged.is_empty() {
            if let Err(e) = fsync_op(&table_dir) {
                stage_err = Some(e);
            }
        }

        if let Some(original_err) = stage_err {
            let mut restore_failed = false;
            for (from, to) in &staged {
                if rename_op(to, from).is_err() {
                    restore_failed = true;
                }
            }
            if !staged.is_empty() && fsync_op(&table_dir).is_err() {
                restore_failed = true;
            }
            if !restore_failed {
                return Err(original_err);
            }
            let quarantine = StorageJsonError::new(
                StorageJsonErrorCode::UnknownState,
                "atomic restoration of staged batch deletion",
                format!("staged_count={}", staged.len()),
                location,
                "close this PerRecordJsonUnit and inspect the table directory for .deleting files",
            );
            self.unusable = Some(quarantine.clone());
            return Err(quarantine);
        }

        // Cleanup: staged renames already removed the records from the readable set (`per-record-unit.ts:272-274`).
        for (_, to) in staged {
            let _ = fs::remove_file(&to);
        }

        Ok(())
    }

    /// Move one record document aside as `<key>.json.bak.<stamp>` where `stamp`
    /// is a caller-injected 12-digit `YYYYMMDDHHmm` string (`per-record-unit.ts:279-286`).
    ///
    /// Returns the backup file path. Fails if the record is missing, symlinked,
    /// or `stamp` is not 12 ASCII digits.
    pub fn backup_record(
        &mut self,
        table: &str,
        key: &str,
        stamp: &str,
    ) -> Result<PathBuf, StorageJsonError> {
        let location =
            "harness-storage-json::per_record::PerRecordJsonUnit::backup_record (storage-json/src/per-record-unit.ts:279-286)";
        self.assert_open(location)?;
        let table_dir = self.table_dir(table, location)?;
        assert_safe_key(key, location)?;
        validate_backup_stamp(stamp, location)?;

        if ensure_not_symlink_dir(&self.dir, location)?.is_none() {
            return Err(StorageJsonError::new(
                StorageJsonErrorCode::IoError,
                "existing record file to back up",
                "io_error_kind=NotFound",
                location,
                "only back up records that currently exist on disk",
            ));
        }
        if ensure_not_symlink_dir(&table_dir, location)?.is_none() {
            return Err(StorageJsonError::new(
                StorageJsonErrorCode::IoError,
                "existing record file to back up",
                "io_error_kind=NotFound",
                location,
                "only back up records that currently exist on disk",
            ));
        }

        let path = table_dir.join(format!("{key}.json"));
        let meta = fs::symlink_metadata(&path).map_err(|e| {
            StorageJsonError::from_io(
                "stat record file for backup",
                &e,
                location,
                "only back up regular record files that exist on disk",
            )
        })?;
        if meta.file_type().is_symlink() {
            return Err(StorageJsonError::new(
                StorageJsonErrorCode::IoError,
                "regular non-symlink record file for backup",
                "is_symlink=true",
                location,
                "symlinked record files are treated as absent and cannot be backed up",
            ));
        }
        if !meta.is_file() {
            return Err(StorageJsonError::new(
                StorageJsonErrorCode::IoError,
                "regular record file for backup",
                "is_file=false",
                location,
                "ensure the record path is a regular file",
            ));
        }

        let moved = table_dir.join(format!("{key}.json.bak.{stamp}"));
        fs::rename(&path, &moved).map_err(|e| {
            StorageJsonError::from_io(
                "rename record file to backup",
                &e,
                location,
                "verify table directory permissions and that backup path is not a directory",
            )
        })?;
        fsync_directory(&table_dir)?;
        Ok(moved)
    }

    /// Durably replace the unit's `global.json` singleton (`per-record-unit.ts:289-295`).
    ///
    /// Fails with [`StorageJsonErrorCode::GlobalNotDeclared`] if
    /// `descriptor.has_global` is `false`.
    pub fn set_global(&mut self, value: JsonValue) -> Result<(), StorageJsonError> {
        let location =
            "harness-storage-json::per_record::PerRecordJsonUnit::set_global (storage-json/src/per-record-unit.ts:289-295)";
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

        let encoded = serialize_record(self.descriptor.version, &value, self.encode_options)
            .map_err(|err| StorageJsonError::from_storage_error(err, location))?;
        if encoded.len() > self.max_file_bytes {
            return Err(StorageJsonError::new(
                StorageJsonErrorCode::LimitExceeded,
                format!("serialized global document <= {} bytes", self.max_file_bytes),
                format!("global_bytes={}", encoded.len()),
                location,
                "reduce global payload size or raise max_file_bytes",
            ));
        }

        ensure_dir_exists_not_symlink(&self.dir, location)?;
        let global_path = self.dir.join("global.json");
        write_atomic_with_limit(&global_path, encoded.as_bytes(), self.max_file_bytes)
    }

    /// Configure the explicit 12-digit `YYYYMMDDHHmm` stamp used when
    /// [`DomainUnit::backup_record`] delegates to [`Self::backup_record`]
    /// (zero wall-clock read, Invariant #3).
    pub fn set_backup_stamp(&mut self, stamp: &str) -> Result<(), StorageJsonError> {
        let location =
            "harness-storage-json::per_record::PerRecordJsonUnit::set_backup_stamp";
        validate_backup_stamp(stamp, location)?;
        self.backup_stamp = stamp.to_owned();
        Ok(())
    }

    /// Consume this unit handle and release its open slot on the owning
    /// [`crate::JsonStorageBackend`] (`per-record-unit.ts:299-307`;
    /// Blood `ownership.txt:39-48` Invariant #4).
    ///
    /// Succeeds and releases the open slot even if the unit is quarantined in
    /// `unknown-state`.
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
                "open PerRecordJsonUnit and owning JsonStorageBackend",
                "closed=true",
                location,
                "open a fresh unit handle on an open JsonStorageBackend",
            ));
        }
        if let Some(err) = &self.unusable {
            return Err(err.clone());
        }
        Ok(())
    }

    fn table_dir(&self, table: &str, location: &'static str) -> Result<PathBuf, StorageJsonError> {
        if !self.descriptor.tables.iter().any(|t| t == table) {
            return Err(StorageJsonError::new(
                StorageJsonErrorCode::UndeclaredTable,
                "table declared in KvUnitDescriptor.tables",
                format!("table_name_len={}", table.len()),
                location,
                "declare the table in KvUnitDescriptor.tables before reading or writing it",
            ));
        }
        Ok(self.dir.join(table))
    }
}

fn map_per_record_domain_error(err: StorageJsonError) -> HarnessError {
    if err.code == StorageJsonErrorCode::UnknownState {
        let found = format!("storage_error=unknown-state; {}", err.found);
        return HarnessError::new(
            harness_types::ErrorCode::InvalidState,
            err.expected,
            found,
            err.location,
            err.fix_hint,
        );
    }
    err.into_harness_error()
}

impl DomainUnit for PerRecordJsonUnit {
    fn load_all(&self) -> Result<DomainSnapshot, HarnessError> {
        let snap = PerRecordJsonUnit::load_all(self).map_err(map_per_record_domain_error)?;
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
        PerRecordJsonUnit::put_record(self, table, key, value)
            .map_err(map_per_record_domain_error)
    }

    fn delete_record(&mut self, table: &str, key: &str) -> Result<(), HarnessError> {
        PerRecordJsonUnit::delete_record(self, table, key).map_err(map_per_record_domain_error)
    }

    fn delete_records(&mut self, table: &str, keys: &[String]) -> Result<(), HarnessError> {
        PerRecordJsonUnit::delete_records(self, table, keys).map_err(map_per_record_domain_error)
    }

    fn set_global(&mut self, value: JsonValue) -> Result<(), HarnessError> {
        PerRecordJsonUnit::set_global(self, value).map_err(map_per_record_domain_error)
    }

    fn backup_record(&mut self, table: &str, key: &str) -> Result<Option<String>, HarnessError> {
        let stamp = self.backup_stamp.clone();
        let moved = PerRecordJsonUnit::backup_record(self, table, key, &stamp)
            .map_err(map_per_record_domain_error)?;
        Ok(Some(moved.to_string_lossy().into_owned()))
    }

    fn close(self: Box<Self>) {
        PerRecordJsonUnit::close(*self);
    }
}

impl Drop for PerRecordJsonUnit {
    fn drop(&mut self) {
        if !self.closed {
            self.backend_state.release_unit(&self.descriptor.name);
            self.closed = true;
        }
    }
}

fn accepted_stamps(descriptor: &KvUnitDescriptor) -> Vec<i64> {
    let compat = descriptor.compatible_versions.as_deref().unwrap_or(&[]);
    let mut versions = Vec::with_capacity(compat.len().saturating_add(1));
    versions.push(descriptor.version);
    versions.extend_from_slice(compat);
    versions
}

fn assert_safe_key(key: &str, location: &'static str) -> Result<(), StorageJsonError> {
    if is_valid_per_record_key(key) {
        return Ok(());
    }
    Err(StorageJsonError::new(
        StorageJsonErrorCode::InvalidInput,
        "per-record key matching ^[a-zA-Z0-9_-]+$ within MAX_RECORD_KEY_BYTES",
        format!("key_bytes={}", key.len()),
        location,
        "use non-empty ASCII letters, digits, underscores, or hyphens as per-record keys",
    ))
}

fn validate_backup_stamp(stamp: &str, location: &'static str) -> Result<(), StorageJsonError> {
    if stamp.len() == BACKUP_STAMP_LEN && stamp.bytes().all(|b| b.is_ascii_digit()) {
        return Ok(());
    }
    Err(StorageJsonError::new(
        StorageJsonErrorCode::InvalidInput,
        "12-digit YYYYMMDDHHmm backup stamp",
        format!("stamp_bytes={}", stamp.len()),
        location,
        "inject a 12-digit ASCII numeric YYYYMMDDHHmm stamp",
    ))
}

fn bump_scan_count(scanned: &mut usize, location: &'static str) -> Result<(), StorageJsonError> {
    let next = scanned.checked_add(1).ok_or_else(|| {
        StorageJsonError::new(
            StorageJsonErrorCode::LimitExceeded,
            format!("scanned directory entries <= {MAX_DIR_SCAN_ENTRIES}"),
            "scanned_entries=overflow",
            location,
            "reduce extraneous files in the per-record unit directory",
        )
    })?;
    if next > MAX_DIR_SCAN_ENTRIES {
        return Err(StorageJsonError::new(
            StorageJsonErrorCode::LimitExceeded,
            format!("scanned directory entries <= {MAX_DIR_SCAN_ENTRIES}"),
            format!("scanned_entries={next}"),
            location,
            "reduce extraneous files in the per-record unit directory",
        ));
    }
    *scanned = next;
    Ok(())
}

fn bump_total_records(total: &mut usize, location: &'static str) -> Result<(), StorageJsonError> {
    let next = total.checked_add(1).ok_or_else(|| {
        StorageJsonError::new(
            StorageJsonErrorCode::LimitExceeded,
            format!("total records <= {MAX_TOTAL_RECORDS}"),
            "total_records=overflow",
            location,
            "reduce total record count within MAX_TOTAL_RECORDS",
        )
    })?;
    if next > MAX_TOTAL_RECORDS {
        return Err(StorageJsonError::new(
            StorageJsonErrorCode::LimitExceeded,
            format!("total records <= {MAX_TOTAL_RECORDS}"),
            format!("total_records={next}"),
            location,
            "reduce total record count within MAX_TOTAL_RECORDS",
        ));
    }
    *total = next;
    Ok(())
}

fn ensure_not_symlink_dir(
    path: &Path,
    location: &'static str,
) -> Result<Option<fs::Metadata>, StorageJsonError> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(StorageJsonError::new(
                    StorageJsonErrorCode::IoError,
                    "non-symlink directory",
                    "is_symlink=true",
                    location,
                    "replace symlink directory with a regular directory",
                ));
            }
            if !meta.is_dir() {
                return Err(StorageJsonError::new(
                    StorageJsonErrorCode::IoError,
                    "regular directory",
                    "is_dir=false",
                    location,
                    "ensure unit and table paths are directories",
                ));
            }
            Ok(Some(meta))
        }
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
        Err(e) => Err(StorageJsonError::from_io(
            "lstat directory",
            &e,
            location,
            "verify parent directory permissions and filesystem health",
        )),
    }
}

fn ensure_dir_exists_not_symlink(
    path: &Path,
    location: &'static str,
) -> Result<(), StorageJsonError> {
    if ensure_not_symlink_dir(path, location)?.is_some() {
        return Ok(());
    }
    let mut builder = DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    builder.mode(0o700);
    builder.create(path).map_err(|e| {
        StorageJsonError::from_io(
            "create per-record directory",
            &e,
            location,
            "ensure storage root is writable and not blocked by a file",
        )
    })?;
    // Re-check lstat after creation in case of race.
    let _ = ensure_not_symlink_dir(path, location)?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn load_table_records(
    table_dir: &Path,
    versions: &[i64],
    max_file_bytes: usize,
    json_limits: JsonLimits,
    records: &mut BTreeMap<String, JsonValue>,
    scanned_entries: &mut usize,
    total_records: &mut usize,
    location: &'static str,
) -> Result<(), StorageJsonError> {
    let entries = fs::read_dir(table_dir).map_err(|e| {
        StorageJsonError::from_io(
            "read per-record table directory",
            &e,
            location,
            "verify table directory permissions",
        )
    })?;

    for entry_res in entries {
        bump_scan_count(scanned_entries, location)?;
        let entry = entry_res.map_err(|e| {
            StorageJsonError::from_io(
                "iterate per-record table directory",
                &e,
                location,
                "verify table directory is readable",
            )
        })?;
        let file_name = entry.file_name();
        let Some(name) = file_name.to_str() else {
            continue;
        };
        let Some(key) = name.strip_suffix(".json") else {
            continue;
        };
        if !is_valid_per_record_key(key) {
            continue;
        }
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if ft.is_symlink() || !ft.is_file() {
            continue;
        }
        if let Some(val) = read_record_bounded(&entry.path(), versions, max_file_bytes, json_limits)
        {
            bump_total_records(total_records, location)?;
            records.insert(key.to_string(), val);
        }
    }

    Ok(())
}

/// Read one per-record document; symlink, missing, oversized, non-UTF-8,
/// malformed, or unaccepted-version documents return `None` (absent)
/// (`per-record-unit.ts:154-160`).
fn read_record_bounded(
    path: &Path,
    versions: &[i64],
    max_file_bytes: usize,
    json_limits: JsonLimits,
) -> Option<JsonValue> {
    let lmeta = fs::symlink_metadata(path).ok()?;
    if lmeta.file_type().is_symlink() || !lmeta.is_file() {
        return None;
    }
    let max_u64 = max_file_bytes as u64;
    if lmeta.len() > max_u64 {
        return None;
    }

    let file = File::open(path).ok()?;
    let meta = file.metadata().ok()?;
    if !meta.is_file() || meta.len() > max_u64 {
        return None;
    }

    let initial_cap = usize::try_from(meta.len())
        .unwrap_or(max_file_bytes)
        .min(max_file_bytes);
    let mut bytes = Vec::with_capacity(initial_cap);
    file.take(max_u64.saturating_add(1))
        .read_to_end(&mut bytes)
        .ok()?;
    if bytes.len() > max_file_bytes {
        return None;
    }

    let text = String::from_utf8(bytes).ok()?;
    parse_record(&text, versions, json_limits)
}

#[allow(clippy::too_many_arguments)]
fn bootstrap_legacy_unit(
    descriptor: &KvUnitDescriptor,
    dir: &Path,
    versions: &[i64],
    tables: &mut BTreeMap<String, BTreeMap<String, JsonValue>>,
    max_file_bytes: usize,
    json_limits: JsonLimits,
    encode_options: JsonEncodeOptions,
    total_records: &mut usize,
) -> Result<(), StorageJsonError> {
    let location =
        "harness-storage-json::per_record::bootstrap_legacy_unit (storage-json/src/per-record-unit.ts:99-133)";
    let Some(root) = dir.parent() else {
        return Ok(());
    };
    let legacy_path = root.join(format!("{}.json", descriptor.name));

    let lmeta = match fs::symlink_metadata(&legacy_path) {
        Ok(m) => m,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
        Err(e) => {
            return Err(StorageJsonError::from_io(
                "lstat legacy single-unit file",
                &e,
                location,
                "verify permissions on the backend root directory",
            ));
        }
    };
    // Symlinked or non-regular legacy files are treated as absent (batch34 A2).
    if lmeta.file_type().is_symlink() || !lmeta.is_file() {
        return Ok(());
    }
    let max_u64 = max_file_bytes as u64;
    if lmeta.len() > max_u64 {
        return Err(StorageJsonError::new(
            StorageJsonErrorCode::LimitExceeded,
            format!("legacy unit file size <= {max_file_bytes} bytes"),
            format!("file_bytes={}", lmeta.len()),
            location,
            "compact the legacy unit file or raise max_file_bytes",
        ));
    }

    let file = match File::open(&legacy_path) {
        Ok(f) => f,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
        Err(e) => {
            return Err(StorageJsonError::from_io(
                "open legacy single-unit file",
                &e,
                location,
                "verify legacy unit file permissions",
            ));
        }
    };
    let meta = file.metadata().map_err(|e| {
        StorageJsonError::from_io(
            "stat legacy single-unit file",
            &e,
            location,
            "verify legacy unit file metadata is readable",
        )
    })?;
    if !meta.is_file() {
        return Ok(());
    }
    if meta.len() > max_u64 {
        return Err(StorageJsonError::new(
            StorageJsonErrorCode::LimitExceeded,
            format!("legacy unit file size <= {max_file_bytes} bytes"),
            format!("file_bytes={}", meta.len()),
            location,
            "compact the legacy unit file or raise max_file_bytes",
        ));
    }

    let initial_cap = usize::try_from(meta.len())
        .unwrap_or(max_file_bytes)
        .min(max_file_bytes);
    let mut bytes = Vec::with_capacity(initial_cap);
    file.take(max_u64.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|e| {
            StorageJsonError::from_io(
                "read legacy single-unit file",
                &e,
                location,
                "verify legacy unit file is readable",
            )
        })?;
    if bytes.len() > max_file_bytes {
        return Err(StorageJsonError::new(
            StorageJsonErrorCode::LimitExceeded,
            format!("legacy unit file size <= {max_file_bytes} bytes"),
            format!("file_bytes>{max_file_bytes}"),
            location,
            "compact the legacy unit file or raise max_file_bytes",
        ));
    }

    // Malformed legacy files are silently ignored and left untouched (`per-record-unit.ts:111-120`).
    let Ok(text) = String::from_utf8(bytes) else {
        return Ok(());
    };
    let Ok(document) = parse_json_with_limits(&text, json_limits) else {
        return Ok(());
    };
    let Some(root_obj) = document.as_object() else {
        return Ok(());
    };
    let Some(unit_obj) = root_obj.get("unit").and_then(JsonValue::as_object) else {
        return Ok(());
    };
    if unit_obj.get("name").and_then(JsonValue::as_str) != Some(descriptor.name.as_str()) {
        return Ok(());
    }
    let Some(stamped) = unit_obj.get("version").and_then(extract_safe_int_version) else {
        return Ok(());
    };
    if !versions.contains(&stamped) {
        return Ok(());
    }
    let Some(tables_obj) = root_obj.get("tables").and_then(JsonValue::as_object) else {
        return Ok(());
    };

    // Migrate declared table records with path-safe keys; global is NOT bootstrapped (`per-record-unit.ts:121-132`).
    for (table_name, table_val) in tables_obj {
        let Some(target) = tables.get_mut(table_name) else {
            continue;
        };
        let Some(records_obj) = table_val.as_object() else {
            continue;
        };
        for (key, value) in records_obj {
            // Bar v2 hardening: skip unsafe legacy keys instead of joining raw paths.
            if !is_valid_per_record_key(key) {
                continue;
            }
            bump_total_records(total_records, location)?;

            let encoded = serialize_record(descriptor.version, value, encode_options)
                .map_err(|err| StorageJsonError::from_storage_error(err, location))?;
            if encoded.len() > max_file_bytes {
                return Err(StorageJsonError::new(
                    StorageJsonErrorCode::LimitExceeded,
                    format!("migrated record size <= {max_file_bytes} bytes"),
                    format!("record_bytes={}", encoded.len()),
                    location,
                    "raise max_file_bytes before bootstrapping oversized legacy records",
                ));
            }

            ensure_dir_exists_not_symlink(dir, location)?;
            let table_dir = dir.join(table_name);
            ensure_dir_exists_not_symlink(&table_dir, location)?;
            let record_path = table_dir.join(format!("{key}.json"));
            write_atomic_with_limit(&record_path, encoded.as_bytes(), max_file_bytes)?;
            target.insert(key.clone(), value.clone());
        }
    }

    Ok(())
}

fn extract_safe_int_version(value: &JsonValue) -> Option<i64> {
    match *value {
        JsonValue::Int(n) => Some(n),
        JsonValue::Float(f)
            if f.is_finite()
                && f.fract() == 0.0
                && f >= 0.0
                && f <= MAX_SAFE_INTEGER_I64 as f64 =>
        {
            Some(f as i64)
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    use harness_storage_domain::UnitLayout;

    use super::*;
    use crate::JsonStorageBackend;

    static UNIT_TEST_SEQ: AtomicU64 = AtomicU64::new(1);

    fn temp_dir(label: &str) -> PathBuf {
        let pid = std::process::id();
        let seq = UNIT_TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let p = std::env::temp_dir().join(format!(
            "harness-storage-json-per-record-ut-{label}-{pid}-{nanos:x}-{seq:x}"
        ));
        fs::create_dir_all(&p).unwrap();
        p
    }

    #[test]
    fn staged_delete_restore_failure_quarantines_unit_until_close() {
        let root = temp_dir("unknown-state");
        let desc = KvUnitDescriptor {
            name: "q".into(),
            version: 1,
            tables: vec!["t".into()],
            has_global: true,
            layout: Some(UnitLayout::PerRecord),
            compatible_versions: None,
        };
        let mut backend = JsonStorageBackend::new(&root).unwrap();
        let mut unit = backend.open_per_record(desc.clone()).unwrap();
        unit.put_record("t", "a", JsonValue::Int(1)).unwrap();
        unit.put_record("t", "b", JsonValue::Int(2)).unwrap();

        // Fail staging on the second key AND fail restoration on the first key.
        let mut calls = 0usize;
        let err = unit
            .delete_records_with_ops(
                "t",
                &["a", "b"],
                "test::unknown_state",
                |from, to| {
                    calls += 1;
                    match calls {
                        1 => fs::rename(from, to),
                        2 => Err(io::Error::new(ErrorKind::PermissionDenied, "stage fail")),
                        _ => Err(io::Error::new(ErrorKind::PermissionDenied, "restore fail")),
                    }
                },
                |dir| fsync_directory(dir),
            )
            .unwrap_err();

        assert_eq!(err.code, StorageJsonErrorCode::UnknownState);
        assert!(unit.is_unusable());

        // Every subsequent operation rejects with UnknownState.
        assert_eq!(
            unit.load_all().unwrap_err().code,
            StorageJsonErrorCode::UnknownState
        );
        assert_eq!(
            unit.put_record("t", "c", JsonValue::Int(3))
                .unwrap_err()
                .code,
            StorageJsonErrorCode::UnknownState
        );
        assert_eq!(
            unit.delete_record("t", "a").unwrap_err().code,
            StorageJsonErrorCode::UnknownState
        );
        assert_eq!(
            unit.set_global(JsonValue::Int(1)).unwrap_err().code,
            StorageJsonErrorCode::UnknownState
        );
        assert_eq!(
            unit.backup_record("t", "a", "202612281200")
                .unwrap_err()
                .code,
            StorageJsonErrorCode::UnknownState
        );

        // close(self) still releases the backend slot so the unit can be reopened.
        assert_eq!(backend.open_unit_count(), 1);
        unit.close();
        assert_eq!(backend.open_unit_count(), 0);

        let reopened = backend.open_per_record(desc).unwrap();
        let snap = reopened.load_all().unwrap();
        assert_eq!(snap.tables["t"].get("b"), Some(&JsonValue::Int(2)));
        assert_eq!(snap.tables["t"].get("a"), None);
        reopened.close();
        backend.close();
        let _ = fs::remove_dir_all(&root);
    }
}
