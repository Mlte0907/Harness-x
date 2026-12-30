//! `harness-storage-domain` — Pure-`std` DeepSeek storage hub, storage-domain,
//! storage-json format, and storage-sqlite schema pure logic:
//! `UNIT_NAME_RE` & per-record key validation, `KvUnitDescriptor` & `defineDomain`
//! validation, `descriptorOf` projection, `BackendRegistry` registration/disposal
//! decisions, `StorageErrorCode` & `DomainErrorCode` vocabularies, `DomainChanged`
//! event semantics, bounded single-document & per-record JSON serialization/parsing,
//! and SQLite schema version / `JournalMode` / `recordTableName` decisions.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/storage/storage/src/backend.ts:10,47-76,99-101,134-137`
//!     (`UNIT_NAME_RE`, `KvUnitDescriptor`, `layout`, `compatibleVersions`,
//!     per-record key pattern `[a-zA-Z0-9_-]+`)
//!   - `upstream/dsh/packages/storage/storage/src/error.ts:7-36`
//!     (`StorageErrorCode` 8 variants, `StorageError`)
//!   - `upstream/dsh/packages/storage/storage/src/registry.ts:14-62`
//!     (`BackendRegistry`: `register`, stale-disposer guard, `get`, `names`)
//!   - `upstream/dsh/packages/storage/storage-domain/src/spec.ts:15-72,107-163`
//!     (`DomainGlobalSpec`, `DomainSpec`, `defineDomain` :107-147, `descriptorOf` :154-163)
//!   - `upstream/dsh/packages/storage/storage-domain/src/error.ts:7-53`
//!     (`DomainErrorCode` 5 variants, `InvalidRecordDetail`, `DomainError`)
//!   - `upstream/dsh/packages/storage/storage-domain/src/events.ts:11-48`
//!     (`DomainChanged`, `DomainChangedPut`, `DomainChangedDeleted`, `'domain/changed'`)
//!   - `upstream/dsh/packages/storage/storage-domain/src/index.ts:29-237`
//!     (`DomainFacility`, `Config`, `apply` Cordis plugin mounting `'domain'` and
//!     providing `'storageDomain'`)
//!   - `upstream/dsh/packages/storage/storage-domain/src/domain.ts:1-408`
//!     (`Domain`, `DomainTable`, `DomainGlobal`, commit-before-memory, `unknown-state`
//!     quarantine, post-commit listener containment, idempotent `close`)
//!   - `upstream/dsh/packages/storage/storage-json/src/format.ts:15-129`
//!     (`UnitState` :15-19, `serialize` :27-38, `parse` :46-91, `serializeRecord` :101-103,
//!     `parseRecord` :118-129)
//!   - `upstream/dsh/packages/storage/storage-sqlite/src/schema.ts:20,29,76-107,117-119`
//!     (`STORAGE_SQLITE_SCHEMA_VERSION`, `JournalMode`, `configureDatabase` pragma &
//!     `user_version` decision, `units`/`unit_globals` DDL, `recordTableName`)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/packages.txt:27-30` & `AGENTS.md` §4 Invariant #2
//!     (`declared_caps() -> vec![]`)
//!   - `upstream/blood-guide/effects.txt:5-23` & Invariant #3 (pure `std`,
//!     zero direct FS/Net/Process/Env/Clock/SQLite IO; JSON text, `user_version`,
//!     and `global.accepts_null` are caller-injected)
//!   - `upstream/blood-guide/style.txt:36-46` (closed enums for [`UnitLayout`],
//!     [`InvalidRecordsPolicy`], [`StorageErrorCode`], [`DomainErrorCode`],
//!     [`DomainChanged`], [`JournalMode`], [`SqliteUserVersionDecision`])
//!   - `upstream/blood-guide/traps.txt:19-28` (Bar v2 byte/count/depth caps via
//!     `harness-types` bounded JSON limits, checked arithmetic, zero panics on
//!     public APIs, structured five-field [`HarnessError`] per `AGENTS.md` §6)
//!   - Record values, global singleton values, and record keys never appear verbatim
//!     in `Debug` output (kind/length/count only).
//! - **Known differences** (`docs/tasks/M2-batch30.yaml`, `docs/tasks/M2-batch45.yaml`, `docs/tasks/M2-batch47.yaml`):
//!   - Cordis storage hub (`harness-storage::StorageService`), `storage-json`
//!     atomic backend & Cordis plugin (`harness-storage-json`, batches 34/35/44),
//!     `storage-domain` [`facility`] (`DomainFacility`, [`Domain`], Cordis
//!     plugin mounting `'domain'` and providing `'storageDomain'`, batch 45),
//!     and `storage-sqlite` host backend & Cordis plugin (`harness-storage-sqlite`,
//!     batch 47) are wired; cross-fiber Cordis `'domain/changed'` event bus wiring
//!     remains deferred.
//!   - `facility` uses synchronous `Mutex`-serialized APIs and an explicitly
//!     injected [`DomainUnitOpener`] (replacing TS structural `backend.kv` facets
//!     and keeping `harness-storage-domain` independent of concrete backend crates);
//!     see [`facility`] module docs for complete `known_differences`.
//!   - `storage-json` [`serialize`] preserves exact upstream top-level key order
//!     (`unit`: `name`, `version`; then `global`; then `tables`) and [`serialize_record`]
//!     preserves exact key order (`version`, `record`), while nested `JsonValue::Object`
//!     and `UnitState.tables` record maps serialize in deterministic lexicographic
//!     `BTreeMap` order rather than JS `Map` insertion order (matching `harness-types::JsonValue`).
//!   - Because pure Rust logic has no runtime Zod schema evaluator, [`DomainGlobalSpec`]
//!     injects `accepts_null: bool` for `defineDomain`'s `safeParse(null).success` check
//!     (`spec.ts:140`).
//!   - Bar v2 caps bound unit/table/backend/key names, table/record/backend/compatible-version
//!     counts, and JSON depth/nodes/bytes fail-closed.

#![forbid(unsafe_code)]

pub mod facility;

pub use facility::{
    domain_unknown_state_error, Domain, DomainFacility, DomainFacilityConfig, DomainGlobal,
    DomainListenerGuard, DomainSnapshot, DomainTable, DomainUnit, DomainUnitOpener,
    DomainValidator, DOMAIN_FORM_NAME, MAX_CHANGED_LISTENERS, MAX_DOMAIN_ROUTES,
    MAX_OPEN_DOMAINS, STORAGE_DOMAIN_PLUGIN_NAME, STORAGE_DOMAIN_SERVICE_NAME,
};

use std::collections::{BTreeMap, HashSet};
use std::fmt;

use harness_caps::Cap;
use harness_types::{
    parse_json_with_limits, push_checked_json, push_escaped_json, write_json_value, ErrorCode,
    HarnessError, JsonEncodeOptions, JsonLimits, JsonValue,
};

// ---------------------------------------------------------------------------
// Constants & Bar v2 limits
// ---------------------------------------------------------------------------

/// IEEE-754 `Number.MAX_SAFE_INTEGER` (`2^53 - 1`), signed.
pub const MAX_SAFE_INTEGER_I64: i64 = (1i64 << 53) - 1;

/// On-disk SQLite physical layout version stored in `PRAGMA user_version`
/// (`storage-sqlite/src/schema.ts:20`).
pub const STORAGE_SQLITE_SCHEMA_VERSION: u32 = 1;

/// Cordis event name emitted after durable domain writes
/// (`storage-domain/src/events.ts:46`).
pub const DOMAIN_CHANGED_EVENT_NAME: &str = "domain/changed";

/// SQLite pragma enabling foreign-key enforcement (`storage-sqlite/src/schema.ts:77`).
pub const PRAGMA_FOREIGN_KEYS_ON: &str = "PRAGMA foreign_keys = ON";
/// SQLite pragma querying current `user_version` (`storage-sqlite/src/schema.ts:81`).
pub const PRAGMA_USER_VERSION_QUERY: &str = "PRAGMA user_version";
/// SQLite pragma stamping `STORAGE_SQLITE_SCHEMA_VERSION` (`storage-sqlite/src/schema.ts:105`).
pub const PRAGMA_USER_VERSION_STAMP: &str = "PRAGMA user_version = 1";

/// DDL creating the `units` metadata table (`storage-sqlite/src/schema.ts:89-94`).
pub const CREATE_UNITS_TABLE_SQL: &str = "\
CREATE TABLE IF NOT EXISTS units (
  name    TEXT PRIMARY KEY,
  version INTEGER NOT NULL
) STRICT";

/// DDL creating the `unit_globals` metadata table (`storage-sqlite/src/schema.ts:95-100`).
pub const CREATE_UNIT_GLOBALS_TABLE_SQL: &str = "\
CREATE TABLE IF NOT EXISTS unit_globals (
  unit  TEXT PRIMARY KEY REFERENCES units(name),
  value TEXT NOT NULL
) STRICT";

// Bar v2 DoS caps
/// Bar v2 cap on UTF-8 bytes accepted in a unit or table name (`UNIT_NAME_RE`).
pub const MAX_UNIT_NAME_BYTES: usize = 128;
/// Bar v2 cap on UTF-8 bytes accepted in a per-record or domain record key.
pub const MAX_RECORD_KEY_BYTES: usize = 256;
/// Bar v2 cap on UTF-8 bytes accepted in a backend registry name.
pub const MAX_BACKEND_NAME_BYTES: usize = 128;
/// Bar v2 cap on tables declared by a single unit or domain.
pub const MAX_TABLES_PER_UNIT: usize = 128;
/// Bar v2 cap on `compatible_versions` entries declared by a single unit or domain.
pub const MAX_COMPATIBLE_VERSIONS: usize = 64;
/// Bar v2 cap on accepted version entries passed to [`parse_record`].
pub const MAX_ACCEPTED_VERSIONS: usize = 65;
/// Bar v2 cap on simultaneously registered backends in [`BackendRegistry`].
pub const MAX_REGISTERED_BACKENDS: usize = 64;
/// Bar v2 cap on total records across all tables in a single [`UnitState`].
pub const MAX_TOTAL_RECORDS: usize = 65_536;

/// Zero host capabilities: pure logic declares none (Invariant #2).
pub fn declared_caps() -> Vec<Cap> {
    Vec::new()
}

fn invalid_input(
    expected: impl Into<String>,
    found: impl Into<String>,
    location: &'static str,
    fix_hint: &'static str,
) -> HarnessError {
    HarnessError::new(ErrorCode::InvalidInput, expected, found, location, fix_hint)
}

fn json_value_redacted_size(value: &JsonValue) -> usize {
    match value {
        JsonValue::Null | JsonValue::Bool(_) | JsonValue::Int(_) | JsonValue::Float(_) => 0,
        JsonValue::String(s) => s.len(),
        JsonValue::Array(items) => items.len(),
        JsonValue::Object(map) => map.len(),
    }
}

// ---------------------------------------------------------------------------
// Name & key validators (`storage/src/backend.ts:9,98,134`)
// ---------------------------------------------------------------------------

/// Validate `UNIT_NAME_RE` (`^[a-z][a-z0-9_]*$`) within [`MAX_UNIT_NAME_BYTES`]
/// (`storage/src/backend.ts:9-10`).
pub fn is_valid_unit_name(name: &str) -> bool {
    if name.is_empty() || name.len() > MAX_UNIT_NAME_BYTES {
        return false;
    }
    let bytes = name.as_bytes();
    if !matches!(bytes[0], b'a'..=b'z') {
        return false;
    }
    bytes[1..]
        .iter()
        .all(|&b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'_'))
}

/// Validate a unit or table name against `UNIT_NAME_RE` (`storage/src/backend.ts:9-10`).
pub fn validate_unit_name(name: &str) -> Result<(), HarnessError> {
    if is_valid_unit_name(name) {
        return Ok(());
    }
    Err(invalid_input(
        format!("name matching ^[a-z][a-z0-9_]*$ with len <= {MAX_UNIT_NAME_BYTES}"),
        format!("name_len={}", name.len()),
        "harness-storage-domain::validate_unit_name (storage/src/backend.ts:10)",
        "start with a lowercase ASCII letter and use only lowercase letters, digits, and underscores",
    ))
}

/// Validate a `per-record` layout key against `^[a-zA-Z0-9_-]+$` within
/// [`MAX_RECORD_KEY_BYTES`] (`storage/src/backend.ts:98,134`).
pub fn is_valid_per_record_key(key: &str) -> bool {
    if key.is_empty() || key.len() > MAX_RECORD_KEY_BYTES {
        return false;
    }
    key.as_bytes()
        .iter()
        .all(|&b| matches!(b, b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'_' | b'-'))
}

/// Validate a `per-record` key against `^[a-zA-Z0-9_-]+$`
/// (`storage/src/backend.ts:98,134`).
pub fn validate_per_record_key(key: &str) -> Result<(), HarnessError> {
    if is_valid_per_record_key(key) {
        return Ok(());
    }
    Err(invalid_input(
        format!("per-record key matching ^[a-zA-Z0-9_-]+$ with len <= {MAX_RECORD_KEY_BYTES}"),
        format!("key_len={}", key.len()),
        "harness-storage-domain::validate_per_record_key (storage/src/backend.ts:99-100,134-135)",
        "use non-empty ASCII letters, digits, underscores, or hyphens within MAX_RECORD_KEY_BYTES",
    ))
}

// ---------------------------------------------------------------------------
// Storage & Domain error vocabularies (`storage/src/error.ts`, `storage-domain/src/error.ts`)
// ---------------------------------------------------------------------------

/// Discriminant codes carried by every [`StorageError`]
/// (`storage/src/error.ts:7-15`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum StorageErrorCode {
    /// `'backend-not-found'`
    BackendNotFound,
    /// `'form-not-mounted'`
    FormNotMounted,
    /// `'duplicate-backend'`
    DuplicateBackend,
    /// `'duplicate-mount'`
    DuplicateMount,
    /// `'version-mismatch'`
    VersionMismatch,
    /// `'malformed-medium'`
    MalformedMedium,
    /// `'unknown-state'`
    UnknownState,
    /// `'closed'`
    Closed,
}

impl StorageErrorCode {
    /// All 8 storage error codes in upstream declaration order (`storage/src/error.ts:7-15`).
    pub const ALL: [Self; 8] = [
        Self::BackendNotFound,
        Self::FormNotMounted,
        Self::DuplicateBackend,
        Self::DuplicateMount,
        Self::VersionMismatch,
        Self::MalformedMedium,
        Self::UnknownState,
        Self::Closed,
    ];

    /// Stable wire string (`storage/src/error.ts:7-15`).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::BackendNotFound => "backend-not-found",
            Self::FormNotMounted => "form-not-mounted",
            Self::DuplicateBackend => "duplicate-backend",
            Self::DuplicateMount => "duplicate-mount",
            Self::VersionMismatch => "version-mismatch",
            Self::MalformedMedium => "malformed-medium",
            Self::UnknownState => "unknown-state",
            Self::Closed => "closed",
        }
    }

    /// Parse one wire storage error code.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "backend-not-found" => Some(Self::BackendNotFound),
            "form-not-mounted" => Some(Self::FormNotMounted),
            "duplicate-backend" => Some(Self::DuplicateBackend),
            "duplicate-mount" => Some(Self::DuplicateMount),
            "version-mismatch" => Some(Self::VersionMismatch),
            "malformed-medium" => Some(Self::MalformedMedium),
            "unknown-state" => Some(Self::UnknownState),
            "closed" => Some(Self::Closed),
            _ => None,
        }
    }
}

impl fmt::Display for StorageErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Error emitted by the storage hub or backend contracts (`storage/src/error.ts:21-36`).
///
/// `Debug` redacts `message` to byte length.
#[derive(Clone, PartialEq, Eq)]
pub struct StorageError {
    /// Stable discriminant for the failure class.
    pub code: StorageErrorCode,
    /// Diagnostic detail.
    pub message: String,
    /// Module/function provenance location.
    pub location: &'static str,
    /// Actionable fix hint.
    pub fix_hint: &'static str,
}

impl StorageError {
    /// Construct a structured [`StorageError`].
    pub fn new(
        code: StorageErrorCode,
        message: impl Into<String>,
        location: &'static str,
        fix_hint: &'static str,
    ) -> Self {
        Self {
            code,
            message: message.into(),
            location,
            fix_hint,
        }
    }

    /// Convert to workspace five-field [`HarnessError`].
    pub fn into_harness_error(self) -> HarnessError {
        let err_code = match self.code {
            StorageErrorCode::BackendNotFound | StorageErrorCode::FormNotMounted => {
                ErrorCode::NotFound
            }
            StorageErrorCode::DuplicateBackend
            | StorageErrorCode::DuplicateMount
            | StorageErrorCode::UnknownState
            | StorageErrorCode::Closed => ErrorCode::InvalidState,
            StorageErrorCode::VersionMismatch => ErrorCode::SequenceMismatch,
            StorageErrorCode::MalformedMedium => ErrorCode::CorruptLog,
        };
        HarnessError::new(
            err_code,
            "valid storage operation",
            format!("storage_error={}", self.code.as_str()),
            self.location,
            self.fix_hint,
        )
    }
}

impl fmt::Debug for StorageError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StorageError")
            .field("code", &self.code)
            .field("message_len", &self.message.len())
            .field("location", &self.location)
            .finish()
    }
}

impl fmt::Display for StorageError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "[{}] at {}: {} (hint: {})",
            self.code, self.location, self.message, self.fix_hint
        )
    }
}

impl std::error::Error for StorageError {}

/// Discriminant codes carried by every [`DomainError`]
/// (`storage-domain/src/error.ts:7-12`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DomainErrorCode {
    /// `'already-open'`
    AlreadyOpen,
    /// `'facet-unsupported'`
    FacetUnsupported,
    /// `'invalid-record'`
    InvalidRecord,
    /// `'missing-key'`
    MissingKey,
    /// `'closed'`
    Closed,
}

impl DomainErrorCode {
    /// All 5 domain error codes in upstream declaration order (`storage-domain/src/error.ts:7-12`).
    pub const ALL: [Self; 5] = [
        Self::AlreadyOpen,
        Self::FacetUnsupported,
        Self::InvalidRecord,
        Self::MissingKey,
        Self::Closed,
    ];

    /// Stable wire string (`storage-domain/src/error.ts:7-12`).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AlreadyOpen => "already-open",
            Self::FacetUnsupported => "facet-unsupported",
            Self::InvalidRecord => "invalid-record",
            Self::MissingKey => "missing-key",
            Self::Closed => "closed",
        }
    }

    /// Parse one wire domain error code.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "already-open" => Some(Self::AlreadyOpen),
            "facet-unsupported" => Some(Self::FacetUnsupported),
            "invalid-record" => Some(Self::InvalidRecord),
            "missing-key" => Some(Self::MissingKey),
            "closed" => Some(Self::Closed),
            _ => None,
        }
    }
}

impl fmt::Display for DomainErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Location of the record that failed schema validation at the durable boundary
/// (`storage-domain/src/error.ts:15-20`).
///
/// Both `table` and `key` are `""` for the global singleton slot.
/// `Debug` redacts `table` and `key` to byte lengths.
#[derive(Clone, PartialEq, Eq)]
pub struct InvalidRecordDetail {
    /// Table holding the rejected record; `""` for the global singleton.
    pub table: String,
    /// Key of the rejected record; `""` for the global singleton.
    pub key: String,
}

impl InvalidRecordDetail {
    /// Construct and validate a table record or global singleton detail.
    pub fn new(
        table: impl Into<String>,
        key: impl Into<String>,
    ) -> Result<Self, HarnessError> {
        let table = table.into();
        let key = key.into();
        let location =
            "harness-storage-domain::InvalidRecordDetail::new (storage-domain/src/error.ts:15-20)";
        if table.is_empty() && key.is_empty() {
            return Ok(Self { table, key });
        }
        if table.is_empty() || key.is_empty() {
            return Err(invalid_input(
                "either both table and key empty (global) or both non-empty (table record)",
                format!("table_len={}, key_len={}", table.len(), key.len()),
                location,
                "use empty table and key for global slot, or valid table name and non-empty key for a record",
            ));
        }
        validate_unit_name(&table)?;
        if key.len() > MAX_RECORD_KEY_BYTES {
            return Err(invalid_input(
                format!("record key <= {MAX_RECORD_KEY_BYTES} bytes"),
                format!("key_len={}", key.len()),
                location,
                "bound record key length within MAX_RECORD_KEY_BYTES",
            ));
        }
        Ok(Self { table, key })
    }

    /// Construct the global-singleton detail (`table == ""`, `key == ""`).
    pub fn global() -> Self {
        Self {
            table: String::new(),
            key: String::new(),
        }
    }

    /// Whether this detail points to the global singleton slot.
    pub fn is_global(&self) -> bool {
        self.table.is_empty() && self.key.is_empty()
    }
}

impl fmt::Debug for InvalidRecordDetail {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InvalidRecordDetail")
            .field("table_len", &self.table.len())
            .field("key_len", &self.key.len())
            .field("is_global", &self.is_global())
            .finish()
    }
}

/// Error emitted by the domain layer (`storage-domain/src/error.ts:34-53`).
///
/// `detail` is present only when `code == DomainErrorCode::InvalidRecord`.
/// `Debug` redacts `message` to byte length.
#[derive(Clone, PartialEq, Eq)]
pub struct DomainError {
    /// Stable discriminant for the failure class.
    pub code: DomainErrorCode,
    /// Diagnostic detail.
    pub message: String,
    /// Present when `code == DomainErrorCode::InvalidRecord`.
    pub detail: Option<InvalidRecordDetail>,
    /// Module/function provenance location.
    pub location: &'static str,
    /// Actionable fix hint.
    pub fix_hint: &'static str,
}

impl DomainError {
    /// Construct a [`DomainError`] without invalid-record detail.
    pub fn new(
        code: DomainErrorCode,
        message: impl Into<String>,
        location: &'static str,
        fix_hint: &'static str,
    ) -> Self {
        Self {
            code,
            message: message.into(),
            detail: None,
            location,
            fix_hint,
        }
    }

    /// Construct an [`DomainErrorCode::InvalidRecord`] error with location detail.
    pub fn invalid_record(
        message: impl Into<String>,
        detail: InvalidRecordDetail,
        location: &'static str,
        fix_hint: &'static str,
    ) -> Self {
        Self {
            code: DomainErrorCode::InvalidRecord,
            message: message.into(),
            detail: Some(detail),
            location,
            fix_hint,
        }
    }

    /// Convert to workspace five-field [`HarnessError`].
    pub fn into_harness_error(self) -> HarnessError {
        let err_code = match self.code {
            DomainErrorCode::AlreadyOpen | DomainErrorCode::Closed => ErrorCode::InvalidState,
            DomainErrorCode::FacetUnsupported => ErrorCode::InvalidInput,
            DomainErrorCode::InvalidRecord => ErrorCode::CorruptLog,
            DomainErrorCode::MissingKey => ErrorCode::NotFound,
        };
        HarnessError::new(
            err_code,
            "valid domain operation",
            format!("domain_error={}", self.code.as_str()),
            self.location,
            self.fix_hint,
        )
    }
}

impl fmt::Debug for DomainError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DomainError")
            .field("code", &self.code)
            .field("message_len", &self.message.len())
            .field("detail", &self.detail)
            .field("location", &self.location)
            .finish()
    }
}

impl fmt::Display for DomainError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "[{}] at {}: {} (hint: {})",
            self.code, self.location, self.message, self.fix_hint
        )
    }
}

impl std::error::Error for DomainError {}

// ---------------------------------------------------------------------------
// Descriptor & DomainSpec (`storage/src/backend.ts:47-76`, `storage-domain/src/spec.ts`)
// ---------------------------------------------------------------------------

/// Document layout for a KV unit (`storage/src/backend.ts:64`, `spec.ts:47`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum UnitLayout {
    /// `'single'` (default): whole unit in one document.
    #[default]
    Single,
    /// `'per-record'`: one document per record plus `global.json`.
    PerRecord,
}

impl UnitLayout {
    /// Both layout modes in upstream declaration order.
    pub const ALL: [Self; 2] = [Self::Single, Self::PerRecord];

    /// Stable wire string.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Single => "single",
            Self::PerRecord => "per-record",
        }
    }

    /// Parse one wire layout string.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "single" => Some(Self::Single),
            "per-record" => Some(Self::PerRecord),
            _ => None,
        }
    }
}

impl fmt::Display for UnitLayout {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Handling policy for stored table records that fail schema validation at open
/// (`storage-domain/src/spec.ts:67`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum InvalidRecordsPolicy {
    /// `'backup-and-skip'`: move bad record document aside and continue open.
    BackupAndSkip,
}

impl InvalidRecordsPolicy {
    /// All supported policies.
    pub const ALL: [Self; 1] = [Self::BackupAndSkip];

    /// Stable wire string (`spec.ts:67,132`).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::BackupAndSkip => "backup-and-skip",
        }
    }

    /// Parse one wire policy string.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "backup-and-skip" => Some(Self::BackupAndSkip),
            _ => None,
        }
    }
}

impl fmt::Display for InvalidRecordsPolicy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Static identity and shape of one KV unit, projected from its owner's spec
/// (`storage/src/backend.ts:47-76`).
///
/// `Debug` redacts `tables` and `compatible_versions` to counts.
#[derive(Clone, PartialEq, Eq)]
pub struct KvUnitDescriptor {
    /// Unit name matching `UNIT_NAME_RE`.
    pub name: String,
    /// Current unit format version (non-negative safe integer).
    pub version: i64,
    /// Distinct table names matching `UNIT_NAME_RE`, in declaration order.
    pub tables: Vec<String>,
    /// Whether this unit carries the global singleton slot.
    pub has_global: bool,
    /// Optional document layout (`None` implies `single`).
    pub layout: Option<UnitLayout>,
    /// Optional older unit versions accepted without migration.
    pub compatible_versions: Option<Vec<i64>>,
}

impl fmt::Debug for KvUnitDescriptor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KvUnitDescriptor")
            .field("name", &self.name)
            .field("version", &self.version)
            .field("tables_len", &self.tables.len())
            .field("has_global", &self.has_global)
            .field("layout", &self.layout)
            .field(
                "compatible_versions_len",
                &self.compatible_versions.as_ref().map(Vec::len),
            )
            .finish()
    }
}

fn validate_version_and_compat(
    version: i64,
    compatible_versions: Option<&[i64]>,
    location: &'static str,
) -> Result<(), HarnessError> {
    if !(0..=MAX_SAFE_INTEGER_I64).contains(&version) {
        return Err(invalid_input(
            format!("non-negative safe integer version in 0..={MAX_SAFE_INTEGER_I64}"),
            format!("version={version}"),
            location,
            "supply a non-negative safe integer unit version",
        ));
    }
    if let Some(compat_list) = compatible_versions {
        if compat_list.len() > MAX_COMPATIBLE_VERSIONS {
            return Err(invalid_input(
                format!("<= {MAX_COMPATIBLE_VERSIONS} compatible_versions entries"),
                format!("compatible_versions_len={}", compat_list.len()),
                location,
                "bound compatible_versions count within MAX_COMPATIBLE_VERSIONS",
            ));
        }
        let mut seen = HashSet::with_capacity(compat_list.len());
        for &compat in compat_list {
            if compat < 0 || compat >= version {
                return Err(invalid_input(
                    format!("compatible version in 0..{version}"),
                    format!("compat={compat}, version={version}"),
                    location,
                    "list only non-negative integers strictly less than version",
                ));
            }
            if !seen.insert(compat) {
                return Err(invalid_input(
                    "distinct compatible_versions entries",
                    format!("duplicate compat={compat}"),
                    location,
                    "remove duplicate versions from compatible_versions",
                ));
            }
        }
    }
    Ok(())
}

fn validate_table_names(tables: &[String], location: &'static str) -> Result<(), HarnessError> {
    if tables.len() > MAX_TABLES_PER_UNIT {
        return Err(invalid_input(
            format!("<= {MAX_TABLES_PER_UNIT} tables"),
            format!("tables_len={}", tables.len()),
            location,
            "bound tables count within MAX_TABLES_PER_UNIT",
        ));
    }
    let mut seen = HashSet::with_capacity(tables.len());
    for table in tables {
        validate_unit_name(table)?;
        if !seen.insert(table.as_str()) {
            return Err(invalid_input(
                "distinct table names",
                format!("duplicate table_len={}", table.len()),
                location,
                "remove duplicate table names",
            ));
        }
    }
    Ok(())
}

/// Validate a [`KvUnitDescriptor`] (`storage/src/backend.ts:47-76`).
pub fn validate_unit_descriptor(descriptor: &KvUnitDescriptor) -> Result<(), HarnessError> {
    let location = "harness-storage-domain::validate_unit_descriptor (storage/src/backend.ts:47-76)";
    validate_unit_name(&descriptor.name)?;
    validate_version_and_compat(
        descriptor.version,
        descriptor.compatible_versions.as_deref(),
        location,
    )?;
    validate_table_names(&descriptor.tables, location)?;
    Ok(())
}

/// Global singleton declaration (`storage-domain/src/spec.ts:14-19`).
///
/// `accepts_null` is caller-injected to represent `schema.safeParse(null).success`.
/// `Debug` redacts `initial` to kind and size only.
#[derive(Clone, PartialEq)]
pub struct DomainGlobalSpec {
    /// Whether the caller's global schema accepts `null` (must be `false`).
    pub accepts_null: bool,
    /// Initial value served before the first write.
    pub initial: JsonValue,
}

impl fmt::Debug for DomainGlobalSpec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DomainGlobalSpec")
            .field("accepts_null", &self.accepts_null)
            .field("initial_kind", &self.initial.kind_name())
            .field("initial_size", &json_value_redacted_size(&self.initial))
            .finish()
    }
}

/// Static declaration of one domain (`storage-domain/src/spec.ts:35-72`).
///
/// `Debug` redacts `tables` and `global` payload details.
#[derive(Clone, PartialEq)]
pub struct DomainSpec {
    /// Domain name matching `UNIT_NAME_RE`.
    pub name: String,
    /// Current domain format version (non-negative safe integer).
    pub version: i64,
    /// Optional document layout (`single` or `per-record`).
    pub layout: Option<UnitLayout>,
    /// Optional older compatible versions strictly below `version`.
    pub compatible_versions: Option<Vec<i64>>,
    /// Optional invalid-record handling policy (`backup-and-skip`).
    pub invalid_records: Option<InvalidRecordsPolicy>,
    /// Optional global singleton slot.
    pub global: Option<DomainGlobalSpec>,
    /// Distinct table names in declaration order; each matches `UNIT_NAME_RE`.
    pub tables: Vec<String>,
}

impl fmt::Debug for DomainSpec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DomainSpec")
            .field("name", &self.name)
            .field("version", &self.version)
            .field("layout", &self.layout)
            .field(
                "compatible_versions_len",
                &self.compatible_versions.as_ref().map(Vec::len),
            )
            .field("invalid_records", &self.invalid_records)
            .field("global", &self.global)
            .field("tables_len", &self.tables.len())
            .finish()
    }
}

/// Validate a [`DomainSpec`] at definition time (`storage-domain/src/spec.ts:108-146`).
///
/// Rejects invalid domain/table names, negative or unsafe versions, invalid/duplicate
/// `compatible_versions`, duplicate tables, and any global schema whose `accepts_null`
/// is `true` (because `null` is the medium's "never written" sentinel).
pub fn define_domain(spec: DomainSpec) -> Result<DomainSpec, HarnessError> {
    let location = "harness-storage-domain::define_domain (storage-domain/src/spec.ts:107-147)";
    validate_unit_name(&spec.name)?;
    validate_version_and_compat(
        spec.version,
        spec.compatible_versions.as_deref(),
        location,
    )?;
    validate_table_names(&spec.tables, location)?;
    if let Some(global) = &spec.global {
        if global.accepts_null {
            return Err(invalid_input(
                "global schema must not accept null (null is the medium's \"never written\" sentinel)",
                "global.accepts_null=true",
                location,
                "narrow the global schema so it rejects null",
            ));
        }
    }
    Ok(spec)
}

/// Parse optional raw string boundary inputs for `layout` and `invalid_records`
/// (`storage-domain/src/spec.ts:122-135`), failing closed on unknown spellings.
pub fn parse_domain_boundary_options(
    layout_raw: Option<&str>,
    invalid_records_raw: Option<&str>,
) -> Result<(Option<UnitLayout>, Option<InvalidRecordsPolicy>), HarnessError> {
    let location =
        "harness-storage-domain::parse_domain_boundary_options (storage-domain/src/spec.ts:121-134)";
    let layout = match layout_raw {
        None => None,
        Some(raw) => Some(UnitLayout::parse(raw).ok_or_else(|| {
            invalid_input(
                "layout 'single' or 'per-record'",
                format!("layout_len={}", raw.len()),
                location,
                "specify 'single' or 'per-record'",
            )
        })?),
    };
    let invalid_records = match invalid_records_raw {
        None => None,
        Some(raw) => Some(InvalidRecordsPolicy::parse(raw).ok_or_else(|| {
            invalid_input(
                "invalidRecords 'backup-and-skip' when present",
                format!("invalid_records_len={}", raw.len()),
                location,
                "omit invalidRecords or specify 'backup-and-skip'",
            )
        })?),
    };
    Ok((layout, invalid_records))
}

/// Project a [`DomainSpec`] onto its backend-facing [`KvUnitDescriptor`]
/// (`storage-domain/src/spec.ts:153-163`).
pub fn descriptor_of(spec: &DomainSpec) -> KvUnitDescriptor {
    KvUnitDescriptor {
        name: spec.name.clone(),
        version: spec.version,
        tables: spec.tables.clone(),
        has_global: spec.global.is_some(),
        layout: spec.layout,
        compatible_versions: spec.compatible_versions.clone(),
    }
}

// ---------------------------------------------------------------------------
// BackendRegistry pure decision (`storage/src/registry.ts:14-62`)
// ---------------------------------------------------------------------------

/// Handle returned by [`BackendRegistry::register`] to unregister only that
/// exact registration (`storage/src/registry.ts:26-37`).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct BackendRegistration {
    /// Registered backend name.
    pub name: String,
    /// Monotonic registration generation guarding against stale disposers.
    pub generation: u64,
}

#[derive(Clone)]
struct RegisteredBackend<T> {
    name: String,
    generation: u64,
    backend: T,
}

/// Named backend registry preserving insertion order and guarding against stale
/// disposers (`storage/src/registry.ts:14-62`).
///
/// `Debug` prints only entry count and next generation, never backend internals.
#[derive(Clone)]
pub struct BackendRegistry<T> {
    entries: Vec<RegisteredBackend<T>>,
    next_generation: u64,
}

impl<T> Default for BackendRegistry<T> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T> fmt::Debug for BackendRegistry<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BackendRegistry")
            .field("entries_len", &self.entries.len())
            .field("next_generation", &self.next_generation)
            .finish()
    }
}

impl<T> BackendRegistry<T> {
    /// Create an empty [`BackendRegistry`].
    pub const fn new() -> Self {
        Self {
            entries: Vec::new(),
            next_generation: 0,
        }
    }

    /// Register a named backend, returning its generation-pinned disposal token
    /// (`storage/src/registry.ts:26-37`).
    ///
    /// Rejects duplicate names with [`StorageErrorCode::DuplicateBackend`], and
    /// fails closed on empty/oversized names, registry capacity overflow, or
    /// generation overflow.
    pub fn register(
        &mut self,
        name: impl Into<String>,
        backend: T,
    ) -> Result<BackendRegistration, StorageError> {
        let name = name.into();
        let location = "harness-storage-domain::BackendRegistry::register (storage/src/registry.ts:26-37)";
        if name.is_empty() || name.len() > MAX_BACKEND_NAME_BYTES {
            return Err(StorageError::new(
                StorageErrorCode::MalformedMedium,
                format!("storage backend name must be 1..={MAX_BACKEND_NAME_BYTES} bytes"),
                location,
                "supply a non-empty backend name within MAX_BACKEND_NAME_BYTES",
            ));
        }
        if self.entries.iter().any(|e| e.name == name) {
            return Err(StorageError::new(
                StorageErrorCode::DuplicateBackend,
                format!("storage backend '{name}' is already registered"),
                location,
                "unregister the existing backend before registering another under the same name",
            ));
        }
        if self.entries.len() >= MAX_REGISTERED_BACKENDS {
            return Err(StorageError::new(
                StorageErrorCode::UnknownState,
                format!("storage backend registry reached limit {MAX_REGISTERED_BACKENDS}"),
                location,
                "dispose unused backends before registering new ones",
            ));
        }
        let generation = self.next_generation.checked_add(1).ok_or_else(|| {
            StorageError::new(
                StorageErrorCode::UnknownState,
                "storage backend registration generation overflowed",
                location,
                "create a fresh BackendRegistry",
            )
        })?;
        self.next_generation = generation;
        self.entries.push(RegisteredBackend {
            name: name.clone(),
            generation,
            backend,
        });
        Ok(BackendRegistration { name, generation })
    }

    /// Unregister the backend matching `token` if and only if its generation is
    /// still current (`storage/src/registry.ts:31-36`).
    ///
    /// Returns `true` if removed, or `false` if already removed or superseded by
    /// a newer registration under the same name.
    pub fn dispose(&mut self, token: &BackendRegistration) -> bool {
        if let Some(idx) = self
            .entries
            .iter()
            .position(|e| e.name == token.name && e.generation == token.generation)
        {
            self.entries.remove(idx);
            true
        } else {
            false
        }
    }

    /// Resolve a backend by name (`storage/src/registry.ts:44-53`).
    ///
    /// Missing names fail with [`StorageErrorCode::BackendNotFound`] listing
    /// currently registered names (or `"none"`).
    pub fn get(&self, name: &str) -> Result<&T, StorageError> {
        if let Some(entry) = self.entries.iter().find(|e| e.name == name) {
            return Ok(&entry.backend);
        }
        let registered = if self.entries.is_empty() {
            "none".to_string()
        } else {
            self.names().join(", ")
        };
        let shown_name = if name.len() <= MAX_BACKEND_NAME_BYTES {
            name
        } else {
            "<oversized>"
        };
        Err(StorageError::new(
            StorageErrorCode::BackendNotFound,
            format!("storage backend '{shown_name}' is not registered (registered: {registered})"),
            "harness-storage-domain::BackendRegistry::get (storage/src/registry.ts:44-53)",
            "register the backend before resolving it or select one of the registered names",
        ))
    }

    /// Snapshot of registered backend names in insertion order
    /// (`storage/src/registry.ts:59-61`).
    pub fn names(&self) -> Vec<String> {
        self.entries.iter().map(|e| e.name.clone()).collect()
    }
}

// ---------------------------------------------------------------------------
// DomainChanged events (`storage-domain/src/events.ts:11-48`)
// ---------------------------------------------------------------------------

/// Operation discriminant for [`DomainChanged`] (`storage-domain/src/events.ts:21,28`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DomainChangedOperation {
    /// `'put'`
    Put,
    /// `'deleted'`
    Deleted,
}

impl DomainChangedOperation {
    /// Both change operations.
    pub const ALL: [Self; 2] = [Self::Put, Self::Deleted];

    /// Stable wire string.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Put => "put",
            Self::Deleted => "deleted",
        }
    }

    /// Parse one wire operation string.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "put" => Some(Self::Put),
            "deleted" => Some(Self::Deleted),
            _ => None,
        }
    }
}

impl fmt::Display for DomainChangedOperation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One durable domain change (`storage-domain/src/events.ts:11-33`).
///
/// Global-singleton writes use `table == ""` and `key == ""` with `Put`;
/// record tombstones (`Deleted`) carry no value and require non-empty `table`
/// and `key`. `Debug` redacts `key` to length and `value` to kind + size only.
#[derive(Clone, PartialEq)]
pub enum DomainChanged {
    /// A record or global singleton was inserted or overwritten.
    Put {
        /// Owning domain name (`UNIT_NAME_RE`).
        domain: String,
        /// Table name, or `""` for a global-singleton write.
        table: String,
        /// Record key, or `""` for a global-singleton write.
        key: String,
        /// New snapshot value.
        value: JsonValue,
    },
    /// A table record was deleted; carries no value.
    Deleted {
        /// Owning domain name (`UNIT_NAME_RE`).
        domain: String,
        /// Table name (`UNIT_NAME_RE`).
        table: String,
        /// Deleted record key.
        key: String,
    },
}

impl DomainChanged {
    /// Construct a validated table-record `put` event.
    pub fn put_record(
        domain: impl Into<String>,
        table: impl Into<String>,
        key: impl Into<String>,
        value: JsonValue,
    ) -> Result<Self, HarnessError> {
        let evt = Self::Put {
            domain: domain.into(),
            table: table.into(),
            key: key.into(),
            value,
        };
        evt.validate()?;
        Ok(evt)
    }

    /// Construct a validated global-singleton `put` event (`table = ""`, `key = ""`).
    pub fn put_global(
        domain: impl Into<String>,
        value: JsonValue,
    ) -> Result<Self, HarnessError> {
        let evt = Self::Put {
            domain: domain.into(),
            table: String::new(),
            key: String::new(),
            value,
        };
        evt.validate()?;
        Ok(evt)
    }

    /// Construct a validated table-record `deleted` tombstone event.
    pub fn deleted_record(
        domain: impl Into<String>,
        table: impl Into<String>,
        key: impl Into<String>,
    ) -> Result<Self, HarnessError> {
        let evt = Self::Deleted {
            domain: domain.into(),
            table: table.into(),
            key: key.into(),
        };
        evt.validate()?;
        Ok(evt)
    }

    /// Validate domain/table/key and global-slot empty-string semantics
    /// (`storage-domain/src/events.ts:11-33`).
    pub fn validate(&self) -> Result<(), HarnessError> {
        let location = "harness-storage-domain::DomainChanged::validate (storage-domain/src/events.ts:11-33)";
        match self {
            Self::Put {
                domain,
                table,
                key,
                value: _,
            } => {
                validate_unit_name(domain)?;
                if table.is_empty() && key.is_empty() {
                    return Ok(());
                }
                if table.is_empty() || key.is_empty() {
                    return Err(invalid_input(
                        "either both table and key empty (global) or valid table and non-empty key",
                        format!("table_len={}, key_len={}", table.len(), key.len()),
                        location,
                        "use empty table+key for global put, or non-empty table and key for a record put",
                    ));
                }
                validate_unit_name(table)?;
                if key.len() > MAX_RECORD_KEY_BYTES {
                    return Err(invalid_input(
                        format!("record key <= {MAX_RECORD_KEY_BYTES} bytes"),
                        format!("key_len={}", key.len()),
                        location,
                        "bound record key length within MAX_RECORD_KEY_BYTES",
                    ));
                }
                Ok(())
            }
            Self::Deleted { domain, table, key } => {
                validate_unit_name(domain)?;
                if table.is_empty() || key.is_empty() {
                    return Err(invalid_input(
                        "non-empty table and key for deleted record event",
                        format!("table_len={}, key_len={}", table.len(), key.len()),
                        location,
                        "global slots cannot be deleted; supply a valid table name and non-empty record key",
                    ));
                }
                validate_unit_name(table)?;
                if key.len() > MAX_RECORD_KEY_BYTES {
                    return Err(invalid_input(
                        format!("record key <= {MAX_RECORD_KEY_BYTES} bytes"),
                        format!("key_len={}", key.len()),
                        location,
                        "bound record key length within MAX_RECORD_KEY_BYTES",
                    ));
                }
                Ok(())
            }
        }
    }

    /// Operation discriminant (`put` or `deleted`).
    pub const fn operation(&self) -> DomainChangedOperation {
        match self {
            Self::Put { .. } => DomainChangedOperation::Put,
            Self::Deleted { .. } => DomainChangedOperation::Deleted,
        }
    }

    /// Whether this change targets the global singleton slot (`table == "" && key == ""`).
    pub fn is_global(&self) -> bool {
        match self {
            Self::Put { table, key, .. } | Self::Deleted { table, key, .. } => {
                table.is_empty() && key.is_empty()
            }
        }
    }
}

impl fmt::Debug for DomainChanged {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Put {
                domain,
                table,
                key,
                value,
            } => f
                .debug_struct("DomainChanged::Put")
                .field("domain", domain)
                .field("table", table)
                .field("key_len", &key.len())
                .field("value_kind", &value.kind_name())
                .field("value_size", &json_value_redacted_size(value))
                .finish(),
            Self::Deleted { domain, table, key } => f
                .debug_struct("DomainChanged::Deleted")
                .field("domain", domain)
                .field("table", table)
                .field("key_len", &key.len())
                .finish(),
        }
    }
}

// ---------------------------------------------------------------------------
// storage-json format (`storage-json/src/format.ts:15-129`)
// ---------------------------------------------------------------------------

/// In-memory authoritative state of one KV unit (`storage-json/src/format.ts:15-19`).
///
/// `global` is [`JsonValue::Null`] until first written.
/// `Debug` redacts global and record values to kinds and counts.
#[derive(Clone, PartialEq)]
pub struct UnitState {
    /// Stamped unit version.
    pub version: i64,
    /// Global singleton value (`JsonValue::Null` when absent).
    pub global: JsonValue,
    /// Table records keyed by table name then record key.
    pub tables: BTreeMap<String, BTreeMap<String, JsonValue>>,
}

impl fmt::Debug for UnitState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let total_records: usize = self
            .tables
            .values()
            .fold(0usize, |acc, m| acc.saturating_add(m.len()));
        f.debug_struct("UnitState")
            .field("version", &self.version)
            .field("global_kind", &self.global.kind_name())
            .field("global_size", &json_value_redacted_size(&self.global))
            .field("tables_len", &self.tables.len())
            .field("total_records", &total_records)
            .finish()
    }
}

fn push_indent(out: &mut String, depth: usize, max_bytes: usize) -> Result<(), StorageError> {
    let location = "harness-storage-domain::serialize (storage-json/src/format.ts:27-38)";
    let spaces = depth.checked_mul(2).ok_or_else(|| {
        StorageError::new(
            StorageErrorCode::MalformedMedium,
            "JSON indentation depth overflowed",
            location,
            "reduce JSON nesting depth",
        )
    })?;
    for _ in 0..spaces {
        push_checked_json(out, " ", max_bytes).map_err(|_| {
            StorageError::new(
                StorageErrorCode::MalformedMedium,
                "serialized unit exceeds byte limit",
                location,
                "reduce unit payload size or raise max_bytes",
            )
        })?;
    }
    Ok(())
}

fn write_pretty_json_value(
    value: &JsonValue,
    depth: usize,
    options: JsonEncodeOptions,
    out: &mut String,
) -> Result<(), StorageError> {
    let location = "harness-storage-domain::serialize (storage-json/src/format.ts:27-38)";
    if depth > options.max_depth {
        return Err(StorageError::new(
            StorageErrorCode::MalformedMedium,
            format!("JSON nesting depth exceeded {}", options.max_depth),
            location,
            "reduce JSON nesting depth",
        ));
    }
    let map_err = |_| {
        StorageError::new(
            StorageErrorCode::MalformedMedium,
            "failed to serialize JSON value within configured bounds",
            location,
            "ensure finite numbers and stay within depth/byte limits",
        )
    };
    match value {
        JsonValue::Null => push_checked_json(out, "null", options.max_bytes).map_err(map_err),
        JsonValue::Bool(true) => push_checked_json(out, "true", options.max_bytes).map_err(map_err),
        JsonValue::Bool(false) => {
            push_checked_json(out, "false", options.max_bytes).map_err(map_err)
        }
        JsonValue::Int(n) => {
            push_checked_json(out, &n.to_string(), options.max_bytes).map_err(map_err)
        }
        JsonValue::Float(v) => {
            if !v.is_finite() {
                return Err(StorageError::new(
                    StorageErrorCode::MalformedMedium,
                    "cannot serialize non-finite float in JSON",
                    location,
                    "replace NaN/Infinity with a finite number",
                ));
            }
            let s = v.to_string();
            push_checked_json(out, &s, options.max_bytes).map_err(map_err)?;
            if options.float_decimal_point
                && !s.contains('.')
                && !s.contains('e')
                && !s.contains('E')
            {
                push_checked_json(out, ".0", options.max_bytes).map_err(map_err)?;
            }
            Ok(())
        }
        JsonValue::String(s) => push_escaped_json(out, s, options.max_bytes).map_err(map_err),
        JsonValue::Array(items) => {
            if items.is_empty() {
                return push_checked_json(out, "[]", options.max_bytes).map_err(map_err);
            }
            let next_depth = depth.checked_add(1).ok_or_else(|| {
                StorageError::new(
                    StorageErrorCode::MalformedMedium,
                    "JSON nesting depth overflowed",
                    location,
                    "reduce JSON nesting depth",
                )
            })?;
            if next_depth > options.max_depth {
                return Err(StorageError::new(
                    StorageErrorCode::MalformedMedium,
                    format!("JSON nesting depth exceeded {}", options.max_depth),
                    location,
                    "reduce JSON nesting depth",
                ));
            }
            push_checked_json(out, "[\n", options.max_bytes).map_err(map_err)?;
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    push_checked_json(out, ",\n", options.max_bytes).map_err(map_err)?;
                }
                push_indent(out, next_depth, options.max_bytes)?;
                write_pretty_json_value(item, next_depth, options, out)?;
            }
            push_checked_json(out, "\n", options.max_bytes).map_err(map_err)?;
            push_indent(out, depth, options.max_bytes)?;
            push_checked_json(out, "]", options.max_bytes).map_err(map_err)
        }
        JsonValue::Object(map) => {
            if map.is_empty() {
                return push_checked_json(out, "{}", options.max_bytes).map_err(map_err);
            }
            let next_depth = depth.checked_add(1).ok_or_else(|| {
                StorageError::new(
                    StorageErrorCode::MalformedMedium,
                    "JSON nesting depth overflowed",
                    location,
                    "reduce JSON nesting depth",
                )
            })?;
            if next_depth > options.max_depth {
                return Err(StorageError::new(
                    StorageErrorCode::MalformedMedium,
                    format!("JSON nesting depth exceeded {}", options.max_depth),
                    location,
                    "reduce JSON nesting depth",
                ));
            }
            push_checked_json(out, "{\n", options.max_bytes).map_err(map_err)?;
            for (i, (k, v)) in map.iter().enumerate() {
                if i > 0 {
                    push_checked_json(out, ",\n", options.max_bytes).map_err(map_err)?;
                }
                push_indent(out, next_depth, options.max_bytes)?;
                push_escaped_json(out, k, options.max_bytes).map_err(map_err)?;
                push_checked_json(out, ": ", options.max_bytes).map_err(map_err)?;
                write_pretty_json_value(v, next_depth, options, out)?;
            }
            push_checked_json(out, "\n", options.max_bytes).map_err(map_err)?;
            push_indent(out, depth, options.max_bytes)?;
            push_checked_json(out, "}", options.max_bytes).map_err(map_err)
        }
    }
}

/// Serialize a single-document [`UnitState`] as pretty-printed JSON (2-space
/// indent + trailing newline) with top-level key order `unit`, `global`,
/// `tables` (`storage-json/src/format.ts:27-38`).
pub fn serialize(
    name: &str,
    state: &UnitState,
    options: JsonEncodeOptions,
) -> Result<String, StorageError> {
    let location = "harness-storage-domain::serialize (storage-json/src/format.ts:27-38)";
    if !is_valid_unit_name(name) {
        return Err(StorageError::new(
            StorageErrorCode::MalformedMedium,
            "unit name does not match UNIT_NAME_RE",
            location,
            "supply a valid UNIT_NAME_RE unit name",
        ));
    }
    if !(0..=MAX_SAFE_INTEGER_I64).contains(&state.version) {
        return Err(StorageError::new(
            StorageErrorCode::MalformedMedium,
            "unit version must be a non-negative safe integer",
            location,
            "supply a valid non-negative safe integer version",
        ));
    }
    if state.tables.len() > MAX_TABLES_PER_UNIT {
        return Err(StorageError::new(
            StorageErrorCode::MalformedMedium,
            format!("unit tables count exceeded limit {MAX_TABLES_PER_UNIT}"),
            location,
            "bound table count within MAX_TABLES_PER_UNIT",
        ));
    }
    let mut total_records = 0usize;
    for (table, records) in &state.tables {
        if !is_valid_unit_name(table) {
            return Err(StorageError::new(
                StorageErrorCode::MalformedMedium,
                "table name does not match UNIT_NAME_RE",
                location,
                "supply valid UNIT_NAME_RE table names",
            ));
        }
        total_records = total_records.checked_add(records.len()).ok_or_else(|| {
            StorageError::new(
                StorageErrorCode::MalformedMedium,
                "total record count overflowed",
                location,
                "bound total record count within MAX_TOTAL_RECORDS",
            )
        })?;
        if total_records > MAX_TOTAL_RECORDS {
            return Err(StorageError::new(
                StorageErrorCode::MalformedMedium,
                format!("total record count exceeded limit {MAX_TOTAL_RECORDS}"),
                location,
                "bound total record count within MAX_TOTAL_RECORDS",
            ));
        }
    }

    if options.max_depth < 3 {
        return Err(StorageError::new(
            StorageErrorCode::MalformedMedium,
            "max_depth must be at least 3 for unit document envelope",
            location,
            "raise JsonEncodeOptions.max_depth to at least 3",
        ));
    }

    let map_err = |_| {
        StorageError::new(
            StorageErrorCode::MalformedMedium,
            "serialized unit exceeds byte limit",
            location,
            "reduce unit payload size or raise max_bytes",
        )
    };
    let mut out = String::new();
    push_checked_json(&mut out, "{\n  \"unit\": {\n    \"name\": ", options.max_bytes)
        .map_err(map_err)?;
    push_escaped_json(&mut out, name, options.max_bytes).map_err(map_err)?;
    push_checked_json(&mut out, ",\n    \"version\": ", options.max_bytes).map_err(map_err)?;
    push_checked_json(&mut out, &state.version.to_string(), options.max_bytes).map_err(map_err)?;
    push_checked_json(&mut out, "\n  },\n  \"global\": ", options.max_bytes).map_err(map_err)?;
    write_pretty_json_value(&state.global, 1, options, &mut out)?;
    push_checked_json(&mut out, ",\n  \"tables\": ", options.max_bytes).map_err(map_err)?;

    if state.tables.is_empty() {
        push_checked_json(&mut out, "{}\n}\n", options.max_bytes).map_err(map_err)?;
        return Ok(out);
    }
    push_checked_json(&mut out, "{\n", options.max_bytes).map_err(map_err)?;
    for (ti, (table, records)) in state.tables.iter().enumerate() {
        if ti > 0 {
            push_checked_json(&mut out, ",\n", options.max_bytes).map_err(map_err)?;
        }
        push_indent(&mut out, 2, options.max_bytes)?;
        push_escaped_json(&mut out, table, options.max_bytes).map_err(map_err)?;
        push_checked_json(&mut out, ": ", options.max_bytes).map_err(map_err)?;
        if records.is_empty() {
            push_checked_json(&mut out, "{}", options.max_bytes).map_err(map_err)?;
        } else {
            push_checked_json(&mut out, "{\n", options.max_bytes).map_err(map_err)?;
            for (ri, (k, v)) in records.iter().enumerate() {
                if ri > 0 {
                    push_checked_json(&mut out, ",\n", options.max_bytes).map_err(map_err)?;
                }
                push_indent(&mut out, 3, options.max_bytes)?;
                push_escaped_json(&mut out, k, options.max_bytes).map_err(map_err)?;
                push_checked_json(&mut out, ": ", options.max_bytes).map_err(map_err)?;
                write_pretty_json_value(v, 3, options, &mut out)?;
            }
            push_checked_json(&mut out, "\n", options.max_bytes).map_err(map_err)?;
            push_indent(&mut out, 2, options.max_bytes)?;
            push_checked_json(&mut out, "}", options.max_bytes).map_err(map_err)?;
        }
    }
    push_checked_json(&mut out, "\n  }\n}\n", options.max_bytes).map_err(map_err)?;
    Ok(out)
}

enum ParsedVersionNumber {
    Int(i64),
    NonMatchingFloat,
}

fn extract_json_version_number(value: &JsonValue) -> Option<ParsedVersionNumber> {
    match *value {
        JsonValue::Int(n) => Some(ParsedVersionNumber::Int(n)),
        JsonValue::Float(f) if f.is_finite() => {
            if f.fract() == 0.0 && f >= 0.0 && f <= MAX_SAFE_INTEGER_I64 as f64 {
                Some(ParsedVersionNumber::Int(f as i64))
            } else {
                Some(ParsedVersionNumber::NonMatchingFloat)
            }
        }
        _ => None,
    }
}

/// Parse single-document JSON unit content into [`UnitState`], validating header
/// name/version, `version-mismatch`, non-array `tables` object, filling missing
/// declared tables empty, and ignoring unknown tables (`storage-json/src/format.ts:46-96`).
pub fn parse(
    text: &str,
    descriptor: &KvUnitDescriptor,
    limits: JsonLimits,
) -> Result<UnitState, StorageError> {
    let location = "harness-storage-domain::parse (storage-json/src/format.ts:46-91)";
    if validate_unit_descriptor(descriptor).is_err() {
        return Err(StorageError::new(
            StorageErrorCode::MalformedMedium,
            "invalid KvUnitDescriptor supplied to parse",
            location,
            "validate KvUnitDescriptor before calling parse",
        ));
    }

    let document = parse_json_with_limits(text, limits).map_err(|_| {
        StorageError::new(
            StorageErrorCode::MalformedMedium,
            format!("unit '{}': file is not valid JSON", descriptor.name),
            location,
            "supply valid RFC-8259 JSON within configured JsonLimits",
        )
    })?;
    let Some(root) = document.as_object() else {
        return Err(StorageError::new(
            StorageErrorCode::MalformedMedium,
            format!("unit '{}': file is not a JSON object", descriptor.name),
            location,
            "ensure the root JSON value is an object",
        ));
    };

    let Some(unit_obj) = root.get("unit").and_then(JsonValue::as_object) else {
        return Err(StorageError::new(
            StorageErrorCode::MalformedMedium,
            format!("unit '{}': missing or foreign unit header", descriptor.name),
            location,
            "include a unit object with matching name and numeric version",
        ));
    };
    let Some(header_name) = unit_obj.get("name").and_then(JsonValue::as_str) else {
        return Err(StorageError::new(
            StorageErrorCode::MalformedMedium,
            format!("unit '{}': missing or foreign unit header", descriptor.name),
            location,
            "include a string unit.name matching the descriptor",
        ));
    };
    if header_name != descriptor.name {
        return Err(StorageError::new(
            StorageErrorCode::MalformedMedium,
            format!("unit '{}': missing or foreign unit header", descriptor.name),
            location,
            "ensure unit.name matches descriptor.name",
        ));
    }
    let Some(parsed_version) = unit_obj
        .get("version")
        .and_then(extract_json_version_number)
    else {
        return Err(StorageError::new(
            StorageErrorCode::MalformedMedium,
            format!("unit '{}': missing or foreign unit header", descriptor.name),
            location,
            "include a numeric unit.version",
        ));
    };

    let version = match parsed_version {
        ParsedVersionNumber::Int(v)
            if v == descriptor.version
                || descriptor
                    .compatible_versions
                    .as_deref()
                    .unwrap_or(&[])
                    .contains(&v) =>
        {
            v
        }
        ParsedVersionNumber::Int(v) => {
            return Err(StorageError::new(
                StorageErrorCode::VersionMismatch,
                format!(
                    "unit '{}': stored version {v} is not accepted by version {}",
                    descriptor.name, descriptor.version
                ),
                location,
                "upgrade or declare compatibleVersions to accept the stored version",
            ));
        }
        ParsedVersionNumber::NonMatchingFloat => {
            return Err(StorageError::new(
                StorageErrorCode::VersionMismatch,
                format!(
                    "unit '{}': stored non-integer version is not accepted by version {}",
                    descriptor.name, descriptor.version
                ),
                location,
                "stamp an integer version matching descriptor.version",
            ));
        }
    };

    let Some(tables_obj) = root.get("tables").and_then(JsonValue::as_object) else {
        return Err(StorageError::new(
            StorageErrorCode::MalformedMedium,
            format!("unit '{}': tables is not an object", descriptor.name),
            location,
            "ensure tables is a JSON object mapping table names to record objects",
        ));
    };

    let global = root.get("global").cloned().unwrap_or(JsonValue::Null);
    let mut tables = BTreeMap::new();
    let mut total_records = 0usize;
    for table in &descriptor.tables {
        match tables_obj.get(table) {
            None => {
                tables.insert(table.clone(), BTreeMap::new());
            }
            Some(val) => {
                let Some(record_map) = val.as_object() else {
                    return Err(StorageError::new(
                        StorageErrorCode::MalformedMedium,
                        format!(
                            "unit '{}': table '{table}' is not an object",
                            descriptor.name
                        ),
                        location,
                        "ensure each declared table is a JSON object, not an array or scalar",
                    ));
                };
                total_records = total_records.checked_add(record_map.len()).ok_or_else(|| {
                    StorageError::new(
                        StorageErrorCode::MalformedMedium,
                        "total record count overflowed",
                        location,
                        "bound total record count within MAX_TOTAL_RECORDS",
                    )
                })?;
                if total_records > MAX_TOTAL_RECORDS {
                    return Err(StorageError::new(
                        StorageErrorCode::MalformedMedium,
                        format!("total record count exceeded limit {MAX_TOTAL_RECORDS}"),
                        location,
                        "bound total record count within MAX_TOTAL_RECORDS",
                    ));
                }
                tables.insert(table.clone(), record_map.clone());
            }
        }
    }

    Ok(UnitState {
        version,
        global,
        tables,
    })
}

/// Serialize one per-record document (`{"version":<v>,"record":<val>}\n`)
/// as compact JSON with trailing newline (`storage-json/src/format.ts:104-106`).
pub fn serialize_record(
    version: i64,
    value: &JsonValue,
    options: JsonEncodeOptions,
) -> Result<String, StorageError> {
    let location = "harness-storage-domain::serialize_record (storage-json/src/format.ts:101-103)";
    if !(0..=MAX_SAFE_INTEGER_I64).contains(&version) {
        return Err(StorageError::new(
            StorageErrorCode::MalformedMedium,
            "record version must be a non-negative safe integer",
            location,
            "supply a non-negative safe integer version",
        ));
    }
    if options.max_depth < 1 {
        return Err(StorageError::new(
            StorageErrorCode::MalformedMedium,
            "max_depth must be at least 1 for per-record envelope",
            location,
            "raise JsonEncodeOptions.max_depth to at least 1",
        ));
    }
    let map_err = |_| {
        StorageError::new(
            StorageErrorCode::MalformedMedium,
            "failed to serialize per-record JSON within configured bounds",
            location,
            "ensure finite numbers and stay within depth/byte limits",
        )
    };
    let mut out = String::new();
    push_checked_json(&mut out, "{\"version\":", options.max_bytes).map_err(map_err)?;
    push_checked_json(&mut out, &version.to_string(), options.max_bytes).map_err(map_err)?;
    push_checked_json(&mut out, ",\"record\":", options.max_bytes).map_err(map_err)?;
    write_json_value(value, 1, options, &mut out).map_err(map_err)?;
    push_checked_json(&mut out, "}\n", options.max_bytes).map_err(map_err)?;
    Ok(out)
}

/// Parse one per-record document, validating its version stamp against
/// `accepted_versions` (`storage-json/src/format.ts:120-129`).
///
/// Malformed JSON, non-object roots, missing `record`, or unaccepted versions
/// are treated as foreign and return `None` (reading as absent).
pub fn parse_record(
    text: &str,
    accepted_versions: &[i64],
    limits: JsonLimits,
) -> Option<JsonValue> {
    if accepted_versions.len() > MAX_ACCEPTED_VERSIONS {
        return None;
    }
    let document = parse_json_with_limits(text, limits).ok()?;
    let root = document.as_object()?;
    let stamped = match root.get("version").and_then(extract_json_version_number)? {
        ParsedVersionNumber::Int(v) => v,
        ParsedVersionNumber::NonMatchingFloat => return None,
    };
    if !accepted_versions.contains(&stamped) {
        return None;
    }
    root.get("record").cloned()
}

// ---------------------------------------------------------------------------
// storage-sqlite schema pure constants & decisions (`storage-sqlite/src/schema.ts`)
// ---------------------------------------------------------------------------

/// Journal modes the SQLite backend will run under (`storage-sqlite/src/schema.ts:27`).
///
/// `memory`/`off` are excluded to preserve KV backend durability.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum JournalMode {
    /// `'wal'` (default)
    #[default]
    Wal,
    /// `'delete'`
    Delete,
    /// `'truncate'`
    Truncate,
    /// `'persist'`
    Persist,
}

impl JournalMode {
    /// All 4 durable journal modes in upstream declaration order (`schema.ts:27`).
    pub const ALL: [Self; 4] = [Self::Wal, Self::Delete, Self::Truncate, Self::Persist];

    /// Lowercase wire string (`schema.ts:27`).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Wal => "wal",
            Self::Delete => "delete",
            Self::Truncate => "truncate",
            Self::Persist => "persist",
        }
    }

    /// Uppercase SQLite `PRAGMA journal_mode` value (`schema.ts:77`).
    pub const fn pragma_value(self) -> &'static str {
        match self {
            Self::Wal => "WAL",
            Self::Delete => "DELETE",
            Self::Truncate => "TRUNCATE",
            Self::Persist => "PERSIST",
        }
    }

    /// Complete `PRAGMA journal_mode = <UPPER>` statement (`schema.ts:77`).
    pub const fn pragma_sql(self) -> &'static str {
        match self {
            Self::Wal => "PRAGMA journal_mode = WAL",
            Self::Delete => "PRAGMA journal_mode = DELETE",
            Self::Truncate => "PRAGMA journal_mode = TRUNCATE",
            Self::Persist => "PRAGMA journal_mode = PERSIST",
        }
    }

    /// Parse one lowercase wire journal mode string (rejects `memory`, `off`, etc.).
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "wal" => Some(Self::Wal),
            "delete" => Some(Self::Delete),
            "truncate" => Some(Self::Truncate),
            "persist" => Some(Self::Persist),
            _ => None,
        }
    }
}

impl fmt::Display for JournalMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Physical SQLite table name for one unit table (`u_<unit>_<table>`), validating
/// both segments against `UNIT_NAME_RE` first (`storage-sqlite/src/schema.ts:113-119`).
pub fn record_table_name(unit: &str, table: &str) -> Result<String, HarnessError> {
    validate_unit_name(unit)?;
    validate_unit_name(table)?;
    Ok(format!("u_{unit}_{table}"))
}

/// Open-time action derived from SQLite `PRAGMA user_version`
/// (`storage-sqlite/src/schema.ts:79-85,100-105`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SqliteUserVersionDecision {
    /// `user_version == 0`: fresh database; create schema tables and stamp
    /// [`STORAGE_SQLITE_SCHEMA_VERSION`] last.
    NeedsStamp,
    /// `user_version == STORAGE_SQLITE_SCHEMA_VERSION`: compatible database;
    /// ensure metadata tables and accept without restamping.
    Accept,
}

/// Decide how `configureDatabase` handles an observed `PRAGMA user_version`
/// (`storage-sqlite/src/schema.ts:79-85,100-105`).
///
/// - `0` -> [`SqliteUserVersionDecision::NeedsStamp`]
/// - `1` (`STORAGE_SQLITE_SCHEMA_VERSION`) -> [`SqliteUserVersionDecision::Accept`]
/// - Any other value -> [`StorageErrorCode::VersionMismatch`]
pub fn decide_sqlite_user_version(
    on_disk: i64,
) -> Result<SqliteUserVersionDecision, StorageError> {
    if on_disk == 0 {
        return Ok(SqliteUserVersionDecision::NeedsStamp);
    }
    if on_disk == i64::from(STORAGE_SQLITE_SCHEMA_VERSION) {
        return Ok(SqliteUserVersionDecision::Accept);
    }
    Err(StorageError::new(
        StorageErrorCode::VersionMismatch,
        format!(
            "storage database has schema version {on_disk}, incompatible with this build ({STORAGE_SQLITE_SCHEMA_VERSION})"
        ),
        "harness-storage-domain::decide_sqlite_user_version (storage-sqlite/src/schema.ts:81-87,101-106)",
        "open a database stamped with schema version 0 or STORAGE_SQLITE_SCHEMA_VERSION",
    ))
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn declared_caps_is_empty() {
        assert!(declared_caps().is_empty());
    }

    #[test]
    fn unit_name_and_per_record_key_validation_and_bounds() {
        assert!(is_valid_unit_name("a"));
        assert!(is_valid_unit_name("session_meta_2"));
        assert!(!is_valid_unit_name(""));
        assert!(!is_valid_unit_name("0abc"));
        assert!(!is_valid_unit_name("_abc"));
        assert!(!is_valid_unit_name("Abc"));
        assert!(!is_valid_unit_name("a-b"));
        assert!(!is_valid_unit_name("中文"));
        assert!(!is_valid_unit_name(&"a".repeat(MAX_UNIT_NAME_BYTES + 1)));
        assert!(validate_unit_name("bad-name").is_err());

        assert!(is_valid_per_record_key("abc-123_XYZ"));
        assert!(!is_valid_per_record_key(""));
        assert!(!is_valid_per_record_key("../etc"));
        assert!(!is_valid_per_record_key("a/b"));
        assert!(!is_valid_per_record_key("a.b"));
        assert!(!is_valid_per_record_key("键"));
        assert!(!is_valid_per_record_key(&"k".repeat(MAX_RECORD_KEY_BYTES + 1)));
        assert!(validate_per_record_key("bad/key").is_err());
    }

    #[test]
    fn error_and_enum_vocabularies_round_trip() {
        assert_eq!(StorageErrorCode::ALL.len(), 8);
        for c in StorageErrorCode::ALL {
            assert_eq!(StorageErrorCode::parse(c.as_str()), Some(c));
        }
        assert_eq!(StorageErrorCode::parse("nope"), None);

        assert_eq!(DomainErrorCode::ALL.len(), 5);
        for c in DomainErrorCode::ALL {
            assert_eq!(DomainErrorCode::parse(c.as_str()), Some(c));
        }
        assert_eq!(DomainErrorCode::parse("nope"), None);

        for l in UnitLayout::ALL {
            assert_eq!(UnitLayout::parse(l.as_str()), Some(l));
        }
        for p in InvalidRecordsPolicy::ALL {
            assert_eq!(InvalidRecordsPolicy::parse(p.as_str()), Some(p));
        }
        for op in DomainChangedOperation::ALL {
            assert_eq!(DomainChangedOperation::parse(op.as_str()), Some(op));
        }
        for jm in JournalMode::ALL {
            assert_eq!(JournalMode::parse(jm.as_str()), Some(jm));
        }
        assert_eq!(JournalMode::parse("memory"), None);
        assert_eq!(JournalMode::parse("off"), None);
    }

    #[test]
    fn define_domain_descriptor_validation_and_projection() {
        let spec = DomainSpec {
            name: "session_cache".into(),
            version: 3,
            layout: Some(UnitLayout::PerRecord),
            compatible_versions: Some(vec![1, 2]),
            invalid_records: Some(InvalidRecordsPolicy::BackupAndSkip),
            global: Some(DomainGlobalSpec {
                accepts_null: false,
                initial: JsonValue::String("secret-init".into()),
            }),
            tables: vec!["turns".into(), "summaries".into()],
        };
        let dbg = format!("{spec:?}");
        assert!(!dbg.contains("secret-init"));

        let validated = define_domain(spec).unwrap();
        let desc = descriptor_of(&validated);
        assert_eq!(desc.name, "session_cache");
        assert_eq!(desc.version, 3);
        assert_eq!(desc.tables, vec!["turns", "summaries"]);
        assert!(desc.has_global);
        assert_eq!(desc.layout, Some(UnitLayout::PerRecord));
        assert_eq!(desc.compatible_versions, Some(vec![1, 2]));
        validate_unit_descriptor(&desc).unwrap();

        // Global schema accepting null is rejected
        let mut bad_null = validated.clone();
        bad_null.global = Some(DomainGlobalSpec {
            accepts_null: true,
            initial: JsonValue::Null,
        });
        assert!(define_domain(bad_null).is_err());

        // Negative or unsafe version rejected
        let mut bad_ver = validated.clone();
        bad_ver.version = -1;
        assert!(define_domain(bad_ver).is_err());

        let mut bad_ver_hi = validated.clone();
        bad_ver_hi.version = MAX_SAFE_INTEGER_I64 + 1;
        assert!(define_domain(bad_ver_hi).is_err());

        // compatible_versions >= version or negative or duplicate rejected
        for bad_compat in [vec![3], vec![-1], vec![1, 1]] {
            let mut s = validated.clone();
            s.compatible_versions = Some(bad_compat);
            assert!(define_domain(s).is_err());
        }

        // Duplicate or invalid table names rejected
        let mut dup_table = validated.clone();
        dup_table.tables = vec!["turns".into(), "turns".into()];
        assert!(define_domain(dup_table).is_err());

        let mut bad_table = validated.clone();
        bad_table.tables = vec!["BadTable".into()];
        assert!(define_domain(bad_table).is_err());

        // Raw boundary options reject invalid strings
        assert_eq!(
            parse_domain_boundary_options(Some("single"), Some("backup-and-skip")).unwrap(),
            (
                Some(UnitLayout::Single),
                Some(InvalidRecordsPolicy::BackupAndSkip)
            )
        );
        assert!(parse_domain_boundary_options(Some("weird"), None).is_err());
        assert!(parse_domain_boundary_options(None, Some("drop-all")).is_err());
    }

    #[test]
    fn backend_registry_handles_duplicates_missing_order_and_stale_disposer() {
        let mut reg: BackendRegistry<u32> = BackendRegistry::new();

        // Missing on empty registry lists 'none'
        let err = reg.get("json").unwrap_err();
        assert_eq!(err.code, StorageErrorCode::BackendNotFound);
        assert!(err.message.contains("registered: none"));

        let t_json = reg.register("json", 1).unwrap();
        let _t_sqlite = reg.register("sqlite", 2).unwrap();
        assert_eq!(reg.names(), vec!["json", "sqlite"]);
        assert_eq!(*reg.get("json").unwrap(), 1);
        assert_eq!(*reg.get("sqlite").unwrap(), 2);

        // Duplicate name rejects
        let dup = reg.register("json", 3).unwrap_err();
        assert_eq!(dup.code, StorageErrorCode::DuplicateBackend);

        // Missing on populated registry lists registered names in order
        let miss = reg.get("redis").unwrap_err();
        assert_eq!(miss.code, StorageErrorCode::BackendNotFound);
        assert!(miss.message.contains("registered: json, sqlite"));

        // Dispose then re-register; firing stale disposer must NOT delete successor
        assert!(reg.dispose(&t_json));
        assert!(!reg.dispose(&t_json));
        let t_json_v2 = reg.register("json", 99).unwrap();
        assert!(!reg.dispose(&t_json));
        assert_eq!(*reg.get("json").unwrap(), 99);
        assert_eq!(reg.names(), vec!["sqlite", "json"]);
        assert!(reg.dispose(&t_json_v2));
        assert_eq!(reg.names(), vec!["sqlite"]);
    }

    #[test]
    fn domain_changed_and_invalid_record_detail_enforce_global_semantics_and_redact_debug() {
        let g = DomainChanged::put_global("settings", JsonValue::String("top-secret".into()))
            .unwrap();
        assert!(g.is_global());
        assert_eq!(g.operation(), DomainChangedOperation::Put);
        let g_dbg = format!("{g:?}");
        assert!(!g_dbg.contains("top-secret"));
        assert!(g_dbg.contains("value_size: 10"));

        let r = DomainChanged::put_record(
            "settings",
            "profiles",
            "secret-key-1",
            JsonValue::Int(42),
        )
        .unwrap();
        assert!(!r.is_global());
        let r_dbg = format!("{r:?}");
        assert!(!r_dbg.contains("secret-key-1"));
        assert!(!r_dbg.contains("42"));

        let d = DomainChanged::deleted_record("settings", "profiles", "secret-key-1").unwrap();
        assert_eq!(d.operation(), DomainChangedOperation::Deleted);
        assert!(!format!("{d:?}").contains("secret-key-1"));

        // Half-empty table/key and global delete are rejected
        assert!(DomainChanged::put_record("settings", "", "k1", JsonValue::Null).is_err());
        assert!(DomainChanged::put_record("settings", "profiles", "", JsonValue::Null).is_err());
        assert!(DomainChanged::deleted_record("settings", "", "").is_err());

        // InvalidRecordDetail global vs record
        let gd = InvalidRecordDetail::global();
        assert!(gd.is_global());
        let rd = InvalidRecordDetail::new("profiles", "secret-k").unwrap();
        assert!(!format!("{rd:?}").contains("secret-k"));
        assert!(InvalidRecordDetail::new("", "k").is_err());
    }

    #[test]
    fn json_format_serialize_and_parse_round_trip_and_error_cases() {
        let descriptor = KvUnitDescriptor {
            name: "prefs".into(),
            version: 2,
            tables: vec!["items".into(), "extra".into()],
            has_global: true,
            layout: Some(UnitLayout::Single),
            compatible_versions: Some(vec![1]),
        };

        let mut items = BTreeMap::new();
        items.insert(
            "k1".into(),
            JsonValue::object([("secret", JsonValue::String("s3cr3t".into()))]),
        );
        let mut tables = BTreeMap::new();
        tables.insert("items".into(), items);
        tables.insert("extra".into(), BTreeMap::new());
        let state = UnitState {
            version: 2,
            global: JsonValue::object([("theme", JsonValue::String("dark".into()))]),
            tables,
        };
        assert!(!format!("{state:?}").contains("s3cr3t"));
        assert!(!format!("{state:?}").contains("dark"));

        let encoded = serialize("prefs", &state, JsonEncodeOptions::default()).unwrap();
        assert!(encoded.ends_with('\n'));
        // Exact top-level order: unit (name, version), global, tables
        let u_pos = encoded.find("\"unit\"").unwrap();
        let g_pos = encoded.find("\"global\"").unwrap();
        let t_pos = encoded.find("\"tables\"").unwrap();
        assert!(u_pos < g_pos && g_pos < t_pos);
        assert!(encoded.contains("  \"unit\": {\n    \"name\": \"prefs\",\n    \"version\": 2\n  },"));

        let decoded = parse(&encoded, &descriptor, JsonLimits::default()).unwrap();
        assert_eq!(decoded, state);

        // Compatible older version, missing declared table filled empty, unknown table ignored
        let compat_doc = r#"{
          "unit": { "name": "prefs", "version": 1 },
          "tables": {
            "items": { "a": 1 },
            "unknown_table": { "x": 99 }
          }
        }"#;
        let parsed_compat = parse(compat_doc, &descriptor, JsonLimits::default()).unwrap();
        assert_eq!(parsed_compat.version, 1);
        assert_eq!(parsed_compat.global, JsonValue::Null);
        assert_eq!(parsed_compat.tables.len(), 2);
        assert_eq!(parsed_compat.tables["items"].get("a"), Some(&JsonValue::Int(1)));
        assert!(parsed_compat.tables["extra"].is_empty());

        // Version mismatch
        let bad_ver = r#"{"unit":{"name":"prefs","version":99},"global":null,"tables":{}}"#;
        assert_eq!(
            parse(bad_ver, &descriptor, JsonLimits::default())
                .unwrap_err()
                .code,
            StorageErrorCode::VersionMismatch
        );

        // Foreign unit name -> malformed-medium
        let foreign = r#"{"unit":{"name":"other","version":2},"global":null,"tables":{}}"#;
        assert_eq!(
            parse(foreign, &descriptor, JsonLimits::default())
                .unwrap_err()
                .code,
            StorageErrorCode::MalformedMedium
        );

        // tables is array -> malformed-medium
        let arr_tables = r#"{"unit":{"name":"prefs","version":2},"global":null,"tables":[]}"#;
        assert_eq!(
            parse(arr_tables, &descriptor, JsonLimits::default())
                .unwrap_err()
                .code,
            StorageErrorCode::MalformedMedium
        );

        // table value is array -> malformed-medium
        let arr_table =
            r#"{"unit":{"name":"prefs","version":2},"global":null,"tables":{"items":[]}}"#;
        assert_eq!(
            parse(arr_table, &descriptor, JsonLimits::default())
                .unwrap_err()
                .code,
            StorageErrorCode::MalformedMedium
        );

        // Bounded JSON depth limit enforced
        let deep = format!(
            "{{\"unit\":{{\"name\":\"prefs\",\"version\":2}},\"global\":{}0{},\"tables\":{{}}}}",
            "[".repeat(40),
            "]".repeat(40)
        );
        assert_eq!(
            parse(&deep, &descriptor, JsonLimits::default())
                .unwrap_err()
                .code,
            StorageErrorCode::MalformedMedium
        );
    }

    #[test]
    fn json_format_per_record_serialize_and_parse_foreign_as_none() {
        let val = JsonValue::object([("n", JsonValue::Int(7))]);
        let encoded = serialize_record(2, &val, JsonEncodeOptions::default()).unwrap();
        assert_eq!(encoded, "{\"version\":2,\"record\":{\"n\":7}}\n");

        assert_eq!(
            parse_record(&encoded, &[1, 2], JsonLimits::default()),
            Some(val)
        );
        // Unaccepted version -> None (foreign reads as absent)
        assert_eq!(parse_record(&encoded, &[3], JsonLimits::default()), None);
        // Malformed / non-object / missing record -> None
        assert_eq!(parse_record("{bad", &[2], JsonLimits::default()), None);
        assert_eq!(parse_record("[]", &[2], JsonLimits::default()), None);
        assert_eq!(parse_record("null", &[2], JsonLimits::default()), None);
        assert_eq!(
            parse_record("{\"version\":2}", &[2], JsonLimits::default()),
            None
        );
        // Present null record returns Some(JsonValue::Null)
        assert_eq!(
            parse_record("{\"version\":2,\"record\":null}", &[2], JsonLimits::default()),
            Some(JsonValue::Null)
        );
        // Oversized accepted_versions fails closed
        let huge_versions = vec![1i64; MAX_ACCEPTED_VERSIONS + 1];
        assert_eq!(
            parse_record(&encoded, &huge_versions, JsonLimits::default()),
            None
        );
    }

    #[test]
    fn sqlite_schema_constants_table_name_and_user_version_decisions() {
        assert_eq!(STORAGE_SQLITE_SCHEMA_VERSION, 1);
        assert_eq!(JournalMode::Wal.pragma_value(), "WAL");
        assert_eq!(JournalMode::Delete.pragma_value(), "DELETE");
        assert_eq!(JournalMode::Truncate.pragma_value(), "TRUNCATE");
        assert_eq!(JournalMode::Persist.pragma_value(), "PERSIST");
        assert_eq!(JournalMode::Wal.pragma_sql(), "PRAGMA journal_mode = WAL");

        assert_eq!(
            record_table_name("sessions", "messages").unwrap(),
            "u_sessions_messages"
        );
        assert!(record_table_name("Bad", "messages").is_err());
        assert!(record_table_name("sessions", "drop;table").is_err());

        assert_eq!(
            decide_sqlite_user_version(0).unwrap(),
            SqliteUserVersionDecision::NeedsStamp
        );
        assert_eq!(
            decide_sqlite_user_version(1).unwrap(),
            SqliteUserVersionDecision::Accept
        );
        for bad in [-1, 2, 99, i64::MAX, i64::MIN] {
            assert_eq!(
                decide_sqlite_user_version(bad).unwrap_err().code,
                StorageErrorCode::VersionMismatch
            );
        }
    }

    #[test]
    fn bar_v2_limits_non_finite_floats_and_error_redaction() {
        // Non-finite float rejected in serialize and serialize_record
        let bad_float_state = UnitState {
            version: 1,
            global: JsonValue::Float(f64::NAN),
            tables: BTreeMap::new(),
        };
        assert_eq!(
            serialize("prefs", &bad_float_state, JsonEncodeOptions::default())
                .unwrap_err()
                .code,
            StorageErrorCode::MalformedMedium
        );
        assert_eq!(
            serialize_record(1, &JsonValue::Float(f64::INFINITY), JsonEncodeOptions::default())
                .unwrap_err()
                .code,
            StorageErrorCode::MalformedMedium
        );

        // Tight byte & depth caps fail closed
        let tiny_opts = JsonEncodeOptions::new(3, 10);
        assert!(serialize(
            "prefs",
            &UnitState {
                version: 1,
                global: JsonValue::Null,
                tables: BTreeMap::new(),
            },
            tiny_opts
        )
        .is_err());
        assert!(serialize_record(1, &JsonValue::Null, JsonEncodeOptions::new(0, 1024)).is_err());

        // BackendRegistry capacity cap & oversized name
        let mut reg: BackendRegistry<usize> = BackendRegistry::new();
        assert!(reg.register("", 0).is_err());
        assert!(reg.register("a".repeat(MAX_BACKEND_NAME_BYTES + 1), 0).is_err());
        for i in 0..MAX_REGISTERED_BACKENDS {
            reg.register(format!("b{i}"), i).unwrap();
        }
        assert_eq!(
            reg.register("overflow", 999).unwrap_err().code,
            StorageErrorCode::UnknownState
        );
        let reg_dbg = format!("{reg:?}");
        assert!(reg_dbg.contains("entries_len: 64"));

        // StorageError & DomainError Debug redaction + HarnessError conversion
        let se = StorageError::new(
            StorageErrorCode::MalformedMedium,
            "contains /secret/path/file.json",
            "loc",
            "hint",
        );
        assert!(!format!("{se:?}").contains("/secret/path"));
        let he = se.into_harness_error();
        assert_eq!(he.code, ErrorCode::CorruptLog);

        let de = DomainError::invalid_record(
            "secret body value",
            InvalidRecordDetail::new("items", "secret-key").unwrap(),
            "loc",
            "hint",
        );
        let de_dbg = format!("{de:?}");
        assert!(!de_dbg.contains("secret body value"));
        assert!(!de_dbg.contains("secret-key"));
        assert_eq!(de.into_harness_error().code, ErrorCode::CorruptLog);
    }
}
