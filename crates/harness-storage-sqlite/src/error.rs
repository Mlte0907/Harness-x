//! Structured machine-readable errors for `harness-storage-sqlite`.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/storage/storage/src/error.ts:7-36` (`StorageErrorCode`)
//!   - `upstream/dsh/packages/storage/storage-sqlite/src/schema.ts:81-87` (`version-mismatch`)
//!   - `upstream/dsh/packages/storage/storage-sqlite/src/index.ts:99-142`
//!     (`closed`, retained `unknown-state`, descriptor validation, double-open,
//!     unit `version-mismatch`)
//!   - `upstream/dsh/packages/storage/storage-sqlite/src/unit.ts:99-175,199-213`
//!     (`malformed-medium`, `unknown-state` on rollback failure, `closed`,
//!     undeclared table, undeclared global slot)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/style.txt:36-46` (closed discriminant enum)
//!   - `upstream/blood-guide/traps.txt:19-28` & `AGENTS.md` §6 (structured
//!     five-field errors; record values, global values, record keys, SQLite
//!     messages, and full filesystem paths never enter `Debug` or error strings)

use std::fmt;
use std::io;

use harness_types::{ErrorCode, HarnessError, JsonError, JsonErrorKind};

/// Closed machine-routable error codes for `harness-storage-sqlite`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum StorageSqliteErrorCode {
    /// Invalid config path, invalid unit descriptor, non-finite float, or invalid limits.
    InvalidInput,
    /// Unit name is already open on this backend (`index.ts:112-114`).
    AlreadyOpen,
    /// Operation attempted after backend or unit close (`index.ts:100-101`, `unit.ts:200-202`).
    Closed,
    /// Table name was not declared in the unit descriptor (`unit.ts:207-213`).
    UndeclaredTable,
    /// `set_global` called on a unit with `has_global == false` (`unit.ts:127-129`).
    GlobalNotDeclared,
    /// Stored JSON text in a record row or `unit_globals` cannot be parsed (`unit.ts:99-108`).
    MalformedMedium,
    /// Database `user_version` or unit `units.version` is incompatible (`schema.ts:82-87`, `index.ts:135-141`).
    VersionMismatch,
    /// Transaction rollback failed; backend is quarantined until closed (`unit.ts:162-171`, `index.ts:103,151`).
    UnknownState,
    /// Path, open-unit count, key length, batch size, total record count, or JSON limits exceeded (Bar v2).
    LimitExceeded,
    /// Host filesystem setup failed (`mkdir`, `O_EXCL` database creation).
    IoError,
    /// SQLite engine error (busy/locked, constraint/trigger abort, cannot open, etc.).
    SqliteError,
}

impl StorageSqliteErrorCode {
    /// All error code variants in declaration order.
    pub const ALL: [Self; 11] = [
        Self::InvalidInput,
        Self::AlreadyOpen,
        Self::Closed,
        Self::UndeclaredTable,
        Self::GlobalNotDeclared,
        Self::MalformedMedium,
        Self::VersionMismatch,
        Self::UnknownState,
        Self::LimitExceeded,
        Self::IoError,
        Self::SqliteError,
    ];

    /// Stable uppercase wire string.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InvalidInput => "INVALID_INPUT",
            Self::AlreadyOpen => "ALREADY_OPEN",
            Self::Closed => "CLOSED",
            Self::UndeclaredTable => "UNDECLARED_TABLE",
            Self::GlobalNotDeclared => "GLOBAL_NOT_DECLARED",
            Self::MalformedMedium => "MALFORMED_MEDIUM",
            Self::VersionMismatch => "VERSION_MISMATCH",
            Self::UnknownState => "UNKNOWN_STATE",
            Self::LimitExceeded => "LIMIT_EXCEEDED",
            Self::IoError => "IO_ERROR",
            Self::SqliteError => "SQLITE_ERROR",
        }
    }

    /// Parse one wire error code string.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "INVALID_INPUT" => Some(Self::InvalidInput),
            "ALREADY_OPEN" => Some(Self::AlreadyOpen),
            "CLOSED" => Some(Self::Closed),
            "UNDECLARED_TABLE" => Some(Self::UndeclaredTable),
            "GLOBAL_NOT_DECLARED" => Some(Self::GlobalNotDeclared),
            "MALFORMED_MEDIUM" => Some(Self::MalformedMedium),
            "VERSION_MISMATCH" => Some(Self::VersionMismatch),
            "UNKNOWN_STATE" => Some(Self::UnknownState),
            "LIMIT_EXCEEDED" => Some(Self::LimitExceeded),
            "IO_ERROR" => Some(Self::IoError),
            "SQLITE_ERROR" => Some(Self::SqliteError),
            _ => None,
        }
    }
}

impl fmt::Display for StorageSqliteErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Structured five-field error emitted by `harness-storage-sqlite` (`AGENTS.md` §6).
///
/// Record values, global values, record keys, raw SQLite messages, and full
/// filesystem paths are never stored in any field. `Debug` outputs structured
/// metadata only.
#[derive(Clone, PartialEq, Eq)]
pub struct StorageSqliteError {
    /// Machine-routable failure class.
    pub code: StorageSqliteErrorCode,
    /// Expected precondition or invariant.
    pub expected: String,
    /// Redacted observation (validated names, versions, counts, IO/SQLite error kinds only).
    pub found: String,
    /// Module/function and DSH upstream provenance.
    pub location: &'static str,
    /// Actionable remediation hint.
    pub fix_hint: &'static str,
}

impl StorageSqliteError {
    /// Construct a structured [`StorageSqliteError`].
    pub fn new(
        code: StorageSqliteErrorCode,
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

    pub(crate) fn from_io(
        op: &'static str,
        err: &io::Error,
        location: &'static str,
        fix_hint: &'static str,
    ) -> Self {
        Self::new(
            StorageSqliteErrorCode::IoError,
            format!("successful filesystem {op}"),
            format!("io_error_kind={:?}", err.kind()),
            location,
            fix_hint,
        )
    }

    /// Map a `rusqlite::Error` without embedding raw messages, values, or paths.
    pub(crate) fn from_sqlite(
        op: &'static str,
        err: &rusqlite::Error,
        location: &'static str,
        fix_hint: &'static str,
    ) -> Self {
        Self::new(
            StorageSqliteErrorCode::SqliteError,
            format!("successful SQLite {op}"),
            redact_sqlite_error(err),
            location,
            fix_hint,
        )
    }

    /// Construct the retained `unknown-state` quarantine error when a failed
    /// transactional write also fails `ROLLBACK` (`unit.ts:162-171`).
    pub(crate) fn unknown_state_rollback(
        unit_name: &str,
        write_err: &rusqlite::Error,
        rollback_err: &rusqlite::Error,
        location: &'static str,
    ) -> Self {
        Self::new(
            StorageSqliteErrorCode::UnknownState,
            format!("atomic commit or clean rollback for unit '{unit_name}'"),
            format!(
                "storage_error=unknown-state, unit={unit_name}, write={}, rollback={}",
                redact_sqlite_error(write_err),
                redact_sqlite_error(rollback_err),
            ),
            location,
            "close the backend and reopen the database to inspect durable state before retrying",
        )
    }

    pub(crate) fn from_json_parse(
        unit_name: &str,
        slot_kind: &'static str,
        err: &JsonError,
        location: &'static str,
    ) -> Self {
        match err.kind {
            JsonErrorKind::ByteLimitExceeded { limit, .. } => Self::new(
                StorageSqliteErrorCode::LimitExceeded,
                format!("stored JSON byte length <= {limit}"),
                format!("unit={unit_name}, slot={slot_kind}, json_error=byte_limit_exceeded"),
                location,
                "compact stored JSON values or raise JsonLimits.max_bytes",
            ),
            JsonErrorKind::DepthLimitExceeded { limit, .. } => Self::new(
                StorageSqliteErrorCode::LimitExceeded,
                format!("stored JSON nesting depth <= {limit}"),
                format!("unit={unit_name}, slot={slot_kind}, json_error=depth_limit_exceeded"),
                location,
                "reduce stored JSON nesting depth or raise JsonLimits.max_depth",
            ),
            JsonErrorKind::NodeLimitExceeded { limit, .. } => Self::new(
                StorageSqliteErrorCode::LimitExceeded,
                format!("stored JSON node count <= {limit}"),
                format!("unit={unit_name}, slot={slot_kind}, json_error=node_limit_exceeded"),
                location,
                "reduce stored JSON complexity or raise JsonLimits.max_nodes",
            ),
            JsonErrorKind::Syntax { .. }
            | JsonErrorKind::DuplicateKey { .. }
            | JsonErrorKind::NonFiniteFloat => Self::new(
                StorageSqliteErrorCode::MalformedMedium,
                format!("valid RFC-8259 JSON in unit '{unit_name}' {slot_kind}"),
                format!("storage_error=malformed-medium, unit={unit_name}, slot={slot_kind}"),
                location,
                "repair or restore the corrupted SQLite JSON payload before reopening",
            ),
        }
    }

    pub(crate) fn from_json_encode(err: &JsonError, location: &'static str) -> Self {
        match err.kind {
            JsonErrorKind::NonFiniteFloat => Self::new(
                StorageSqliteErrorCode::InvalidInput,
                "finite JSON numbers (no NaN or Infinity)",
                "json_error=non_finite_float",
                location,
                "replace NaN or Infinity with finite numbers before writing",
            ),
            JsonErrorKind::ByteLimitExceeded { limit, .. } => Self::new(
                StorageSqliteErrorCode::LimitExceeded,
                format!("encoded JSON byte length <= {limit}"),
                "json_error=byte_limit_exceeded",
                location,
                "reduce JSON value size or raise JsonEncodeOptions.max_bytes",
            ),
            JsonErrorKind::DepthLimitExceeded { limit, .. } => Self::new(
                StorageSqliteErrorCode::LimitExceeded,
                format!("encoded JSON nesting depth <= {limit}"),
                "json_error=depth_limit_exceeded",
                location,
                "reduce JSON nesting depth or raise JsonEncodeOptions.max_depth",
            ),
            JsonErrorKind::NodeLimitExceeded { limit, .. } => Self::new(
                StorageSqliteErrorCode::LimitExceeded,
                format!("encoded JSON node count <= {limit}"),
                "json_error=node_limit_exceeded",
                location,
                "reduce JSON complexity",
            ),
            JsonErrorKind::Syntax { .. } | JsonErrorKind::DuplicateKey { .. } => Self::new(
                StorageSqliteErrorCode::InvalidInput,
                "valid encodable JsonValue",
                "json_error=encode_failed",
                location,
                "supply a valid RFC-8259 JsonValue",
            ),
        }
    }

    /// Convert into a workspace-standard five-field [`HarnessError`].
    pub fn into_harness_error(self) -> HarnessError {
        let err_code = match self.code {
            StorageSqliteErrorCode::InvalidInput
            | StorageSqliteErrorCode::UndeclaredTable
            | StorageSqliteErrorCode::GlobalNotDeclared
            | StorageSqliteErrorCode::LimitExceeded => ErrorCode::InvalidInput,
            StorageSqliteErrorCode::AlreadyOpen
            | StorageSqliteErrorCode::Closed
            | StorageSqliteErrorCode::UnknownState => ErrorCode::InvalidState,
            StorageSqliteErrorCode::MalformedMedium => ErrorCode::CorruptLog,
            StorageSqliteErrorCode::VersionMismatch => ErrorCode::SequenceMismatch,
            StorageSqliteErrorCode::IoError | StorageSqliteErrorCode::SqliteError => {
                ErrorCode::IoError
            }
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

pub(crate) fn redact_sqlite_error(err: &rusqlite::Error) -> String {
    match err {
        rusqlite::Error::SqliteFailure(ffi_err, _) => format!(
            "sqlite_code={:?}, extended_code={}",
            ffi_err.code, ffi_err.extended_code
        ),
        rusqlite::Error::InvalidPath(_) => "sqlite_error=invalid_path".to_owned(),
        rusqlite::Error::NulError(_) => "sqlite_error=nul_byte".to_owned(),
        rusqlite::Error::Utf8Error(_, _) => "sqlite_error=invalid_utf8".to_owned(),
        rusqlite::Error::InvalidColumnType(_, _, col_type) => {
            format!("sqlite_error=invalid_column_type({col_type:?})")
        }
        rusqlite::Error::FromSqlConversionFailure(_, col_type, _) => {
            format!("sqlite_error=from_sql_conversion({col_type:?})")
        }
        rusqlite::Error::QueryReturnedNoRows => "sqlite_error=no_rows".to_owned(),
        rusqlite::Error::InvalidQuery => "sqlite_error=invalid_query".to_owned(),
        rusqlite::Error::MultipleStatement => "sqlite_error=multiple_statement".to_owned(),
        rusqlite::Error::ExecuteReturnedResults => {
            "sqlite_error=execute_returned_results".to_owned()
        }
        _ => "sqlite_error=engine_failure".to_owned(),
    }
}

impl fmt::Debug for StorageSqliteError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StorageSqliteError")
            .field("code", &self.code)
            .field("expected_len", &self.expected.len())
            .field("found", &self.found)
            .field("location", &self.location)
            .finish()
    }
}

impl fmt::Display for StorageSqliteError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "[{}] at {}: expected {}, found {} (hint: {})",
            self.code, self.location, self.expected, self.found, self.fix_hint
        )
    }
}

impl std::error::Error for StorageSqliteError {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn error_code_wire_roundtrip_and_harness_error_mapping() {
        for code in StorageSqliteErrorCode::ALL {
            assert_eq!(StorageSqliteErrorCode::parse(code.as_str()), Some(code));
            assert_eq!(code.to_string(), code.as_str());
        }
        assert_eq!(StorageSqliteErrorCode::parse("UNKNOWN_VARIANT"), None);

        let unknown = StorageSqliteError::new(
            StorageSqliteErrorCode::UnknownState,
            "clean rollback",
            "storage_error=unknown-state",
            "test",
            "reopen",
        );
        let mapped = unknown.into_harness_error();
        assert_eq!(mapped.code, ErrorCode::InvalidState);
        assert!(mapped.found.contains("unknown-state"));
    }
}
