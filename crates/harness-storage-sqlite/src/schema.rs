//! SQLite storage configuration and open/configure sequence (owner-only
//! permissions, pragmas, `user_version` stamp/reject, and STRICT metadata
//! tables).
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/storage/storage-sqlite/src/schema.ts:20-119`
//!     (`STORAGE_SQLITE_SCHEMA_VERSION`, `JournalMode`, `createDatabaseFile`
//!     `O_EXCL`/`0o600` with `EEXIST` tolerance :41-48, `openDatabase` :58-73,
//!     `configureDatabase` :75-107, `recordTableName` :117-119)
//!   - `upstream/dsh/packages/storage/storage-sqlite/src/index.ts:30-48`
//!     (`Config { path, journalMode }`, default `journalMode = 'wal'`)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/effects.txt:5-23` & `AGENTS.md` §4 Invariant #3
//!     (explicit `SqliteStorageConfig` path/target injection; zero `env`/`cwd`
//!     defaults; `:memory:` modeled explicitly via [`SqliteDatabaseTarget::Memory`])
//!   - `upstream/blood-guide/style.txt:36-46` (closed [`SqliteDatabaseTarget`]
//!     enum and fluent [`SqliteStorageConfig::with_journal_mode`] builder)
//!   - `upstream/blood-guide/traps.txt:19-28` (Bar v2 [`MAX_PATH_BYTES`] bound,
//!     NUL-byte rejection before touching SQLite, `SQLITE_OPEN_URI` disabled so
//!     arbitrary filenames cannot be misinterpreted as SQLite URIs, connection
//!     closed on any configure failure)

use std::fmt;
use std::fs::{DirBuilder, OpenOptions};
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};

use harness_storage_domain::{
    decide_sqlite_user_version, JournalMode, SqliteUserVersionDecision, CREATE_UNITS_TABLE_SQL,
    CREATE_UNIT_GLOBALS_TABLE_SQL, PRAGMA_FOREIGN_KEYS_ON, PRAGMA_USER_VERSION_QUERY,
    PRAGMA_USER_VERSION_STAMP, STORAGE_SQLITE_SCHEMA_VERSION,
};
use rusqlite::{Connection, OpenFlags};

use crate::error::{StorageSqliteError, StorageSqliteErrorCode};

/// Bar v2 cap on UTF-8/OS path byte length accepted by `harness-storage-sqlite`.
pub const MAX_PATH_BYTES: usize = 4096;

/// Special upstream path token selecting an in-process SQLite database
/// (`storage-sqlite/src/schema.ts:59`, `index.ts:32`).
pub const IN_MEMORY_PATH: &str = ":memory:";

/// Explicit SQLite database target (`storage-sqlite/src/index.ts:35-38`,
/// `schema.ts:58-63`).
///
/// Separates `:memory:` from on-disk paths explicitly without reading `env` or
/// `cwd`. `Debug` never prints the full filesystem path.
#[derive(Clone, PartialEq, Eq)]
pub enum SqliteDatabaseTarget {
    /// In-process `:memory:` database (skips filesystem setup).
    Memory,
    /// Explicit on-disk SQLite database file path.
    File(PathBuf),
}

impl fmt::Debug for SqliteDatabaseTarget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Memory => f.write_str("SqliteDatabaseTarget::Memory"),
            Self::File(path) => f
                .debug_struct("SqliteDatabaseTarget::File")
                .field("path_bytes", &path.as_os_str().as_encoded_bytes().len())
                .finish(),
        }
    }
}

/// Explicit configuration for [`crate::SqliteStorageBackend`]
/// (`storage-sqlite/src/index.ts:30-48`, `schema.ts:29`).
///
/// Neither `env` nor `cwd` is read for defaults. `journal_mode` defaults to
/// [`JournalMode::Wal`]. `Debug` never prints the full filesystem path.
#[derive(Clone, PartialEq, Eq)]
pub struct SqliteStorageConfig {
    /// Target database location (explicit file path or `:memory:`).
    pub target: SqliteDatabaseTarget,
    /// SQLite `PRAGMA journal_mode` (`JournalMode::Wal` by default).
    pub journal_mode: JournalMode,
}

impl fmt::Debug for SqliteStorageConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SqliteStorageConfig")
            .field("target", &self.target)
            .field("journal_mode", &self.journal_mode)
            .finish()
    }
}

impl SqliteStorageConfig {
    /// Construct a config targeting an explicit on-disk database file with
    /// default [`JournalMode::Wal`] (`index.ts:35-48`).
    ///
    /// Rejects empty paths, NUL bytes, paths exceeding [`MAX_PATH_BYTES`], and
    /// the literal `":memory:"` token (use [`Self::in_memory`] or
    /// [`Self::from_path`] for in-memory databases).
    pub fn file(path: impl Into<PathBuf>) -> Result<Self, StorageSqliteError> {
        let path = path.into();
        let location =
            "harness-storage-sqlite::schema::SqliteStorageConfig::file (storage-sqlite/src/index.ts:35-48)";
        validate_file_path(&path, location)?;
        Ok(Self {
            target: SqliteDatabaseTarget::File(path),
            journal_mode: JournalMode::Wal,
        })
    }

    /// Construct a config for an in-process `:memory:` database with default
    /// [`JournalMode::Wal`] (`schema.ts:59`, `index.ts:32`).
    pub fn in_memory() -> Self {
        Self {
            target: SqliteDatabaseTarget::Memory,
            journal_mode: JournalMode::Wal,
        }
    }

    /// Project an upstream `Config.path` value (`":memory:"` ->
    /// [`SqliteDatabaseTarget::Memory`], otherwise a validated on-disk file
    /// path) with default [`JournalMode::Wal`] (`schema.ts:59`, `index.ts:35-48`).
    pub fn from_path(path: impl Into<PathBuf>) -> Result<Self, StorageSqliteError> {
        let path = path.into();
        if path.as_os_str() == IN_MEMORY_PATH {
            return Ok(Self::in_memory());
        }
        Self::file(path)
    }

    /// Override the SQLite `PRAGMA journal_mode` (`index.ts:43-48`, `schema.ts:29`).
    pub fn with_journal_mode(mut self, journal_mode: JournalMode) -> Self {
        self.journal_mode = journal_mode;
        self
    }

    /// Borrow the target database descriptor.
    pub fn target(&self) -> &SqliteDatabaseTarget {
        &self.target
    }

    /// Borrow the on-disk file path, or `None` for `:memory:`.
    pub fn path(&self) -> Option<&Path> {
        match &self.target {
            SqliteDatabaseTarget::Memory => None,
            SqliteDatabaseTarget::File(path) => Some(path.as_path()),
        }
    }

    /// Whether this config targets an in-memory database.
    pub fn is_memory(&self) -> bool {
        matches!(self.target, SqliteDatabaseTarget::Memory)
    }

    /// Configured durable SQLite journal mode.
    pub fn journal_mode(&self) -> JournalMode {
        self.journal_mode
    }

    /// Validate this configuration before opening a database.
    pub fn validate(&self) -> Result<(), StorageSqliteError> {
        let location =
            "harness-storage-sqlite::schema::SqliteStorageConfig::validate (storage-sqlite/src/schema.ts:58-63)";
        match &self.target {
            SqliteDatabaseTarget::Memory => Ok(()),
            SqliteDatabaseTarget::File(path) => validate_file_path(path, location),
        }
    }
}

fn validate_file_path(path: &Path, location: &'static str) -> Result<(), StorageSqliteError> {
    let os_bytes = path.as_os_str().as_encoded_bytes();
    if os_bytes.is_empty() {
        return Err(StorageSqliteError::new(
            StorageSqliteErrorCode::InvalidInput,
            "non-empty filesystem path",
            "path_bytes=0",
            location,
            "supply an explicit non-empty SQLite database path",
        ));
    }
    if os_bytes.len() > MAX_PATH_BYTES {
        return Err(StorageSqliteError::new(
            StorageSqliteErrorCode::LimitExceeded,
            format!("filesystem path <= {MAX_PATH_BYTES} bytes"),
            format!("path_bytes={}", os_bytes.len()),
            location,
            "shorten the SQLite database path within MAX_PATH_BYTES",
        ));
    }
    if os_bytes.contains(&0) {
        return Err(StorageSqliteError::new(
            StorageSqliteErrorCode::InvalidInput,
            "filesystem path without NUL bytes",
            "contains_nul=true",
            location,
            "remove NUL bytes from the SQLite database path",
        ));
    }
    if path.as_os_str() == IN_MEMORY_PATH {
        return Err(StorageSqliteError::new(
            StorageSqliteErrorCode::InvalidInput,
            "on-disk filesystem path (not ':memory:')",
            "special_path=memory",
            location,
            "use SqliteStorageConfig::in_memory() or SqliteStorageConfig::from_path(\":memory:\")",
        ));
    }
    Ok(())
}

/// Exclusively create a missing database file with owner-only (`0o600`)
/// permissions on Unix; existing files retain their modes and errors other
/// than `AlreadyExists` propagate (`storage-sqlite/src/schema.ts:41-48`).
fn create_database_file(path: &Path, location: &'static str) -> Result<(), StorageSqliteError> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    opts.mode(0o600);
    match opts.open(path) {
        Ok(file) => {
            drop(file);
            Ok(())
        }
        Err(err) if err.kind() == ErrorKind::AlreadyExists => Ok(()),
        Err(err) => Err(StorageSqliteError::from_io(
            "create database file",
            &err,
            location,
            "ensure the parent directory is writable and the database path is not obstructed",
        )),
    }
}

/// Open and configure the SQLite database following `storage-sqlite/src/schema.ts:58-107`:
///
/// 1. Validate config; for on-disk paths, create missing parent directories
///    (`0o700` on Unix) and exclusively create missing database file (`0o600` on
///    Unix, tolerating `AlreadyExists`).
/// 2. Open the connection with `SQLITE_OPEN_URI` disabled (`READ_WRITE | CREATE | NO_MUTEX`).
/// 3. Apply `PRAGMA foreign_keys = ON`, `PRAGMA journal_mode = <MODE>`, and
///    decide `PRAGMA user_version` via `harness_storage_domain::decide_sqlite_user_version`.
/// 4. Create `units` and `unit_globals` STRICT metadata tables.
/// 5. Stamp `PRAGMA user_version = 1` **last** when `on_disk == 0`.
/// 6. On any configure error, close the connection before returning so no
///    half-initialized handle leaks and no half-materialized database is stamped.
pub(crate) fn open_database(config: &SqliteStorageConfig) -> Result<Connection, StorageSqliteError> {
    const LOC: &str =
        "harness-storage-sqlite::schema::open_database (storage-sqlite/src/schema.ts:58-107)";
    config.validate()?;

    let flags = OpenFlags::SQLITE_OPEN_READ_WRITE
        | OpenFlags::SQLITE_OPEN_CREATE
        | OpenFlags::SQLITE_OPEN_NO_MUTEX;

    let conn = match &config.target {
        SqliteDatabaseTarget::Memory => Connection::open_in_memory_with_flags(flags).map_err(
            |err| {
                StorageSqliteError::from_sqlite(
                    "open in-memory database",
                    &err,
                    LOC,
                    "check SQLite memory allocation availability",
                )
            },
        )?,
        SqliteDatabaseTarget::File(path) => {
            if let Some(parent) = path.parent() {
                if !parent.as_os_str().is_empty() {
                    let mut builder = DirBuilder::new();
                    builder.recursive(true);
                    #[cfg(unix)]
                    builder.mode(0o700);
                    builder.create(parent).map_err(|err| {
                        StorageSqliteError::from_io(
                            "create database parent directory",
                            &err,
                            LOC,
                            "ensure the database parent directory path is writable",
                        )
                    })?;
                }
            }
            create_database_file(path, LOC)?;
            Connection::open_with_flags(path, flags).map_err(|err| {
                StorageSqliteError::from_sqlite(
                    "open database file",
                    &err,
                    LOC,
                    "ensure the target path is a readable and writable SQLite database file",
                )
            })?
        }
    };

    if let Err(err) = configure_database(&conn, config.journal_mode) {
        let _ = conn.close();
        return Err(err);
    }

    Ok(conn)
}

fn configure_database(
    conn: &Connection,
    journal_mode: JournalMode,
) -> Result<(), StorageSqliteError> {
    const LOC: &str =
        "harness-storage-sqlite::schema::configure_database (storage-sqlite/src/schema.ts:75-107)";

    conn.execute_batch(PRAGMA_FOREIGN_KEYS_ON).map_err(|err| {
        StorageSqliteError::from_sqlite(
            "enable foreign_keys pragma",
            &err,
            LOC,
            "verify the SQLite database file is readable and not corrupted",
        )
    })?;

    conn.execute_batch(journal_mode.pragma_sql())
        .map_err(|err| {
            StorageSqliteError::from_sqlite(
                "configure journal_mode pragma",
                &err,
                LOC,
                "choose a journal mode supported by the underlying filesystem",
            )
        })?;

    let on_disk: i64 = conn
        .query_row(PRAGMA_USER_VERSION_QUERY, [], |row| row.get(0))
        .map_err(|err| {
            StorageSqliteError::from_sqlite(
                "read PRAGMA user_version",
                &err,
                LOC,
                "verify the file is a valid SQLite database",
            )
        })?;

    let decision = decide_sqlite_user_version(on_disk).map_err(|_| {
        StorageSqliteError::new(
            StorageSqliteErrorCode::VersionMismatch,
            format!("PRAGMA user_version in {{0, {STORAGE_SQLITE_SCHEMA_VERSION}}}"),
            format!(
                "storage_error=version-mismatch, user_version={on_disk}, expected_schema_version={STORAGE_SQLITE_SCHEMA_VERSION}"
            ),
            LOC,
            "open a database stamped with schema version 0 or STORAGE_SQLITE_SCHEMA_VERSION",
        )
    })?;

    conn.execute_batch(CREATE_UNITS_TABLE_SQL).map_err(|err| {
        StorageSqliteError::from_sqlite(
            "create units metadata table",
            &err,
            LOC,
            "clear any conflicting SQLite object named 'units' and retry",
        )
    })?;

    conn.execute_batch(CREATE_UNIT_GLOBALS_TABLE_SQL)
        .map_err(|err| {
            StorageSqliteError::from_sqlite(
                "create unit_globals metadata table",
                &err,
                LOC,
                "clear any conflicting SQLite object named 'unit_globals' and retry",
            )
        })?;

    if decision == SqliteUserVersionDecision::NeedsStamp {
        // Stamp fresh databases LAST (`schema.ts:101-106`): any failure above
        // leaves `user_version` at 0 so a repaired medium retries cleanly.
        conn.execute_batch(PRAGMA_USER_VERSION_STAMP)
            .map_err(|err| {
                StorageSqliteError::from_sqlite(
                    "stamp PRAGMA user_version",
                    &err,
                    LOC,
                    "ensure the SQLite database is writable when stamping schema version",
                )
            })?;
    }

    Ok(())
}
