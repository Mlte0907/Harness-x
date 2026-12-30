//! SQLite session-query configuration and open/validate/reset/schema sequence.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/session-query/session-query-sqlite/src/schema.ts:8-173`
//!     (`SESSION_QUERY_SQLITE_SCHEMA_VERSION = 8`,
//!     `SESSION_QUERY_SQLITE_APPLICATION_ID = 0x44534851`, `JournalMode`,
//!     `DERIVED_USER_TABLES`, `createDatabaseFile` `O_EXCL`/`0o600` :31-38,
//!     `openSearchDatabase` :46-75, `listUserTables` :77-81,
//!     `assertDerivedUserTables` :83-91, `resetDerivedSchema` :93-98,
//!     `ensurePersistentSchema` :100-136, `ensureTemporarySchema` :138-169)
//!   - `upstream/dsh/packages/session-query/session-query-sqlite/src/index.ts:79-120,1040-1087`
//!     (`SESSION_QUERY_SQLITE_DEFAULT_LIMIT = 20`,
//!     `SESSION_QUERY_SQLITE_MAX_LIMIT = 100`,
//!     `SESSION_QUERY_SQLITE_SNIPPET_CHARS = 240`, `OpenAt`, `Config`,
//!     `resolveConfig`)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/effects.txt:5-23` & `AGENTS.md` §4 Invariant #3
//!     (explicit [`SqliteSessionQueryConfig`] path/target and `journal_mode`
//!     injection; zero `env`/`cwd`/home defaults; `:memory:` modeled explicitly
//!     via [`SqliteDatabaseTarget::Memory`])
//!   - `upstream/blood-guide/style.txt:36-46` (closed [`OpenAt`] and
//!     [`SqliteDatabaseTarget`] enums, fluent builders)
//!   - `upstream/blood-guide/traps.txt:19-28` (Bar v2 [`MAX_PATH_BYTES`] and
//!     [`MAX_USER_TABLES`] bounds, NUL rejection, `SQLITE_OPEN_URI` disabled,
//!     connection closed on any configure error, zero full paths in `Debug`/errors)

use std::fmt;
use std::fs::{DirBuilder, OpenOptions};
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::str::FromStr;

#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};

use harness_session_query::{
    decide_search_database_open, quote_identifier, JournalMode, SearchDatabaseOpenDecision,
    SessionQueryError, MAX_TEXT_BYTES, MAX_USER_TABLES,
    SESSION_QUERY_DEFAULT_PERSISTED_INSPECT_CONCURRENCY,
    SESSION_QUERY_DEFAULT_PREPARED_SESSION_CACHE_SIZE, SESSION_QUERY_READ_WINDOW_MAX,
    SESSION_QUERY_SQLITE_APPLICATION_ID, SESSION_QUERY_SQLITE_SCHEMA_VERSION,
    SQLITE_MAX_PAGE_LIMIT,
};
use harness_types::{ErrorCode, HarnessError};
use rusqlite::{Connection, OpenFlags};

use crate::error::{index_failed, invalid_config, io_index_error, sqlite_index_error};

/// Bar v2 cap on UTF-8/OS path byte length accepted by `harness-session-query-sqlite`.
pub const MAX_PATH_BYTES: usize = 4096;

/// Special upstream path token selecting an in-process SQLite database
/// (`schema.ts:47`, `index.ts:95`).
pub const IN_MEMORY_PATH: &str = ":memory:";

/// Default result page size (`index.ts:79`).
pub const SESSION_QUERY_SQLITE_DEFAULT_LIMIT: i64 = 20;

/// Maximum accepted result page size by default (`index.ts:81`).
pub const SESSION_QUERY_SQLITE_MAX_LIMIT: i64 = 100;

/// Default maximum snippet length in Unicode code points (`index.ts:83`).
pub const SESSION_QUERY_SQLITE_SNIPPET_CHARS: usize = 240;

const CREATE_SEARCH_STATE_SQL: &str = "
CREATE TABLE IF NOT EXISTS search_state (
  singleton         INTEGER PRIMARY KEY CHECK (singleton = 1),
  global_generation INTEGER NOT NULL
) STRICT
";

const SEED_SEARCH_STATE_SQL: &str =
    "INSERT OR IGNORE INTO search_state (singleton, global_generation) VALUES (1, 0)";

const CREATE_PERSISTED_SESSIONS_SQL: &str = "
CREATE TABLE IF NOT EXISTS persisted_sessions (
  id               TEXT PRIMARY KEY,
  version          INTEGER NOT NULL,
  created_at       INTEGER NOT NULL,
  cwd              TEXT,
  parent_session   TEXT,
  seed_length      INTEGER,
  delegation_depth INTEGER,
  agent_preset     TEXT,
  revision         TEXT NOT NULL,
  generation       INTEGER NOT NULL
) STRICT
";

const CREATE_PERSISTED_DOCS_SQL: &str = "
CREATE VIRTUAL TABLE IF NOT EXISTS persisted_docs USING fts5(
  text,
  session_id UNINDEXED,
  seq UNINDEXED,
  type UNINDEXED,
  time UNINDEXED,
  surface UNINDEXED,
  codepoint_length UNINDEXED,
  tokenize = 'unicode61'
)
";

const CREATE_TEMP_LIVE_SESSIONS_SQL: &str = "
CREATE TEMP TABLE IF NOT EXISTS live_sessions (
  id               TEXT PRIMARY KEY,
  version          INTEGER NOT NULL,
  created_at       INTEGER NOT NULL,
  cwd              TEXT,
  parent_session   TEXT,
  seed_length      INTEGER,
  delegation_depth INTEGER,
  agent_preset     TEXT,
  fingerprint      TEXT NOT NULL,
  persisted        INTEGER NOT NULL CHECK (persisted IN (0, 1)),
  generation       INTEGER NOT NULL
) STRICT
";

const CREATE_TEMP_LIVE_DOCS_SQL: &str = "
CREATE VIRTUAL TABLE IF NOT EXISTS temp.live_docs USING fts5(
  text,
  session_id UNINDEXED,
  seq UNINDEXED,
  type UNINDEXED,
  time UNINDEXED,
  surface UNINDEXED,
  codepoint_length UNINDEXED,
  tokenize = 'unicode61'
)
";

/// SQLite handle opening phase (`index.ts:89`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum OpenAt {
    /// Open SQLite eagerly during engine construction (`'startup'`, default).
    #[default]
    Startup,
    /// Defer opening SQLite until the first search or corpus reconciliation (`'first-search'`).
    FirstSearch,
    /// Disable full-text search and never open SQLite (`'never'`).
    Never,
}

impl OpenAt {
    /// All 3 opening phases in upstream declaration order (`index.ts:89`).
    pub const ALL: [Self; 3] = [Self::Startup, Self::FirstSearch, Self::Never];

    /// Stable wire string (`index.ts:89`).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Startup => "startup",
            Self::FirstSearch => "first-search",
            Self::Never => "never",
        }
    }

    /// Parse one wire string.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "startup" => Some(Self::Startup),
            "first-search" => Some(Self::FirstSearch),
            "never" => Some(Self::Never),
            _ => None,
        }
    }
}

impl fmt::Display for OpenAt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for OpenAt {
    type Err = HarnessError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s).ok_or_else(|| {
            HarnessError::new(
                ErrorCode::InvalidInput,
                "one of startup, first-search, never",
                format!("raw_len={}", s.len()),
                "harness-session-query-sqlite::schema::OpenAt::from_str (index.ts:89)",
                "use startup, first-search, or never",
            )
        })
    }
}

/// Explicit SQLite database target (`schema.ts:46-52`, `index.ts:94-99`).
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

/// Explicit configuration for [`crate::SqliteSessionQueryEngine`]
/// (`index.ts:92-120,1040-1087`).
///
/// Neither `env` nor `cwd` is read for defaults. `Debug` never prints full
/// filesystem paths.
#[derive(Clone, PartialEq, Eq)]
pub struct SqliteSessionQueryConfig {
    /// Target database location (explicit file path or `:memory:`).
    pub target: SqliteDatabaseTarget,
    /// Opening phase (`OpenAt::Startup` by default).
    pub open_at: OpenAt,
    /// SQLite `PRAGMA journal_mode` (`JournalMode::Wal` by default).
    pub journal_mode: JournalMode,
    /// Default page size when a request omits `limit` (`20` by default).
    pub default_limit: i64,
    /// Maximum accepted page size (`100` by default).
    pub max_limit: i64,
    /// Maximum snippet length in Unicode code points (`240` by default).
    pub snippet_chars: usize,
    /// Inherited raw-event read window limit (`50` by default).
    pub read_window_max: usize,
    /// Inherited persisted-log read concurrency (`4` by default).
    pub persisted_read_concurrency: usize,
    /// Inherited cold prepared-session cache size (`5` by default).
    pub prepared_session_cache_size: usize,
}

impl fmt::Debug for SqliteSessionQueryConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SqliteSessionQueryConfig")
            .field("target", &self.target)
            .field("open_at", &self.open_at)
            .field("journal_mode", &self.journal_mode)
            .field("default_limit", &self.default_limit)
            .field("max_limit", &self.max_limit)
            .field("snippet_chars", &self.snippet_chars)
            .field("read_window_max", &self.read_window_max)
            .field(
                "persisted_read_concurrency",
                &self.persisted_read_concurrency,
            )
            .field(
                "prepared_session_cache_size",
                &self.prepared_session_cache_size,
            )
            .finish()
    }
}

impl SqliteSessionQueryConfig {
    /// Construct a config targeting an explicit on-disk database file with
    /// upstream defaults (`index.ts:79-83,1040-1050`).
    pub fn file(path: impl Into<PathBuf>) -> Result<Self, SessionQueryError> {
        let path = path.into();
        const LOC: &str = "harness-session-query-sqlite::schema::SqliteSessionQueryConfig::file (index.ts:94-99)";
        validate_file_path(&path, LOC)?;
        Ok(Self::with_target(SqliteDatabaseTarget::File(path)))
    }

    /// Construct a config targeting an in-process `:memory:` database with
    /// upstream defaults (`schema.ts:47`, `index.ts:95`).
    pub fn in_memory() -> Self {
        Self::with_target(SqliteDatabaseTarget::Memory)
    }

    /// Project an upstream `Config.path` value (`":memory:"` ->
    /// [`SqliteDatabaseTarget::Memory`], otherwise a validated on-disk file
    /// path) (`schema.ts:47`, `index.ts:1041-1052`).
    pub fn from_path(path: impl Into<PathBuf>) -> Result<Self, SessionQueryError> {
        let path = path.into();
        if path.as_os_str() == IN_MEMORY_PATH {
            return Ok(Self::in_memory());
        }
        Self::file(path)
    }

    fn with_target(target: SqliteDatabaseTarget) -> Self {
        Self {
            target,
            open_at: OpenAt::Startup,
            journal_mode: JournalMode::Wal,
            default_limit: SESSION_QUERY_SQLITE_DEFAULT_LIMIT,
            max_limit: SESSION_QUERY_SQLITE_MAX_LIMIT,
            snippet_chars: SESSION_QUERY_SQLITE_SNIPPET_CHARS,
            read_window_max: SESSION_QUERY_READ_WINDOW_MAX,
            persisted_read_concurrency: SESSION_QUERY_DEFAULT_PERSISTED_INSPECT_CONCURRENCY,
            prepared_session_cache_size: SESSION_QUERY_DEFAULT_PREPARED_SESSION_CACHE_SIZE,
        }
    }

    /// Override the SQLite open phase (`index.ts:105`).
    pub fn with_open_at(mut self, open_at: OpenAt) -> Self {
        self.open_at = open_at;
        self
    }

    /// Override the SQLite `PRAGMA journal_mode` (`index.ts:107`).
    pub fn with_journal_mode(mut self, journal_mode: JournalMode) -> Self {
        self.journal_mode = journal_mode;
        self
    }

    /// Override the default result page size (`index.ts:109`).
    pub fn with_default_limit(mut self, default_limit: i64) -> Self {
        self.default_limit = default_limit;
        self
    }

    /// Override the maximum accepted result page size (`index.ts:111`).
    pub fn with_max_limit(mut self, max_limit: i64) -> Self {
        self.max_limit = max_limit;
        self
    }

    /// Override the maximum snippet length in Unicode code points (`index.ts:113`).
    pub fn with_snippet_chars(mut self, snippet_chars: usize) -> Self {
        self.snippet_chars = snippet_chars;
        self
    }

    /// Override `read_window_max` (`index.ts:186`).
    pub fn with_read_window_max(mut self, read_window_max: usize) -> Self {
        self.read_window_max = read_window_max;
        self
    }

    /// Override `persisted_read_concurrency` (`index.ts:115`).
    pub fn with_persisted_read_concurrency(mut self, concurrency: usize) -> Self {
        self.persisted_read_concurrency = concurrency;
        self
    }

    /// Override `prepared_session_cache_size` (`index.ts:117`).
    pub fn with_prepared_session_cache_size(mut self, size: usize) -> Self {
        self.prepared_session_cache_size = size;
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

    /// Validate all configuration invariants (`index.ts:1040-1087`).
    pub fn validate(&self) -> Result<(), SessionQueryError> {
        const LOC: &str = "harness-session-query-sqlite::schema::SqliteSessionQueryConfig::validate (index.ts:1040-1087)";
        if let SqliteDatabaseTarget::File(path) = &self.target {
            validate_file_path(path, LOC)?;
        }
        if self.default_limit < 1 || self.default_limit > SQLITE_MAX_PAGE_LIMIT {
            return Err(invalid_config(
                format!("defaultLimit must be an integer between 1 and {SQLITE_MAX_PAGE_LIMIT}"),
                LOC,
                "configure default_limit within 1..=SQLITE_MAX_PAGE_LIMIT",
            ));
        }
        if self.max_limit < 1 || self.max_limit > SQLITE_MAX_PAGE_LIMIT {
            return Err(invalid_config(
                format!("maxLimit must be an integer between 1 and {SQLITE_MAX_PAGE_LIMIT}"),
                LOC,
                "configure max_limit within 1..=SQLITE_MAX_PAGE_LIMIT",
            ));
        }
        if self.default_limit > self.max_limit {
            return Err(invalid_config(
                "defaultLimit must be less than or equal to maxLimit",
                LOC,
                "set default_limit <= max_limit",
            ));
        }
        if self.snippet_chars < 1 || self.snippet_chars > MAX_TEXT_BYTES {
            return Err(invalid_config(
                format!("snippetChars must be between 1 and {MAX_TEXT_BYTES}"),
                LOC,
                "set snippet_chars to a positive integer within MAX_TEXT_BYTES",
            ));
        }
        if self.persisted_read_concurrency < 1 {
            return Err(invalid_config(
                "persistedReadConcurrency must be a positive integer",
                LOC,
                "set persisted_read_concurrency >= 1",
            ));
        }
        if self.prepared_session_cache_size < 1 {
            return Err(invalid_config(
                "preparedSessionCacheSize must be a positive integer",
                LOC,
                "set prepared_session_cache_size >= 1",
            ));
        }
        Ok(())
    }
}

fn validate_file_path(path: &Path, location: &'static str) -> Result<(), SessionQueryError> {
    let os_bytes = path.as_os_str().as_encoded_bytes();
    if os_bytes.is_empty() {
        return Err(invalid_config(
            "path must not be blank (path_bytes=0)",
            location,
            "supply an explicit non-empty SQLite derived-index path",
        ));
    }
    if os_bytes.len() > MAX_PATH_BYTES {
        return Err(invalid_config(
            format!("path exceeds {MAX_PATH_BYTES}-byte limit (path_bytes={})", os_bytes.len()),
            location,
            "shorten the SQLite derived-index path within MAX_PATH_BYTES",
        ));
    }
    if os_bytes.contains(&0) {
        return Err(invalid_config(
            "path must not contain NUL bytes",
            location,
            "remove NUL bytes from the SQLite derived-index path",
        ));
    }
    if let Some(as_str) = path.to_str() {
        if as_str.trim().is_empty() {
            return Err(invalid_config(
                "path must not be blank",
                location,
                "supply a non-blank SQLite derived-index path",
            ));
        }
    }
    if path.as_os_str() == IN_MEMORY_PATH {
        return Err(invalid_config(
            "on-disk file path must not be ':memory:'",
            location,
            "use SqliteSessionQueryConfig::in_memory() or SqliteSessionQueryConfig::from_path(\":memory:\")",
        ));
    }
    Ok(())
}

/// Exclusively create a missing database file with owner-only (`0o600`)
/// permissions on Unix; existing files retain their modes and errors other
/// than `AlreadyExists` propagate (`schema.ts:31-38`).
fn create_database_file(path: &Path, location: &'static str) -> Result<(), SessionQueryError> {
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
        Err(err) => Err(io_index_error(
            "create database file",
            &err,
            location,
            "ensure the parent directory is writable and the database path is not obstructed",
        )),
    }
}

/// Open, validate, optionally reset, and initialize the derived search SQLite
/// database (`schema.ts:46-173`).
///
/// On any validation or schema initialization failure, closes the connection
/// before returning `Err`.
pub(crate) fn open_search_database(
    config: &SqliteSessionQueryConfig,
) -> Result<(Connection, i64), SessionQueryError> {
    const LOC: &str =
        "harness-session-query-sqlite::schema::open_search_database (schema.ts:46-75)";
    config.validate()?;

    // SQLITE_OPEN_URI is intentionally omitted so arbitrary filenames are never
    // interpreted as SQLite URIs.
    let flags = OpenFlags::SQLITE_OPEN_READ_WRITE
        | OpenFlags::SQLITE_OPEN_CREATE
        | OpenFlags::SQLITE_OPEN_NO_MUTEX;

    let conn = match &config.target {
        SqliteDatabaseTarget::Memory => Connection::open_in_memory_with_flags(flags).map_err(
            |err| {
                sqlite_index_error(
                    "open in-memory database",
                    &err,
                    LOC,
                    "verify SQLite memory allocation availability",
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
                        io_index_error(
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
                sqlite_index_error(
                    "open database file",
                    &err,
                    LOC,
                    "ensure the target path is a readable and writable SQLite database file",
                )
            })?
        }
    };

    match configure_search_database(&conn, config.journal_mode) {
        Ok(global_generation) => Ok((conn, global_generation)),
        Err(err) => {
            let _ = conn.close();
            Err(err)
        }
    }
}

fn configure_search_database(
    conn: &Connection,
    journal_mode: JournalMode,
) -> Result<i64, SessionQueryError> {
    const LOC: &str =
        "harness-session-query-sqlite::schema::configure_search_database (schema.ts:53-75)";

    let raw_app_id: i64 = conn
        .query_row("PRAGMA application_id", [], |row| row.get(0))
        .map_err(|err| {
            sqlite_index_error(
                "read PRAGMA application_id",
                &err,
                LOC,
                "verify the target file is a valid SQLite database",
            )
        })?;
    let application_id = normalize_application_id(raw_app_id);

    let user_version: i64 = conn
        .query_row("PRAGMA user_version", [], |row| row.get(0))
        .map_err(|err| {
            sqlite_index_error(
                "read PRAGMA user_version",
                &err,
                LOC,
                "verify the target file is a valid SQLite database",
            )
        })?;

    let user_tables = list_user_tables(conn)?;

    match decide_search_database_open(application_id, user_version, &user_tables)? {
        SearchDatabaseOpenDecision::RejectForeignApplication { application_id } => {
            return Err(index_failed(
                format!(
                    "session-search database belongs to another application (application_id=0x{application_id:08x})"
                ),
                LOC,
                "point session-query-sqlite at a dedicated derived index file rather than another application's SQLite database",
            ));
        }
        SearchDatabaseOpenDecision::RejectUnrecognizedNonEmpty { table_count } => {
            return Err(index_failed(
                format!(
                    "session-search database is not an empty or recognized derived index (table_count={table_count})"
                ),
                LOC,
                "point session-query-sqlite at an empty file or an existing DSHQ derived index",
            ));
        }
        SearchDatabaseOpenDecision::RejectUnknownUserTables { unknown_tables } => {
            return Err(index_failed(
                format!(
                    "session-search database has unrecognized user tables (unknown_count={})",
                    unknown_tables.len()
                ),
                LOC,
                "remove foreign tables or choose a dedicated derived index file",
            ));
        }
        SearchDatabaseOpenDecision::ResetDerived { tables_to_drop } => {
            reset_derived_schema(conn, &tables_to_drop)?;
        }
        SearchDatabaseOpenDecision::InitializeFresh | SearchDatabaseOpenDecision::AcceptExisting => {}
    }

    // Apply mutating pragmas only after refusing foreign or unrecognized files (`schema.ts:64-66`).
    conn.execute_batch(journal_mode.pragma_sql()).map_err(|err| {
        sqlite_index_error(
            "configure PRAGMA journal_mode",
            &err,
            LOC,
            "choose a journal mode supported by the underlying filesystem",
        )
    })?;

    ensure_persistent_schema(conn)?;
    ensure_temporary_schema(conn)?;

    let global_generation: i64 = conn
        .query_row(
            "SELECT global_generation FROM search_state WHERE singleton = 1",
            [],
            |row| row.get(0),
        )
        .map_err(|err| {
            sqlite_index_error(
                "read search_state.global_generation",
                &err,
                LOC,
                "verify search_state singleton row exists in the derived index",
            )
        })?;
    if global_generation < 0 {
        return Err(index_failed(
            "session-search search_state.global_generation must be non-negative",
            LOC,
            "reset the corrupted derived search index database",
        ));
    }

    Ok(global_generation)
}

fn normalize_application_id(raw: i64) -> u32 {
    if raw == 0 {
        return 0;
    }
    if let Ok(v) = u32::try_from(raw) {
        return v;
    }
    // SQLite `PRAGMA application_id` returns signed 32-bit values; preserve the
    // 32-bit bit pattern for negative foreign ids and ensure non-zero.
    let bits = (raw as i32) as u32;
    if bits == 0 {
        1
    } else {
        bits
    }
}

fn list_user_tables(conn: &Connection) -> Result<Vec<String>, SessionQueryError> {
    const LOC: &str = "harness-session-query-sqlite::schema::list_user_tables (schema.ts:77-81)";
    let mut stmt = conn
        .prepare(
            "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT GLOB 'sqlite_*' ORDER BY name",
        )
        .map_err(|err| {
            sqlite_index_error(
                "prepare user table query",
                &err,
                LOC,
                "verify sqlite_master is readable",
            )
        })?;
    let rows = stmt
        .query_map([], |row| row.get::<_, String>(0))
        .map_err(|err| {
            sqlite_index_error(
                "query user tables",
                &err,
                LOC,
                "verify sqlite_master is readable",
            )
        })?;
    let mut tables = Vec::new();
    for item in rows {
        let name = item.map_err(|err| {
            sqlite_index_error(
                "read user table name",
                &err,
                LOC,
                "verify sqlite_master rows are valid text",
            )
        })?;
        if tables.len() >= MAX_USER_TABLES {
            return Err(index_failed(
                format!("user table list exceeds {MAX_USER_TABLES} limit"),
                LOC,
                "point session-query-sqlite at a dedicated derived index file",
            ));
        }
        tables.push(name);
    }
    Ok(tables)
}

fn reset_derived_schema(conn: &Connection, user_tables: &[String]) -> Result<(), SessionQueryError> {
    const LOC: &str =
        "harness-session-query-sqlite::schema::reset_derived_schema (schema.ts:93-98)";
    for name in user_tables {
        let quoted = quote_identifier(name)?;
        let sql = format!("DROP TABLE IF EXISTS {quoted}");
        conn.execute_batch(&sql).map_err(|err| {
            sqlite_index_error(
                "drop derived table during reset",
                &err,
                LOC,
                "ensure the derived index database is writable",
            )
        })?;
    }
    conn.execute_batch("PRAGMA user_version = 0").map_err(|err| {
        sqlite_index_error(
            "reset PRAGMA user_version",
            &err,
            LOC,
            "ensure the derived index database is writable",
        )
    })?;
    Ok(())
}

fn ensure_persistent_schema(conn: &Connection) -> Result<(), SessionQueryError> {
    const LOC: &str =
        "harness-session-query-sqlite::schema::ensure_persistent_schema (schema.ts:100-136)";
    conn.execute_batch(&format!(
        "PRAGMA application_id = {SESSION_QUERY_SQLITE_APPLICATION_ID}"
    ))
    .map_err(|err| {
        sqlite_index_error(
            "set PRAGMA application_id",
            &err,
            LOC,
            "ensure the derived index database is writable",
        )
    })?;
    conn.execute_batch(CREATE_SEARCH_STATE_SQL).map_err(|err| {
        sqlite_index_error(
            "create search_state table",
            &err,
            LOC,
            "ensure the derived index database is writable",
        )
    })?;
    conn.execute_batch(SEED_SEARCH_STATE_SQL).map_err(|err| {
        sqlite_index_error(
            "seed search_state singleton",
            &err,
            LOC,
            "ensure search_state is writable",
        )
    })?;
    conn.execute_batch(CREATE_PERSISTED_SESSIONS_SQL)
        .map_err(|err| {
            sqlite_index_error(
                "create persisted_sessions table",
                &err,
                LOC,
                "ensure the derived index database is writable",
            )
        })?;
    conn.execute_batch(CREATE_PERSISTED_DOCS_SQL)
        .map_err(|err| {
            sqlite_index_error(
                "create persisted_docs FTS5 virtual table",
                &err,
                LOC,
                "ensure SQLite FTS5 is enabled and the database is writable",
            )
        })?;
    conn.execute_batch(&format!(
        "PRAGMA user_version = {SESSION_QUERY_SQLITE_SCHEMA_VERSION}"
    ))
    .map_err(|err| {
        sqlite_index_error(
            "stamp PRAGMA user_version",
            &err,
            LOC,
            "ensure the derived index database is writable",
        )
    })?;
    Ok(())
}

fn ensure_temporary_schema(conn: &Connection) -> Result<(), SessionQueryError> {
    const LOC: &str =
        "harness-session-query-sqlite::schema::ensure_temporary_schema (schema.ts:138-169)";
    conn.execute_batch(CREATE_TEMP_LIVE_SESSIONS_SQL)
        .map_err(|err| {
            sqlite_index_error(
                "create temp.live_sessions table",
                &err,
                LOC,
                "ensure SQLite temporary storage is available",
            )
        })?;
    conn.execute_batch(CREATE_TEMP_LIVE_DOCS_SQL)
        .map_err(|err| {
            sqlite_index_error(
                "create temp.live_docs FTS5 virtual table",
                &err,
                LOC,
                "ensure SQLite FTS5 temporary storage is available",
            )
        })?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn open_at_roundtrip_and_config_validation() {
        for phase in OpenAt::ALL {
            assert_eq!(OpenAt::parse(phase.as_str()), Some(phase));
            assert_eq!(phase.to_string(), phase.as_str());
            assert_eq!(phase.as_str().parse::<OpenAt>().unwrap(), phase);
        }
        assert!(OpenAt::parse("invalid").is_none());
        assert!("invalid".parse::<OpenAt>().is_err());

        let mem = SqliteSessionQueryConfig::from_path(":memory:").unwrap();
        assert_eq!(mem.target(), &SqliteDatabaseTarget::Memory);
        assert!(mem.path().is_none());
        assert_eq!(mem.default_limit, 20);
        assert_eq!(mem.max_limit, 100);
        assert_eq!(mem.snippet_chars, 240);
        assert_eq!(mem.journal_mode, JournalMode::Wal);
        assert_eq!(mem.open_at, OpenAt::Startup);
        assert!(mem.validate().is_ok());

        // Reject invalid configs.
        assert!(SqliteSessionQueryConfig::file("").is_err());
        assert!(SqliteSessionQueryConfig::file("   ").is_err());
        assert!(SqliteSessionQueryConfig::file(":memory:").is_err());
        assert!(SqliteSessionQueryConfig::file("a\0b").is_err());
        assert!(SqliteSessionQueryConfig::file("x".repeat(MAX_PATH_BYTES + 1)).is_err());

        let bad_limits = SqliteSessionQueryConfig::in_memory()
            .with_default_limit(50)
            .with_max_limit(20);
        assert_eq!(
            bad_limits.validate().unwrap_err().code,
            harness_session_query::SessionQueryErrorCode::SessionQueryInvalidConfig
        );

        let zero_snippet = SqliteSessionQueryConfig::in_memory().with_snippet_chars(0);
        assert_eq!(
            zero_snippet.validate().unwrap_err().code,
            harness_session_query::SessionQueryErrorCode::SessionQueryInvalidConfig
        );

        // Debug redacts file paths.
        let secret_path = "/super/secret/canary-dir/derived.db";
        let cfg = SqliteSessionQueryConfig::file(secret_path).unwrap();
        let dbg = format!("{cfg:?}");
        assert!(!dbg.contains("canary-dir"));
        assert!(!dbg.contains("derived.db"));
        assert!(dbg.contains("path_bytes"));
    }
}
