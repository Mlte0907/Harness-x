//! SQLite session-search database lifecycle, configuration, schema creation,
//! foreign-database guard, version reset, writer-liveness guard, and
//! incremental free-page reclamation.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/session-search/session-search-sqlite/resources/sql/schema.sql:1-87`
//!     (`search_meta`, `sessions`, `paths`, `docs`, `titles`, `docs_fts`,
//!     `cjk_fts`, `stored_sessions`, `writers`, and secondary indexes)
//!   - `upstream/dsh/packages/session-search/session-search-sqlite/src/database.ts:15-241`
//!     (`SESSION_SEARCH_SQLITE_SCHEMA_VERSION = 2`,
//!     `SESSION_SEARCH_SQLITE_APPLICATION_ID = 0x44534853`,
//!     `INDEX_JOURNAL_LIMIT_BYTES`, `INDEX_WAL_AUTOCHECKPOINT_PAGES`,
//!     `RECLAIM_MIN_FREE_PAGES`, `RECLAIM_MIN_FREE_SHARE`,
//!     `RECLAIM_PAGES_PER_PASS`, `SearchJournalMode`, `OWNED_TABLES`,
//!     `openSearchDatabase`, `transaction`, `reclaimFreePages`,
//!     `rebuildDerivedTables`, `assertNoWriters`, `resetDerivedTables`,
//!     `processRuns`)
//!   - `upstream/dsh/packages/session-search/session-search-sqlite/src/extract.ts:11-22`
//!     (`ExtractionConfig`)
//!   - `upstream/dsh/packages/session-search/session-search-sqlite/src/index.ts:47-127,175-210,582-625`
//!     (`Config`, `resolveConfig`, `optionsKey`)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/effects.txt:5-23` & `AGENTS.md` §4 Invariant #3
//!     (explicit [`SqliteSessionSearchConfig`] path/target and `journal_mode`
//!     injection; zero `env`/`cwd`/home defaults; `:memory:` modeled explicitly
//!     via [`SqliteDatabaseTarget::Memory`])
//!   - `upstream/blood-guide/style.txt:36-46` (closed [`SearchJournalMode`] and
//!     [`SqliteDatabaseTarget`] enums, fluent builders)
//!   - `upstream/blood-guide/traps.txt:19-28` (Bar v2 path/table/limit bounds,
//!     `SQLITE_OPEN_URI` omitted, connection closed on any open/configure error,
//!     zero full paths in `Debug` or errors)

use std::collections::HashSet;
use std::fmt;
use std::fs::{DirBuilder, OpenOptions};
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::str::FromStr;

#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};

use harness_session_search::{
    SearchQueryPlanConfig, SearchWeights, SessionSearchError, SessionSearchField,
    DEFAULT_MAX_LIMIT, DEFAULT_SEARCH_LIMIT, DEFAULT_SNIPPET_CHARS, MAX_ALLOWED_LIMIT,
    MAX_SNIPPET_CHARS, MIN_SNIPPET_CHARS, SESSION_SEARCH_FIELDS,
};
use harness_types::{ErrorCode, HarnessError};
use rusqlite::{Connection, OpenFlags};

use crate::error::{index_failed, invalid_config, io_index_error, sqlite_index_error};

/// Schema version of the disposable FTS5 session-search database (`database.ts:16`).
pub const SESSION_SEARCH_SQLITE_SCHEMA_VERSION: i64 = 2;

/// SQLite `application_id` (`"DSHS"` = `0x44534853`) guarding canonical
/// databases from derived resets (`database.ts:18`).
pub const SESSION_SEARCH_SQLITE_APPLICATION_ID: u32 = 0x4453_4853;

/// Largest WAL or rollback journal SQLite retains after checkpoint/commit: 4 MiB (`database.ts:21`).
pub const INDEX_JOURNAL_LIMIT_BYTES: i64 = 4 * 1024 * 1024;

/// WAL pages between automatic checkpoints: 256 pages of 16 KiB (`database.ts:24`).
pub const INDEX_WAL_AUTOCHECKPOINT_PAGES: i64 = 256;

/// Minimum free pages before incremental vacuum reclaims space (`database.ts:27`).
pub const RECLAIM_MIN_FREE_PAGES: i64 = 256;

/// Free-page share threshold denominator (1/20th of file) (`database.ts:30`).
pub const RECLAIM_MIN_FREE_SHARE: i64 = 20;

/// Maximum free pages returned per incremental vacuum pass (`database.ts:33`).
pub const RECLAIM_PAGES_PER_PASS: i64 = 256;

/// Plain-text storage sentinel (`compressDocBytes = 0`, `index.ts:123-124`).
///
/// HarnessX avoids adding a third-party zstd dependency in this crate; stored
/// `docs.text` rows are always UTF-8 plain text.
pub const COMPRESS_DOC_BYTES_PLAIN: usize = 0;

/// Pure-`std` text-fold version stamped into `search_meta.options_key`
/// (replaces Node `nfkc-${process.versions.unicode}-fold-${CASE_FOLD_VERSION}` in `text.ts:13`).
pub const TEXT_FOLD_VERSION: &str = "std-lowercase-v1";

/// Special upstream path token selecting an in-process SQLite database (`index.ts:51,600`).
pub const IN_MEMORY_PATH: &str = ":memory:";

/// Bar v2 cap on UTF-8/OS path byte length accepted by `harness-session-search-sqlite`.
pub const MAX_PATH_BYTES: usize = 4_096;

/// Bar v2 cap on `source_tag` UTF-8 bytes stored in `search_meta.source_tag`.
pub const MAX_SOURCE_TAG_BYTES: usize = 512;

/// Bar v2 cap on user tables enumerated from `sqlite_master`.
pub const MAX_USER_TABLES: usize = 256;

/// Default UTF-8 byte cap for `tool-call` arguments (`index.ts:177`).
pub const DEFAULT_MAX_TOOL_CALL_BYTES: usize = 1_048_576;

/// Default UTF-8 byte cap for `tool-result` text (`index.ts:178`).
pub const DEFAULT_MAX_TOOL_RESULT_BYTES: usize = 4_096;

/// Default UTF-8 byte cap for prompt, response, or thinking text (`index.ts:179`).
pub const DEFAULT_MAX_MESSAGE_BYTES: usize = 1_048_576;

/// Default window size for short non-CJK recency scans (`index.ts:195`).
pub const DEFAULT_CANDIDATE_WINDOW: usize = 1_024;

/// Maximum configured `candidate_window` (`index.ts:195`).
pub const MAX_CANDIDATE_WINDOW: usize = 1_000_000;

/// Default newest candidate batch size for cross-session postings verification (`index.ts:196`).
pub const DEFAULT_CANDIDATE_LIMIT: usize = 4_096;

/// Maximum configured `candidate_limit` (`index.ts:196`).
pub const MAX_CANDIDATE_LIMIT: usize = 10_000_000;

/// Default maximum candidate docs verified in one cross-session search (`index.ts:197`).
pub const DEFAULT_CANDIDATE_DEPTH: usize = 65_536;

/// Maximum configured `candidate_depth` (`index.ts:197`).
pub const MAX_CANDIDATE_DEPTH: usize = 10_000_000;

/// Default SQLite busy timeout in milliseconds (`index.ts:209`).
pub const DEFAULT_BUSY_TIMEOUT_MS: u32 = 5_000;

/// Maximum SQLite busy timeout in milliseconds (`index.ts:209`).
pub const MAX_BUSY_TIMEOUT_MS: u32 = 60_000;

/// Owned schema tables including FTS5 shadow tables (`database.ts:39-57`).
pub const OWNED_TABLES: [&str; 17] = [
    "search_meta",
    "sessions",
    "paths",
    "docs",
    "titles",
    "docs_fts",
    "docs_fts_data",
    "docs_fts_idx",
    "docs_fts_docsize",
    "docs_fts_config",
    "cjk_fts",
    "cjk_fts_data",
    "cjk_fts_idx",
    "cjk_fts_docsize",
    "cjk_fts_config",
    "stored_sessions",
    "writers",
];

/// Full derived search index DDL matching
/// `upstream/dsh/packages/session-search/session-search-sqlite/resources/sql/schema.sql:1-87`.
pub const SCHEMA_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS search_meta (
  singleton   INTEGER PRIMARY KEY CHECK (singleton = 1),
  source_tag  TEXT NOT NULL,
  options_key TEXT NOT NULL
) STRICT;

CREATE TABLE IF NOT EXISTS sessions (
  session_key    INTEGER PRIMARY KEY,
  session_id     TEXT NOT NULL UNIQUE,
  cwd            TEXT,
  created_at     INTEGER NOT NULL,
  origin         TEXT,
  parent_session TEXT
) STRICT;

CREATE TABLE IF NOT EXISTS paths (
  owner       INTEGER NOT NULL,
  session_key INTEGER NOT NULL,
  end_seq     INTEGER NOT NULL,
  PRIMARY KEY (owner, session_key)
) STRICT, WITHOUT ROWID;

CREATE INDEX IF NOT EXISTS paths_by_session ON paths (session_key, owner);

CREATE TABLE IF NOT EXISTS docs (
  doc_id INTEGER PRIMARY KEY,
  owner  INTEGER NOT NULL,
  seq    INTEGER NOT NULL,
  time   INTEGER NOT NULL,
  field  INTEGER NOT NULL,
  text   ANY NOT NULL
) STRICT;

CREATE INDEX IF NOT EXISTS docs_by_recency ON docs (time DESC, doc_id DESC);

CREATE INDEX IF NOT EXISTS docs_by_owner ON docs (owner, seq);

CREATE TABLE IF NOT EXISTS titles (
  session_key INTEGER PRIMARY KEY,
  doc_id      INTEGER NOT NULL
) STRICT;

CREATE VIRTUAL TABLE IF NOT EXISTS docs_fts USING fts5(
  text,
  content = '',
  contentless_delete = 1,
  detail = 'none',
  tokenize = 'trigram case_sensitive 1'
);

CREATE VIRTUAL TABLE IF NOT EXISTS cjk_fts USING fts5(
  grams,
  content = '',
  contentless_delete = 1,
  detail = 'none',
  tokenize = 'unicode61 remove_diacritics 0'
);

CREATE TABLE IF NOT EXISTS stored_sessions (
  session_key   INTEGER PRIMARY KEY,
  revision      TEXT,
  stored_count  INTEGER NOT NULL,
  prefix_hash   TEXT NOT NULL,
  header_hash   TEXT NOT NULL,
  indexed_count INTEGER NOT NULL,
  inherited     INTEGER NOT NULL,
  live_writer   TEXT
) STRICT;

CREATE TABLE IF NOT EXISTS writers (
  instance TEXT PRIMARY KEY,
  pid      INTEGER NOT NULL
) STRICT;
"#;

/// Whitelisted SQLite journal modes for the derived search database (`database.ts:36`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum SearchJournalMode {
    /// Write-ahead logging (`"wal"`, default).
    #[default]
    Wal,
    /// Rollback journal deleted after commit (`"delete"`).
    Delete,
    /// Rollback journal truncated to zero length (`"truncate"`).
    Truncate,
    /// Rollback journal header zeroed and persisted (`"persist"`).
    Persist,
}

impl SearchJournalMode {
    /// All 4 whitelisted journal modes in upstream order (`database.ts:36`).
    pub const ALL: [Self; 4] = [Self::Wal, Self::Delete, Self::Truncate, Self::Persist];

    /// Canonical lowercase wire string (`database.ts:36`).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Wal => "wal",
            Self::Delete => "delete",
            Self::Truncate => "truncate",
            Self::Persist => "persist",
        }
    }

    /// Exact SQLite `PRAGMA journal_mode` + `PRAGMA synchronous = NORMAL` statement (`database.ts:132`).
    pub const fn pragma_sql(self) -> &'static str {
        match self {
            Self::Wal => "PRAGMA journal_mode = WAL; PRAGMA synchronous = NORMAL;",
            Self::Delete => "PRAGMA journal_mode = DELETE; PRAGMA synchronous = NORMAL;",
            Self::Truncate => "PRAGMA journal_mode = TRUNCATE; PRAGMA synchronous = NORMAL;",
            Self::Persist => "PRAGMA journal_mode = PERSIST; PRAGMA synchronous = NORMAL;",
        }
    }

    /// Parse one whitelisted lowercase mode string (`database.ts:36`).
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

impl fmt::Display for SearchJournalMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for SearchJournalMode {
    type Err = HarnessError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s).ok_or_else(|| {
            HarnessError::new(
                ErrorCode::InvalidInput,
                "one of wal, delete, truncate, persist",
                format!("raw_len={}", s.len()),
                "harness-session-search-sqlite::database::SearchJournalMode::from_str (database.ts:36)",
                "use one of wal, delete, truncate, or persist",
            )
        })
    }
}

/// Explicit SQLite database target (`database.ts:84-90`, `index.ts:51,600`).
///
/// Separates `:memory:` from on-disk paths without reading `env`, `cwd`, or
/// home directories. `Debug` never prints filesystem paths.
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

/// Field switches and byte caps controlling what text enters the index
/// (`extract.ts:11-22`, `index.ts:175-179`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExtractionConfig {
    /// Whether assistant reasoning (`thinking`) is indexed (default `true`).
    pub index_thinking: bool,
    /// Whether tool result text (`tool-result`) is indexed (default `false`).
    pub index_tool_results: bool,
    /// Maximum UTF-8 bytes kept per `tool-call` document (`0` keeps all; default 1 MiB).
    pub max_tool_call_bytes: usize,
    /// Maximum UTF-8 bytes kept per `tool-result` document (`0` keeps all; default 4 KiB).
    pub max_tool_result_bytes: usize,
    /// Maximum UTF-8 bytes kept per prompt, response, or thinking document (`0` keeps all; default 1 MiB).
    pub max_message_bytes: usize,
}

impl Default for ExtractionConfig {
    fn default() -> Self {
        Self {
            index_thinking: true,
            index_tool_results: false,
            max_tool_call_bytes: DEFAULT_MAX_TOOL_CALL_BYTES,
            max_tool_result_bytes: DEFAULT_MAX_TOOL_RESULT_BYTES,
            max_message_bytes: DEFAULT_MAX_MESSAGE_BYTES,
        }
    }
}

impl ExtractionConfig {
    /// Maximum UTF-8 bytes kept for one field (`0` disables field-level truncation; `extract.ts:75-100`).
    pub const fn max_bytes_for(self, field: SessionSearchField) -> usize {
        match field {
            SessionSearchField::Title => 0,
            SessionSearchField::Prompt
            | SessionSearchField::Response
            | SessionSearchField::Thinking => self.max_message_bytes,
            SessionSearchField::ToolCall => self.max_tool_call_bytes,
            SessionSearchField::ToolResult => self.max_tool_result_bytes,
        }
    }

    /// Canonical `search_meta.options_key` string (`index.ts:510`).
    ///
    /// Changes whenever text-fold version or extraction settings change,
    /// triggering `rebuild_derived_tables` on reopen.
    pub fn options_key(self) -> String {
        format!(
            "[\"{TEXT_FOLD_VERSION}\",{{\"indexThinking\":{},\"indexToolResults\":{},\"maxToolCallBytes\":{},\"maxToolResultBytes\":{},\"maxMessageBytes\":{}}},{COMPRESS_DOC_BYTES_PLAIN}]",
            self.index_thinking,
            self.index_tool_results,
            self.max_tool_call_bytes,
            self.max_tool_result_bytes,
            self.max_message_bytes,
        )
    }
}

/// Explicit configuration for [`crate::SqliteSessionSearch`] (`index.ts:47-127,175-210`).
///
/// Neither `env` nor `cwd` is read for defaults. `Debug` never prints full
/// filesystem paths.
#[derive(Clone, PartialEq)]
pub struct SqliteSessionSearchConfig {
    /// Target database location (explicit file path or `:memory:`).
    pub target: SqliteDatabaseTarget,
    /// Store identity tag recorded in `search_meta.source_tag` (`index.ts:518-524`).
    pub source_tag: String,
    /// Whitelisted SQLite `PRAGMA journal_mode` (`SearchJournalMode::Wal` default).
    pub journal_mode: SearchJournalMode,
    /// Field extraction switches and per-field UTF-8 byte caps.
    pub extraction: ExtractionConfig,
    /// Fields searched when a query omits `fields`.
    pub default_fields: Vec<SessionSearchField>,
    /// Relative ranking weights per field (`searcher.ts:27-40`).
    pub weights: SearchWeights,
    /// Hits returned when a query omits `limit` (default `20`).
    pub default_limit: usize,
    /// Largest accepted `limit` (default `100`, max `1000`).
    pub max_limit: usize,
    /// Excerpt length in Unicode code points (default `160`, range `16..=4096`).
    pub snippet_chars: usize,
    /// Texts verified per window of a short non-CJK scan (default `1024`).
    pub candidate_window: usize,
    /// Newest candidate texts ranked together per postings pass (default `4096`).
    pub candidate_limit: usize,
    /// Maximum candidate texts verified in one cross-session search (default `65536`).
    pub candidate_depth: usize,
    /// SQLite busy timeout in milliseconds (default `5000`, max `60000`).
    pub busy_timeout_ms: u32,
}

impl fmt::Debug for SqliteSessionSearchConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SqliteSessionSearchConfig")
            .field("target", &self.target)
            .field("source_tag_len", &self.source_tag.len())
            .field("journal_mode", &self.journal_mode)
            .field("extraction", &self.extraction)
            .field("default_fields", &self.default_fields)
            .field("weights", &self.weights)
            .field("default_limit", &self.default_limit)
            .field("max_limit", &self.max_limit)
            .field("snippet_chars", &self.snippet_chars)
            .field("candidate_window", &self.candidate_window)
            .field("candidate_limit", &self.candidate_limit)
            .field("candidate_depth", &self.candidate_depth)
            .field("busy_timeout_ms", &self.busy_timeout_ms)
            .finish()
    }
}

impl SqliteSessionSearchConfig {
    /// Construct a config targeting an explicit on-disk database file with
    /// upstream defaults (`index.ts:175-210`).
    pub fn file(path: impl Into<PathBuf>) -> Result<Self, SessionSearchError> {
        let path = path.into();
        const LOC: &str =
            "harness-session-search-sqlite::database::SqliteSessionSearchConfig::file (index.ts:49-53)";
        validate_file_path(&path, LOC)?;
        Ok(Self::with_target(SqliteDatabaseTarget::File(path)))
    }

    /// Construct a config targeting an in-process `:memory:` database with
    /// upstream defaults (`index.ts:51`).
    pub fn in_memory() -> Self {
        Self::with_target(SqliteDatabaseTarget::Memory)
    }

    /// Project an upstream `Config.indexPath` value (`":memory:"` ->
    /// [`SqliteDatabaseTarget::Memory`], otherwise a validated file path).
    pub fn from_path(path: impl Into<PathBuf>) -> Result<Self, SessionSearchError> {
        let path = path.into();
        if path.as_os_str() == IN_MEMORY_PATH {
            return Ok(Self::in_memory());
        }
        Self::file(path)
    }

    fn with_target(target: SqliteDatabaseTarget) -> Self {
        Self {
            target,
            source_tag: "default".to_owned(),
            journal_mode: SearchJournalMode::Wal,
            extraction: ExtractionConfig::default(),
            default_fields: vec![
                SessionSearchField::Title,
                SessionSearchField::Prompt,
                SessionSearchField::Response,
                SessionSearchField::Thinking,
                SessionSearchField::ToolCall,
            ],
            weights: SearchWeights::default(),
            default_limit: DEFAULT_SEARCH_LIMIT,
            max_limit: DEFAULT_MAX_LIMIT,
            snippet_chars: DEFAULT_SNIPPET_CHARS,
            candidate_window: DEFAULT_CANDIDATE_WINDOW,
            candidate_limit: DEFAULT_CANDIDATE_LIMIT,
            candidate_depth: DEFAULT_CANDIDATE_DEPTH,
            busy_timeout_ms: DEFAULT_BUSY_TIMEOUT_MS,
        }
    }

    /// Override the `search_meta.source_tag` identity string (`index.ts:518-524`).
    pub fn with_source_tag(mut self, tag: impl Into<String>) -> Self {
        self.source_tag = tag.into();
        self
    }

    /// Override the whitelisted SQLite `PRAGMA journal_mode` (`index.ts:55`).
    pub fn with_journal_mode(mut self, journal_mode: SearchJournalMode) -> Self {
        self.journal_mode = journal_mode;
        self
    }

    /// Override the field extraction switches and UTF-8 byte caps (`index.ts:57-65`).
    pub fn with_extraction(mut self, extraction: ExtractionConfig) -> Self {
        self.extraction = extraction;
        self
    }

    /// Override whether `thinking` is indexed (`index.ts:57`).
    pub fn with_index_thinking(mut self, enabled: bool) -> Self {
        self.extraction.index_thinking = enabled;
        self
    }

    /// Override whether `tool-result` is indexed (`index.ts:59`).
    pub fn with_index_tool_results(mut self, enabled: bool) -> Self {
        self.extraction.index_tool_results = enabled;
        self
    }

    /// Override default searched fields (`index.ts:70`).
    pub fn with_default_fields(mut self, fields: Vec<SessionSearchField>) -> Self {
        self.default_fields = fields;
        self
    }

    /// Override relative field ranking weights (`index.ts:72`).
    pub fn with_weights(mut self, weights: SearchWeights) -> Self {
        self.weights = weights;
        self
    }

    /// Override default result limit (`index.ts:74`).
    pub fn with_default_limit(mut self, default_limit: usize) -> Self {
        self.default_limit = default_limit;
        self
    }

    /// Override maximum accepted result limit (`index.ts:76`).
    pub fn with_max_limit(mut self, max_limit: usize) -> Self {
        self.max_limit = max_limit;
        self
    }

    /// Override excerpt length in Unicode code points (`index.ts:78`).
    pub fn with_snippet_chars(mut self, snippet_chars: usize) -> Self {
        self.snippet_chars = snippet_chars;
        self
    }

    /// Override short-query recency scan window size (`index.ts:80`).
    pub fn with_candidate_window(mut self, window: usize) -> Self {
        self.candidate_window = window;
        self
    }

    /// Override postings verification batch size (`index.ts:82`).
    pub fn with_candidate_limit(mut self, limit: usize) -> Self {
        self.candidate_limit = limit;
        self
    }

    /// Override maximum candidates verified per cross-session search (`index.ts:87`).
    pub fn with_candidate_depth(mut self, depth: usize) -> Self {
        self.candidate_depth = depth;
        self
    }

    /// Override SQLite `PRAGMA busy_timeout` in milliseconds (`index.ts:126`).
    pub fn with_busy_timeout_ms(mut self, busy_timeout_ms: u32) -> Self {
        self.busy_timeout_ms = busy_timeout_ms;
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

    /// Validate all configuration invariants and return the resolved runtime
    /// configuration (`index.ts:582-625`).
    pub(crate) fn resolve(&self) -> Result<ResolvedConfig, SessionSearchError> {
        const LOC: &str =
            "harness-session-search-sqlite::database::SqliteSessionSearchConfig::resolve (index.ts:582-625)";
        if let SqliteDatabaseTarget::File(path) = &self.target {
            validate_file_path(path, LOC)?;
        }
        if self.source_tag.is_empty()
            || self.source_tag.len() > MAX_SOURCE_TAG_BYTES
            || self.source_tag.contains('\0')
        {
            return Err(invalid_config(
                "session-search-sqlite source_tag must be 1..=512 non-NUL UTF-8 bytes",
                format!("1..={MAX_SOURCE_TAG_BYTES} non-NUL bytes"),
                format!("source_tag_len={}", self.source_tag.len()),
                LOC,
                "configure a non-empty bounded source_tag without NUL bytes",
            ));
        }

        validate_weights(self.weights, LOC)?;

        let indexed_fields: Vec<SessionSearchField> = SESSION_SEARCH_FIELDS
            .iter()
            .copied()
            .filter(|&field| {
                (field != SessionSearchField::Thinking || self.extraction.index_thinking)
                    && (field != SessionSearchField::ToolResult || self.extraction.index_tool_results)
            })
            .collect();
        let indexed_set: HashSet<SessionSearchField> = indexed_fields.iter().copied().collect();
        let requested_defaults: HashSet<SessionSearchField> =
            self.default_fields.iter().copied().collect();
        let default_fields: Vec<SessionSearchField> = SESSION_SEARCH_FIELDS
            .iter()
            .copied()
            .filter(|f| requested_defaults.contains(f) && indexed_set.contains(f))
            .collect();

        if default_fields.is_empty() {
            return Err(invalid_config(
                "session-search-sqlite defaultFields selects no indexed field",
                "at least one indexed field in default_fields",
                "empty effective default_fields",
                LOC,
                "include at least one indexed SessionSearchField in default_fields",
            ));
        }
        if self.max_limit == 0 || self.max_limit > MAX_ALLOWED_LIMIT {
            return Err(invalid_config(
                format!("session-search-sqlite maxLimit must be in 1..={MAX_ALLOWED_LIMIT}"),
                format!("1..={MAX_ALLOWED_LIMIT}"),
                format!("{}", self.max_limit),
                LOC,
                "set max_limit between 1 and 1000",
            ));
        }
        if self.default_limit == 0 || self.default_limit > self.max_limit {
            return Err(invalid_config(
                "session-search-sqlite defaultLimit exceeds maxLimit or is zero",
                format!("1..={}", self.max_limit),
                format!("{}", self.default_limit),
                LOC,
                "set default_limit in 1..=max_limit",
            ));
        }
        if !(MIN_SNIPPET_CHARS..=MAX_SNIPPET_CHARS).contains(&self.snippet_chars) {
            return Err(invalid_config(
                format!(
                    "session-search-sqlite snippetChars must be in {MIN_SNIPPET_CHARS}..={MAX_SNIPPET_CHARS}"
                ),
                format!("{MIN_SNIPPET_CHARS}..={MAX_SNIPPET_CHARS}"),
                format!("{}", self.snippet_chars),
                LOC,
                "set snippet_chars between 16 and 4096",
            ));
        }
        if self.candidate_window == 0 || self.candidate_window > MAX_CANDIDATE_WINDOW {
            return Err(invalid_config(
                format!(
                    "session-search-sqlite candidateWindow must be in 1..={MAX_CANDIDATE_WINDOW}"
                ),
                format!("1..={MAX_CANDIDATE_WINDOW}"),
                format!("{}", self.candidate_window),
                LOC,
                "set candidate_window in 1..=1_000_000",
            ));
        }
        if self.candidate_limit == 0 || self.candidate_limit > MAX_CANDIDATE_LIMIT {
            return Err(invalid_config(
                format!(
                    "session-search-sqlite candidateLimit must be in 1..={MAX_CANDIDATE_LIMIT}"
                ),
                format!("1..={MAX_CANDIDATE_LIMIT}"),
                format!("{}", self.candidate_limit),
                LOC,
                "set candidate_limit in 1..=10_000_000",
            ));
        }
        if self.candidate_depth == 0 || self.candidate_depth > MAX_CANDIDATE_DEPTH {
            return Err(invalid_config(
                format!(
                    "session-search-sqlite candidateDepth must be in 1..={MAX_CANDIDATE_DEPTH}"
                ),
                format!("1..={MAX_CANDIDATE_DEPTH}"),
                format!("{}", self.candidate_depth),
                LOC,
                "set candidate_depth in 1..=10_000_000",
            ));
        }
        if self.candidate_limit > self.candidate_depth {
            return Err(invalid_config(
                "session-search-sqlite candidateLimit exceeds candidateDepth",
                format!("candidate_limit <= {}", self.candidate_depth),
                format!("candidate_limit={}", self.candidate_limit),
                LOC,
                "set candidate_limit <= candidate_depth",
            ));
        }
        if self.busy_timeout_ms > MAX_BUSY_TIMEOUT_MS {
            return Err(invalid_config(
                format!(
                    "session-search-sqlite busyTimeoutMs exceeds {MAX_BUSY_TIMEOUT_MS}"
                ),
                format!("0..={MAX_BUSY_TIMEOUT_MS}"),
                format!("{}", self.busy_timeout_ms),
                LOC,
                "set busy_timeout_ms in 0..=60_000",
            ));
        }

        let options_key = self.extraction.options_key();
        Ok(ResolvedConfig {
            target: self.target.clone(),
            source_tag: self.source_tag.clone(),
            journal_mode: self.journal_mode,
            extraction: self.extraction,
            indexed_fields,
            default_fields,
            weights: self.weights,
            default_limit: self.default_limit,
            max_limit: self.max_limit,
            snippet_chars: self.snippet_chars,
            candidate_window: self.candidate_window,
            candidate_limit: self.candidate_limit,
            candidate_depth: self.candidate_depth,
            busy_timeout_ms: self.busy_timeout_ms,
            options_key,
        })
    }
}

#[derive(Clone)]
pub(crate) struct ResolvedConfig {
    pub(crate) target: SqliteDatabaseTarget,
    pub(crate) source_tag: String,
    pub(crate) journal_mode: SearchJournalMode,
    pub(crate) extraction: ExtractionConfig,
    pub(crate) indexed_fields: Vec<SessionSearchField>,
    pub(crate) default_fields: Vec<SessionSearchField>,
    pub(crate) weights: SearchWeights,
    pub(crate) default_limit: usize,
    pub(crate) max_limit: usize,
    pub(crate) snippet_chars: usize,
    pub(crate) candidate_window: usize,
    pub(crate) candidate_limit: usize,
    pub(crate) candidate_depth: usize,
    pub(crate) busy_timeout_ms: u32,
    pub(crate) options_key: String,
}

impl ResolvedConfig {
    pub(crate) fn plan_config(&self) -> SearchQueryPlanConfig {
        SearchQueryPlanConfig {
            indexed_fields: self.indexed_fields.clone(),
            default_fields: self.default_fields.clone(),
            default_limit: self.default_limit,
            max_limit: self.max_limit,
        }
    }
}

fn validate_weights(weights: SearchWeights, location: &'static str) -> Result<(), SessionSearchError> {
    let entries = [
        ("title", weights.title),
        ("prompt", weights.prompt),
        ("response", weights.response),
        ("thinking", weights.thinking),
        ("tool_call", weights.tool_call),
        ("tool_result", weights.tool_result),
    ];
    for (name, val) in entries {
        if !val.is_finite() || val < 0.0 {
            return Err(invalid_config(
                format!("session-search-sqlite weight `{name}` must be finite and non-negative"),
                "finite f64 >= 0.0",
                format!("{val}"),
                location,
                "configure finite non-negative weights for every field",
            ));
        }
    }
    Ok(())
}

fn validate_file_path(path: &Path, location: &'static str) -> Result<(), SessionSearchError> {
    let os_bytes = path.as_os_str().as_encoded_bytes();
    if os_bytes.is_empty() {
        return Err(invalid_config(
            "session-search-sqlite indexPath must not be blank",
            "non-empty path",
            "path_bytes=0",
            location,
            "supply an explicit non-empty SQLite derived-index path",
        ));
    }
    if os_bytes.len() > MAX_PATH_BYTES {
        return Err(invalid_config(
            format!("session-search-sqlite indexPath exceeds {MAX_PATH_BYTES}-byte limit"),
            format!("<= {MAX_PATH_BYTES} bytes"),
            format!("path_bytes={}", os_bytes.len()),
            location,
            "shorten the SQLite derived-index path within MAX_PATH_BYTES",
        ));
    }
    if os_bytes.contains(&0) {
        return Err(invalid_config(
            "session-search-sqlite indexPath must not contain NUL bytes",
            "path without NUL",
            "path contains NUL",
            location,
            "remove NUL bytes from indexPath",
        ));
    }
    if let Some(as_str) = path.to_str() {
        if as_str.trim().is_empty() {
            return Err(invalid_config(
                "session-search-sqlite indexPath must not be whitespace-only",
                "non-blank path",
                format!("path_bytes={}", os_bytes.len()),
                location,
                "supply a non-blank SQLite derived-index path",
            ));
        }
    }
    if path.as_os_str() == IN_MEMORY_PATH {
        return Err(invalid_config(
            "on-disk file path must not be ':memory:'",
            "filesystem path",
            "':memory:'",
            location,
            "use SqliteSessionSearchConfig::in_memory() or from_path(\":memory:\")",
        ));
    }
    Ok(())
}

/// Exclusively create a missing database file with owner-only (`0o600`)
/// permissions on Unix (`O_CREAT | O_EXCL`); existing files keep their modes
/// (`database.ts:59-62`, M2-100 acceptance).
fn create_owner_only_file(path: &Path, location: &'static str) -> Result<(), SessionSearchError> {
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
            "create index database file",
            &err,
            location,
            "ensure the parent directory is writable and the database path is unobstructed",
        )),
    }
}

/// Quote a SQLite identifier safely (`database.ts:68-70`).
pub(crate) fn quote_identifier(name: &str) -> Result<String, SessionSearchError> {
    const LOC: &str =
        "harness-session-search-sqlite::database::quote_identifier (database.ts:68-70)";
    if name.is_empty() || name.contains('\0') {
        return Err(index_failed(
            "SQLite identifier is empty or contains NUL",
            "non-empty identifier without NUL",
            format!("identifier_len={}", name.len()),
            LOC,
            "verify sqlite_master table names are valid",
        ));
    }
    let mut out = String::with_capacity(name.len().saturating_add(4));
    out.push('"');
    for ch in name.chars() {
        if ch == '"' {
            out.push_str("\"\"");
        } else {
            out.push(ch);
        }
    }
    out.push('"');
    Ok(out)
}

/// Open, validate, optionally reset, and initialize the derived search SQLite
/// database (`database.ts:80-143`).
///
/// Closes the SQLite connection on any validation or schema initialization
/// error before returning `Err`.
pub(crate) fn open_search_database(
    config: &ResolvedConfig,
) -> Result<Connection, SessionSearchError> {
    const LOC: &str =
        "harness-session-search-sqlite::database::open_search_database (database.ts:80-143)";

    // SQLITE_OPEN_URI is intentionally omitted so arbitrary paths are never
    // interpreted as SQLite URIs.
    let flags = OpenFlags::SQLITE_OPEN_READ_WRITE
        | OpenFlags::SQLITE_OPEN_CREATE
        | OpenFlags::SQLITE_OPEN_NO_MUTEX;

    let conn = match &config.target {
        SqliteDatabaseTarget::Memory => Connection::open_in_memory_with_flags(flags).map_err(
            |err| {
                sqlite_index_error(
                    "open in-memory search database",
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
                            "create index parent directory",
                            &err,
                            LOC,
                            "ensure the database parent directory path is writable",
                        )
                    })?;
                }
            }
            create_owner_only_file(path, LOC)?;
            Connection::open_with_flags(path, flags).map_err(|err| {
                sqlite_index_error(
                    "open index database file",
                    &err,
                    LOC,
                    "ensure the target path is a readable and writable SQLite database file",
                )
            })?
        }
    };

    match configure_search_database(&conn, config) {
        Ok(()) => Ok(conn),
        Err(err) => {
            let _ = conn.close();
            Err(err)
        }
    }
}

fn configure_search_database(
    conn: &Connection,
    config: &ResolvedConfig,
) -> Result<(), SessionSearchError> {
    const LOC: &str =
        "harness-session-search-sqlite::database::configure_search_database (database.ts:91-135)";

    conn.execute_batch(&format!("PRAGMA busy_timeout = {};", config.busy_timeout_ms))
        .map_err(|err| {
            sqlite_index_error(
                "configure PRAGMA busy_timeout",
                &err,
                LOC,
                "verify SQLite connection is valid",
            )
        })?;

    // Inspect database identity before issuing any mutating pragmas so foreign
    // or unrecognized databases are never modified on disk.
    let pre_app_id = read_application_id(conn, LOC)?;
    let pre_tables = list_user_tables(conn)?;
    validate_database_ownership(pre_app_id, &pre_tables, LOC)?;

    // SQLite accepts page_size and auto_vacuum only before the first table exists
    // (`database.ts:92-93`).
    if pre_app_id == 0 && pre_tables.is_empty() {
        conn.execute_batch("PRAGMA page_size = 16384; PRAGMA auto_vacuum = INCREMENTAL;")
            .map_err(|err| {
                sqlite_index_error(
                    "configure PRAGMA page_size and auto_vacuum",
                    &err,
                    LOC,
                    "ensure the new search database file is writable",
                )
            })?;
    }

    transaction(conn, || {
        let app_id = read_application_id(conn, LOC)?;
        let version = read_user_version(conn, LOC)?;
        let tables = list_user_tables(conn)?;
        validate_database_ownership(app_id, &tables, LOC)?;

        if app_id == SESSION_SEARCH_SQLITE_APPLICATION_ID
            && version != SESSION_SEARCH_SQLITE_SCHEMA_VERSION
        {
            if tables.iter().any(|name| name == "writers") {
                assert_no_writers(conn)?;
            }
            reset_derived_tables(conn)?;
        }

        if app_id != SESSION_SEARCH_SQLITE_APPLICATION_ID
            || version != SESSION_SEARCH_SQLITE_SCHEMA_VERSION
        {
            // Create all schema.sql tables first, then stamp application_id and
            // user_version = 2 last so an interrupted creation never looks valid.
            conn.execute_batch(SCHEMA_SQL).map_err(|err| {
                sqlite_index_error(
                    "initialize session-search schema",
                    &err,
                    LOC,
                    "ensure SQLite FTS5 trigram/unicode61 support is available and database is writable",
                )
            })?;
            stamp_identity_and_version(conn, LOC)?;
        }
        Ok(())
    })?;

    conn.execute_batch(config.journal_mode.pragma_sql())
        .map_err(|err| {
            sqlite_index_error(
                "configure PRAGMA journal_mode",
                &err,
                LOC,
                "choose a whitelisted journal_mode supported by the filesystem",
            )
        })?;

    conn.execute_batch(&format!(
        "PRAGMA journal_size_limit = {INDEX_JOURNAL_LIMIT_BYTES}; PRAGMA wal_autocheckpoint = {INDEX_WAL_AUTOCHECKPOINT_PAGES};"
    ))
    .map_err(|err| {
        sqlite_index_error(
            "configure journal_size_limit and wal_autocheckpoint",
            &err,
            LOC,
            "ensure the search database is writable",
        )
    })?;

    Ok(())
}

fn validate_database_ownership(
    app_id: u32,
    tables: &[String],
    location: &'static str,
) -> Result<(), SessionSearchError> {
    if app_id != 0 && app_id != SESSION_SEARCH_SQLITE_APPLICATION_ID {
        return Err(index_failed(
            "session-search index belongs to another SQLite application",
            format!("application_id=0 or 0x{SESSION_SEARCH_SQLITE_APPLICATION_ID:08x}"),
            format!("application_id=0x{app_id:08x}"),
            location,
            "point harness-session-search-sqlite at a dedicated derived index file rather than another application's SQLite database",
        ));
    }
    if app_id == 0 && !tables.is_empty() {
        return Err(index_failed(
            "session-search index contains unrecognized non-empty tables",
            "empty SQLite database or DSHS-stamped index",
            format!("application_id=0, table_count={}", tables.len()),
            location,
            "point harness-session-search-sqlite at an empty file or an existing DSHS derived index",
        ));
    }
    if app_id == SESSION_SEARCH_SQLITE_APPLICATION_ID {
        let owned: HashSet<&str> = OWNED_TABLES.iter().copied().collect();
        let unknown_count = tables
            .iter()
            .filter(|name| !owned.contains(name.as_str()))
            .count();
        if unknown_count > 0 {
            return Err(index_failed(
                "session-search index contains unrecognized foreign tables",
                "only DSHS schema.sql tables",
                format!("unknown_table_count={unknown_count}"),
                location,
                "remove foreign tables or select a dedicated derived index file",
            ));
        }
    }
    Ok(())
}

fn stamp_identity_and_version(
    conn: &Connection,
    location: &'static str,
) -> Result<(), SessionSearchError> {
    conn.execute_batch(&format!(
        "PRAGMA application_id = {SESSION_SEARCH_SQLITE_APPLICATION_ID}; PRAGMA user_version = {SESSION_SEARCH_SQLITE_SCHEMA_VERSION};"
    ))
    .map_err(|err| {
        sqlite_index_error(
            "stamp application_id and user_version",
            &err,
            location,
            "ensure the derived search database is writable",
        )
    })
}

fn read_application_id(conn: &Connection, location: &'static str) -> Result<u32, SessionSearchError> {
    let raw: i64 = conn
        .query_row("PRAGMA application_id", [], |row| row.get(0))
        .map_err(|err| {
            sqlite_index_error(
                "read PRAGMA application_id",
                &err,
                location,
                "verify the target file is a valid SQLite database",
            )
        })?;
    Ok(normalize_application_id(raw))
}

fn read_user_version(conn: &Connection, location: &'static str) -> Result<i64, SessionSearchError> {
    conn.query_row("PRAGMA user_version", [], |row| row.get(0))
        .map_err(|err| {
            sqlite_index_error(
                "read PRAGMA user_version",
                &err,
                location,
                "verify the target file is a valid SQLite database",
            )
        })
}

fn normalize_application_id(raw: i64) -> u32 {
    if raw == 0 {
        return 0;
    }
    if let Ok(v) = u32::try_from(raw) {
        return v;
    }
    // Preserve 32-bit bit pattern for negative foreign application_ids.
    let bits = (raw as i32) as u32;
    if bits == 0 {
        1
    } else {
        bits
    }
}

pub(crate) fn list_user_tables(conn: &Connection) -> Result<Vec<String>, SessionSearchError> {
    const LOC: &str =
        "harness-session-search-sqlite::database::list_user_tables (database.ts:64-66)";
    let mut stmt = conn
        .prepare(
            "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT GLOB 'sqlite_*' ORDER BY name",
        )
        .map_err(|err| {
            sqlite_index_error(
                "prepare sqlite_master table listing",
                &err,
                LOC,
                "verify sqlite_master is readable",
            )
        })?;
    let rows = stmt
        .query_map([], |row| row.get::<_, String>(0))
        .map_err(|err| {
            sqlite_index_error(
                "query sqlite_master tables",
                &err,
                LOC,
                "verify sqlite_master is readable",
            )
        })?;
    let mut tables = Vec::new();
    for item in rows {
        let name = item.map_err(|err| {
            sqlite_index_error(
                "read sqlite_master table name",
                &err,
                LOC,
                "verify sqlite_master rows are valid text",
            )
        })?;
        if tables.len() >= MAX_USER_TABLES {
            return Err(index_failed(
                format!("user table list exceeds {MAX_USER_TABLES} limit"),
                format!("<= {MAX_USER_TABLES} user tables"),
                format!(">= {MAX_USER_TABLES} user tables"),
                LOC,
                "point harness-session-search-sqlite at a dedicated derived index file",
            ));
        }
        tables.push(name);
    }
    Ok(tables)
}

/// Run one write transaction (`BEGIN IMMEDIATE` / `COMMIT`, best-effort
/// `ROLLBACK` on error) (`database.ts:161-172`).
pub(crate) fn transaction<T>(
    conn: &Connection,
    body: impl FnOnce() -> Result<T, SessionSearchError>,
) -> Result<T, SessionSearchError> {
    const LOC: &str =
        "harness-session-search-sqlite::database::transaction (database.ts:161-172)";
    conn.execute_batch("BEGIN IMMEDIATE").map_err(|err| {
        sqlite_index_error(
            "begin write transaction",
            &err,
            LOC,
            "ensure the derived search database is writable and not locked",
        )
    })?;
    match body() {
        Ok(value) => {
            if let Err(err) = conn.execute_batch("COMMIT") {
                let _ = conn.execute_batch("ROLLBACK");
                return Err(sqlite_index_error(
                    "commit write transaction",
                    &err,
                    LOC,
                    "ensure the derived search database is writable",
                ));
            }
            Ok(value)
        }
        Err(err) => {
            let _ = conn.execute_batch("ROLLBACK");
            Err(err)
        }
    }
}

/// Drop and recreate all derived tables in place when `search_meta` changes
/// (`database.ts:201-206`). Must be called inside a transaction.
pub(crate) fn rebuild_derived_tables(conn: &Connection) -> Result<(), SessionSearchError> {
    const LOC: &str =
        "harness-session-search-sqlite::database::rebuild_derived_tables (database.ts:201-206)";
    assert_no_writers(conn)?;
    reset_derived_tables(conn)?;
    conn.execute_batch(SCHEMA_SQL).map_err(|err| {
        sqlite_index_error(
            "recreate session-search schema",
            &err,
            LOC,
            "ensure the derived search database is writable",
        )
    })?;
    stamp_identity_and_version(conn, LOC)
}

/// Drop virtual tables first (removing their FTS5 shadow tables), then every
/// remaining user table (`database.ts:219-225`).
pub(crate) fn reset_derived_tables(conn: &Connection) -> Result<(), SessionSearchError> {
    const LOC: &str =
        "harness-session-search-sqlite::database::reset_derived_tables (database.ts:219-225)";
    for vtab in ["docs_fts", "cjk_fts"] {
        conn.execute_batch(&format!("DROP TABLE IF EXISTS {vtab}"))
            .map_err(|err| {
                sqlite_index_error(
                    "drop FTS5 virtual table during reset",
                    &err,
                    LOC,
                    "ensure the derived search database is writable",
                )
            })?;
    }
    for name in list_user_tables(conn)? {
        let quoted = quote_identifier(&name)?;
        conn.execute_batch(&format!("DROP TABLE IF EXISTS {quoted}"))
            .map_err(|err| {
                sqlite_index_error(
                    "drop derived table during reset",
                    &err,
                    LOC,
                    "ensure the derived search database is writable",
                )
            })?;
    }
    Ok(())
}

/// Refuse rebuilding an index while another live process holds a row in
/// `writers` (`database.ts:209-217`).
pub(crate) fn assert_no_writers(conn: &Connection) -> Result<(), SessionSearchError> {
    const LOC: &str =
        "harness-session-search-sqlite::database::assert_no_writers (database.ts:209-217)";
    let mut stmt = conn
        .prepare("SELECT DISTINCT pid FROM writers")
        .map_err(|err| {
            sqlite_index_error(
                "prepare writer pid query",
                &err,
                LOC,
                "verify writers table exists",
            )
        })?;
    let rows = stmt
        .query_map([], |row| row.get::<_, i64>(0))
        .map_err(|err| {
            sqlite_index_error(
                "query active writer pids",
                &err,
                LOC,
                "verify writers table is readable",
            )
        })?;
    for item in rows {
        let pid = item.map_err(|err| {
            sqlite_index_error(
                "read writer pid",
                &err,
                LOC,
                "verify writers.pid is an integer",
            )
        })?;
        if process_runs(pid) {
            return Err(index_failed(
                "another provider is using this index with a different store or extraction configuration",
                "no active writer holding this index",
                "active writer process detected",
                LOC,
                "stop the other provider or select another indexPath",
            ));
        }
    }
    Ok(())
}

/// Check whether a recorded writer PID still runs on this host without `unsafe`
/// (`database.ts:233-240`, Linux `/proc/<pid>` probe matching `harness-host-fs`).
pub(crate) fn process_runs(pid: i64) -> bool {
    let Ok(pid_u32) = u32::try_from(pid) else {
        return false;
    };
    if pid_u32 == 0 {
        return false;
    }
    if pid_u32 == std::process::id() {
        return true;
    }
    #[cfg(target_os = "linux")]
    {
        if std::fs::symlink_metadata("/proc/self").is_err() {
            return true;
        }
        let entry = format!("/proc/{pid_u32}");
        match std::fs::symlink_metadata(&entry) {
            Ok(_) => true,
            Err(err) => err.kind() != ErrorKind::NotFound,
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        // Conservative on non-Linux without unsafe kill(pid, 0): assume alive.
        true
    }
}

/// Reclaim up to [`RECLAIM_PAGES_PER_PASS`] free pages when free pages meet
/// both [`RECLAIM_MIN_FREE_PAGES`] and `1 / RECLAIM_MIN_FREE_SHARE` of total
/// pages (`database.ts:183-193`). Must be called outside a transaction.
pub(crate) fn reclaim_free_pages(conn: &Connection) -> Result<bool, SessionSearchError> {
    const LOC: &str =
        "harness-session-search-sqlite::database::reclaim_free_pages (database.ts:183-193)";
    if !is_reclaimable(conn, LOC)? {
        return Ok(false);
    }
    conn.execute_batch(&format!(
        "PRAGMA incremental_vacuum({RECLAIM_PAGES_PER_PASS});"
    ))
    .map_err(|err| {
        sqlite_index_error(
            "run PRAGMA incremental_vacuum",
            &err,
            LOC,
            "call reclaim_free_pages outside an active transaction",
        )
    })?;
    is_reclaimable(conn, LOC)
}

fn is_reclaimable(conn: &Connection, location: &'static str) -> Result<bool, SessionSearchError> {
    let free: i64 = conn
        .query_row("PRAGMA freelist_count", [], |row| row.get(0))
        .map_err(|err| {
            sqlite_index_error(
                "read PRAGMA freelist_count",
                &err,
                location,
                "verify database is readable",
            )
        })?;
    let pages: i64 = conn
        .query_row("PRAGMA page_count", [], |row| row.get(0))
        .map_err(|err| {
            sqlite_index_error(
                "read PRAGMA page_count",
                &err,
                location,
                "verify database is readable",
            )
        })?;
    Ok(free >= RECLAIM_MIN_FREE_PAGES
        && free.saturating_mul(RECLAIM_MIN_FREE_SHARE) >= pages)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn journal_mode_whitelist_roundtrip_and_rejects_unknown() {
        for mode in SearchJournalMode::ALL {
            assert_eq!(SearchJournalMode::parse(mode.as_str()), Some(mode));
            assert_eq!(mode.to_string().parse::<SearchJournalMode>().ok(), Some(mode));
            assert!(mode.pragma_sql().contains("PRAGMA journal_mode ="));
        }
        assert_eq!(SearchJournalMode::parse("memory"), None);
        assert_eq!(SearchJournalMode::parse("off"), None);
        assert!("invalid".parse::<SearchJournalMode>().is_err());
    }

    #[test]
    fn config_debug_redacts_file_path_and_source_tag() {
        let cfg = SqliteSessionSearchConfig::file("/secret/home/user/search.sqlite")
            .unwrap()
            .with_source_tag("secret-store-tag-999");
        let dbg = format!("{cfg:?}");
        assert!(!dbg.contains("/secret/home/user/search.sqlite"));
        assert!(!dbg.contains("secret-store-tag-999"));
        assert!(dbg.contains("path_bytes"));
        assert!(dbg.contains("source_tag_len"));
    }

    #[test]
    fn config_validation_rejects_invalid_bounds() {
        assert!(SqliteSessionSearchConfig::file("").is_err());
        assert!(SqliteSessionSearchConfig::file("   ").is_err());
        assert!(SqliteSessionSearchConfig::file(":memory:").is_err());
        assert!(SqliteSessionSearchConfig::from_path(":memory:").is_ok());

        let bad_fields = SqliteSessionSearchConfig::in_memory()
            .with_default_fields(vec![SessionSearchField::ToolResult]);
        assert!(bad_fields.resolve().is_err());

        let bad_limits = SqliteSessionSearchConfig::in_memory()
            .with_default_limit(50)
            .with_max_limit(20);
        assert!(bad_limits.resolve().is_err());

        let bad_depth = SqliteSessionSearchConfig::in_memory()
            .with_candidate_limit(100)
            .with_candidate_depth(50);
        assert!(bad_depth.resolve().is_err());
    }
}
