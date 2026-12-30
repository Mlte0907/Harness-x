//! `harness-session-search-sqlite` — Host SQLite FTS5 trigram + CJK-bigram
//! session-search engine (`rusqlite` bundled, `load_extension` disabled) and
//! Cordis `"sessionSearch"` plugin for HarnessX.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/session-search/session-search/src/index.ts:74-131`
//!     (`SessionSearchService` Cordis service name `'sessionSearch'`, `search()`
//!     stream collector)
//!   - `upstream/dsh/packages/session-search/session-search-sqlite/resources/sql/schema.sql:1-87`
//!     (full derived SQLite schema: `search_meta`, `sessions`, `paths`, `docs`,
//!     `titles`, `docs_fts` trigram contentless, `cjk_fts` unicode61 contentless,
//!     `stored_sessions`, `writers`, and secondary indexes)
//!   - `upstream/dsh/packages/session-search/session-search-sqlite/src/database.ts:15-241`
//!     (`SESSION_SEARCH_SQLITE_SCHEMA_VERSION = 2`,
//!     `SESSION_SEARCH_SQLITE_APPLICATION_ID = 0x44534853`, `SearchJournalMode`,
//!     `OWNED_TABLES`, `openSearchDatabase`, `transaction`, `reclaimFreePages`,
//!     `rebuildDerivedTables`, `assertNoWriters`, `resetDerivedTables`,
//!     `processRuns`)
//!   - `upstream/dsh/packages/session-search/session-search-sqlite/src/writer.ts:21-203`
//!     (`IndexWriter`: `addSession`, `setPaths`, `paths`, `addEvent`,
//!     `removeDocs`, `removeSession`, `refreshTitle`, `copyDocs`, `insertDoc`)
//!   - `upstream/dsh/packages/session-search/session-search-sqlite/src/searcher.ts:27-313`
//!     (`SearchWeights`, `postingsQuery`, `better`, `rank`, `SessionSearcher`:
//!     `sessions`, `withinSession`, `titleMatches`, `verify`, `scannedMatches`,
//!     `preferContentExcerpt`, `hit`)
//!   - `upstream/dsh/packages/session-search/session-search-sqlite/src/match.ts:1-344`,
//!     `text.ts:1-221`, `query-plan.ts:1-250`, `extract.ts:1-117`
//!     (reused directly from `harness-session-search`: `compile_query`,
//!     `match_text`, `match_score`, `build_excerpt`, `TextFolder`, `clean_text`,
//!     `cjk_grams`, `truncate_utf8`, `resolve_session_search_query`,
//!     `resolve_within_search_query`, `SearchWeights`)
//!   - `upstream/dsh/packages/session-search/session-search-sqlite/src/index.ts:47-633`
//!     (`Config`, `SqliteSessionSearch`, `ctx.inject(['sessionPersistence'], ...)`,
//!     `capabilities`, `stream`, `searchSession`, `close`, `open`, `resolveConfig`)
//!   - `upstream/dsh/packages/session-search/session-search-sqlite/src/source-persistence.ts:25-31,520-528,588-595,622-719`
//!     (`stored_sessions` revision/stored_count/prefix_hash/header_hash progress,
//!     fork prefix sharing, absent session eviction)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/packages.txt:27-30` & `AGENTS.md` §4 Invariant #2
//!     (`declared_caps() -> vec![Cap::Fs]`; Cordis mount refuses without Grant)
//!   - `upstream/blood-guide/effects.txt:5-23` & Invariant #3 (explicit
//!     [`SqliteSessionSearchConfig`] path/target, `journal_mode`, `source_tag`,
//!     and [`SessionSearchCorpusSnapshot`] / [`SessionSnapshot`] injection;
//!     zero `env`/`cwd`/home/clock defaults; `rusqlite` bundled exception
//!     confined strictly to sqlite host crates with `load_extension` disabled
//!     and `SQLITE_OPEN_URI` omitted)
//!   - `upstream/blood-guide/ownership.txt:39-48` & Invariant #4 (`#[must_use]`
//!     consuming [`SqliteSessionSearch::close`] + idempotent
//!     [`SqliteSessionSearch::shutdown`] wired into Cordis fiber disposal)
//!   - `upstream/blood-guide/style.txt:36-46` & `traps.txt:19-28` (closed
//!     [`SearchJournalMode`] / [`SqliteDatabaseTarget`] enums, Bar v2 path/
//!     session/doc/byte/table bounds, checked arithmetic, mutex poison recovery
//!     without panics, zero query text / document text / snippet text / full
//!     paths in `Debug` or structured errors)
//! - **Known differences** (`docs/tasks/M2-batch49.yaml` M2-100):
//!   - Synchronous Rust API replaces upstream async/Promise methods,
//!     background warmup timers, and `AbortSignal` (`index.ts:251-475`);
//!     caller-injected [`SessionSearchCorpusSnapshot`] / [`SessionSnapshot`]
//!     replaces live `ctx.sessionPersistence` observation and background
//!     reconciliation (deferred until `sessionPersistence` lands).
//!   - `rusqlite` (`default-features = false, features = ["bundled"]`,
//!     `load_extension` disabled, `SQLITE_OPEN_URI` omitted) replaces
//!     `node:sqlite`'s `DatabaseSync`; exact verification & scoring run in Rust
//!     directly via `harness_session_search::{match_text, match_score}` rather
//!     than registering a SQLite scalar UDF `search_score` (avoiding `functions`
//!     FFI callback feature).
//!   - `compressDocBytes` is fixed at `0` (plain UTF-8 text stored in
//!     `docs.text`, matching upstream `index.ts:123-124` plain-text mode) with
//!     no zstd third-party dependency; `options_key` records `0` and
//!     [`TEXT_FOLD_VERSION`] (`"std-lowercase-v1"` matching `harness-session-search`
//!     pure-`std` `TextFolder`).
//!   - Because `sessionPersistence` Cordis service is not yet landed,
//!     [`SqliteSessionSearch::plugin`] provides `"sessionSearch"` with empty
//!     `inject` (upstream `ctx.inject(['sessionPersistence'], ...)` is preserved
//!     as [`UPSTREAM_SESSION_SEARCH_SQLITE_INJECT`]), and
//!     `capabilities().enabled` reflects `!self.is_closed()`.
//!   - `stored_sessions.prefix_hash` and `header_hash` are deterministic
//!     length-prefixed SHA-256 hex digests over validated `SessionMetadata` and
//!     normalized `IndexedDocumentInput` entries rather than raw JSONL event
//!     JSON strings; live-tail `live_writer` buffering is deferred with
//!     `sessionPersistence`.
//!   - `open_search_database` creates missing files with `O_CREAT | O_EXCL` and
//!     `0o600` (tolerating `EEXIST`) and stamps `application_id` + `user_version`
//!     after creating all `schema.sql` tables. Writer liveness (`process_runs`)
//!     probes `/proc/<pid>` on Linux without `unsafe`.
//!   - Bar v2 bounds (`MAX_PATH_BYTES`, `MAX_SOURCE_TAG_BYTES`,
//!     `MAX_SESSIONS_PER_SNAPSHOT`, `MAX_DOCS_PER_SESSION`,
//!     `MAX_TOTAL_DOCS_PER_SNAPSHOT`, `MAX_DOC_INPUT_BYTES`,
//!     `MAX_REVISION_BYTES`, `MAX_ORIGIN_BYTES`, `MAX_USER_TABLES`) are local
//!     hardening; upstream imposes no caps.

#![forbid(unsafe_code)]

pub mod database;
pub mod engine;
pub mod error;
pub mod hash;
pub mod searcher;
pub mod writer;

use harness_caps::Cap;

pub use database::{
    ExtractionConfig, SearchJournalMode, SqliteDatabaseTarget, SqliteSessionSearchConfig,
    COMPRESS_DOC_BYTES_PLAIN, DEFAULT_BUSY_TIMEOUT_MS, DEFAULT_CANDIDATE_DEPTH,
    DEFAULT_CANDIDATE_LIMIT, DEFAULT_CANDIDATE_WINDOW, DEFAULT_MAX_MESSAGE_BYTES,
    DEFAULT_MAX_TOOL_CALL_BYTES, DEFAULT_MAX_TOOL_RESULT_BYTES, INDEX_JOURNAL_LIMIT_BYTES,
    INDEX_WAL_AUTOCHECKPOINT_PAGES, IN_MEMORY_PATH, MAX_BUSY_TIMEOUT_MS, MAX_CANDIDATE_DEPTH,
    MAX_CANDIDATE_LIMIT, MAX_CANDIDATE_WINDOW, MAX_PATH_BYTES, MAX_SOURCE_TAG_BYTES,
    MAX_USER_TABLES, OWNED_TABLES, RECLAIM_MIN_FREE_PAGES, RECLAIM_MIN_FREE_SHARE,
    RECLAIM_PAGES_PER_PASS, SCHEMA_SQL, SESSION_SEARCH_SQLITE_APPLICATION_ID,
    SESSION_SEARCH_SQLITE_SCHEMA_VERSION, TEXT_FOLD_VERSION,
};
pub use engine::{
    SqliteSessionSearch, SESSION_SEARCH_SERVICE_NAME, UPSTREAM_SESSION_SEARCH_SQLITE_INJECT,
};
pub use harness_session_search::{
    IndexedDocumentInput, SearchWeights, SessionMetadata, SessionSearchCapabilities,
    SessionSearchError, SessionSearchErrorCode, SessionSearchField, SessionSearchHighlightSpan,
    SessionSearchMatch, SessionSearchNumberRange, SessionSearchOptions, SessionSearchProgress,
    SessionSearchProgressCounts, SessionSearchProgressState, SessionSearchQuery,
    SessionSearchResult, SessionSearchScope, SessionSearchSessionHit, SessionSearchStreamFrame,
    SessionSearchWithinQuery, SessionSearchWithinResult, SESSION_SEARCH_FIELDS,
};
pub use writer::{
    ReconcileReport, SessionSearchCorpusSnapshot, SessionSnapshot, StoredSessionState,
    UpsertSessionReport, MAX_DOCS_PER_SESSION, MAX_DOC_INPUT_BYTES, MAX_ORIGIN_BYTES,
    MAX_REVISION_BYTES, MAX_SESSIONS_PER_SNAPSHOT, MAX_TOTAL_DOCS_PER_SNAPSHOT,
};

/// Host capabilities required by this I/O-boundary crate (Invariant #2).
pub fn declared_caps() -> Vec<Cap> {
    vec![Cap::Fs]
}
