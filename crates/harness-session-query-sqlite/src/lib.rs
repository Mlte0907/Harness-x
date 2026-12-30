//! `harness-session-query-sqlite` — Host SQLite FTS5 session-query engine
//! (`rusqlite` bundled, `load_extension` disabled) and Cordis `"sessionQuery"`
//! plugin for HarnessX.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/session-query/session-query-sqlite/src/schema.ts:8-173`
//!     (`SESSION_QUERY_SQLITE_SCHEMA_VERSION = 8`,
//!     `SESSION_QUERY_SQLITE_APPLICATION_ID = 0x44534851`, `JournalMode`,
//!     `DERIVED_USER_TABLES`, `createDatabaseFile` `O_EXCL`/`0o600` with
//!     `EEXIST` tolerance :31-38, `openSearchDatabase` :46-75,
//!     `assertDerivedUserTables` :83-91, `resetDerivedSchema` :93-98,
//!     `ensurePersistentSchema` :100-136, `ensureTemporarySchema` :138-169)
//!   - `upstream/dsh/packages/session-query/session-query-sqlite/src/query.ts:19-477`
//!     (reused directly from `harness-session-query`: `FTS_HIGHLIGHT_START`,
//!     `FTS_HIGHLIGHT_END`, `normalize_session_request`, `normalize_event_request`,
//!     `build_session_where`, `build_event_where`, `quote_fts_data`,
//!     `sanitize_fts_text`, `request_fingerprint`, `make_snippet`,
//!     `assert_portable_binding_count`, `assert_fts5_outer_predicate_count`)
//!   - `upstream/dsh/packages/session-query/session-query-sqlite/src/index.ts:68-120,175-735,775-1132`
//!     (`SESSION_QUERY_SQLITE_PATH_KEY`, `SESSION_QUERY_SQLITE_DEFAULT_LIMIT = 20`,
//!     `SESSION_QUERY_SQLITE_MAX_LIMIT = 100`, `SESSION_QUERY_SQLITE_SNIPPET_CHARS = 240`,
//!     `OpenAt`, `Config`, `SqliteSessionQueryEngine`, `searchSessions`,
//!     `searchEvents`, `close`, `_reconcile`, `_querySessions`, `_queryEvents`,
//!     `_targetObservation`, `selectedDocumentsSql`, `encodeCursor`/`decodeCursor`,
//!     `resolveConfig`)
//!   - `upstream/dsh/packages/session-query/session-query/src/index.ts:106`
//!     (`super(ctx, 'sessionQuery')` Cordis service name)
//!   - `upstream/dsh/packages/core/session/src/types.ts:93`
//!     (`SESSION_FORMAT_VERSION = 4`)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/packages.txt:27-30` & `AGENTS.md` §4 Invariant #2
//!     (`declared_caps() -> vec![Cap::Fs]`; Cordis mount refuses without Grant)
//!   - `upstream/blood-guide/effects.txt:5-23` & Invariant #3 (explicit
//!     [`SqliteSessionQueryConfig`] path/target, `journal_mode`, and
//!     [`CorpusSnapshot`] injection; zero `env`/`cwd`/home/clock reads;
//!     `rusqlite` bundled exception confined strictly to sqlite host crates
//!     with `load_extension` disabled and `SQLITE_OPEN_URI` omitted)
//!   - `upstream/blood-guide/ownership.txt:39-48` & Invariant #4 (`#[must_use]`
//!     consuming [`SqliteSessionQueryEngine::close`] plus idempotent
//!     [`SqliteSessionQueryEngine::shutdown`] wired into Cordis fiber disposal)
//!   - `upstream/blood-guide/style.txt:36-46` & `traps.txt:19-28` (closed
//!     [`OpenAt`] / [`SqliteDatabaseTarget`] enums, Bar v2 path/session/document/
//!     text/cursor bounds, checked arithmetic, mutex poison recovery without
//!     panics, zero query text / document text / snippet text / full paths in
//!     `Debug` or structured errors)
//! - **Known differences** (`docs/tasks/M2-batch48.yaml` M2-099):
//!   - Synchronous Rust API replaces upstream async/Promise methods and
//!     `AbortSignal` cancellation (`index.ts:247-315`); a single `Mutex`
//!     serializes reconcile, search, and shutdown operations.
//!   - Injected [`CorpusSnapshot`] (`reconcile_corpus`) replaces live Cordis
//!     `sessions` / `sessionProjections` / `sessionPersistence` corpus
//!     observation and stability-retry reconciliation (`_observeStable`,
//!     deferred until those Cordis services land). Because `sessions` and
//!     `sessionProjections` services are not yet present, the Cordis plugin
//!     provides `"sessionQuery"` with empty `inject` (upstream `static inject =
//!     ['sessions', 'sessionProjections']` is preserved as
//!     [`UPSTREAM_SESSION_QUERY_SQLITE_INJECT`]).
//!   - When a caller injects a persisted session snapshot whose `revision`
//!     changed while the same session id is also present in `live`, the
//!     persisted row is still updated in `persisted_sessions`/`persisted_docs`
//!     (since the snapshot already carries its documents), while live queries
//!     continue to shadow persisted rows via `NOT EXISTS (SELECT 1 FROM
//!     temp.live_sessions ...)` (`index.ts:819`).
//!   - On fresh open without a preceding `reconcile_corpus`, `persistence_visible`
//!     defaults to `true` so reopening an on-disk derived index immediately
//!     serves previously persisted rows (closing and reopening preserves hits).
//!   - `rusqlite` (`default-features = false, features = ["bundled"]`,
//!     `load_extension` disabled) replaces `node:sqlite`'s `DatabaseSync`;
//!     explicit [`SqliteDatabaseTarget`] (`Memory` vs `File(PathBuf)`) replaces
//!     Node `path.resolve`, and `SQLITE_OPEN_URI` is disabled on open.
//!   - `harness_session_query::SessionHeader` omits upstream's `version` and
//!     `agent_preset` fields; SQLite `version` is stamped with
//!     [`SESSION_FORMAT_VERSION`] (`4`), optional `agent_preset` is accepted on
//!     snapshot entries for storage, and read-back headers populate
//!     `harness_session_query::SessionHeader` (`origin: None`).
//!   - Engine instance identity for opaque cursors uses a deterministic
//!     process-unique `pid` + monotonic `AtomicU64` token rather than random
//!     UUIDs (avoiding ambient RNG / clock reads).
//!   - Bar v2 bounds (`MAX_PATH_BYTES`, `MAX_SESSIONS_PER_SNAPSHOT`,
//!     `MAX_DOCUMENTS_PER_SESSION`, `MAX_TOTAL_DOCUMENTS_PER_SNAPSHOT`,
//!     `MAX_REVISION_BYTES`, `MAX_EVENT_TYPE_BYTES`, `MAX_AGENT_PRESET_BYTES`)
//!     are local hardening; upstream imposes no caps.

#![forbid(unsafe_code)]

pub mod corpus;
pub mod cursor;
pub mod engine;
pub mod error;
pub mod schema;

use harness_caps::Cap;

pub use corpus::{
    CorpusSnapshot, LiveSessionSnapshot, PersistedSessionSnapshot, ReconcileReport,
    MAX_AGENT_PRESET_BYTES, MAX_DOCUMENTS_PER_SESSION, MAX_EVENT_TYPE_BYTES, MAX_REVISION_BYTES,
    MAX_SESSIONS_PER_SNAPSHOT, MAX_TOTAL_DOCUMENTS_PER_SNAPSHOT, SESSION_FORMAT_VERSION,
};
pub use engine::{
    SessionEventSearchHit, SessionEventSearchPage, SessionEventSearchRequest, SessionSearchHit,
    SessionSearchPage, SessionSearchRequest, SqliteSessionQueryEngine, SESSION_QUERY_SERVICE_NAME,
    SESSION_QUERY_SQLITE_PATH_KEY, UPSTREAM_SESSION_QUERY_SQLITE_INJECT,
};
pub use harness_session_query::{
    JournalMode, SessionAvailability, SessionEventMetadataFilter, SessionEventSearchDocument,
    SessionEventSurface, SessionHeader, SessionQueryError, SessionQueryErrorCode,
    SessionResultFilter, SessionResultRange, SessionSearchCursor,
    SESSION_QUERY_SQLITE_APPLICATION_ID, SESSION_QUERY_SQLITE_SCHEMA_VERSION,
};
pub use schema::{
    OpenAt, SqliteDatabaseTarget, SqliteSessionQueryConfig, IN_MEMORY_PATH, MAX_PATH_BYTES,
    SESSION_QUERY_SQLITE_DEFAULT_LIMIT, SESSION_QUERY_SQLITE_MAX_LIMIT,
    SESSION_QUERY_SQLITE_SNIPPET_CHARS,
};

/// Host capabilities required by this I/O-boundary crate (Invariant #2).
pub fn declared_caps() -> Vec<Cap> {
    vec![Cap::Fs]
}
