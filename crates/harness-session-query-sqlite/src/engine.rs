//! `SqliteSessionQueryEngine`, FTS5 cross-session / within-session search,
//! transactional corpus reconciliation, and Cordis `"sessionQuery"` plugin.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/session-query/session-query/src/index.ts:106`
//!     (`super(ctx, 'sessionQuery')` Cordis service name)
//!   - `upstream/dsh/packages/session-query/session-query/src/types.ts:236-305`
//!     (`SessionSearchPage`, `SessionEventSearchPage`, `SessionSearchRequest`,
//!     `SessionEventSearchRequest`, `SessionEventSearchHit`, `SessionSearchHit`)
//!   - `upstream/dsh/packages/session-query/session-query-sqlite/src/index.ts:68,175-735,775-1035`
//!     (`SESSION_QUERY_SQLITE_PATH_KEY`, `SqliteSessionQueryEngine`,
//!     `searchSessions` :247-274, `searchEvents` :276-306, `close` :312-358,
//!     `_reconcile` :403-474, `_deleteSession` :539-548,
//!     `_replacePersistedSession` :550-578, `_replaceLiveSession` :580-605,
//!     `_querySessions` :607-633, `_queryEvents` :635-658,
//!     `_targetObservation` :660-693, `selectedDocumentsSql` :797-865,
//!     `rowHeader` :945-955, `page` :957-971)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/packages.txt:27-30` & `AGENTS.md` §4 Invariant #2
//!     (`declared_caps() == [Cap::Fs]`; Cordis mount fails without `Cap::Fs` Grant)
//!   - `upstream/blood-guide/effects.txt:5-23` & Invariant #3 (explicit config
//!     and corpus snapshot injection; zero `env`/`cwd`/clock reads)
//!   - `upstream/blood-guide/ownership.txt:39-48` & Invariant #4 (`#[must_use]`
//!     consuming [`SqliteSessionQueryEngine::close`] plus idempotent
//!     [`SqliteSessionQueryEngine::shutdown`] wired into Cordis fiber disposal)
//!   - `upstream/blood-guide/traps.txt:19-28` (checked arithmetic, poison
//!     recovery without panics, redacted `Debug` & errors never leaking query
//!     text, document text, snippet text, or full paths)

use std::collections::BTreeMap;
use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use harness_cordis::{FnPlugin, Service};
use harness_session_query::{
    assert_fts5_outer_predicate_count, assert_portable_binding_count, build_event_where,
    build_session_where, make_snippet, normalize_event_request, normalize_session_request,
    quote_fts_data, request_fingerprint, sanitize_fts_text, NormalizedEventRequest,
    NormalizedSearchRequest, NormalizedSessionRequest, QueryLimits, SessionEventMetadataFilter,
    SessionEventSearchDocument, SessionEventSurface, SessionHeader, SessionQueryError,
    SessionQueryErrorCode, SessionResultFilter, SessionSearchCursor, SqlBinding, FTS_HIGHLIGHT_END,
    FTS_HIGHLIGHT_START, MAX_SAFE_INTEGER_I64,
};
use harness_types::SessionId;
use rusqlite::types::Value as SqlValue;
use rusqlite::{params_from_iter, Connection, OptionalExtension, Row};

use crate::corpus::{
    parse_session_id_column, validate_corpus, CorpusSnapshot, LiveSessionSnapshot,
    PersistedSessionSnapshot, ReconcileReport, SESSION_FORMAT_VERSION,
};
use crate::cursor::{decode_cursor, encode_cursor, CursorPayload, CursorScope};
use crate::declared_caps;
use crate::error::{
    index_closed, index_failed, search_disabled, session_not_found, sqlite_index_error,
};
use crate::schema::{open_search_database, OpenAt, SqliteSessionQueryConfig};

/// Cordis service name provided by [`SqliteSessionQueryEngine`]
/// (`upstream/dsh/packages/session-query/session-query/src/index.ts:106`).
pub const SESSION_QUERY_SERVICE_NAME: &str = "sessionQuery";

/// Boot-context slot key for a launcher-owned derived query index path
/// (`session-query-sqlite/src/index.ts:68`).
pub const SESSION_QUERY_SQLITE_PATH_KEY: &str = "launcherSessionQueryPath";

/// Upstream Cordis `static inject` declaration preserved for provenance
/// (`session-query-sqlite/src/index.ts:177`).
///
/// Because `sessions`, `sessionProjections`, and `sessionPersistence` Cordis
/// services have not yet landed in HarnessX, [`SqliteSessionQueryEngine::plugin`]
/// currently omits `inject` and accepts corpus snapshots via
/// [`SqliteSessionQueryEngine::reconcile_corpus`].
pub const UPSTREAM_SESSION_QUERY_SQLITE_INJECT: [&str; 2] = ["sessions", "sessionProjections"];

static NEXT_INSTANCE_SEQ: AtomicU64 = AtomicU64::new(1);

fn next_instance_id() -> String {
    let pid = std::process::id();
    let seq = NEXT_INSTANCE_SEQ.fetch_add(1, Ordering::Relaxed);
    format!("hx-sq-{pid}-{seq:016x}")
}

/// Cross-session full-text search request (`session-query/src/types.ts:258-269`).
///
/// `Debug` redacts `query` to byte length only.
#[derive(Clone, PartialEq)]
pub struct SessionSearchRequest {
    /// Full-text query interpreted as literal data via `quote_fts_data`.
    pub query: String,
    /// Logical-session predicates applied before event ranking.
    pub session_filters: Vec<SessionResultFilter>,
    /// Event metadata predicates applied before event ranking.
    pub event_filters: Vec<SessionEventMetadataFilter>,
    /// Optional page size (defaults to `config.default_limit`, max `config.max_limit`).
    pub limit: Option<i64>,
    /// Optional opaque continuation cursor returned for the identical normalized request.
    pub cursor: Option<SessionSearchCursor>,
}

impl SessionSearchRequest {
    /// Construct a cross-session search request with no filters, default limit, and no cursor.
    pub fn new(query: impl Into<String>) -> Self {
        Self {
            query: query.into(),
            session_filters: Vec::new(),
            event_filters: Vec::new(),
            limit: None,
            cursor: None,
        }
    }

    /// Attach logical-session filters.
    pub fn with_session_filters(mut self, filters: Vec<SessionResultFilter>) -> Self {
        self.session_filters = filters;
        self
    }

    /// Attach event metadata filters.
    pub fn with_event_filters(mut self, filters: Vec<SessionEventMetadataFilter>) -> Self {
        self.event_filters = filters;
        self
    }

    /// Set an explicit page limit.
    pub fn with_limit(mut self, limit: i64) -> Self {
        self.limit = Some(limit);
        self
    }

    /// Set an opaque continuation cursor.
    pub fn with_cursor(mut self, cursor: SessionSearchCursor) -> Self {
        self.cursor = Some(cursor);
        self
    }
}

impl fmt::Debug for SessionSearchRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionSearchRequest")
            .field("query_len", &self.query.len())
            .field("session_filters_len", &self.session_filters.len())
            .field("event_filters_len", &self.event_filters.len())
            .field("limit", &self.limit)
            .field("cursor", &self.cursor)
            .finish()
    }
}

/// Within-session full-text search request (`session-query/src/types.ts:272-283`).
///
/// `Debug` redacts `query` to byte length only.
#[derive(Clone, PartialEq)]
pub struct SessionEventSearchRequest {
    /// Target session identifier.
    pub session_id: SessionId,
    /// Full-text query interpreted as literal data via `quote_fts_data`.
    pub query: String,
    /// Event metadata predicates applied before ranking.
    pub filters: Vec<SessionEventMetadataFilter>,
    /// Optional page size (defaults to `config.default_limit`, max `config.max_limit`).
    pub limit: Option<i64>,
    /// Optional opaque continuation cursor returned for the identical normalized request.
    pub cursor: Option<SessionSearchCursor>,
}

impl SessionEventSearchRequest {
    /// Construct a within-session search request with no filters, default limit, and no cursor.
    pub fn new(session_id: SessionId, query: impl Into<String>) -> Self {
        Self {
            session_id,
            query: query.into(),
            filters: Vec::new(),
            limit: None,
            cursor: None,
        }
    }

    /// Attach event metadata filters.
    pub fn with_filters(mut self, filters: Vec<SessionEventMetadataFilter>) -> Self {
        self.filters = filters;
        self
    }

    /// Set an explicit page limit.
    pub fn with_limit(mut self, limit: i64) -> Self {
        self.limit = Some(limit);
        self
    }

    /// Set an opaque continuation cursor.
    pub fn with_cursor(mut self, cursor: SessionSearchCursor) -> Self {
        self.cursor = Some(cursor);
        self
    }
}

impl fmt::Debug for SessionEventSearchRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionEventSearchRequest")
            .field("session_id", &self.session_id)
            .field("query_len", &self.query.len())
            .field("filters_len", &self.filters.len())
            .field("limit", &self.limit)
            .field("cursor", &self.cursor)
            .finish()
    }
}

/// One event full-text search hit with a bounded plain-text excerpt
/// (`session-query/src/types.ts:286-289`).
///
/// `Debug` redacts `snippet` to byte length only.
#[derive(Clone, PartialEq, Eq)]
pub struct SessionEventSearchHit {
    /// Session that owns the event.
    pub session_id: SessionId,
    /// Monotonic event seq within the session.
    pub seq: i64,
    /// Discriminant of the session event.
    pub event_type: String,
    /// Event timestamp in Unix epoch milliseconds.
    pub time: i64,
    /// Event placement in the folded session surface.
    pub surface: SessionEventSurface,
    /// Bounded whitespace-normalized plain-text excerpt centered on the FTS5 match.
    pub snippet: String,
}

impl fmt::Debug for SessionEventSearchHit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionEventSearchHit")
            .field("session_id", &self.session_id)
            .field("seq", &self.seq)
            .field("event_type", &self.event_type)
            .field("time", &self.time)
            .field("surface", &self.surface)
            .field("snippet_len", &self.snippet.len())
            .finish()
    }
}

/// One grouped cross-session hit, ranked by its strongest matching event
/// (`session-query/src/types.ts:292-295`, `index.ts:695-702`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionSearchHit {
    /// Detached session header from the winning live or persisted source.
    pub header: SessionHeader,
    /// Whether the session currently exists in `temp.live_sessions`.
    pub live: bool,
    /// Whether the session is backed by visible persistence.
    pub persisted: bool,
    /// Strongest matching event within this session.
    pub best_match: SessionEventSearchHit,
}

/// Cursor-paginated search result page (`session-query/src/types.ts:237-242`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionSearchPage<T> {
    /// Results for this page in contract-defined order.
    pub items: Vec<T>,
    /// Opaque continuation cursor, `None` on the final page.
    pub next_cursor: Option<SessionSearchCursor>,
}

/// Within-session event search results bound to the target session header
/// (`session-query/src/types.ts:245-248`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionEventSearchPage {
    /// Target session header from the same indexed generation as `items`.
    pub session: SessionHeader,
    /// Matching events for this page in contract-defined order.
    pub items: Vec<SessionEventSearchHit>,
    /// Opaque continuation cursor, `None` on the final page.
    pub next_cursor: Option<SessionSearchCursor>,
}

#[derive(Clone, PartialEq, Eq)]
enum PersistenceIdentity {
    Detached,
    Attached(Option<String>),
}

struct EngineState {
    conn: Option<Connection>,
    closed: bool,
    persistence_visible: bool,
    last_persistence_identity: Option<PersistenceIdentity>,
    persistence_epoch: i64,
    global_generation: i64,
    local_generation: i64,
}

/// Concrete SQLite FTS5 session-query search engine owning one
/// `rusqlite::Connection` behind a mutex (`session-query-sqlite/src/index.ts:175-735`).
///
/// Consuming [`Self::close`] or shared [`Self::shutdown`] idempotently closes
/// the database handle (Invariant #4). `Debug` never prints filesystem paths,
/// query text, or document contents.
#[must_use = "SqliteSessionQueryEngine must be explicitly closed via close(self), shutdown(), or Cordis fiber disposal"]
pub struct SqliteSessionQueryEngine {
    config: SqliteSessionQueryConfig,
    instance_id: String,
    state: Mutex<EngineState>,
}

impl fmt::Debug for SqliteSessionQueryEngine {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (opened, closed, global_generation, persistence_visible) = {
            let state = self
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            (
                state.conn.is_some(),
                state.closed,
                state.global_generation,
                state.persistence_visible,
            )
        };
        f.debug_struct("SqliteSessionQueryEngine")
            .field("config", &self.config)
            .field("opened", &opened)
            .field("closed", &closed)
            .field("global_generation", &global_generation)
            .field("persistence_visible", &persistence_visible)
            .finish()
    }
}

impl Service for SqliteSessionQueryEngine {
    fn name(&self) -> &str {
        SESSION_QUERY_SERVICE_NAME
    }

    fn check(&self) -> bool {
        !self.is_closed()
    }
}

impl SqliteSessionQueryEngine {
    /// Construct and validate a [`SqliteSessionQueryEngine`].
    ///
    /// - Under [`OpenAt::Startup`] (default): opens and initializes SQLite
    ///   immediately (`index.ts:242-245`).
    /// - Under [`OpenAt::FirstSearch`]: validates config without touching
    ///   SQLite until the first search or corpus reconciliation.
    /// - Under [`OpenAt::Never`]: validates config and never opens SQLite.
    pub fn open(config: SqliteSessionQueryConfig) -> Result<Self, SessionQueryError> {
        config.validate()?;
        let (conn, initial_generation) = match config.open_at {
            OpenAt::Startup => {
                let (conn, gen) = open_search_database(&config)?;
                (Some(conn), gen)
            }
            OpenAt::FirstSearch | OpenAt::Never => (None, 0),
        };
        Ok(Self {
            config,
            instance_id: next_instance_id(),
            state: Mutex::new(EngineState {
                conn,
                closed: false,
                persistence_visible: true,
                last_persistence_identity: None,
                persistence_epoch: 0,
                global_generation: initial_generation,
                local_generation: initial_generation,
            }),
        })
    }

    /// Borrow the validated configuration.
    pub fn config(&self) -> &SqliteSessionQueryConfig {
        &self.config
    }

    /// Whether [`Self::shutdown`] / [`Self::close`] has closed this engine.
    pub fn is_closed(&self) -> bool {
        let state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        state.closed
    }

    /// Whether the underlying SQLite connection is currently open.
    pub fn is_opened(&self) -> bool {
        let state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        !state.closed && state.conn.is_some()
    }

    /// Current in-memory global corpus generation used in cross-session cursors.
    pub fn global_generation(&self) -> i64 {
        let state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        state.global_generation
    }

    /// Reconcile an explicitly injected [`CorpusSnapshot`] into the derived
    /// SQLite index in a single `BEGIN IMMEDIATE` transaction
    /// (`index.ts:403-474,539-605`).
    ///
    /// - Persisted sessions whose `revision` matches the indexed row (under the
    ///   same `persistence_identity`) are skipped without rewriting their docs.
    /// - Persisted sessions absent from `snapshot.persisted` (when `Some`) are
    ///   deleted from `persisted_sessions` and `persisted_docs`.
    /// - When `snapshot.persisted` is `None`, persisted rows on disk are left
    ///   intact and hidden from search queries until persistence is re-attached.
    /// - Live sessions are diffed by deterministic SHA-256 content fingerprint
    ///   and persisted-presence flag; absent live sessions are removed from
    ///   `temp.live_sessions` and `temp.live_docs`.
    /// - Generation counters advance identically to upstream so outstanding
    ///   cursors become `SESSION_QUERY_STALE_CURSOR` when relevant data changes.
    pub fn reconcile_corpus(
        &self,
        snapshot: &CorpusSnapshot,
    ) -> Result<ReconcileReport, SessionQueryError> {
        const LOC: &str =
            "harness-session-query-sqlite::engine::SqliteSessionQueryEngine::reconcile_corpus (index.ts:403-474)";
        self.assert_search_enabled(LOC)?;
        let validated = validate_corpus(snapshot)?;

        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        ensure_open_conn(&self.config, &mut state, LOC)?;

        let curr_identity = match &snapshot.persisted {
            None => PersistenceIdentity::Detached,
            Some(_) => PersistenceIdentity::Attached(snapshot.persistence_identity.clone()),
        };
        let can_reuse_indexed = state
            .last_persistence_identity
            .as_ref()
            .is_none_or(|prev| prev == &curr_identity);
        let pointer_changed = state
            .last_persistence_identity
            .as_ref()
            .is_some_and(|prev| prev != &curr_identity);

        let Some(conn) = state.conn.as_ref() else {
            return Err(index_closed(LOC));
        };

        let persisted_rows = load_indexed_persisted_rows(conn, LOC)?;
        let live_rows = load_indexed_live_rows(conn, LOC)?;

        let persisted_by_id: BTreeMap<&str, &IndexedPersistedRow> = persisted_rows
            .iter()
            .map(|r| (r.id.as_str(), r))
            .collect();
        let live_by_id: BTreeMap<&str, &IndexedLiveRow> =
            live_rows.iter().map(|r| (r.id.as_str(), r)).collect();

        let mut persistent_changes: Vec<&PersistedSessionSnapshot> = Vec::new();
        let mut persistent_deletes: Vec<&str> = Vec::new();
        if let Some(ref persisted_map) = validated.persisted {
            for (&id, &entry) in persisted_map {
                let unchanged = can_reuse_indexed
                    && persisted_by_id
                        .get(id)
                        .is_some_and(|row| row.revision == entry.revision);
                if !unchanged {
                    persistent_changes.push(entry);
                }
            }
            for row in &persisted_rows {
                if !persisted_map.contains_key(row.id.as_str()) {
                    persistent_deletes.push(row.id.as_str());
                }
            }
        }

        let mut live_changes: Vec<(&LiveSessionSnapshot, &str, bool)> = Vec::new();
        for (&id, (entry, fp)) in &validated.live {
            let is_persisted = validated
                .persisted
                .as_ref()
                .is_some_and(|map| map.contains_key(id));
            let persisted_flag = i64::from(is_persisted);
            let unchanged = live_by_id
                .get(id)
                .is_some_and(|row| row.fingerprint == *fp && row.persisted == persisted_flag);
            if !unchanged {
                live_changes.push((*entry, fp.as_str(), is_persisted));
            }
        }
        let mut live_deletes: Vec<&str> = Vec::new();
        for row in &live_rows {
            if !validated.live.contains_key(row.id.as_str()) {
                live_deletes.push(row.id.as_str());
            }
        }

        let has_persistent_writes = !persistent_changes.is_empty() || !persistent_deletes.is_empty();
        let has_writes =
            has_persistent_writes || !live_changes.is_empty() || !live_deletes.is_empty();

        let mut next_main_generation = read_main_generation(conn, LOC)?;
        let mut next_local_generation = state.local_generation;
        if has_persistent_writes {
            next_main_generation = next_main_generation.checked_add(1).ok_or_else(|| {
                index_failed(
                    "persisted global_generation overflow",
                    LOC,
                    "recreate the derived search index database",
                )
            })?;
        }

        let mut live_replacements: Vec<(&LiveSessionSnapshot, &str, i64, bool)> =
            Vec::with_capacity(live_changes.len());
        for (entry, fp, is_persisted) in live_changes {
            next_local_generation = next_local_generation
                .max(next_main_generation)
                .checked_add(1)
                .ok_or_else(|| {
                    index_failed(
                        "live local_generation overflow",
                        LOC,
                        "reopen the derived search index engine",
                    )
                })?;
            live_replacements.push((entry, fp, next_local_generation, is_persisted));
        }

        if has_writes {
            conn.execute_batch("BEGIN IMMEDIATE").map_err(|err| {
                sqlite_index_error(
                    "begin reconciliation transaction",
                    &err,
                    LOC,
                    "ensure the derived search database is writable and not locked",
                )
            })?;

            let tx_result = (|| -> Result<(), SessionQueryError> {
                for id in &persistent_deletes {
                    delete_session(conn, SourceKind::Persisted, id, LOC)?;
                }
                for entry in &persistent_changes {
                    replace_persisted_session(conn, entry, next_main_generation, LOC)?;
                }
                if has_persistent_writes {
                    conn.execute(
                        "UPDATE search_state SET global_generation = ?1 WHERE singleton = 1",
                        [next_main_generation],
                    )
                    .map_err(|err| {
                        sqlite_index_error(
                            "update search_state.global_generation",
                            &err,
                            LOC,
                            "verify search_state table is writable",
                        )
                    })?;
                }
                for id in &live_deletes {
                    delete_session(conn, SourceKind::Live, id, LOC)?;
                }
                for (entry, fp, generation, is_persisted) in &live_replacements {
                    replace_live_session(conn, entry, fp, *generation, *is_persisted, LOC)?;
                }
                conn.execute_batch("COMMIT").map_err(|err| {
                    sqlite_index_error(
                        "commit reconciliation transaction",
                        &err,
                        LOC,
                        "ensure the derived search database is writable",
                    )
                })
            })();

            if let Err(err) = tx_result {
                // Match upstream `index.ts:458-464`: roll back best-effort so the
                // original SQLite failure remains the actionable cause.
                let _ = conn.execute_batch("ROLLBACK");
                return Err(err);
            }
        }

        if has_writes || pointer_changed {
            state.global_generation = state.global_generation.checked_add(1).ok_or_else(|| {
                index_failed(
                    "engine global_generation overflow",
                    LOC,
                    "reopen the derived search index engine",
                )
            })?;
        }
        if pointer_changed {
            state.persistence_epoch = state.persistence_epoch.checked_add(1).ok_or_else(|| {
                index_failed(
                    "persistence_epoch overflow",
                    LOC,
                    "reopen the derived search index engine",
                )
            })?;
        }
        state.local_generation = next_local_generation;
        state.persistence_visible = snapshot.persisted.is_some();
        state.last_persistence_identity = Some(curr_identity);

        Ok(ReconcileReport {
            persisted_upserted: persistent_changes.len(),
            persisted_deleted: persistent_deletes.len(),
            live_upserted: live_replacements.len(),
            live_deleted: live_deletes.len(),
            global_generation: state.global_generation,
        })
    }

    /// Search across live-preferred logical sessions, returning the strongest
    /// matching event per session with deterministic ranking and cursor
    /// pagination (`index.ts:247-274,607-633`).
    pub fn search_sessions(
        &self,
        request: &SessionSearchRequest,
    ) -> Result<SessionSearchPage<SessionSearchHit>, SessionQueryError> {
        const LOC: &str =
            "harness-session-query-sqlite::engine::SqliteSessionQueryEngine::search_sessions (index.ts:247-274)";
        // Refuse `OpenAt::Never` before normalizing request or touching SQLite (`index.ts:251`).
        self.assert_search_enabled(LOC)?;
        let normalized = normalize_session_request(
            &request.query,
            &request.session_filters,
            &request.event_filters,
            request.limit,
            request.cursor.clone(),
            self.query_limits(),
        )?;

        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        ensure_open_conn(&self.config, &mut state, LOC)?;

        let generation = state.global_generation.to_string();
        let fingerprint = request_fingerprint(NormalizedSearchRequest::Sessions(&normalized))?;
        let offset = match &normalized.cursor {
            None => 0i64,
            Some(cursor) => decode_cursor(
                cursor,
                &self.instance_id,
                CursorScope::Sessions,
                &fingerprint,
                &generation,
            )?,
        };

        let Some(conn) = state.conn.as_ref() else {
            return Err(index_closed(LOC));
        };
        let rows = query_sessions(conn, &normalized, offset, state.persistence_visible, LOC)?;

        paginate_rows(
            rows,
            normalized.limit,
            offset,
            |row| self.session_hit(row, LOC),
            |next_offset| {
                encode_cursor(&CursorPayload {
                    instance: &self.instance_id,
                    scope: CursorScope::Sessions,
                    fingerprint: &fingerprint,
                    generation: &generation,
                    offset: next_offset,
                })
            },
            LOC,
        )
    }

    /// Search matching events within one target session, returning its header
    /// bound to the same indexed generation (`index.ts:276-306,635-693`).
    pub fn search_events(
        &self,
        request: &SessionEventSearchRequest,
    ) -> Result<SessionEventSearchPage, SessionQueryError> {
        const LOC: &str =
            "harness-session-query-sqlite::engine::SqliteSessionQueryEngine::search_events (index.ts:276-306)";
        self.assert_search_enabled(LOC)?;
        let normalized = normalize_event_request(
            request.session_id.clone(),
            &request.query,
            &request.filters,
            request.limit,
            request.cursor.clone(),
            self.query_limits(),
        )?;

        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        ensure_open_conn(&self.config, &mut state, LOC)?;

        let Some(conn) = state.conn.as_ref() else {
            return Err(index_closed(LOC));
        };
        let target = target_observation(
            conn,
            &normalized.session_id,
            state.persistence_visible,
            state.persistence_epoch,
            LOC,
        )?;
        let fingerprint = request_fingerprint(NormalizedSearchRequest::Events(&normalized))?;
        let offset = match &normalized.cursor {
            None => 0i64,
            Some(cursor) => decode_cursor(
                cursor,
                &self.instance_id,
                CursorScope::Events,
                &fingerprint,
                &target.generation,
            )?,
        };

        let rows = query_events(conn, &normalized, offset, state.persistence_visible, LOC)?;
        let page = paginate_rows(
            rows,
            normalized.limit,
            offset,
            |row| self.event_hit(row, LOC),
            |next_offset| {
                encode_cursor(&CursorPayload {
                    instance: &self.instance_id,
                    scope: CursorScope::Events,
                    fingerprint: &fingerprint,
                    generation: &target.generation,
                    offset: next_offset,
                })
            },
            LOC,
        )?;

        Ok(SessionEventSearchPage {
            session: target.header,
            items: page.items,
            next_cursor: page.next_cursor,
        })
    }

    /// Build a Cordis [`FnPlugin`] providing `"sessionQuery"` (`Arc<Self>`).
    ///
    /// - `name`: [`SESSION_QUERY_SERVICE_NAME`] (`"sessionQuery"`, matching
    ///   `super(ctx, 'sessionQuery')` in `session-query/src/index.ts:106`).
    /// - `provide`: `["sessionQuery"]`.
    /// - `declared_caps`: `[Cap::Fs]` (Invariant #2: mount fails without Grant).
    /// - `inject`: empty until Cordis `sessions` / `sessionProjections` /
    ///   `sessionPersistence` services land (deferred; see
    ///   [`UPSTREAM_SESSION_QUERY_SQLITE_INJECT`]).
    /// - Duplicate mount in the same scope fails at `ctx.provide_checked` before
    ///   registering the teardown effect, leaving the existing service intact
    ///   and **not** shutting down the failing engine.
    /// - Disposal unregisters `"sessionQuery"` **first**, then calls
    ///   [`Self::shutdown`].
    pub fn plugin(engine: Arc<Self>) -> FnPlugin {
        let provide_engine = Arc::clone(&engine);
        FnPlugin::new(SESSION_QUERY_SERVICE_NAME, move |ctx| {
            const LOC: &str =
                "harness-session-query-sqlite::engine::SqliteSessionQueryEngine::plugin (index.ts:220-237)";
            if provide_engine.is_closed() {
                return Err(index_closed(LOC).into_harness_error());
            }

            let check_engine = Arc::clone(&provide_engine);
            let provide_disposer = ctx.reflect().provide_checked(
                SESSION_QUERY_SERVICE_NAME,
                Arc::clone(&provide_engine),
                move || !check_engine.is_closed(),
            )?;

            let dispose_engine = Arc::clone(&provide_engine);
            let _ = ctx.effect_fn(
                "session-query-sqlite:unregister-and-shutdown",
                move || {
                    let _ = provide_disposer.dispose();
                    dispose_engine.shutdown();
                    Ok(())
                },
            )?;
            Ok(())
        })
        .with_provide([SESSION_QUERY_SERVICE_NAME])
        .with_declared_caps(declared_caps())
    }

    /// Idempotently close the SQLite database handle (`index.ts:312-358`).
    pub fn shutdown(&self) {
        let conn = {
            let mut state = self
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            state.closed = true;
            state.conn.take()
        };
        if let Some(conn) = conn {
            let _ = conn.close();
        }
    }

    /// Explicitly close this engine, consuming `self` (Invariant #4;
    /// `upstream/blood-guide/ownership.txt:39-48`).
    pub fn close(self) {
        self.shutdown();
    }

    fn query_limits(&self) -> QueryLimits {
        QueryLimits {
            default_limit: self.config.default_limit,
            max_limit: self.config.max_limit,
        }
    }

    fn assert_search_enabled(&self, location: &'static str) -> Result<(), SessionQueryError> {
        if self.config.open_at == OpenAt::Never {
            return Err(search_disabled(location));
        }
        Ok(())
    }

    fn session_hit(
        &self,
        row: SearchRow,
        location: &'static str,
    ) -> Result<SessionSearchHit, SessionQueryError> {
        let header = row.header.into_session_header(location)?;
        let live = row.live == 1;
        let persisted = row.persisted == 1;
        let best_match = self.event_hit_from_parts(
            header.id.clone(),
            row.seq,
            row.event_type,
            row.time,
            row.surface,
            &row.marked_text,
            location,
        )?;
        Ok(SessionSearchHit {
            header,
            live,
            persisted,
            best_match,
        })
    }

    fn event_hit(
        &self,
        row: SearchRow,
        location: &'static str,
    ) -> Result<SessionEventSearchHit, SessionQueryError> {
        let session_id = parse_session_id_column(row.header.session_id, location)?;
        self.event_hit_from_parts(
            session_id,
            row.seq,
            row.event_type,
            row.time,
            row.surface,
            &row.marked_text,
            location,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn event_hit_from_parts(
        &self,
        session_id: SessionId,
        seq: i64,
        event_type: String,
        time: i64,
        surface_raw: String,
        marked_text: &str,
        location: &'static str,
    ) -> Result<SessionEventSearchHit, SessionQueryError> {
        let surface = SessionEventSurface::parse(&surface_raw).ok_or_else(|| {
            index_failed(
                "corrupted session event surface value in derived search index",
                location,
                "reset or rebuild the derived search index",
            )
        })?;
        let snippet = make_snippet(marked_text, self.config.snippet_chars)?;
        Ok(SessionEventSearchHit {
            session_id,
            seq,
            event_type,
            time,
            surface,
            snippet,
        })
    }
}

fn ensure_open_conn(
    config: &SqliteSessionQueryConfig,
    state: &mut EngineState,
    location: &'static str,
) -> Result<(), SessionQueryError> {
    if state.closed {
        return Err(index_closed(location));
    }
    if state.conn.is_none() {
        let (conn, gen) = open_search_database(config)?;
        state.conn = Some(conn);
        state.global_generation = gen;
        state.local_generation = gen;
    }
    Ok(())
}

#[derive(Clone, Copy)]
enum SourceKind {
    Persisted,
    Live,
}

struct IndexedPersistedRow {
    id: String,
    revision: String,
}

struct IndexedLiveRow {
    id: String,
    fingerprint: String,
    persisted: i64,
}

struct SessionHeaderRow {
    session_id: String,
    created_at: i64,
    cwd: Option<String>,
    parent_session: Option<String>,
    seed_length: Option<i64>,
    delegation_depth: Option<i64>,
}

impl SessionHeaderRow {
    fn from_row(row: &Row<'_>) -> rusqlite::Result<Self> {
        Ok(Self {
            session_id: row.get("session_id")?,
            created_at: row.get("created_at")?,
            cwd: row.get("cwd")?,
            parent_session: row.get("parent_session")?,
            seed_length: row.get("seed_length")?,
            delegation_depth: row.get("delegation_depth")?,
        })
    }

    fn into_session_header(self, location: &'static str) -> Result<SessionHeader, SessionQueryError> {
        let id = parse_session_id_column(self.session_id, location)?;
        let parent_session = match self.parent_session {
            None => None,
            Some(raw) => Some(parse_session_id_column(raw, location)?),
        };
        let delegation_depth = match self.delegation_depth {
            None => None,
            Some(v) => Some(u32::try_from(v).map_err(|_| {
                index_failed(
                    "corrupted delegation_depth out of u32 range in derived search index",
                    location,
                    "reset or rebuild the derived search index",
                )
            })?),
        };
        Ok(SessionHeader {
            id,
            created_at: self.created_at,
            cwd: self.cwd,
            parent_session,
            is_seeded: self.seed_length.is_some(),
            origin: None,
            delegation_depth,
        })
    }
}

struct SearchRow {
    header: SessionHeaderRow,
    live: i64,
    persisted: i64,
    seq: i64,
    event_type: String,
    time: i64,
    surface: String,
    marked_text: String,
}

impl SearchRow {
    fn from_row(row: &Row<'_>) -> rusqlite::Result<Self> {
        Ok(Self {
            header: SessionHeaderRow::from_row(row)?,
            live: row.get("live")?,
            persisted: row.get("persisted")?,
            seq: row.get("seq")?,
            event_type: row.get("type")?,
            time: row.get("time")?,
            surface: row.get("surface")?,
            marked_text: row.get("marked_text")?,
        })
    }
}

struct TargetObservation {
    header: SessionHeader,
    generation: String,
}

fn load_indexed_persisted_rows(
    conn: &Connection,
    location: &'static str,
) -> Result<Vec<IndexedPersistedRow>, SessionQueryError> {
    let mut stmt = conn
        .prepare("SELECT id, revision FROM persisted_sessions")
        .map_err(|err| {
            sqlite_index_error(
                "prepare persisted_sessions scan",
                &err,
                location,
                "verify persisted_sessions table exists",
            )
        })?;
    let rows = stmt
        .query_map([], |row| {
            Ok(IndexedPersistedRow {
                id: row.get(0)?,
                revision: row.get(1)?,
            })
        })
        .map_err(|err| {
            sqlite_index_error(
                "scan persisted_sessions",
                &err,
                location,
                "verify persisted_sessions table is readable",
            )
        })?;
    let mut out = Vec::new();
    for item in rows {
        out.push(item.map_err(|err| {
            sqlite_index_error(
                "read persisted_sessions row",
                &err,
                location,
                "verify persisted_sessions row types",
            )
        })?);
    }
    Ok(out)
}

fn load_indexed_live_rows(
    conn: &Connection,
    location: &'static str,
) -> Result<Vec<IndexedLiveRow>, SessionQueryError> {
    let mut stmt = conn
        .prepare("SELECT id, fingerprint, persisted FROM temp.live_sessions")
        .map_err(|err| {
            sqlite_index_error(
                "prepare temp.live_sessions scan",
                &err,
                location,
                "verify temp.live_sessions table exists",
            )
        })?;
    let rows = stmt
        .query_map([], |row| {
            Ok(IndexedLiveRow {
                id: row.get(0)?,
                fingerprint: row.get(1)?,
                persisted: row.get(2)?,
            })
        })
        .map_err(|err| {
            sqlite_index_error(
                "scan temp.live_sessions",
                &err,
                location,
                "verify temp.live_sessions table is readable",
            )
        })?;
    let mut out = Vec::new();
    for item in rows {
        out.push(item.map_err(|err| {
            sqlite_index_error(
                "read temp.live_sessions row",
                &err,
                location,
                "verify temp.live_sessions row types",
            )
        })?);
    }
    Ok(out)
}

fn read_main_generation(conn: &Connection, location: &'static str) -> Result<i64, SessionQueryError> {
    let gen: i64 = conn
        .query_row(
            "SELECT global_generation FROM search_state WHERE singleton = 1",
            [],
            |row| row.get(0),
        )
        .map_err(|err| {
            sqlite_index_error(
                "read search_state.global_generation",
                &err,
                location,
                "verify search_state singleton row exists",
            )
        })?;
    if gen < 0 {
        return Err(index_failed(
            "corrupted negative search_state.global_generation",
            location,
            "reset or rebuild the derived search index",
        ));
    }
    Ok(gen)
}

fn delete_session(
    conn: &Connection,
    source: SourceKind,
    id: &str,
    location: &'static str,
) -> Result<(), SessionQueryError> {
    let (docs_sql, sessions_sql) = match source {
        SourceKind::Persisted => (
            "DELETE FROM persisted_docs WHERE session_id = ?1",
            "DELETE FROM persisted_sessions WHERE id = ?1",
        ),
        SourceKind::Live => (
            "DELETE FROM temp.live_docs WHERE session_id = ?1",
            "DELETE FROM temp.live_sessions WHERE id = ?1",
        ),
    };
    conn.execute(docs_sql, [id]).map_err(|err| {
        sqlite_index_error(
            "delete session docs",
            &err,
            location,
            "ensure the derived search database is writable",
        )
    })?;
    conn.execute(sessions_sql, [id]).map_err(|err| {
        sqlite_index_error(
            "delete session header",
            &err,
            location,
            "ensure the derived search database is writable",
        )
    })?;
    Ok(())
}

fn replace_persisted_session(
    conn: &Connection,
    entry: &PersistedSessionSnapshot,
    generation: i64,
    location: &'static str,
) -> Result<(), SessionQueryError> {
    delete_session(conn, SourceKind::Persisted, entry.header.id.as_str(), location)?;
    let seed_length = if entry.header.is_seeded {
        Some(entry.inherited_event_count)
    } else {
        None
    };
    let delegation_depth = entry.header.delegation_depth.map(i64::from);
    conn.execute(
        "INSERT INTO persisted_sessions \
         (id, version, created_at, cwd, parent_session, seed_length, delegation_depth, agent_preset, revision, generation) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
        rusqlite::params![
            entry.header.id.as_str(),
            SESSION_FORMAT_VERSION,
            entry.header.created_at,
            entry.header.cwd.as_deref(),
            entry.header.parent_session.as_ref().map(SessionId::as_str),
            seed_length,
            delegation_depth,
            entry.agent_preset.as_deref(),
            entry.revision.as_str(),
            generation,
        ],
    )
    .map_err(|err| {
        sqlite_index_error(
            "insert persisted_sessions row",
            &err,
            location,
            "verify persisted_sessions schema and disk space",
        )
    })?;

    insert_documents(
        conn,
        "INSERT INTO persisted_docs (text, session_id, seq, type, time, surface, codepoint_length) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        &entry.documents,
        location,
    )
}

fn replace_live_session(
    conn: &Connection,
    entry: &LiveSessionSnapshot,
    fingerprint: &str,
    generation: i64,
    persisted: bool,
    location: &'static str,
) -> Result<(), SessionQueryError> {
    delete_session(conn, SourceKind::Live, entry.header.id.as_str(), location)?;
    let seed_length = if entry.header.is_seeded {
        Some(entry.inherited_event_count)
    } else {
        None
    };
    let delegation_depth = entry.header.delegation_depth.map(i64::from);
    conn.execute(
        "INSERT INTO temp.live_sessions \
         (id, version, created_at, cwd, parent_session, seed_length, delegation_depth, agent_preset, fingerprint, persisted, generation) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
        rusqlite::params![
            entry.header.id.as_str(),
            SESSION_FORMAT_VERSION,
            entry.header.created_at,
            entry.header.cwd.as_deref(),
            entry.header.parent_session.as_ref().map(SessionId::as_str),
            seed_length,
            delegation_depth,
            entry.agent_preset.as_deref(),
            fingerprint,
            i64::from(persisted),
            generation,
        ],
    )
    .map_err(|err| {
        sqlite_index_error(
            "insert temp.live_sessions row",
            &err,
            location,
            "verify temp.live_sessions schema and memory availability",
        )
    })?;

    insert_documents(
        conn,
        "INSERT INTO temp.live_docs (text, session_id, seq, type, time, surface, codepoint_length) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        &entry.documents,
        location,
    )
}

fn insert_documents(
    conn: &Connection,
    insert_sql: &str,
    documents: &[SessionEventSearchDocument],
    location: &'static str,
) -> Result<(), SessionQueryError> {
    let mut stmt = conn.prepare(insert_sql).map_err(|err| {
        sqlite_index_error(
            "prepare FTS5 document insert",
            &err,
            location,
            "verify FTS5 document table schema",
        )
    })?;
    for doc in documents {
        let text = sanitize_fts_text(&doc.text);
        let codepoint_len = i64::try_from(text.chars().count()).map_err(|_| {
            index_failed(
                "document codepoint length overflow",
                location,
                "bound document text size within MAX_TEXT_BYTES",
            )
        })?;
        stmt.execute(rusqlite::params![
            text,
            doc.session_id.as_str(),
            doc.seq,
            doc.event_type.as_str(),
            doc.time,
            doc.surface.as_str(),
            codepoint_len,
        ])
        .map_err(|err| {
            sqlite_index_error(
                "insert FTS5 search document",
                &err,
                location,
                "verify FTS5 table is writable",
            )
        })?;
    }
    Ok(())
}

/// Shared CTE selecting live-preferred FTS5 candidates with `highlight()`
/// markers and byte-delta `match_count` (`index.ts:797-848`).
const SELECTED_DOCUMENTS_CTE: &str = "WITH candidates AS (
  SELECT
    pd.session_id AS session_id,
    ps.version AS version,
    ps.created_at AS created_at,
    ps.cwd AS cwd,
    ps.parent_session AS parent_session,
    ps.seed_length AS seed_length,
    ps.delegation_depth AS delegation_depth,
    ps.agent_preset AS agent_preset,
    0 AS live,
    1 AS persisted,
    CAST(pd.seq AS INTEGER) AS seq,
    pd.type AS type,
    CAST(pd.time AS INTEGER) AS time,
    pd.surface AS surface,
    highlight(persisted_docs, 0, ?, ?) AS marked_text,
    CAST(pd.codepoint_length AS INTEGER) AS document_length
  FROM persisted_docs AS pd
  JOIN persisted_sessions AS ps ON ps.id = pd.session_id
  WHERE persisted_docs MATCH ?
    AND ? = 1
    AND NOT EXISTS (SELECT 1 FROM temp.live_sessions AS ls WHERE ls.id = pd.session_id)
  UNION ALL
  SELECT
    ld.session_id AS session_id,
    ls.version AS version,
    ls.created_at AS created_at,
    ls.cwd AS cwd,
    ls.parent_session AS parent_session,
    ls.seed_length AS seed_length,
    ls.delegation_depth AS delegation_depth,
    ls.agent_preset AS agent_preset,
    1 AS live,
    CASE WHEN ? = 1 THEN ls.persisted ELSE 0 END AS persisted,
    CAST(ld.seq AS INTEGER) AS seq,
    ld.type AS type,
    CAST(ld.time AS INTEGER) AS time,
    ld.surface AS surface,
    highlight(live_docs, 0, ?, ?) AS marked_text,
    CAST(ld.codepoint_length AS INTEGER) AS document_length
  FROM temp.live_docs AS ld
  JOIN temp.live_sessions AS ls ON ls.id = ld.session_id
  WHERE live_docs MATCH ?
), matched AS (
  SELECT *,
    (
      length(CAST(marked_text AS BLOB))
      - length(CAST(replace(marked_text, ?, '') AS BLOB))
    ) / ? AS match_count
  FROM candidates
)";

fn selected_documents_params(
    query: &str,
    persistence_visible: bool,
) -> Result<Vec<SqlValue>, SessionQueryError> {
    let expression = quote_fts_data(query)?;
    let visible = i64::from(persistence_visible);
    let marker_bytes = i64::try_from(FTS_HIGHLIGHT_START.len()).unwrap_or(3);
    Ok(vec![
        SqlValue::Text(FTS_HIGHLIGHT_START.to_owned()),
        SqlValue::Text(FTS_HIGHLIGHT_END.to_owned()),
        SqlValue::Text(expression.clone()),
        SqlValue::Integer(visible),
        SqlValue::Integer(visible),
        SqlValue::Text(FTS_HIGHLIGHT_START.to_owned()),
        SqlValue::Text(FTS_HIGHLIGHT_END.to_owned()),
        SqlValue::Text(expression),
        SqlValue::Text(FTS_HIGHLIGHT_START.to_owned()),
        SqlValue::Integer(marker_bytes),
    ])
}

fn push_sql_bindings(
    out: &mut Vec<SqlValue>,
    bindings: &[SqlBinding],
    location: &'static str,
) -> Result<(), SessionQueryError> {
    for binding in bindings {
        match binding {
            SqlBinding::Text(s) => out.push(SqlValue::Text(s.clone())),
            SqlBinding::Number(n) => {
                if !n.is_finite() {
                    return Err(SessionQueryError::new(
                        SessionQueryErrorCode::SessionQueryInvalidFilter,
                        "SQL numeric filter binding must be finite",
                        location,
                        "supply finite numeric filter bounds",
                    ));
                }
                if n.fract() == 0.0 && n.abs() <= MAX_SAFE_INTEGER_I64 as f64 {
                    out.push(SqlValue::Integer(*n as i64));
                } else {
                    out.push(SqlValue::Real(*n));
                }
            }
        }
    }
    Ok(())
}

fn query_sessions(
    conn: &Connection,
    request: &NormalizedSessionRequest,
    offset: i64,
    persistence_visible: bool,
    location: &'static str,
) -> Result<Vec<SearchRow>, SessionQueryError> {
    let session_where = build_session_where(&request.session_filters)?;
    let event_where = build_event_where(&request.event_filters)?;
    let total_predicates = session_where
        .predicate_count
        .checked_add(event_where.predicate_count)
        .ok_or_else(|| {
            SessionQueryError::new(
                SessionQueryErrorCode::SessionQueryInvalidFilter,
                "outer predicate count overflow",
                location,
                "reduce session and event filter clauses",
            )
        })?;
    assert_fts5_outer_predicate_count(total_predicates)?;

    let mut where_parts: Vec<&str> = Vec::with_capacity(2);
    if !session_where.sql.is_empty() {
        where_parts.push(&session_where.sql);
    }
    if !event_where.sql.is_empty() {
        where_parts.push(&event_where.sql);
    }
    let where_clause = if where_parts.is_empty() {
        String::new()
    } else {
        format!("WHERE {}", where_parts.join(" AND "))
    };

    let lookahead = request.limit.checked_add(1).ok_or_else(|| {
        SessionQueryError::new(
            SessionQueryErrorCode::SessionQueryInvalidLimit,
            "page limit lookahead overflow",
            location,
            "reduce page limit below SQLITE_MAX_PAGE_LIMIT",
        )
    })?;

    let mut bindings = selected_documents_params(&request.query, persistence_visible)?;
    push_sql_bindings(&mut bindings, &session_where.params, location)?;
    push_sql_bindings(&mut bindings, &event_where.params, location)?;
    bindings.push(SqlValue::Integer(lookahead));
    bindings.push(SqlValue::Integer(offset));
    assert_portable_binding_count(bindings.len())?;

    let sql = format!(
        "{SELECTED_DOCUMENTS_CTE},
filtered AS (
  SELECT * FROM matched {where_clause}
),
ranked AS (
  SELECT *, ROW_NUMBER() OVER (
    PARTITION BY session_id
    ORDER BY match_count DESC, document_length ASC, time DESC, seq DESC
  ) AS event_rank
  FROM filtered
)
SELECT * FROM ranked
WHERE event_rank = 1
ORDER BY match_count DESC, document_length ASC, time DESC, session_id ASC, seq DESC
LIMIT ? OFFSET ?"
    );

    execute_search_query(conn, &sql, &bindings, location)
}

fn query_events(
    conn: &Connection,
    request: &NormalizedEventRequest,
    offset: i64,
    persistence_visible: bool,
    location: &'static str,
) -> Result<Vec<SearchRow>, SessionQueryError> {
    let event_where = build_event_where(&request.filters)?;
    let total_predicates = 1usize
        .checked_add(event_where.predicate_count)
        .ok_or_else(|| {
            SessionQueryError::new(
                SessionQueryErrorCode::SessionQueryInvalidFilter,
                "outer predicate count overflow",
                location,
                "reduce event filter clauses",
            )
        })?;
    assert_fts5_outer_predicate_count(total_predicates)?;

    let where_clause = if event_where.sql.is_empty() {
        "session_id = ?".to_owned()
    } else {
        format!("session_id = ? AND {}", event_where.sql)
    };

    let lookahead = request.limit.checked_add(1).ok_or_else(|| {
        SessionQueryError::new(
            SessionQueryErrorCode::SessionQueryInvalidLimit,
            "page limit lookahead overflow",
            location,
            "reduce page limit below SQLITE_MAX_PAGE_LIMIT",
        )
    })?;

    let mut bindings = selected_documents_params(&request.query, persistence_visible)?;
    bindings.push(SqlValue::Text(request.session_id.as_str().to_owned()));
    push_sql_bindings(&mut bindings, &event_where.params, location)?;
    bindings.push(SqlValue::Integer(lookahead));
    bindings.push(SqlValue::Integer(offset));
    assert_portable_binding_count(bindings.len())?;

    let sql = format!(
        "{SELECTED_DOCUMENTS_CTE}
SELECT * FROM matched
WHERE {where_clause}
ORDER BY match_count DESC, document_length ASC, time DESC, seq DESC
LIMIT ? OFFSET ?"
    );

    execute_search_query(conn, &sql, &bindings, location)
}

fn execute_search_query(
    conn: &Connection,
    sql: &str,
    bindings: &[SqlValue],
    location: &'static str,
) -> Result<Vec<SearchRow>, SessionQueryError> {
    let mut stmt = conn.prepare(sql).map_err(|err| {
        sqlite_index_error(
            "prepare FTS5 search query",
            &err,
            location,
            "verify derived FTS5 tables exist and query parameters are valid",
        )
    })?;
    let rows = stmt
        .query_map(params_from_iter(bindings.iter()), SearchRow::from_row)
        .map_err(|err| {
            sqlite_index_error(
                "execute FTS5 search query",
                &err,
                location,
                "verify the derived search database is intact",
            )
        })?;
    let mut out = Vec::new();
    for item in rows {
        out.push(item.map_err(|err| {
            sqlite_index_error(
                "read FTS5 search result row",
                &err,
                location,
                "verify derived search index row column types",
            )
        })?);
    }
    Ok(out)
}

fn target_observation(
    conn: &Connection,
    session_id: &SessionId,
    persistence_visible: bool,
    persistence_epoch: i64,
    location: &'static str,
) -> Result<TargetObservation, SessionQueryError> {
    let live: Option<(SessionHeaderRow, i64)> = conn
        .query_row(
            "SELECT
               id AS session_id, version, created_at, cwd, parent_session, seed_length,
               delegation_depth, agent_preset, generation
             FROM temp.live_sessions
             WHERE id = ?1",
            [session_id.as_str()],
            |row| Ok((SessionHeaderRow::from_row(row)?, row.get("generation")?)),
        )
        .optional()
        .map_err(|err| {
            sqlite_index_error(
                "query temp.live_sessions target observation",
                &err,
                location,
                "verify temp.live_sessions exists",
            )
        })?;
    if let Some((header_row, generation)) = live {
        return Ok(TargetObservation {
            header: header_row.into_session_header(location)?,
            generation: format!("live:{generation}"),
        });
    }

    if persistence_visible {
        let persisted: Option<(SessionHeaderRow, i64)> = conn
            .query_row(
                "SELECT
                   id AS session_id, version, created_at, cwd, parent_session, seed_length,
                   delegation_depth, agent_preset, generation
                 FROM persisted_sessions
                 WHERE id = ?1",
                [session_id.as_str()],
                |row| Ok((SessionHeaderRow::from_row(row)?, row.get("generation")?)),
            )
            .optional()
            .map_err(|err| {
                sqlite_index_error(
                    "query persisted_sessions target observation",
                    &err,
                    location,
                    "verify persisted_sessions exists",
                )
            })?;
        if let Some((header_row, generation)) = persisted {
            return Ok(TargetObservation {
                header: header_row.into_session_header(location)?,
                generation: format!("persisted:{persistence_epoch}:{generation}"),
            });
        }
    }

    Err(session_not_found(location))
}

fn paginate_rows<T>(
    mut rows: Vec<SearchRow>,
    limit: i64,
    offset: i64,
    convert: impl Fn(SearchRow) -> Result<T, SessionQueryError>,
    make_cursor: impl FnOnce(i64) -> Result<SessionSearchCursor, SessionQueryError>,
    location: &'static str,
) -> Result<SessionSearchPage<T>, SessionQueryError> {
    let limit_usize = usize::try_from(limit).map_err(|_| {
        SessionQueryError::new(
            SessionQueryErrorCode::SessionQueryInvalidLimit,
            "page limit exceeds platform usize",
            location,
            "reduce page limit",
        )
    })?;
    let has_more = rows.len() > limit_usize;
    if has_more {
        rows.truncate(limit_usize);
    }
    let mut items = Vec::with_capacity(rows.len());
    for row in rows {
        items.push(convert(row)?);
    }
    let next_cursor = if has_more {
        let next_offset = offset.checked_add(limit).ok_or_else(|| {
            SessionQueryError::new(
                SessionQueryErrorCode::SessionQueryInvalidCursor,
                "pagination offset overflow",
                location,
                "narrow the search query or filters",
            )
        })?;
        Some(make_cursor(next_offset)?)
    } else {
        None
    };
    Ok(SessionSearchPage { items, next_cursor })
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    use harness_session_query::JournalMode;

    use super::*;

    static UNIT_SEQ: AtomicU64 = AtomicU64::new(1);

    struct UnitTempDir {
        dir: PathBuf,
    }

    impl UnitTempDir {
        fn new(label: &str) -> Self {
            let pid = std::process::id();
            let seq = UNIT_SEQ.fetch_add(1, Ordering::Relaxed);
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            let dir = std::env::temp_dir().join(format!(
                "harness-sq-unit-{label}-{pid}-{nanos:x}-{seq:x}"
            ));
            fs::create_dir_all(&dir).expect("create temp dir");
            Self { dir }
        }
    }

    impl Drop for UnitTempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.dir);
        }
    }

    #[test]
    fn open_applies_all_four_journal_modes_on_live_connection() {
        for mode in JournalMode::ALL {
            let tmp = UnitTempDir::new(mode.as_str());
            let db_path = tmp.dir.join("search.db");
            let cfg = SqliteSessionQueryConfig::file(&db_path)
                .expect("cfg")
                .with_journal_mode(mode);
            let engine = SqliteSessionQueryEngine::open(cfg).expect("open");
            {
                let state = engine.state.lock().unwrap_or_else(|p| p.into_inner());
                let conn = state.conn.as_ref().expect("open conn");
                let jm: String = conn
                    .query_row("PRAGMA journal_mode", [], |r| r.get(0))
                    .expect("query journal_mode");
                assert_eq!(
                    jm.to_ascii_lowercase(),
                    mode.as_str(),
                    "active connection journal_mode must match configured mode"
                );
            }
            engine.close();
        }
    }
}
