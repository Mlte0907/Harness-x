//! `SqliteSessionSearch` engine, corpus snapshot indexing/reconciliation,
//! trigram+CJK search, and Cordis `"sessionSearch"` plugin.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/session-search/session-search/src/index.ts:74-131`
//!     (`SessionSearchService` Cordis service name `'sessionSearch'`, `search()`
//!     frame collector)
//!   - `upstream/dsh/packages/session-search/session-search-sqlite/src/index.ts:175-540`
//!     (`SqliteSessionSearch extends SessionSearchService`, `ctx.inject(['sessionPersistence'], ...)`,
//!     `capabilities`, `stream`, `searchSession`, `close`, `open`, `search_meta`
//!     verification & rebuild, `writers` registration/removal)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/packages.txt:27-30` & `AGENTS.md` §4 Invariant #2
//!     (`declared_caps() == [Cap::Fs]`; Cordis mount refuses without Grant)
//!   - `upstream/blood-guide/effects.txt:5-23` & Invariant #3 (explicit config
//!     and corpus snapshot injection; zero `env`/`cwd`/home/clock defaults)
//!   - `upstream/blood-guide/ownership.txt:39-48` & Invariant #4 (`#[must_use]`
//!     consuming [`SqliteSessionSearch::close`] + idempotent
//!     [`SqliteSessionSearch::shutdown`] wired into Cordis disposal)
//!   - `upstream/blood-guide/traps.txt:19-28` (mutex poison recovery without
//!     panics, redacted `Debug` & errors never leaking query text, document
//!     text, snippet text, or full filesystem paths)

use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use harness_cordis::{FnPlugin, Service};
use harness_session_search::{
    compile_query, resolve_session_search_query, resolve_within_search_query,
    SessionSearchCapabilities, SessionSearchError, SessionSearchOptions, SessionSearchQuery,
    SessionSearchResult, SessionSearchStreamFrame, SessionSearchWithinQuery,
    SessionSearchWithinResult, TextFolder,
};
use harness_types::SessionId;
use rusqlite::Connection;

use crate::database::{
    open_search_database, rebuild_derived_tables, reclaim_free_pages, transaction, ResolvedConfig,
    SqliteSessionSearchConfig,
};
use crate::declared_caps;
use crate::error::{index_failed, into_harness_error};
use crate::searcher::{compile_session_predicate, search_sessions_stream, search_within_session};
use crate::writer::{
    add_writer, apply_corpus_snapshot, apply_validated_session, read_search_meta,
    read_stored_session_state, remove_session_by_id, remove_writer, validate_corpus_snapshot,
    validate_session_snapshot, write_search_meta, ReconcileReport, SessionSearchCorpusSnapshot,
    SessionSnapshot, StoredSessionState, UpsertSessionReport,
};

/// Cordis service name provided by [`SqliteSessionSearch`]
/// (`upstream/dsh/packages/session-search/session-search/src/index.ts:76`).
pub const SESSION_SEARCH_SERVICE_NAME: &str = "sessionSearch";

/// Upstream Cordis `ctx.inject(['sessionPersistence'], ...)` dependency
/// preserved as a constant for provenance
/// (`upstream/dsh/packages/session-search/session-search-sqlite/src/index.ts:221`).
///
/// Because the `sessionPersistence` Cordis service has not yet landed in
/// HarnessX, [`SqliteSessionSearch::plugin`] omits `inject` and callers inject
/// corpus snapshots explicitly via [`SqliteSessionSearch::reconcile_corpus`] or
/// [`SqliteSessionSearch::upsert_session_snapshot`].
pub const UPSTREAM_SESSION_SEARCH_SQLITE_INJECT: [&str; 1] = ["sessionPersistence"];

static NEXT_INSTANCE_SEQ: AtomicU64 = AtomicU64::new(1);

fn next_instance_id() -> String {
    let pid = std::process::id();
    let seq = NEXT_INSTANCE_SEQ.fetch_add(1, Ordering::Relaxed);
    format!("hx-ss-{pid}-{seq:016x}")
}

struct EngineState {
    conn: Option<Connection>,
    closed: bool,
}

/// Host SQLite FTS5 trigram+CJK session-search provider owning one
/// `rusqlite::Connection` behind a `Mutex` (`index.ts:175-540`).
///
/// Explicitly close via [`Self::close`], [`Self::shutdown`], or Cordis fiber
/// disposal (Invariant #4). `Debug` never prints paths, queries, or text.
#[must_use = "SqliteSessionSearch must be explicitly closed via close(self), shutdown(), or Cordis fiber disposal"]
pub struct SqliteSessionSearch {
    config: SqliteSessionSearchConfig,
    resolved: ResolvedConfig,
    folder: TextFolder,
    instance_id: String,
    state: Mutex<EngineState>,
}

impl fmt::Debug for SqliteSessionSearch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (opened, closed) = {
            let state = self
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            (state.conn.is_some(), state.closed)
        };
        f.debug_struct("SqliteSessionSearch")
            .field("config", &self.config)
            .field("opened", &opened)
            .field("closed", &closed)
            .field("instance_id", &self.instance_id)
            .finish()
    }
}

impl Service for SqliteSessionSearch {
    fn name(&self) -> &str {
        SESSION_SEARCH_SERVICE_NAME
    }

    fn check(&self) -> bool {
        !self.is_closed()
    }
}

impl SqliteSessionSearch {
    /// Validate configuration, open and initialize the SQLite trigram+CJK
    /// search index, verify/rebuild `search_meta`, and register this writer
    /// instance (`index.ts:501-533`).
    pub fn open(config: SqliteSessionSearchConfig) -> Result<Self, SessionSearchError> {
        let resolved = config.resolve()?;
        let conn = open_search_database(&resolved)?;
        let instance_id = next_instance_id();

        let init_result = transaction(&conn, || {
            let meta = read_search_meta(&conn)?;
            let meta_matches = meta
                .as_ref()
                .is_some_and(|(tag, opts)| tag == &resolved.source_tag && opts == &resolved.options_key);
            if !meta_matches {
                rebuild_derived_tables(&conn)?;
                write_search_meta(&conn, &resolved.source_tag, &resolved.options_key)?;
            }
            add_writer(&conn, &instance_id, std::process::id())
        });

        if let Err(err) = init_result {
            let _ = conn.close();
            return Err(err);
        }

        Ok(Self {
            config,
            resolved,
            folder: TextFolder::new(),
            instance_id,
            state: Mutex::new(EngineState {
                conn: Some(conn),
                closed: false,
            }),
        })
    }

    /// Borrow the validated configuration.
    pub fn config(&self) -> &SqliteSessionSearchConfig {
        &self.config
    }

    /// Whether this search provider has been closed.
    pub fn is_closed(&self) -> bool {
        let state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        state.closed
    }

    /// Report current static capabilities and open status (`index.ts:302-308`).
    pub fn capabilities(&self) -> SessionSearchCapabilities {
        SessionSearchCapabilities {
            enabled: !self.is_closed(),
            indexed_fields: self.resolved.indexed_fields.clone(),
            max_limit: self.resolved.max_limit,
        }
    }

    /// Index or reconcile an explicitly injected corpus snapshot inside one
    /// atomic `BEGIN IMMEDIATE` transaction (`source-persistence.ts:479-709`).
    pub fn reconcile_corpus(
        &self,
        snapshot: &SessionSearchCorpusSnapshot,
    ) -> Result<ReconcileReport, SessionSearchError> {
        const LOC: &str =
            "harness-session-search-sqlite::engine::SqliteSessionSearch::reconcile_corpus";
        let validated = validate_corpus_snapshot(snapshot, self.resolved.extraction)?;

        let state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let conn = require_open_conn(&state, LOC)?;
        transaction(conn, || {
            apply_corpus_snapshot(conn, &self.folder, &validated, snapshot.complete_listing)
        })
    }

    /// Index or incrementally update a single injected [`SessionSnapshot`]
    /// without evicting other sessions (`source-persistence.ts:622-709`).
    pub fn upsert_session_snapshot(
        &self,
        snapshot: &SessionSnapshot,
    ) -> Result<UpsertSessionReport, SessionSearchError> {
        const LOC: &str =
            "harness-session-search-sqlite::engine::SqliteSessionSearch::upsert_session_snapshot";
        let mut total_docs = 0usize;
        let validated = validate_session_snapshot(snapshot, self.resolved.extraction, &mut total_docs)?;

        let state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let conn = require_open_conn(&state, LOC)?;
        transaction(conn, || {
            apply_validated_session(conn, &self.folder, &validated)
        })
    }

    /// Remove one session and its owned docs/postings (copying any shared
    /// prefix docs to surviving forks first) (`writer.ts:152-164`).
    pub fn remove_session(&self, session_id: &SessionId) -> Result<bool, SessionSearchError> {
        const LOC: &str =
            "harness-session-search-sqlite::engine::SqliteSessionSearch::remove_session";
        let state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let conn = require_open_conn(&state, LOC)?;
        transaction(conn, || remove_session_by_id(conn, &self.folder, session_id))
    }

    /// Read the `stored_sessions` progress row for one session (`schema.sql:72-81`).
    pub fn stored_session_state(
        &self,
        session_id: &SessionId,
    ) -> Result<Option<StoredSessionState>, SessionSearchError> {
        const LOC: &str =
            "harness-session-search-sqlite::engine::SqliteSessionSearch::stored_session_state";
        let state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let conn = require_open_conn(&state, LOC)?;
        read_stored_session_state(conn, session_id.as_str())
    }

    /// Run one paced incremental vacuum pass outside a transaction when free
    /// pages exceed thresholds (`database.ts:183-193`).
    pub fn reclaim_free_pages(&self) -> Result<bool, SessionSearchError> {
        const LOC: &str =
            "harness-session-search-sqlite::engine::SqliteSessionSearch::reclaim_free_pages";
        let state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let conn = require_open_conn(&state, LOC)?;
        reclaim_free_pages(conn)
    }

    /// Execute a cross-session or workspace-scoped search returning ordered
    /// `Matches` batches followed by one terminal `Done` frame (`index.ts:310-340`).
    pub fn stream(
        &self,
        query: &SessionSearchQuery,
        options: Option<&SessionSearchOptions>,
    ) -> Result<Vec<SessionSearchStreamFrame>, SessionSearchError> {
        const LOC: &str =
            "harness-session-search-sqlite::engine::SqliteSessionSearch::stream (index.ts:310-340)";
        if options.is_some_and(|o| o.aborted) {
            return Err(SessionSearchError::aborted(LOC));
        }

        let spec = resolve_session_search_query(query, &self.resolved.plan_config())?;
        let compiled = compile_query(&spec.query, &self.folder);
        let predicate = compile_session_predicate(&spec)?;

        let state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let conn = require_open_conn(&state, LOC)?;

        let Some(compiled) = compiled else {
            return Ok(vec![SessionSearchStreamFrame::Done {
                has_more: false,
                complete: true,
                progress: None,
            }]);
        };
        if predicate.impossible {
            return Ok(vec![SessionSearchStreamFrame::Done {
                has_more: false,
                complete: true,
                progress: None,
            }]);
        }

        let prefer_content = options.is_some_and(|o| o.prefer_content_excerpt);
        search_sessions_stream(
            conn,
            &self.resolved,
            &self.folder,
            &spec,
            &compiled,
            &predicate,
            prefer_content,
        )
    }

    /// Collect [`Self::stream`] frames into one bounded [`SessionSearchResult`]
    /// (`session-search/src/index.ts:104-121`).
    pub fn search(
        &self,
        query: &SessionSearchQuery,
        options: Option<&SessionSearchOptions>,
    ) -> Result<SessionSearchResult, SessionSearchError> {
        const LOC: &str =
            "harness-session-search-sqlite::engine::SqliteSessionSearch::search (session-search/src/index.ts:104-121)";
        let frames = self.stream(query, options)?;
        let mut items = Vec::new();
        for frame in frames {
            match frame {
                SessionSearchStreamFrame::Matches { items: batch } => items.extend(batch),
                SessionSearchStreamFrame::Done {
                    has_more, complete, ..
                } => {
                    return Ok(SessionSearchResult {
                        items,
                        has_more,
                        complete,
                    });
                }
            }
        }
        Err(index_failed(
            "session search stream ended without a terminal done frame",
            "terminal SessionSearchStreamFrame::Done",
            "stream ended early",
            LOC,
            "report internal searcher invariant violation",
        ))
    }

    /// Search semantic fields within one indexed session (`index.ts:342-375`).
    pub fn search_session(
        &self,
        query: &SessionSearchWithinQuery,
        options: Option<&SessionSearchOptions>,
    ) -> Result<SessionSearchWithinResult, SessionSearchError> {
        const LOC: &str =
            "harness-session-search-sqlite::engine::SqliteSessionSearch::search_session (index.ts:342-375)";
        if options.is_some_and(|o| o.aborted) {
            return Err(SessionSearchError::aborted(LOC));
        }

        let spec = resolve_within_search_query(query, &self.resolved.plan_config())?;
        let compiled = compile_query(&spec.query, &self.folder);

        let state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let conn = require_open_conn(&state, LOC)?;

        search_within_session(conn, &self.resolved, &self.folder, &spec, compiled.as_ref())
    }

    /// Build a Cordis [`FnPlugin`] providing `"sessionSearch"` (`Arc<Self>`).
    ///
    /// - `name`: [`SESSION_SEARCH_SERVICE_NAME`] (`"sessionSearch"`, matching
    ///   `SqliteSessionSearch extends SessionSearchService` / `super(ctx, 'sessionSearch')`
    ///   in `session-search/src/index.ts:76` and `session-search-sqlite/src/index.ts:175`).
    /// - `provide`: `["sessionSearch"]`.
    /// - `declared_caps`: `[Cap::Fs]` (Invariant #2: mount refuses without Grant).
    /// - `inject`: empty until Cordis `sessionPersistence` service lands
    ///   (upstream `ctx.inject(['sessionPersistence'], ...)` preserved as
    ///   [`UPSTREAM_SESSION_SEARCH_SQLITE_INJECT`]).
    /// - Duplicate mount in the same scope fails at `provide_checked` **before**
    ///   registering the teardown effect, leaving the existing service intact
    ///   and **not** shutting down the failing engine.
    /// - Disposal unregisters `"sessionSearch"` **first**, then calls
    ///   [`Self::shutdown`].
    pub fn plugin(engine: Arc<Self>) -> FnPlugin {
        let provide_engine = Arc::clone(&engine);
        FnPlugin::new(SESSION_SEARCH_SERVICE_NAME, move |ctx| {
            const LOC: &str =
                "harness-session-search-sqlite::engine::SqliteSessionSearch::plugin (index.ts:218-246)";
            if provide_engine.is_closed() {
                return Err(into_harness_error(SessionSearchError::closed(LOC)));
            }

            let check_engine = Arc::clone(&provide_engine);
            let provide_disposer = ctx.reflect().provide_checked(
                SESSION_SEARCH_SERVICE_NAME,
                Arc::clone(&provide_engine),
                move || !check_engine.is_closed(),
            )?;

            let dispose_engine = Arc::clone(&provide_engine);
            let _ = ctx.effect_fn(
                "session-search-sqlite:unregister-and-shutdown",
                move || {
                    let _ = provide_disposer.dispose();
                    dispose_engine.shutdown();
                    Ok(())
                },
            )?;
            Ok(())
        })
        .with_provide([SESSION_SEARCH_SERVICE_NAME])
        .with_declared_caps(declared_caps())
    }

    /// Idempotently unregister this writer row and close the SQLite database
    /// handle (`index.ts:381-394,487-499`).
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
            remove_writer(&conn, &self.instance_id);
            let _ = conn.close();
        }
    }

    /// Explicitly close this search engine, consuming `self` (Invariant #4;
    /// `upstream/blood-guide/ownership.txt:39-48`).
    pub fn close(self) {
        self.shutdown();
    }
}

fn require_open_conn<'a>(
    state: &'a EngineState,
    location: &'static str,
) -> Result<&'a Connection, SessionSearchError> {
    if state.closed {
        return Err(SessionSearchError::closed(location));
    }
    state
        .conn
        .as_ref()
        .ok_or_else(|| SessionSearchError::closed(location))
}
