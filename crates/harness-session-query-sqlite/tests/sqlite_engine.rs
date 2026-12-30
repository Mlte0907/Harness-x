use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use harness_caps::{Cap, CapabilityGate, Grant, HostCaps, SimHost};
use harness_cordis::{Context, Service, ServiceEvent};
use harness_session_query::{FTS_HIGHLIGHT_END, FTS_HIGHLIGHT_START};
use harness_session_query_sqlite::{
    declared_caps, CorpusSnapshot, JournalMode, LiveSessionSnapshot, OpenAt,
    PersistedSessionSnapshot, SessionAvailability, SessionEventMetadataFilter,
    SessionEventSearchDocument, SessionEventSearchRequest, SessionEventSurface, SessionHeader,
    SessionQueryErrorCode, SessionResultFilter, SessionResultRange, SessionSearchRequest,
    SqliteSessionQueryConfig, SqliteSessionQueryEngine, SESSION_QUERY_SERVICE_NAME,
    SESSION_QUERY_SQLITE_APPLICATION_ID, SESSION_QUERY_SQLITE_SCHEMA_VERSION,
};
use harness_types::{ErrorCode, SessionId};
use rusqlite::Connection;

static TEST_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDir {
    dir: PathBuf,
}

impl TempDir {
    fn new(label: &str) -> Self {
        let pid = std::process::id();
        let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "harness-session-query-sqlite-{label}-{pid}-{nanos:x}-{seq:x}"
        ));
        fs::create_dir_all(&dir).expect("create temp test root");
        Self { dir }
    }

    fn path(&self, rel: &str) -> PathBuf {
        self.dir.join(rel)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn sid(raw: &str) -> SessionId {
    SessionId::new(raw).expect("valid SessionId")
}

fn header(id: &str, created_at: i64) -> SessionHeader {
    SessionHeader {
        id: sid(id),
        created_at,
        cwd: None,
        parent_session: None,
        is_seeded: false,
        origin: None,
        delegation_depth: None,
    }
}

fn doc(
    session_id: &str,
    seq: i64,
    event_type: &str,
    time: i64,
    surface: SessionEventSurface,
    text: &str,
) -> SessionEventSearchDocument {
    SessionEventSearchDocument {
        session_id: sid(session_id),
        seq,
        event_type: event_type.to_owned(),
        time,
        surface,
        text: text.to_owned(),
    }
}

#[test]
fn open_creates_owner_only_files_stamps_pragmas_and_supports_all_journal_modes() {
    for mode in JournalMode::ALL {
        let tmp = TempDir::new(&format!("open-{}", mode.as_str()));
        let db_path = tmp.path("nested/derived/search.db");
        let cfg = SqliteSessionQueryConfig::file(&db_path)
            .expect("config")
            .with_journal_mode(mode);
        let engine = SqliteSessionQueryEngine::open(cfg).expect("open engine");
        assert!(engine.is_opened());
        assert!(!engine.is_closed());
        engine.close();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let file_mode = fs::metadata(&db_path).expect("db stat").permissions().mode() & 0o777;
            assert_eq!(file_mode, 0o600, "database file must be created 0o600");
            let parent_mode = fs::metadata(db_path.parent().expect("parent"))
                .expect("parent stat")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(parent_mode, 0o700, "parent directory must be created 0o700");
        }

        // Verify PRAGMA stamps and journal mode directly on SQLite.
        let conn = Connection::open(&db_path).expect("inspect db");
        let app_id: i64 = conn
            .query_row("PRAGMA application_id", [], |r| r.get(0))
            .expect("application_id");
        assert_eq!(app_id, i64::from(SESSION_QUERY_SQLITE_APPLICATION_ID));
        let user_ver: i64 = conn
            .query_row("PRAGMA user_version", [], |r| r.get(0))
            .expect("user_version");
        assert_eq!(user_ver, i64::from(SESSION_QUERY_SQLITE_SCHEMA_VERSION));
        let jm: String = conn
            .query_row("PRAGMA journal_mode", [], |r| r.get(0))
            .expect("journal_mode");
        let expected_on_reopen = match mode {
            JournalMode::Wal => "wal",
            JournalMode::Delete | JournalMode::Truncate | JournalMode::Persist => "delete",
        };
        assert_eq!(jm.to_ascii_lowercase(), expected_on_reopen);
    }

    // Existing file mode is preserved on reopen.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let tmp = TempDir::new("preserve-mode");
        let db_path = tmp.path("existing.db");
        fs::write(&db_path, b"").expect("create empty file");
        fs::set_permissions(&db_path, fs::Permissions::from_mode(0o640)).expect("chmod 0o640");
        let engine = SqliteSessionQueryEngine::open(
            SqliteSessionQueryConfig::file(&db_path).expect("config"),
        )
        .expect("open existing empty file");
        engine.close();
        let mode = fs::metadata(&db_path).expect("stat").permissions().mode() & 0o777;
        assert_eq!(mode, 0o640, "existing file mode must be preserved");
    }

    // `:memory:` works cleanly via `from_path(":memory:")`.
    let mem = SqliteSessionQueryEngine::open(
        SqliteSessionQueryConfig::from_path(":memory:").expect("memory config"),
    )
    .expect("open memory");
    mem.close();
}

#[test]
fn open_rejects_foreign_application_id_non_empty_unmarked_and_unknown_tables() {
    // 1. Foreign positive application_id rejected without mutating database.
    {
        let tmp = TempDir::new("foreign-pos");
        let db_path = tmp.path("foreign.db");
        let conn = Connection::open(&db_path).expect("create foreign db");
        conn.execute_batch(
            "PRAGMA application_id = 0x12345678; CREATE TABLE foreign_tbl (id INTEGER PRIMARY KEY);",
        )
        .expect("seed foreign");
        drop(conn);

        let err = SqliteSessionQueryEngine::open(
            SqliteSessionQueryConfig::file(&db_path).expect("cfg"),
        )
        .expect_err("must reject foreign application_id");
        assert_eq!(err.code, SessionQueryErrorCode::SessionQueryIndexFailed);

        let verify = Connection::open(&db_path).expect("reopen foreign");
        let app_id: i64 = verify
            .query_row("PRAGMA application_id", [], |r| r.get(0))
            .expect("app_id");
        assert_eq!(app_id, 0x1234_5678);
    }

    // 2. Foreign negative signed 32-bit application_id rejected.
    {
        let tmp = TempDir::new("foreign-neg");
        let db_path = tmp.path("foreign_neg.db");
        let conn = Connection::open(&db_path).expect("create foreign neg db");
        conn.execute_batch("PRAGMA application_id = -1879048191;")
            .expect("seed negative app_id");
        drop(conn);

        let err = SqliteSessionQueryEngine::open(
            SqliteSessionQueryConfig::file(&db_path).expect("cfg"),
        )
        .expect_err("must reject negative foreign application_id");
        assert_eq!(err.code, SessionQueryErrorCode::SessionQueryIndexFailed);
    }

    // 3. application_id = 0 with user tables rejected without mutating database.
    {
        let tmp = TempDir::new("unmarked");
        let db_path = tmp.path("canonical.db");
        let conn = Connection::open(&db_path).expect("create canonical db");
        conn.execute_batch("CREATE TABLE canonical_records (k TEXT PRIMARY KEY);")
            .expect("seed canonical");
        drop(conn);

        let err = SqliteSessionQueryEngine::open(
            SqliteSessionQueryConfig::file(&db_path).expect("cfg"),
        )
        .expect_err("must reject non-empty unmarked db");
        assert_eq!(err.code, SessionQueryErrorCode::SessionQueryIndexFailed);

        let verify = Connection::open(&db_path).expect("reopen canonical");
        let app_id: i64 = verify
            .query_row("PRAGMA application_id", [], |r| r.get(0))
            .expect("app_id");
        assert_eq!(app_id, 0, "rejected file must remain unstamped");
    }

    // 4. Recognized application_id with unknown user table rejected.
    {
        let tmp = TempDir::new("unknown-tbl");
        let db_path = tmp.path("unknown.db");
        let engine = SqliteSessionQueryEngine::open(
            SqliteSessionQueryConfig::file(&db_path).expect("cfg"),
        )
        .expect("init derived db");
        engine.close();

        let conn = Connection::open(&db_path).expect("tamper db");
        conn.execute_batch("CREATE TABLE unexpected_extra (x INTEGER);")
            .expect("add foreign table");
        drop(conn);

        let err = SqliteSessionQueryEngine::open(
            SqliteSessionQueryConfig::file(&db_path).expect("cfg"),
        )
        .expect_err("must reject unrecognized user table");
        assert_eq!(err.code, SessionQueryErrorCode::SessionQueryIndexFailed);
    }
}

#[test]
fn version_tampering_resets_and_rebuilds_derived_schema() {
    let tmp = TempDir::new("version-reset");
    let db_path = tmp.path("search.db");
    let cfg = SqliteSessionQueryConfig::file(&db_path).expect("cfg");

    let engine = SqliteSessionQueryEngine::open(cfg.clone()).expect("open initial");
    engine
        .reconcile_corpus(&CorpusSnapshot::with_persisted_and_live(
            vec![PersistedSessionSnapshot::new(
                header("s-old", 100),
                "rev-1",
                vec![doc(
                    "s-old",
                    0,
                    "user/message",
                    100,
                    SessionEventSurface::Current,
                    "stale needle before schema upgrade",
                )],
            )],
            vec![],
        ))
        .expect("index old session");
    let before = engine
        .search_sessions(&SessionSearchRequest::new("stale needle"))
        .expect("search before");
    assert_eq!(before.items.len(), 1);
    engine.close();

    // Tamper PRAGMA user_version to 7 (!= 8).
    {
        let conn = Connection::open(&db_path).expect("tamper version");
        conn.execute_batch("PRAGMA user_version = 7")
            .expect("set version 7");
    }

    // Reopening resets derived tables, wipes old rows, and restamps version 8.
    let rebuilt = SqliteSessionQueryEngine::open(cfg).expect("open after tamper");
    assert_eq!(rebuilt.global_generation(), 0);
    let after = rebuilt
        .search_sessions(&SessionSearchRequest::new("stale needle"))
        .expect("search after reset");
    assert!(after.items.is_empty(), "old rows must be cleared on schema reset");

    // Rebuilt index works normally for new data.
    rebuilt
        .reconcile_corpus(&CorpusSnapshot::with_persisted_and_live(
            vec![PersistedSessionSnapshot::new(
                header("s-fresh", 200),
                "rev-2",
                vec![doc(
                    "s-fresh",
                    0,
                    "user/message",
                    200,
                    SessionEventSurface::Current,
                    "fresh needle after rebuild",
                )],
            )],
            vec![],
        ))
        .expect("index fresh");
    let hits = rebuilt
        .search_sessions(&SessionSearchRequest::new("fresh needle"))
        .expect("search fresh");
    assert_eq!(hits.items.len(), 1);
    assert_eq!(hits.items[0].header.id, sid("s-fresh"));
    rebuilt.close();

    let conn = Connection::open(&db_path).expect("verify version");
    let user_ver: i64 = conn
        .query_row("PRAGMA user_version", [], |r| r.get(0))
        .expect("user_version");
    assert_eq!(user_ver, i64::from(SESSION_QUERY_SQLITE_SCHEMA_VERSION));
}

#[test]
fn search_sessions_and_events_highlight_snippet_ranking_filters_and_fts_quoting() {
    let tmp = TempDir::new("search-full");
    let db_path = tmp.path("search.db");
    let engine = SqliteSessionQueryEngine::open(
        SqliteSessionQueryConfig::file(&db_path).expect("cfg"),
    )
    .expect("open");

    let mut h_multi = header("sess-multi", 100);
    h_multi.cwd = Some("/work/alpha".to_owned());
    h_multi.delegation_depth = Some(1);

    let mut h_short = header("sess-short", 200);
    h_short.cwd = Some("/work/beta".to_owned());
    h_short.parent_session = Some(sid("sess-multi"));
    h_short.is_seeded = true;

    let mut h_long = header("sess-long", 300);
    h_long.cwd = None;

    // Long text with match far past 240 chars to verify FTS5 highlight() + make_snippet centering,
    // plus embedded reserved markers that must be sanitized and never leak.
    let prefix = "intro ".repeat(60); // 360 chars before needle
    let suffix = " trailing".repeat(40);
    let long_text = format!(
        "{prefix}quantum\t\nflux {FTS_HIGHLIGHT_START}marker{FTS_HIGHLIGHT_END} {suffix}"
    );

    let snapshot = CorpusSnapshot::with_persisted_and_live(
        vec![
            PersistedSessionSnapshot::new(
                h_multi.clone(),
                "r1",
                vec![
                    doc(
                        "sess-multi",
                        0,
                        "user/message",
                        10,
                        SessionEventSurface::Current,
                        "quantum flux appears twice: quantum flux!",
                    ),
                    doc(
                        "sess-multi",
                        1,
                        "assistant/message",
                        20,
                        SessionEventSurface::Shadowed,
                        "quantum flux once in shadowed response",
                    ),
                    doc(
                        "sess-multi",
                        2,
                        "tool/result",
                        30,
                        SessionEventSurface::LogOnly,
                        "literal \"OR\" AND * FTS syntax check",
                    ),
                ],
            ),
            PersistedSessionSnapshot::new(
                h_short.clone(),
                "r1",
                vec![doc(
                    "sess-short",
                    0,
                    "user/message",
                    15,
                    SessionEventSurface::Current,
                    "quantum flux short",
                )],
            )
            .with_inherited_event_count(3),
            PersistedSessionSnapshot::new(
                h_long.clone(),
                "r1",
                vec![doc(
                    "sess-long",
                    0,
                    "user/message",
                    99,
                    SessionEventSurface::Current,
                    &long_text,
                )],
            ),
        ],
        vec![],
    );

    let report = engine.reconcile_corpus(&snapshot).expect("reconcile");
    assert_eq!(report.persisted_upserted, 3);
    assert_eq!(report.persisted_deleted, 0);
    assert_eq!(report.global_generation, 1);

    // 1. Cross-session ranking: match_count DESC (sess-multi=2), then document_length ASC (sess-short < sess-long).
    let page = engine
        .search_sessions(&SessionSearchRequest::new("  quantum   flux  "))
        .expect("search sessions");
    let ids: Vec<&str> = page.items.iter().map(|h| h.header.id.as_str()).collect();
    assert_eq!(ids, vec!["sess-multi", "sess-short", "sess-long"]);
    assert!(page.next_cursor.is_none());
    assert!(page.items[1].header.is_seeded);
    assert_eq!(page.items[1].header.parent_session, Some(sid("sess-multi")));
    assert_eq!(page.items[0].header.delegation_depth, Some(1));
    assert!(!page.items[0].live && page.items[0].persisted);

    // Verify centered bounded snippet (<= 240 chars) for long doc with highlight centering & no raw markers.
    let long_snippet = &page.items[2].best_match.snippet;
    assert!(long_snippet.chars().count() <= 240);
    assert!(long_snippet.starts_with('\u{2026}'), "snippet should be centered with leading ellipsis");
    assert!(long_snippet.contains("quantum flux"), "snippet must contain the matched phrase");
    assert!(!long_snippet.contains(FTS_HIGHLIGHT_START));
    assert!(!long_snippet.contains(FTS_HIGHLIGHT_END));

    // 2. FTS5 syntax characters quoted as literal data via quote_fts_data (no SQLite syntax error).
    let quoted_hits = engine
        .search_sessions(&SessionSearchRequest::new("\"OR\" AND *"))
        .expect("fts syntax as data");
    assert_eq!(quoted_hits.items.len(), 1);
    assert_eq!(quoted_hits.items[0].header.id, sid("sess-multi"));
    assert_eq!(quoted_hits.items[0].best_match.seq, 2);

    // 3. Session filters (cwd including None, created_at range, parent, availability).
    let cwd_null = engine
        .search_sessions(
            &SessionSearchRequest::new("quantum flux")
                .with_session_filters(vec![SessionResultFilter::Cwd(vec![None])]),
        )
        .expect("cwd null filter");
    assert_eq!(cwd_null.items.len(), 1);
    assert_eq!(cwd_null.items[0].header.id, sid("sess-long"));

    let created_range = engine
        .search_sessions(&SessionSearchRequest::new("quantum flux").with_session_filters(vec![
            SessionResultFilter::CreatedAt(SessionResultRange {
                from: Some(150.0),
                to: Some(250.0),
            }),
        ]))
        .expect("created_at range");
    assert_eq!(created_range.items.len(), 1);
    assert_eq!(created_range.items[0].header.id, sid("sess-short"));

    let live_only_filter = engine
        .search_sessions(&SessionSearchRequest::new("quantum flux").with_session_filters(vec![
            SessionResultFilter::Availability(vec![SessionAvailability::Live]),
        ]))
        .expect("availability live");
    assert!(live_only_filter.items.is_empty());

    // 4. Within-session search_events with event metadata filters.
    let ev_all = engine
        .search_events(&SessionEventSearchRequest::new(sid("sess-multi"), "quantum flux"))
        .expect("search events");
    assert_eq!(ev_all.session.id, sid("sess-multi"));
    assert_eq!(ev_all.items.len(), 2);
    assert_eq!(ev_all.items[0].seq, 0); // 2 matches beats 1 match
    assert_eq!(ev_all.items[1].seq, 1);

    let ev_shadowed = engine
        .search_events(
            &SessionEventSearchRequest::new(sid("sess-multi"), "quantum flux").with_filters(vec![
                SessionEventMetadataFilter::Surface(vec![SessionEventSurface::Shadowed]),
                SessionEventMetadataFilter::Type(vec!["assistant/message".to_owned()]),
                SessionEventMetadataFilter::Seq(SessionResultRange {
                    from: Some(1.0),
                    to: Some(1.0),
                }),
            ]),
        )
        .expect("search events filtered");
    assert_eq!(ev_shadowed.items.len(), 1);
    assert_eq!(ev_shadowed.items[0].seq, 1);
    assert_eq!(ev_shadowed.items[0].surface, SessionEventSurface::Shadowed);

    // 5. Missing target session -> SessionQuerySessionNotFound.
    let missing = engine
        .search_events(&SessionEventSearchRequest::new(sid("no-such-session"), "quantum"))
        .expect_err("missing session");
    assert_eq!(missing.code, SessionQueryErrorCode::SessionQuerySessionNotFound);

    // 6. Limit validation (default 20, max 100).
    let over_limit = engine
        .search_sessions(&SessionSearchRequest::new("quantum").with_limit(101))
        .expect_err("limit > 100");
    assert_eq!(over_limit.code, SessionQueryErrorCode::SessionQueryInvalidLimit);
    let zero_limit = engine
        .search_sessions(&SessionSearchRequest::new("quantum").with_limit(0))
        .expect_err("limit == 0");
    assert_eq!(zero_limit.code, SessionQueryErrorCode::SessionQueryInvalidLimit);

    engine.close();
}

#[test]
fn pagination_cursor_fingerprint_staleness_delete_and_reopen_persistence() {
    let tmp = TempDir::new("paginate-persist");
    let db_path = tmp.path("search.db");
    let cfg = SqliteSessionQueryConfig::file(&db_path).expect("cfg");
    let engine = SqliteSessionQueryEngine::open(cfg.clone()).expect("open");

    let persisted: Vec<PersistedSessionSnapshot> = (1..=5)
        .map(|i| {
            let id = format!("s-{i:02}");
            PersistedSessionSnapshot::new(
                header(&id, i * 10),
                "rev-1",
                vec![
                    doc(
                        &id,
                        0,
                        "user/message",
                        100,
                        SessionEventSurface::Current,
                        "common needle token",
                    ),
                    doc(
                        &id,
                        1,
                        "assistant/message",
                        101,
                        SessionEventSurface::Current,
                        "common needle token",
                    ),
                    doc(
                        &id,
                        2,
                        "user/message",
                        102,
                        SessionEventSurface::Current,
                        "common needle token",
                    ),
                ],
            )
        })
        .collect();

    engine
        .reconcile_corpus(&CorpusSnapshot::with_persisted_and_live(
            persisted.clone(),
            vec![],
        ))
        .expect("reconcile 5 sessions");

    // Incremental no-op reconcile skips all writes and does not bump global_generation.
    let noop = engine
        .reconcile_corpus(&CorpusSnapshot::with_persisted_and_live(
            persisted.clone(),
            vec![],
        ))
        .expect("noop reconcile");
    assert_eq!(noop.persisted_upserted, 0);
    assert_eq!(noop.persisted_deleted, 0);
    assert_eq!(noop.global_generation, 1);

    // Paginate sessions 2 at a time -> 2, 2, 1 (ordered by session_id ASC on tie).
    let p1 = engine
        .search_sessions(&SessionSearchRequest::new("common needle").with_limit(2))
        .expect("p1");
    assert_eq!(
        p1.items.iter().map(|h| h.header.id.as_str()).collect::<Vec<_>>(),
        vec!["s-01", "s-02"]
    );
    let c1 = p1.next_cursor.expect("cursor 1");

    // Cursor fingerprint mismatch (different query / different limit / different filter) rejected.
    let bad_query = engine
        .search_sessions(
            &SessionSearchRequest::new("other needle")
                .with_limit(2)
                .with_cursor(c1.clone()),
        )
        .expect_err("fingerprint mismatch on query");
    assert_eq!(bad_query.code, SessionQueryErrorCode::SessionQueryInvalidCursor);

    let bad_limit = engine
        .search_sessions(
            &SessionSearchRequest::new("common needle")
                .with_limit(3)
                .with_cursor(c1.clone()),
        )
        .expect_err("fingerprint mismatch on limit");
    assert_eq!(bad_limit.code, SessionQueryErrorCode::SessionQueryInvalidCursor);

    let p2 = engine
        .search_sessions(
            &SessionSearchRequest::new("common needle")
                .with_limit(2)
                .with_cursor(c1.clone()),
        )
        .expect("p2");
    assert_eq!(
        p2.items.iter().map(|h| h.header.id.as_str()).collect::<Vec<_>>(),
        vec!["s-03", "s-04"]
    );
    let c2 = p2.next_cursor.expect("cursor 2");

    let p3 = engine
        .search_sessions(
            &SessionSearchRequest::new("common needle")
                .with_limit(2)
                .with_cursor(c2),
        )
        .expect("p3");
    assert_eq!(
        p3.items.iter().map(|h| h.header.id.as_str()).collect::<Vec<_>>(),
        vec!["s-05"]
    );
    assert!(p3.next_cursor.is_none());

    // Event pagination within s-01 (limit 2 -> seq 2, 1 then seq 0).
    let ep1 = engine
        .search_events(&SessionEventSearchRequest::new(sid("s-01"), "common needle").with_limit(2))
        .expect("ep1");
    assert_eq!(
        ep1.items.iter().map(|h| h.seq).collect::<Vec<_>>(),
        vec![2, 1]
    );
    let ec1 = ep1.next_cursor.expect("event cursor 1");
    let ep2 = engine
        .search_events(
            &SessionEventSearchRequest::new(sid("s-01"), "common needle")
                .with_limit(2)
                .with_cursor(ec1.clone()),
        )
        .expect("ep2");
    assert_eq!(ep2.items.iter().map(|h| h.seq).collect::<Vec<_>>(), vec![0]);
    assert!(ep2.next_cursor.is_none());

    // Delete s-03 and s-05 via reconcile_corpus -> old cursor becomes STALE, deleted sessions vanish.
    let remaining: Vec<PersistedSessionSnapshot> = persisted
        .into_iter()
        .filter(|s| s.header.id != sid("s-03") && s.header.id != sid("s-05"))
        .collect();
    let del_report = engine
        .reconcile_corpus(&CorpusSnapshot::with_persisted_and_live(remaining, vec![]))
        .expect("delete s-03 and s-05");
    assert_eq!(del_report.persisted_deleted, 2);
    assert_eq!(del_report.global_generation, 2);

    let stale = engine
        .search_sessions(
            &SessionSearchRequest::new("common needle")
                .with_limit(2)
                .with_cursor(c1.clone()),
        )
        .expect_err("cursor must be stale after deletion");
    assert_eq!(stale.code, SessionQueryErrorCode::SessionQueryStaleCursor);

    let after_del = engine
        .search_sessions(&SessionSearchRequest::new("common needle"))
        .expect("search after delete");
    assert_eq!(
        after_del.items.iter().map(|h| h.header.id.as_str()).collect::<Vec<_>>(),
        vec!["s-01", "s-02", "s-04"]
    );

    // Close engine and reopen a brand-new engine on the same DB file -> durable persisted hits survive!
    engine.close();

    let reopened = SqliteSessionQueryEngine::open(cfg).expect("reopen");
    let durable = reopened
        .search_sessions(&SessionSearchRequest::new("common needle"))
        .expect("durable hits after reopen");
    assert_eq!(
        durable.items.iter().map(|h| h.header.id.as_str()).collect::<Vec<_>>(),
        vec!["s-01", "s-02", "s-04"]
    );

    // Cursor from previous engine instance is rejected as InvalidCursor (instance mismatch).
    let foreign_inst = reopened
        .search_sessions(
            &SessionSearchRequest::new("common needle")
                .with_limit(2)
                .with_cursor(c1),
        )
        .expect_err("cursor from previous instance rejected");
    assert_eq!(foreign_inst.code, SessionQueryErrorCode::SessionQueryInvalidCursor);

    reopened.close();
}

#[test]
fn live_shadows_persisted_and_persistence_detach_reattach_and_conflict() {
    let engine =
        SqliteSessionQueryEngine::open(SqliteSessionQueryConfig::in_memory()).expect("open mem");

    let shared_hdr = header("s-shared", 10);
    let persisted_only_hdr = header("s-disk", 20);
    let live_only_hdr = header("s-live", 30);

    engine
        .reconcile_corpus(&CorpusSnapshot::with_persisted_and_live(
            vec![
                PersistedSessionSnapshot::new(
                    shared_hdr.clone(),
                    "rev-1",
                    vec![doc(
                        "s-shared",
                        0,
                        "user/message",
                        10,
                        SessionEventSurface::Current,
                        "old persisted content",
                    )],
                ),
                PersistedSessionSnapshot::new(
                    persisted_only_hdr.clone(),
                    "rev-1",
                    vec![doc(
                        "s-disk",
                        0,
                        "user/message",
                        20,
                        SessionEventSurface::Current,
                        "disk only secretword",
                    )],
                ),
            ],
            vec![
                LiveSessionSnapshot::new(
                    shared_hdr.clone(),
                    vec![doc(
                        "s-shared",
                        0,
                        "user/message",
                        15,
                        SessionEventSurface::Current,
                        "newer live content",
                    )],
                ),
                LiveSessionSnapshot::new(
                    live_only_hdr.clone(),
                    vec![doc(
                        "s-live",
                        0,
                        "user/message",
                        30,
                        SessionEventSurface::Current,
                        "ephemeral live content",
                    )],
                ),
            ],
        ))
        .expect("reconcile live+persisted");

    // Persisted text of s-shared is shadowed by live version.
    let old_hits = engine
        .search_sessions(&SessionSearchRequest::new("old persisted"))
        .expect("old shadowed");
    assert!(old_hits.items.is_empty());

    let live_hits = engine
        .search_sessions(&SessionSearchRequest::new("newer live"))
        .expect("live wins");
    assert_eq!(live_hits.items.len(), 1);
    assert!(live_hits.items[0].live);
    assert!(live_hits.items[0].persisted);

    // Detach persistence (`persisted: None`): persisted-only session hidden, live session has persisted=false.
    engine
        .reconcile_corpus(&CorpusSnapshot::live_only(vec![LiveSessionSnapshot::new(
            shared_hdr.clone(),
            vec![doc(
                "s-shared",
                0,
                "user/message",
                15,
                SessionEventSurface::Current,
                "newer live content",
            )],
        )]))
        .expect("detach persistence");

    let hidden_disk = engine
        .search_sessions(&SessionSearchRequest::new("disk only secretword"))
        .expect("disk hidden when detached");
    assert!(hidden_disk.items.is_empty());
    let detached_live = engine
        .search_sessions(&SessionSearchRequest::new("newer live"))
        .expect("live visible when detached");
    assert_eq!(detached_live.items.len(), 1);
    assert!(detached_live.items[0].live);
    assert!(!detached_live.items[0].persisted);

    // Header conflict between live and persisted -> SessionQuerySourceConflict.
    let mut conflicting = shared_hdr.clone();
    conflicting.created_at = 9999;
    let conflict_err = engine
        .reconcile_corpus(&CorpusSnapshot::with_persisted_and_live(
            vec![PersistedSessionSnapshot::new(shared_hdr, "rev-1", vec![])],
            vec![LiveSessionSnapshot::new(conflicting, vec![])],
        ))
        .expect_err("header conflict must fail");
    assert_eq!(
        conflict_err.code,
        SessionQueryErrorCode::SessionQuerySourceConflict
    );

    engine.close();
}

#[test]
fn open_at_first_search_and_never_and_closed_terminal_state() {
    // OpenAt::FirstSearch defers DB file creation until first operation.
    let tmp_lazy = TempDir::new("lazy");
    let lazy_path = tmp_lazy.path("lazy.db");
    let lazy = SqliteSessionQueryEngine::open(
        SqliteSessionQueryConfig::file(&lazy_path)
            .expect("cfg")
            .with_open_at(OpenAt::FirstSearch),
    )
    .expect("open lazy");
    assert!(!lazy.is_opened());
    assert!(!lazy_path.exists());

    let empty = lazy
        .search_sessions(&SessionSearchRequest::new("anything"))
        .expect("first search opens db");
    assert!(empty.items.is_empty());
    assert!(lazy.is_opened());
    assert!(lazy_path.exists());

    lazy.shutdown();
    assert!(lazy.is_closed());
    assert!(!lazy.is_opened());
    let after_close = lazy
        .search_sessions(&SessionSearchRequest::new("anything"))
        .expect_err("closed engine must reject searches");
    assert_eq!(after_close.code, SessionQueryErrorCode::SessionQueryIndexFailed);
    lazy.close();

    // OpenAt::Never never opens SQLite and fails before request normalization.
    let tmp_never = TempDir::new("never");
    let never_path = tmp_never.path("never.db");
    let never = SqliteSessionQueryEngine::open(
        SqliteSessionQueryConfig::file(&never_path)
            .expect("cfg")
            .with_open_at(OpenAt::Never),
    )
    .expect("open never");
    assert!(!never.is_opened());
    // Even an empty query fails with SEARCH_DISABLED before INVALID_QUERY (`index.ts:334`).
    let disabled = never
        .search_sessions(&SessionSearchRequest::new("   "))
        .expect_err("openAt=never must return SEARCH_DISABLED");
    assert_eq!(
        disabled.code,
        SessionQueryErrorCode::SessionQuerySearchDisabled
    );
    let disabled_ev = never
        .search_events(&SessionEventSearchRequest::new(sid("s1"), "   "))
        .expect_err("search_events under never");
    assert_eq!(
        disabled_ev.code,
        SessionQueryErrorCode::SessionQuerySearchDisabled
    );
    assert!(!never_path.exists(), "OpenAt::Never must never create database file");
    never.close();
}

#[test]
fn cordis_plugin_caps_gate_duplicate_mount_safety_and_dispose_order() {
    assert_eq!(declared_caps(), vec![Cap::Fs]);

    let tmp = TempDir::new("cordis");
    let db_path = tmp.path("cordis.db");
    let engine = Arc::new(
        SqliteSessionQueryEngine::open(SqliteSessionQueryConfig::file(&db_path).expect("cfg"))
            .expect("open"),
    );
    assert_eq!(engine.name(), SESSION_QUERY_SERVICE_NAME);
    assert!(engine.check());

    // 1. Mount without Cap::Fs Grant is rejected (Invariant #2).
    let ungranted_ctx = Context::root();
    let denied = ungranted_ctx
        .plugin(SqliteSessionQueryEngine::plugin(Arc::clone(&engine)))
        .expect_err("mount without Cap::Fs must be refused");
    assert_eq!(denied.code, ErrorCode::CapabilityDenied);
    assert!(!engine.is_closed(), "rejected mount must not close engine");

    // 2. Mount with Cap::Fs Grant succeeds and provides `sessionQuery`.
    let sim = Arc::new(SimHost::new(1_000));
    let gate = CapabilityGate::from_grants("root", [Grant::direct([Cap::Fs])]);
    let root = Context::root_with_host(sim as Arc<dyn HostCaps>, gate);
    let grant = Grant::direct([Cap::Fs]);

    // Track exact order: ServiceEvent(provided=false) MUST fire BEFORE engine.shutdown().
    let saw_unregister_while_open = Arc::new(AtomicBool::new(false));
    let saw_flag = Arc::clone(&saw_unregister_while_open);
    let engine_for_listener = Arc::clone(&engine);
    let _listener = root
        .events()
        .on_emit::<ServiceEvent>(move |ev| {
            if ev.name == SESSION_QUERY_SERVICE_NAME && !ev.provided {
                saw_flag.store(!engine_for_listener.is_closed(), Ordering::SeqCst);
            }
            Ok(())
        })
        .expect("subscribe service event");

    let fiber = root
        .plugin_with_grants(
            SqliteSessionQueryEngine::plugin(Arc::clone(&engine)),
            vec![grant.clone()],
        )
        .expect("mount sessionQuery plugin");

    let located = root
        .locate::<SqliteSessionQueryEngine>(SESSION_QUERY_SERVICE_NAME)
        .expect("locate sessionQuery");
    assert!(Arc::ptr_eq(&located, &engine));

    // Exercise engine through Cordis-located service.
    located
        .reconcile_corpus(&CorpusSnapshot::with_persisted_and_live(
            vec![PersistedSessionSnapshot::new(
                header("cordis-s1", 1),
                "rev-1",
                vec![doc(
                    "cordis-s1",
                    0,
                    "user/message",
                    1,
                    SessionEventSurface::Current,
                    "cordis mounted search needle",
                )],
            )],
            vec![],
        ))
        .expect("reconcile via located");
    let hits = located
        .search_sessions(&SessionSearchRequest::new("cordis mounted"))
        .expect("search via located");
    assert_eq!(hits.items.len(), 1);

    // 3. Duplicate mount in same scope fails cleanly without closing the failing engine.
    let second_engine = Arc::new(
        SqliteSessionQueryEngine::open(SqliteSessionQueryConfig::in_memory()).expect("open second"),
    );
    let dup = root
        .plugin_with_grants(
            SqliteSessionQueryEngine::plugin(Arc::clone(&second_engine)),
            vec![grant],
        )
        .expect_err("duplicate sessionQuery mount must fail");
    assert_eq!(dup.code, ErrorCode::InvalidInput);
    assert!(
        !second_engine.is_closed(),
        "duplicate mount failure must NOT close failing engine"
    );
    assert!(
        !engine.is_closed(),
        "duplicate mount failure must NOT disturb first engine"
    );
    second_engine.shutdown();

    // 4. Disposing fiber unregisters `sessionQuery` FIRST, then shuts down engine.
    fiber.dispose().expect("dispose fiber");
    assert!(
        saw_unregister_while_open.load(Ordering::SeqCst),
        "dispose must unregister sessionQuery before calling engine.shutdown()"
    );
    assert!(engine.is_closed(), "dispose must shut down engine");
    assert!(!engine.check());
    assert!(
        root.locate::<SqliteSessionQueryEngine>(SESSION_QUERY_SERVICE_NAME)
            .is_err(),
        "sessionQuery must no longer be locatable after dispose"
    );
}

#[test]
fn debug_and_errors_redact_paths_queries_documents_and_snippets() {
    let tmp = TempDir::new("redact");
    let canary_path = tmp.path("TOP_SECRET_PATH_CANARY.db");
    let canary_query = "TOP_SECRET_QUERY_CANARY";
    let canary_doc = "TOP_SECRET_DOC_BODY_CANARY";
    let canary_cwd = "/home/TOP_SECRET_CWD_CANARY";

    let cfg = SqliteSessionQueryConfig::file(&canary_path).expect("cfg");
    assert!(!format!("{cfg:?}").contains("TOP_SECRET_PATH_CANARY"));

    let engine = SqliteSessionQueryEngine::open(cfg).expect("open");
    assert!(!format!("{engine:?}").contains("TOP_SECRET_PATH_CANARY"));

    let mut hdr = header("redact-s1", 42);
    hdr.cwd = Some(canary_cwd.to_owned());
    let snap = CorpusSnapshot::with_persisted_and_live(
        vec![PersistedSessionSnapshot::new(
            hdr,
            "rev-secret",
            vec![doc(
                "redact-s1",
                0,
                "user/message",
                42,
                SessionEventSurface::Current,
                &format!("{canary_doc} {canary_query}"),
            )],
        )],
        vec![],
    );
    assert!(!format!("{snap:?}").contains(canary_doc));
    assert!(!format!("{snap:?}").contains("TOP_SECRET_CWD_CANARY"));
    engine.reconcile_corpus(&snap).expect("reconcile");

    let req = SessionSearchRequest::new(canary_query);
    assert!(!format!("{req:?}").contains(canary_query));
    let page = engine.search_sessions(&req).expect("search");
    assert_eq!(page.items.len(), 1);
    let page_dbg = format!("{page:?}");
    assert!(!page_dbg.contains(canary_doc));
    assert!(!page_dbg.contains(canary_query));
    assert!(!page_dbg.contains("TOP_SECRET_CWD_CANARY"));

    // Error paths redact paths and queries too.
    let err = engine
        .search_sessions(&SessionSearchRequest::new(format!("{canary_query}\0bad")))
        .expect_err("NUL query rejected");
    assert!(!format!("{err:?}").contains(canary_query));
    assert!(!format!("{err}").contains(canary_query));

    engine.close();
}

#[test]
fn live_event_cursor_isolated_from_unrelated_sessions_and_identity_switch_invalidates_persisted() {
    let engine =
        SqliteSessionQueryEngine::open(SqliteSessionQueryConfig::in_memory()).expect("open mem");

    let live_a = LiveSessionSnapshot::new(
        header("live-a", 10),
        vec![
            doc("live-a", 0, "user/message", 10, SessionEventSurface::Current, "alpha token"),
            doc("live-a", 1, "user/message", 20, SessionEventSurface::Current, "alpha token"),
        ],
    );
    let live_b_v1 = LiveSessionSnapshot::new(
        header("live-b", 10),
        vec![doc("live-b", 0, "user/message", 10, SessionEventSurface::Current, "beta v1")],
    );
    let persisted_p = PersistedSessionSnapshot::new(
        header("persisted-p", 10),
        "same-rev",
        vec![
            doc("persisted-p", 0, "user/message", 10, SessionEventSurface::Current, "gamma token"),
            doc("persisted-p", 1, "user/message", 20, SessionEventSurface::Current, "gamma token"),
        ],
    );

    engine
        .reconcile_corpus(
            &CorpusSnapshot::with_persisted_and_live(
                vec![persisted_p.clone()],
                vec![live_a.clone(), live_b_v1],
            )
            .with_persistence_identity("backend-1"),
        )
        .expect("initial reconcile");

    // Take an event cursor on live-a (page size 1) and on persisted-p (page size 1).
    let live_p1 = engine
        .search_events(&SessionEventSearchRequest::new(sid("live-a"), "alpha").with_limit(1))
        .expect("live-a p1");
    let live_c1 = live_p1.next_cursor.expect("live-a cursor");

    let pers_p1 = engine
        .search_events(&SessionEventSearchRequest::new(sid("persisted-p"), "gamma").with_limit(1))
        .expect("persisted-p p1");
    let pers_c1 = pers_p1.next_cursor.expect("persisted-p cursor");

    // Mutate ONLY live-b: live-a's event cursor stays valid!
    let live_b_v2 = LiveSessionSnapshot::new(
        header("live-b", 10),
        vec![doc("live-b", 0, "user/message", 11, SessionEventSurface::Current, "beta v2")],
    );
    engine
        .reconcile_corpus(
            &CorpusSnapshot::with_persisted_and_live(
                vec![persisted_p.clone()],
                vec![live_a.clone(), live_b_v2.clone()],
            )
            .with_persistence_identity("backend-1"),
        )
        .expect("mutate live-b only");

    let live_p2 = engine
        .search_events(
            &SessionEventSearchRequest::new(sid("live-a"), "alpha")
                .with_limit(1)
                .with_cursor(live_c1.clone()),
        )
        .expect("live-a cursor must stay valid when only live-b changed");
    assert_eq!(live_p2.items.len(), 1);
    assert_eq!(live_p2.items[0].seq, 0);

    // Switching persistence_identity forces re-index even with identical revision string
    // and invalidates persisted-p's cursor via persistence_epoch bump.
    let switched = engine
        .reconcile_corpus(
            &CorpusSnapshot::with_persisted_and_live(vec![persisted_p], vec![live_a, live_b_v2])
                .with_persistence_identity("backend-2"),
        )
        .expect("switch persistence identity");
    assert_eq!(switched.persisted_upserted, 1);

    let stale_pers = engine
        .search_events(
            &SessionEventSearchRequest::new(sid("persisted-p"), "gamma")
                .with_limit(1)
                .with_cursor(pers_c1),
        )
        .expect_err("persisted cursor must become stale after persistence_identity switch");
    assert_eq!(stale_pers.code, SessionQueryErrorCode::SessionQueryStaleCursor);

    engine.close();
}

#[test]
fn bar_v2_corpus_validation_rejects_malformed_snapshots_without_mutating_db() {
    let engine =
        SqliteSessionQueryEngine::open(SqliteSessionQueryConfig::in_memory()).expect("open mem");

    // Empty revision rejected.
    let empty_rev = engine
        .reconcile_corpus(&CorpusSnapshot::with_persisted_and_live(
            vec![PersistedSessionSnapshot::new(header("s1", 1), "", vec![])],
            vec![],
        ))
        .expect_err("empty revision");
    assert_eq!(
        empty_rev.code,
        SessionQueryErrorCode::SessionQueryPersistenceFailed
    );

    // Duplicate persisted session id rejected.
    let dup_pers = engine
        .reconcile_corpus(&CorpusSnapshot::with_persisted_and_live(
            vec![
                PersistedSessionSnapshot::new(header("dup", 1), "r1", vec![]),
                PersistedSessionSnapshot::new(header("dup", 1), "r2", vec![]),
            ],
            vec![],
        ))
        .expect_err("duplicate persisted id");
    assert_eq!(
        dup_pers.code,
        SessionQueryErrorCode::SessionQueryPersistenceFailed
    );

    // Document session_id mismatch rejected.
    let mismatch = engine
        .reconcile_corpus(&CorpusSnapshot::live_only(vec![LiveSessionSnapshot::new(
            header("owner", 1),
            vec![doc(
                "other",
                0,
                "user/message",
                1,
                SessionEventSurface::Current,
                "mismatch",
            )],
        )]))
        .expect_err("mismatched doc session_id");
    assert_eq!(mismatch.code, SessionQueryErrorCode::SessionQueryIndexFailed);

    // Negative seq rejected.
    let neg_seq = engine
        .reconcile_corpus(&CorpusSnapshot::live_only(vec![LiveSessionSnapshot::new(
            header("owner", 1),
            vec![doc(
                "owner",
                -1,
                "user/message",
                1,
                SessionEventSurface::Current,
                "neg",
            )],
        )]))
        .expect_err("negative seq");
    assert_eq!(neg_seq.code, SessionQueryErrorCode::SessionQueryIndexFailed);

    // Engine remains clean with global_generation == 0 after all rejected reconciles.
    assert_eq!(engine.global_generation(), 0);
    engine.close();
}
