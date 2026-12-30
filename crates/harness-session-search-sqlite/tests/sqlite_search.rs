//! Real-filesystem SQLite FTS5 trigram+CJK integration tests for
//! `harness-session-search-sqlite`.

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use harness_caps::{Cap, CapabilityGate, Grant, HostCaps, SimHost};
use harness_cordis::{Context, Service, ServiceEvent};
use harness_session_search_sqlite::{
    declared_caps, IndexedDocumentInput, SearchJournalMode, SearchWeights,
    SessionMetadata, SessionSearchCorpusSnapshot, SessionSearchErrorCode, SessionSearchField,
    SessionSearchHighlightSpan, SessionSearchNumberRange, SessionSearchOptions,
    SessionSearchQuery, SessionSearchScope, SessionSearchStreamFrame, SessionSearchWithinQuery,
    SessionSnapshot, SqliteSessionSearch, SqliteSessionSearchConfig, MAX_DOC_INPUT_BYTES,
    OWNED_TABLES, SESSION_SEARCH_SERVICE_NAME, SESSION_SEARCH_SQLITE_APPLICATION_ID,
    SESSION_SEARCH_SQLITE_SCHEMA_VERSION, UPSTREAM_SESSION_SEARCH_SQLITE_INJECT,
};
use harness_types::{ErrorCode, SessionId};
use rusqlite::Connection;

static TEST_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDir {
    dir: PathBuf,
}

impl TempDir {
    fn new(label: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let dir = std::env::temp_dir().join(format!(
            "harness-session-search-sqlite-{label}-{pid}-{nanos}-{seq}"
        ));
        fs::create_dir_all(&dir).expect("create temp test dir");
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
    SessionId::new(raw).expect("valid test session id")
}

fn meta(
    id: &str,
    title: Option<&str>,
    cwd: Option<&str>,
    created_at: u64,
    origin: Option<&str>,
    parent: Option<&str>,
) -> SessionMetadata {
    SessionMetadata {
        session_id: sid(id),
        title: title.map(str::to_owned),
        cwd: cwd.map(str::to_owned),
        created_at,
        origin: origin.map(str::to_owned),
        parent_session: parent.map(sid),
    }
}

fn doc(
    session_id: &str,
    field: SessionSearchField,
    seq: u64,
    time: u64,
    text: &str,
) -> IndexedDocumentInput {
    IndexedDocumentInput {
        session_id: sid(session_id),
        field,
        seq: Some(seq),
        time,
        text: text.to_owned(),
    }
}

fn utf16_slice(s: &str, span: SessionSearchHighlightSpan) -> String {
    let units: Vec<u16> = s.encode_utf16().collect();
    String::from_utf16_lossy(&units[span.start..span.end])
}

fn list_tables(path: &Path) -> Vec<String> {
    let conn = Connection::open(path).expect("open raw sqlite");
    let mut stmt = conn
        .prepare(
            "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT GLOB 'sqlite_*' ORDER BY name",
        )
        .expect("prepare");
    stmt.query_map([], |r| r.get::<_, String>(0))
        .expect("query")
        .map(|r| r.expect("row"))
        .collect()
}

#[test]
fn fresh_open_stamps_dshs_version_2_creates_all_schema_tables_and_cleans_writer_on_close() {
    assert_eq!(declared_caps(), vec![Cap::Fs]);

    let tmp = TempDir::new("fresh-open");
    let db_path = tmp.path("nested/index.sqlite");
    let cfg = SqliteSessionSearchConfig::file(&db_path)
        .expect("cfg")
        .with_journal_mode(SearchJournalMode::Wal);
    let engine = SqliteSessionSearch::open(cfg).expect("open search db");

    assert!(engine.capabilities().enabled);
    assert_eq!(engine.capabilities().max_limit, 100);
    assert_eq!(
        engine.capabilities().indexed_fields,
        vec![
            SessionSearchField::Title,
            SessionSearchField::Prompt,
            SessionSearchField::Response,
            SessionSearchField::Thinking,
            SessionSearchField::ToolCall,
        ]
    );

    // Inspect raw SQLite pragmas & tables while open.
    {
        let raw = Connection::open(&db_path).expect("open raw");
        let app_id: i64 = raw
            .query_row("PRAGMA application_id", [], |r| r.get(0))
            .expect("app_id");
        let version: i64 = raw
            .query_row("PRAGMA user_version", [], |r| r.get(0))
            .expect("user_version");
        let journal: String = raw
            .query_row("PRAGMA journal_mode", [], |r| r.get(0))
            .expect("journal_mode");
        let writer_count: i64 = raw
            .query_row("SELECT COUNT(*) FROM writers", [], |r| r.get(0))
            .expect("writers count");
        assert_eq!(app_id as u32, SESSION_SEARCH_SQLITE_APPLICATION_ID);
        assert_eq!(version, SESSION_SEARCH_SQLITE_SCHEMA_VERSION);
        assert_eq!(journal.to_lowercase(), "wal");
        assert_eq!(writer_count, 1);
    }

    let tables: HashSet<String> = list_tables(&db_path).into_iter().collect();
    for expected in OWNED_TABLES {
        assert!(
            tables.contains(expected),
            "expected owned table `{expected}` to exist"
        );
    }

    engine.close();

    // Writer row removed on close.
    let raw = Connection::open(&db_path).expect("open raw after close");
    let writer_count: i64 = raw
        .query_row("SELECT COUNT(*) FROM writers", [], |r| r.get(0))
        .expect("writers count after close");
    assert_eq!(writer_count, 0);
}

#[cfg(unix)]
#[test]
fn unix_permissions_enforce_0700_parent_dir_and_0600_database_file() {
    use std::os::unix::fs::PermissionsExt;

    let tmp = TempDir::new("unix-perms");
    let parent = tmp.path("private_search_dir");
    let db_path = parent.join("search.db");

    let engine = SqliteSessionSearch::open(
        SqliteSessionSearchConfig::file(&db_path)
            .expect("cfg")
            .with_journal_mode(SearchJournalMode::Delete),
    )
    .expect("open");

    let parent_mode = fs::metadata(&parent)
        .expect("parent metadata")
        .permissions()
        .mode()
        & 0o777;
    let file_mode = fs::metadata(&db_path)
        .expect("file metadata")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(parent_mode, 0o700, "parent directory must be owner-only 0o700");
    assert_eq!(file_mode, 0o600, "database file must be owner-only 0o600");

    engine.close();
}

#[test]
fn english_trigram_search_ranking_weights_filters_prefer_content_and_within_session() {
    let tmp = TempDir::new("english-trigram");
    let db_path = tmp.path("trigram.db");
    let engine = SqliteSessionSearch::open(
        SqliteSessionSearchConfig::file(&db_path).expect("cfg"),
    )
    .expect("open");

    let corpus = SessionSearchCorpusSnapshot::complete(vec![
        SessionSnapshot::new(
            meta("s1", None, Some("/repo/alpha"), 1000, None, None),
            "rev-s1",
            vec![
                doc("s1", SessionSearchField::Title, 1, 1010, "Rust Compiler Fix"),
                doc(
                    "s1",
                    SessionSearchField::Prompt,
                    2,
                    1020,
                    "Please investigate the rust compiler error in main.rs",
                ),
                doc(
                    "s1",
                    SessionSearchField::ToolResult,
                    3,
                    1030,
                    "unindexed tool result rust compiler output",
                ),
            ],
        ),
        SessionSnapshot::new(
            meta(
                "s2",
                Some("Worker Session"),
                Some("/repo/beta"),
                2000,
                Some("subagent"),
                Some("s1"),
            ),
            "rev-s2",
            vec![
                doc(
                    "s2",
                    SessionSearchField::Response,
                    5,
                    2050,
                    "Fixed the rust compiler warning cleanly",
                ),
                doc(
                    "s2",
                    SessionSearchField::ToolCall,
                    6,
                    2060,
                    "cargo_check {\"target\":\"rust compiler\"}",
                ),
            ],
        ),
        SessionSnapshot::new(
            meta("s3", Some("NoCwd"), None, 3000, Some("cron"), None),
            "rev-s3",
            vec![doc(
                "s3",
                SessionSearchField::Thinking,
                9,
                3090,
                "Checking rust compiler flags",
            )],
        ),
    ]);

    let report = engine.reconcile_corpus(&corpus).expect("reconcile");
    assert_eq!(report.sessions_indexed, 3);
    assert_eq!(report.sessions_skipped, 0);
    assert_eq!(report.sessions_removed, 0);

    // Cross-session trigram search: title weight (4.0) > response (2.0) > thinking (1.0).
    let mut q = SessionSearchQuery::new("rust compiler");
    q.limit = Some(2);
    let res = engine.search(&q, None).expect("search");
    assert_eq!(res.items.len(), 2);
    assert!(res.has_more);
    assert!(res.complete);
    assert_eq!(res.items[0].session_id.as_str(), "s1");
    assert_eq!(res.items[0].title.as_deref(), Some("Rust Compiler Fix"));
    assert_eq!(res.items[0].matched.field, SessionSearchField::Title);
    assert_eq!(res.items[1].session_id.as_str(), "s2");

    // stream() yields Matches followed by Done with matching has_more/complete.
    let frames = engine.stream(&q, None).expect("stream");
    assert_eq!(frames.len(), 2);
    assert!(matches!(frames[0], SessionSearchStreamFrame::Matches { ref items } if items.len() == 2));
    assert_eq!(
        frames[1],
        SessionSearchStreamFrame::Done {
            has_more: true,
            complete: true,
            progress: None,
        }
    );

    // prefer_content_excerpt keeps s1 ranked #1 by title score but shows prompt excerpt.
    let pref_opts = SessionSearchOptions {
        prefer_content_excerpt: true,
        ..SessionSearchOptions::default()
    };
    let pref_res = engine.search(&q, Some(&pref_opts)).expect("prefer content");
    assert_eq!(pref_res.items[0].session_id.as_str(), "s1");
    assert_eq!(pref_res.items[0].matched.field, SessionSearchField::Prompt);
    assert!(pref_res.items[0].matched.snippet.contains("main.rs"));

    // tool-result is NOT indexed by default.
    let tr_res = engine
        .search(&SessionSearchQuery::new("unindexed tool result"), None)
        .expect("tool result search");
    assert!(tr_res.items.is_empty());

    // Workspace scope, require_cwd, origins, parent_sessions, created_at, event_time, event_seq filters.
    let mut ws_q = SessionSearchQuery::new("rust compiler");
    ws_q.scope = Some(SessionSearchScope::Workspace {
        paths: vec!["/repo/beta".to_owned()],
    });
    let ws_res = engine.search(&ws_q, None).expect("workspace search");
    assert_eq!(ws_res.items.len(), 1);
    assert_eq!(ws_res.items[0].session_id.as_str(), "s2");

    let mut req_cwd_q = SessionSearchQuery::new("rust compiler");
    req_cwd_q.require_cwd = true;
    let req_cwd_res = engine.search(&req_cwd_q, None).expect("require cwd");
    assert_eq!(req_cwd_res.items.len(), 2);
    assert!(req_cwd_res.items.iter().all(|h| h.cwd.is_some()));

    let mut origin_q = SessionSearchQuery::new("rust compiler");
    origin_q.origins = Some(vec![None]);
    let origin_res = engine.search(&origin_q, None).expect("null origin filter");
    assert_eq!(origin_res.items.len(), 1);
    assert_eq!(origin_res.items[0].session_id.as_str(), "s1");

    let mut parent_q = SessionSearchQuery::new("rust compiler");
    parent_q.parent_sessions = Some(vec![Some(sid("s1"))]);
    let parent_res = engine.search(&parent_q, None).expect("parent filter");
    assert_eq!(parent_res.items.len(), 1);
    assert_eq!(parent_res.items[0].session_id.as_str(), "s2");

    let mut time_q = SessionSearchQuery::new("rust compiler");
    time_q.created_at = Some(SessionSearchNumberRange::new(Some(2500), Some(3500)));
    let time_res = engine.search(&time_q, None).expect("created_at filter");
    assert_eq!(time_res.items.len(), 1);
    assert_eq!(time_res.items[0].session_id.as_str(), "s3");

    // Within-session search respects ranking (score DESC, seq ASC), limit/has_more, and ranges.
    let mut wq = SessionSearchWithinQuery::new(sid("s1"), "rust compiler");
    wq.limit = Some(1);
    let within = engine.search_session(&wq, None).expect("within s1");
    assert_eq!(within.session_id.as_str(), "s1");
    assert_eq!(within.cwd.as_deref(), Some("/repo/alpha"));
    assert_eq!(within.items.len(), 1);
    assert!(within.has_more);
    assert_eq!(within.items[0].field, SessionSearchField::Title);
    assert_eq!(within.items[0].seq, Some(1));

    // Unknown session -> SESSION_SEARCH_SESSION_NOT_FOUND.
    let missing_err = engine
        .search_session(&SessionSearchWithinQuery::new(sid("missing"), "rust"), None)
        .expect_err("missing session");
    assert_eq!(
        missing_err.code,
        SessionSearchErrorCode::SessionSearchSessionNotFound
    );

    engine.close();
}

#[test]
fn cjk_bigrams_1char_2char_3char_short_ascii_scan_and_utf16_excerpt_highlights() {
    let tmp = TempDir::new("cjk-highlights");
    let db_path = tmp.path("cjk.db");
    let cfg = SqliteSessionSearchConfig::file(&db_path)
        .expect("cfg")
        .with_snippet_chars(32)
        .with_weights(SearchWeights::default());
    let engine = SqliteSessionSearch::open(cfg).expect("open");

    let long_prefix = "甲".repeat(30);
    let long_suffix = "乙".repeat(30);
    let cjk_text = format!("{long_prefix} 🚀中文检索问题🚀 {long_suffix}");

    engine
        .upsert_session_snapshot(&SessionSnapshot::new(
            meta("cjk-1", Some("中文检索标题"), Some("/ws/cjk"), 5000, None, None),
            "rev-cjk-1",
            vec![
                doc("cjk-1", SessionSearchField::Prompt, 1, 5010, &cjk_text),
                doc(
                    "cjk-1",
                    SessionSearchField::Response,
                    2,
                    5020,
                    "ひらがな カタカナ 한글 테스트 v2 ok",
                ),
            ],
        ))
        .expect("upsert cjk-1");

    // 1. 2-char CJK bigram hit via cjk_fts.
    let mut q2 = SessionSearchQuery::new("检索");
    q2.fields = Some(vec![SessionSearchField::Prompt]);
    let r2 = engine.search(&q2, None).expect("2-char CJK search");
    assert_eq!(r2.items.len(), 1);
    assert_eq!(r2.items[0].session_id.as_str(), "cjk-1");
    let snippet = &r2.items[0].matched.snippet;
    assert!(snippet.chars().count() <= 32);
    assert!(snippet.starts_with('…'));
    assert!(snippet.ends_with('…'));
    assert_eq!(r2.items[0].matched.highlights.len(), 1);
    // Verify exact UTF-16 slice across astral emoji 🚀 + leading ellipsis.
    assert_eq!(utf16_slice(snippet, r2.items[0].matched.highlights[0]), "检索");

    // 2. 1-char CJK hit on trailing character of a CJK run ("题") via cjk_fts `"题"*`.
    let mut q1 = SessionSearchQuery::new("题");
    q1.fields = Some(vec![SessionSearchField::Prompt]);
    let r1 = engine.search(&q1, None).expect("1-char CJK search");
    assert_eq!(r1.items.len(), 1);
    assert_eq!(
        utf16_slice(&r1.items[0].matched.snippet, r1.items[0].matched.highlights[0]),
        "题"
    );

    // 3. 3+-char CJK trigram hit via docs_fts.
    let mut q3 = SessionSearchQuery::new("中文检索");
    q3.fields = Some(vec![SessionSearchField::Prompt]);
    let r3 = engine.search(&q3, None).expect("3-char CJK search");
    assert_eq!(r3.items.len(), 1);
    assert_eq!(
        utf16_slice(&r3.items[0].matched.snippet, r3.items[0].matched.highlights[0]),
        "中文检索"
    );

    // 4. Japanese kana & Korean Hangul 2-char bigram hits.
    for term in ["らが", "カタ", "한글"] {
        let r = engine
            .search(&SessionSearchQuery::new(term), None)
            .expect("kana/hangul search");
        assert_eq!(r.items.len(), 1, "expected hit for `{term}`");
        assert_eq!(
            utf16_slice(&r.items[0].matched.snippet, r.items[0].matched.highlights[0]),
            term
        );
    }

    // 5. Short non-CJK 2-char query ("v2") hits via recency scan fallback.
    let short_res = engine
        .search(&SessionSearchQuery::new("v2"), None)
        .expect("short ascii scan");
    assert_eq!(short_res.items.len(), 1);
    assert_eq!(short_res.items[0].session_id.as_str(), "cjk-1");
    assert_eq!(
        utf16_slice(
            &short_res.items[0].matched.snippet,
            short_res.items[0].matched.highlights[0]
        ),
        "v2"
    );

    engine.close();
}

#[test]
fn delete_session_removes_hits_and_preserves_fork_inherited_prefix() {
    let tmp = TempDir::new("delete-and-fork");
    let db_path = tmp.path("fork.db");
    let engine = SqliteSessionSearch::open(
        SqliteSessionSearchConfig::file(&db_path).expect("cfg"),
    )
    .expect("open");

    let shared_docs = vec![
        doc("parent-1", SessionSearchField::Title, 0, 100, "Shared Parent Title"),
        doc(
            "parent-1",
            SessionSearchField::Prompt,
            1,
            110,
            "inherited alpha keyword 中文共享",
        ),
    ];

    let fork_docs = vec![
        doc("fork-1", SessionSearchField::Title, 0, 100, "Shared Parent Title"),
        doc(
            "fork-1",
            SessionSearchField::Prompt,
            1,
            110,
            "inherited alpha keyword 中文共享",
        ),
        doc(
            "fork-1",
            SessionSearchField::Response,
            2,
            200,
            "fork exclusive branch conclusion",
        ),
    ];

    let corpus = SessionSearchCorpusSnapshot::complete(vec![
        SessionSnapshot::new(
            meta("parent-1", None, Some("/ws"), 100, None, None),
            "rev-p1",
            shared_docs,
        )
        .with_stored_count(2),
        SessionSnapshot::new(
            meta("fork-1", None, Some("/ws"), 150, None, Some("parent-1")),
            "rev-f1",
            fork_docs,
        )
        .with_stored_count(3)
        .with_inherited(2),
        SessionSnapshot::new(
            meta("ephemeral-1", None, Some("/ws"), 180, None, None),
            "rev-e1",
            vec![doc(
                "ephemeral-1",
                SessionSearchField::Prompt,
                0,
                180,
                "ephemeral delete target 临时删除",
            )],
        ),
    ]);

    engine.reconcile_corpus(&corpus).expect("reconcile");

    // Verify fork shared parent prefix (`stored_sessions.inherited == 2`).
    let fork_state = engine
        .stored_session_state(&sid("fork-1"))
        .expect("state")
        .expect("fork state present");
    assert_eq!(fork_state.inherited, 2);

    // Delete `ephemeral-1`: must no longer match English or CJK queries.
    assert!(engine.remove_session(&sid("ephemeral-1")).expect("remove ephemeral"));
    assert!(!engine.remove_session(&sid("ephemeral-1")).expect("remove idempotent"));
    assert!(engine
        .stored_session_state(&sid("ephemeral-1"))
        .expect("state after remove")
        .is_none());
    assert!(engine
        .search(&SessionSearchQuery::new("ephemeral delete"), None)
        .expect("search deleted english")
        .items
        .is_empty());
    assert!(engine
        .search(&SessionSearchQuery::new("临时删除"), None)
        .expect("search deleted cjk")
        .items
        .is_empty());

    // Delete `parent-1`: parent disappears, while `fork-1` retains copied inherited prefix + title!
    assert!(engine.remove_session(&sid("parent-1")).expect("remove parent"));
    let inherited_hits = engine
        .search(&SessionSearchQuery::new("inherited alpha"), None)
        .expect("search inherited after parent delete");
    assert_eq!(inherited_hits.items.len(), 1);
    assert_eq!(inherited_hits.items[0].session_id.as_str(), "fork-1");
    assert_eq!(
        inherited_hits.items[0].title.as_deref(),
        Some("Shared Parent Title")
    );

    let inherited_cjk = engine
        .search(&SessionSearchQuery::new("共享"), None)
        .expect("search inherited cjk");
    assert_eq!(inherited_cjk.items.len(), 1);
    assert_eq!(inherited_cjk.items[0].session_id.as_str(), "fork-1");

    // Complete-listing reconcile with empty sessions evicts remaining sessions.
    let evict_report = engine
        .reconcile_corpus(&SessionSearchCorpusSnapshot::complete(vec![]))
        .expect("evict all");
    assert_eq!(evict_report.sessions_removed, 1);
    assert!(engine
        .search(&SessionSearchQuery::new("inherited alpha"), None)
        .expect("empty after evict")
        .items
        .is_empty());

    engine.close();
}

#[test]
fn close_and_reopen_persists_hits_skips_unchanged_revision_and_rebuilds_on_config_change() {
    let tmp = TempDir::new("reopen-persist");
    let db_path = tmp.path("persist.db");

    let snap = SessionSnapshot::new(
        meta("persisted-1", Some("Persistent Title"), Some("/ws"), 9000, None, None),
        "rev-persist-1",
        vec![doc(
            "persisted-1",
            SessionSearchField::Prompt,
            1,
            9010,
            "persistent trigram needle 持久化检索",
        )],
    );

    {
        let engine = SqliteSessionSearch::open(
            SqliteSessionSearchConfig::file(&db_path)
                .expect("cfg")
                .with_source_tag("store-alpha"),
        )
        .expect("open 1");
        let rep = engine.upsert_session_snapshot(&snap).expect("upsert");
        assert!(!rep.skipped);
        assert_eq!(rep.docs_written, 2); // title + prompt
        engine.close();
    }

    // Reopen with identical source_tag and extraction settings -> hits persist immediately!
    {
        let engine = SqliteSessionSearch::open(
            SqliteSessionSearchConfig::file(&db_path)
                .expect("cfg")
                .with_source_tag("store-alpha"),
        )
        .expect("open 2");

        let en = engine
            .search(&SessionSearchQuery::new("persistent trigram"), None)
            .expect("en search after reopen");
        assert_eq!(en.items.len(), 1);
        assert_eq!(en.items[0].session_id.as_str(), "persisted-1");

        let cjk = engine
            .search(&SessionSearchQuery::new("持久化"), None)
            .expect("cjk search after reopen");
        assert_eq!(cjk.items.len(), 1);

        // Same revision fast-skips with 0 docs written.
        let rep = engine.upsert_session_snapshot(&snap).expect("skip upsert");
        assert!(rep.skipped);
        assert_eq!(rep.docs_written, 0);

        engine.close();
    }

    // Reopen with changed extraction settings (`index_tool_results = true`) -> rebuilds index!
    {
        let engine = SqliteSessionSearch::open(
            SqliteSessionSearchConfig::file(&db_path)
                .expect("cfg")
                .with_source_tag("store-alpha")
                .with_index_tool_results(true),
        )
        .expect("open 3 with changed options");

        let after_rebuild = engine
            .search(&SessionSearchQuery::new("persistent trigram"), None)
            .expect("search after rebuild");
        assert!(
            after_rebuild.items.is_empty(),
            "changed options_key must rebuild derived tables"
        );
        engine.close();
    }
}

#[test]
fn stored_sessions_partial_incremental_append_and_prefix_divergence_rewrite() {
    let tmp = TempDir::new("stored-sessions-progress");
    let db_path = tmp.path("progress.db");
    let engine = SqliteSessionSearch::open(
        SqliteSessionSearchConfig::file(&db_path).expect("cfg"),
    )
    .expect("open");

    let h = meta("inc-1", None, Some("/ws"), 1000, None, None);

    // 1. Partial snapshot (`revision = None`, `stored_count = 2`).
    let partial_rep = engine
        .upsert_session_snapshot(&SessionSnapshot::partial(
            h.clone(),
            2,
            vec![
                doc("inc-1", SessionSearchField::Prompt, 0, 1000, "first message alpha"),
                doc("inc-1", SessionSearchField::Response, 1, 1010, "second message beta"),
            ],
        ))
        .expect("upsert partial");
    assert!(!partial_rep.skipped);
    assert!(!partial_rep.replaced);
    assert_eq!(partial_rep.docs_written, 2);

    let st1 = engine
        .stored_session_state(&sid("inc-1"))
        .expect("state 1")
        .expect("present");
    assert_eq!(st1.revision, None);
    assert_eq!(st1.stored_count, 2);
    assert_eq!(st1.prefix_hash.len(), 64);
    assert_eq!(st1.header_hash.len(), 64);

    // 2. Incremental append: identical prefix [0..2) + new seq 2 + complete revision.
    let append_rep = engine
        .upsert_session_snapshot(
            &SessionSnapshot::new(
                h.clone(),
                "rev-complete-3",
                vec![
                    doc("inc-1", SessionSearchField::Prompt, 0, 1000, "first message alpha"),
                    doc("inc-1", SessionSearchField::Response, 1, 1010, "second message beta"),
                    doc("inc-1", SessionSearchField::Prompt, 2, 1020, "third appended gamma"),
                ],
            )
            .with_stored_count(3),
        )
        .expect("upsert append");
    assert!(!append_rep.skipped);
    assert!(!append_rep.replaced);
    assert_eq!(append_rep.docs_written, 1, "only new seq=2 doc should be written");

    let st2 = engine
        .stored_session_state(&sid("inc-1"))
        .expect("state 2")
        .expect("present");
    assert_eq!(st2.revision.as_deref(), Some("rev-complete-3"));
    assert_eq!(st2.stored_count, 3);
    assert_eq!(st2.session_key, st1.session_key);
    assert_ne!(st2.prefix_hash, st1.prefix_hash);

    // 3. Prefix divergence (seq 0 edited) -> full replacement.
    let rewrite_rep = engine
        .upsert_session_snapshot(
            &SessionSnapshot::new(
                h,
                "rev-rewritten-4",
                vec![
                    doc("inc-1", SessionSearchField::Prompt, 0, 1000, "rewritten delta message"),
                    doc("inc-1", SessionSearchField::Response, 1, 1010, "second message beta"),
                    doc("inc-1", SessionSearchField::Prompt, 2, 1020, "third appended gamma"),
                ],
            )
            .with_stored_count(3),
        )
        .expect("upsert rewrite");
    assert!(rewrite_rep.replaced);
    assert_eq!(rewrite_rep.docs_written, 3);

    assert!(engine
        .search(&SessionSearchQuery::new("first message alpha"), None)
        .expect("old prefix gone")
        .items
        .is_empty());
    assert_eq!(
        engine
            .search(&SessionSearchQuery::new("rewritten delta"), None)
            .expect("new prefix searchable")
            .items
            .len(),
        1
    );

    engine.close();
}

#[test]
fn rejects_foreign_application_id_unrecognized_nonempty_and_unknown_tables_without_mutation() {
    let tmp = TempDir::new("foreign-db");

    // 1. Foreign application_id (0x44534851 = DSHQ).
    let foreign_path = tmp.path("foreign.db");
    {
        let conn = Connection::open(&foreign_path).expect("create foreign");
        conn.execute_batch(
            "PRAGMA application_id = 0x44534851;
             CREATE TABLE canonical_records (id INTEGER PRIMARY KEY, val TEXT NOT NULL);
             INSERT INTO canonical_records (id, val) VALUES (1, 'must-survive');",
        )
        .expect("seed foreign");
    }
    let err = SqliteSessionSearch::open(
        SqliteSessionSearchConfig::file(&foreign_path).expect("cfg"),
    )
    .expect_err("foreign app_id must be rejected");
    assert_eq!(err.code, SessionSearchErrorCode::SessionSearchIndexFailed);
    {
        let conn = Connection::open(&foreign_path).expect("reopen foreign");
        let app_id: i64 = conn
            .query_row("PRAGMA application_id", [], |r| r.get(0))
            .expect("app_id");
        let val: String = conn
            .query_row("SELECT val FROM canonical_records WHERE id = 1", [], |r| r.get(0))
            .expect("row intact");
        assert_eq!(app_id, 0x44534851);
        assert_eq!(val, "must-survive");
    }

    // 2. Unrecognized non-empty DB (application_id = 0 with user table).
    let nonempty_path = tmp.path("nonempty.db");
    {
        let conn = Connection::open(&nonempty_path).expect("create nonempty");
        conn.execute_batch(
            "CREATE TABLE legacy_notes (id INTEGER PRIMARY KEY, note TEXT);
             INSERT INTO legacy_notes VALUES (1, 'keep');",
        )
        .expect("seed nonempty");
    }
    let err2 = SqliteSessionSearch::open(
        SqliteSessionSearchConfig::file(&nonempty_path).expect("cfg"),
    )
    .expect_err("non-empty app_id=0 DB must be rejected");
    assert_eq!(err2.code, SessionSearchErrorCode::SessionSearchIndexFailed);
    {
        let conn = Connection::open(&nonempty_path).expect("verify nonempty untouched");
        let note: String = conn
            .query_row("SELECT note FROM legacy_notes WHERE id = 1", [], |r| r.get(0))
            .expect("note intact");
        assert_eq!(note, "keep");
    }

    // 3. DSHS-stamped DB containing an extra unknown table.
    let rogue_path = tmp.path("rogue.db");
    {
        let engine = SqliteSessionSearch::open(
            SqliteSessionSearchConfig::file(&rogue_path).expect("cfg"),
        )
        .expect("open valid");
        engine.close();
        let conn = Connection::open(&rogue_path).expect("inject rogue");
        conn.execute_batch("CREATE TABLE rogue_table (id INTEGER PRIMARY KEY);")
            .expect("create rogue");
    }
    let err3 = SqliteSessionSearch::open(
        SqliteSessionSearchConfig::file(&rogue_path).expect("cfg"),
    )
    .expect_err("DSHS DB with foreign table must be rejected");
    assert_eq!(err3.code, SessionSearchErrorCode::SessionSearchIndexFailed);
}

#[test]
fn version_tampering_resets_and_rebuilds_derived_tables_and_stamps_version_2() {
    let tmp = TempDir::new("version-reset");
    let db_path = tmp.path("tamper.db");

    {
        let engine = SqliteSessionSearch::open(
            SqliteSessionSearchConfig::file(&db_path).expect("cfg"),
        )
        .expect("open 1");
        engine
            .upsert_session_snapshot(&SessionSnapshot::new(
                meta("old-1", Some("Stale Title"), Some("/ws"), 100, None, None),
                "rev-old",
                vec![doc("old-1", SessionSearchField::Prompt, 1, 110, "stale old version text")],
            ))
            .expect("upsert old");
        engine.close();
    }

    // Tamper user_version to 1 (old version) and reopen -> must reset & rebuild cleanly!
    {
        let conn = Connection::open(&db_path).expect("tamper v1");
        conn.execute_batch("PRAGMA user_version = 1;").expect("set v1");
    }
    {
        let engine = SqliteSessionSearch::open(
            SqliteSessionSearchConfig::file(&db_path).expect("cfg"),
        )
        .expect("reopen after v1 tamper");

        let stale = engine
            .search(&SessionSearchQuery::new("stale old version"), None)
            .expect("search after v1 reset");
        assert!(stale.items.is_empty(), "stale data must be wiped on version reset");

        // Fresh indexing & search works on rebuilt DB.
        engine
            .upsert_session_snapshot(&SessionSnapshot::new(
                meta("new-2", None, Some("/ws"), 200, None, None),
                "rev-new",
                vec![doc("new-2", SessionSearchField::Prompt, 1, 210, "rebuilt fresh indexing")],
            ))
            .expect("upsert new");
        let fresh = engine
            .search(&SessionSearchQuery::new("rebuilt fresh"), None)
            .expect("search rebuilt");
        assert_eq!(fresh.items.len(), 1);
        engine.close();
    }

    // Also verify future tampered version (99) resets and re-stamps version 2 + DSHS.
    {
        let conn = Connection::open(&db_path).expect("tamper v99");
        conn.execute_batch("PRAGMA user_version = 99;").expect("set v99");
    }
    {
        let engine = SqliteSessionSearch::open(
            SqliteSessionSearchConfig::file(&db_path).expect("cfg"),
        )
        .expect("reopen after v99 tamper");
        assert!(engine
            .search(&SessionSearchQuery::new("rebuilt fresh"), None)
            .expect("search after v99 reset")
            .items
            .is_empty());
        engine.close();
    }

    let raw = Connection::open(&db_path).expect("verify final pragmas");
    let app_id: i64 = raw
        .query_row("PRAGMA application_id", [], |r| r.get(0))
        .expect("app_id");
    let version: i64 = raw
        .query_row("PRAGMA user_version", [], |r| r.get(0))
        .expect("version");
    assert_eq!(app_id as u32, SESSION_SEARCH_SQLITE_APPLICATION_ID);
    assert_eq!(version, SESSION_SEARCH_SQLITE_SCHEMA_VERSION);
}

#[test]
fn cordis_plugin_caps_gate_duplicate_mount_safety_and_dispose_order() {
    assert_eq!(declared_caps(), vec![Cap::Fs]);
    assert_eq!(UPSTREAM_SESSION_SEARCH_SQLITE_INJECT, ["sessionPersistence"]);

    let tmp = TempDir::new("cordis-plugin");
    let db_path = tmp.path("cordis.db");
    let engine = Arc::new(
        SqliteSessionSearch::open(SqliteSessionSearchConfig::file(&db_path).expect("cfg"))
            .expect("open"),
    );
    assert_eq!(engine.name(), SESSION_SEARCH_SERVICE_NAME);
    assert!(engine.check());

    // 1. Mount without Cap::Fs Grant is refused (Invariant #2) without closing engine.
    let ungranted = Context::root();
    let denied = ungranted
        .plugin(SqliteSessionSearch::plugin(Arc::clone(&engine)))
        .expect_err("mount without Cap::Fs must be refused");
    assert_eq!(denied.code, ErrorCode::CapabilityDenied);
    assert!(!engine.is_closed());

    // 2. Mount with Cap::Fs Grant succeeds and provides "sessionSearch".
    let sim = Arc::new(SimHost::new(1_000));
    let gate = CapabilityGate::from_grants("root", [Grant::direct([Cap::Fs])]);
    let root = Context::root_with_host(sim as Arc<dyn HostCaps>, gate);
    let grant = Grant::direct([Cap::Fs]);

    // Verify exact dispose order: unregister event fires BEFORE shutdown() closes engine.
    let saw_unregister_while_open = Arc::new(AtomicBool::new(false));
    let flag_clone = Arc::clone(&saw_unregister_while_open);
    let engine_clone = Arc::clone(&engine);
    let _listener = root
        .events()
        .on_emit::<ServiceEvent>(move |ev| {
            if ev.name == SESSION_SEARCH_SERVICE_NAME && !ev.provided {
                flag_clone.store(!engine_clone.is_closed(), Ordering::SeqCst);
            }
            Ok(())
        })
        .expect("subscribe service events");

    let fiber = root
        .plugin_with_grants(
            SqliteSessionSearch::plugin(Arc::clone(&engine)),
            vec![grant.clone()],
        )
        .expect("mount sessionSearch plugin");

    let located = root
        .locate::<SqliteSessionSearch>(SESSION_SEARCH_SERVICE_NAME)
        .expect("locate sessionSearch");
    assert!(Arc::ptr_eq(&located, &engine));

    // Exercise located service.
    located
        .upsert_session_snapshot(&SessionSnapshot::new(
            meta("cordis-s1", Some("Cordis Session"), Some("/ws"), 1000, None, None),
            "rev-cordis-1",
            vec![doc(
                "cordis-s1",
                SessionSearchField::Prompt,
                1,
                1010,
                "cordis plugin trigram lookup",
            )],
        ))
        .expect("upsert via cordis");
    let hits = located
        .search(&SessionSearchQuery::new("cordis plugin"), None)
        .expect("search via cordis");
    assert_eq!(hits.items.len(), 1);

    // 3. Duplicate mount in the same scope fails AND does NOT close the failing engine!
    let db_path_2 = tmp.path("cordis-2.db");
    let engine_2 = Arc::new(
        SqliteSessionSearch::open(SqliteSessionSearchConfig::file(&db_path_2).expect("cfg"))
            .expect("open 2"),
    );
    let dup_err = root
        .plugin_with_grants(
            SqliteSessionSearch::plugin(Arc::clone(&engine_2)),
            vec![grant.clone()],
        )
        .expect_err("duplicate mount must fail");
    assert_eq!(dup_err.code, ErrorCode::InvalidInput);
    assert!(
        !engine_2.is_closed(),
        "failed duplicate mount must NOT shut down the failing engine"
    );
    assert!(
        !engine.is_closed(),
        "failed duplicate mount must leave existing mounted engine intact"
    );

    // 4. Disposing fiber unregisters "sessionSearch" FIRST, then shuts down engine.
    fiber.dispose().expect("dispose fiber");
    assert!(
        saw_unregister_while_open.load(Ordering::SeqCst),
        "ServiceEvent(provided=false) must fire BEFORE engine.shutdown()"
    );
    assert!(engine.is_closed());
    assert!(!engine.check());
    assert!(!engine.capabilities().enabled);
    assert!(root
        .locate::<SqliteSessionSearch>(SESSION_SEARCH_SERVICE_NAME)
        .is_err());

    let closed_err = engine
        .search(&SessionSearchQuery::new("cordis plugin"), None)
        .expect_err("closed engine must reject queries");
    assert_eq!(closed_err.code, SessionSearchErrorCode::SessionSearchClosed);

    // 5. Mounting an already-closed engine is refused.
    let closed_mount = root
        .plugin_with_grants(
            SqliteSessionSearch::plugin(Arc::clone(&engine)),
            vec![grant],
        )
        .expect_err("mounting already-closed engine must fail");
    assert_eq!(closed_mount.code, ErrorCode::InvalidState);

    // Cleanly close engine_2.
    engine_2.shutdown();
}

#[test]
fn redaction_aborted_reclaim_and_bar_v2_bounds_never_leak_secrets_or_paths() {
    let tmp = TempDir::new("redaction");
    let secret_path = tmp.path("TOP_SECRET_PATH_998877.sqlite");
    let secret_doc = "TOP_SECRET_DOCUMENT_PAYLOAD_112233";
    let secret_title = "TOP_SECRET_TITLE_445566";
    let secret_rev = "TOP_SECRET_REVISION_778899";
    let secret_query = "TOP_SECRET_QUERY_TOKEN_334455";

    let cfg = SqliteSessionSearchConfig::file(&secret_path)
        .expect("cfg")
        .with_source_tag("TOP_SECRET_SOURCE_TAG_001122");
    assert!(!format!("{cfg:?}").contains("TOP_SECRET_PATH_998877"));
    assert!(!format!("{cfg:?}").contains("TOP_SECRET_SOURCE_TAG_001122"));

    let engine = SqliteSessionSearch::open(cfg).expect("open");
    assert!(!format!("{engine:?}").contains("TOP_SECRET_PATH_998877"));

    let snap = SessionSnapshot::new(
        meta(
            "red-1",
            Some(secret_title),
            Some("/TOP_SECRET_CWD_556677"),
            1000,
            None,
            None,
        ),
        secret_rev,
        vec![doc("red-1", SessionSearchField::Prompt, 1, 1010, secret_doc)],
    );
    let snap_dbg = format!("{snap:?}");
    assert!(!snap_dbg.contains(secret_doc));
    assert!(!snap_dbg.contains(secret_title));
    assert!(!snap_dbg.contains(secret_rev));
    assert!(!snap_dbg.contains("TOP_SECRET_CWD_556677"));

    engine.upsert_session_snapshot(&snap).expect("upsert");
    let st = engine
        .stored_session_state(&sid("red-1"))
        .expect("state")
        .expect("present");
    assert!(!format!("{st:?}").contains(secret_rev));

    // Oversize doc input fails closed without echoing payload.
    let huge_doc = format!("{secret_doc}{}", "x".repeat(MAX_DOC_INPUT_BYTES));
    let huge_err = engine
        .upsert_session_snapshot(&SessionSnapshot::new(
            meta("red-huge", None, None, 1000, None, None),
            "rev-huge",
            vec![doc("red-huge", SessionSearchField::Prompt, 0, 1000, &huge_doc)],
        ))
        .expect_err("oversize doc must fail");
    assert_eq!(huge_err.code, SessionSearchErrorCode::SessionSearchIndexFailed);
    assert!(!huge_err.to_string().contains(secret_doc));

    // Aborted option returns SESSION_SEARCH_ABORTED without echoing secret query.
    let abort_err = engine
        .search(
            &SessionSearchQuery::new(secret_query),
            Some(&SessionSearchOptions {
                aborted: true,
                ..SessionSearchOptions::default()
            }),
        )
        .expect_err("aborted search");
    assert_eq!(abort_err.code, SessionSearchErrorCode::SessionSearchAborted);
    assert!(!abort_err.to_string().contains(secret_query));

    // reclaim_free_pages runs cleanly on an open index.
    let more_to_reclaim = engine.reclaim_free_pages().expect("reclaim");
    assert!(!more_to_reclaim);

    engine.close();
}

#[test]
fn in_memory_journal_modes_active_writer_rebuild_guard_and_header_change_replace() {
    // 1. `:memory:` target via `from_path` works end-to-end.
    let mem = SqliteSessionSearch::open(
        SqliteSessionSearchConfig::from_path(":memory:").expect("mem cfg"),
    )
    .expect("open memory");
    mem.upsert_session_snapshot(&SessionSnapshot::new(
        meta("mem-1", Some("In-Memory Session"), Some("/mem"), 100, None, None),
        "rev-mem-1",
        vec![doc("mem-1", SessionSearchField::Prompt, 0, 100, "memory trigram 中文")],
    ))
    .expect("upsert mem");
    assert_eq!(
        mem.search(&SessionSearchQuery::new("memory trigram"), None)
            .expect("mem en")
            .items
            .len(),
        1
    );
    assert_eq!(
        mem.search(&SessionSearchQuery::new("中文"), None)
            .expect("mem cjk")
            .items
            .len(),
        1
    );

    // Header change (cwd modified) forces full replacement and updates header_hash.
    let prev_state = mem
        .stored_session_state(&sid("mem-1"))
        .expect("state")
        .expect("present");
    let header_rep = mem
        .upsert_session_snapshot(&SessionSnapshot::new(
            meta("mem-1", Some("In-Memory Session"), Some("/mem-moved"), 100, None, None),
            "rev-mem-2",
            vec![doc("mem-1", SessionSearchField::Prompt, 0, 100, "memory trigram 中文")],
        ))
        .expect("upsert moved");
    assert!(header_rep.replaced);
    let next_state = mem
        .stored_session_state(&sid("mem-1"))
        .expect("state 2")
        .expect("present 2");
    assert_ne!(prev_state.header_hash, next_state.header_hash);
    mem.close();

    // 2. All whitelisted journal modes open cleanly on disk.
    let tmp = TempDir::new("journal-and-writers");
    for mode in SearchJournalMode::ALL {
        let p = tmp.path(&format!("mode-{}.db", mode.as_str()));
        let e = SqliteSessionSearch::open(
            SqliteSessionSearchConfig::file(&p)
                .expect("cfg")
                .with_journal_mode(mode),
        )
        .expect("open mode");
        e.close();
    }

    // 3. Active writer guard: another open engine with different source_tag cannot rebuild.
    let shared_path = tmp.path("shared-writer.db");
    let active = SqliteSessionSearch::open(
        SqliteSessionSearchConfig::file(&shared_path)
            .expect("cfg")
            .with_source_tag("store-one"),
    )
    .expect("open active writer");

    let conflict_err = SqliteSessionSearch::open(
        SqliteSessionSearchConfig::file(&shared_path)
            .expect("cfg")
            .with_source_tag("store-two"),
    )
    .expect_err("rebuilding while active writer runs must fail");
    assert_eq!(conflict_err.code, SessionSearchErrorCode::SessionSearchIndexFailed);

    active.close();
}
