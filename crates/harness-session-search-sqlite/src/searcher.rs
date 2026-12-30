//! Ranked FTS5 trigram / CJK-bigram / short-term-scan reads over the SQLite
//! session-search index, reusing `harness-session-search` query planning,
//! compilation, exact verification, scoring, and UTF-16 highlighted excerpts.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/session-search/session-search-sqlite/src/query-plan.ts:181-250`
//!     (`CompiledSessionPredicate`, `compileSessionPredicate`, `addNullableJsonList`)
//!   - `upstream/dsh/packages/session-search/session-search-sqlite/src/searcher.ts:55-313`
//!     (`rangeClauses`, `postingsQuery`, `better`, `rank`, `SessionSearcher`:
//!     `sessions`, `session`, `withinSession`, `titleMatches`, `verify`,
//!     `scannedMatches`, `collect`, `ranked`, `hit`)
//!   - `upstream/dsh/packages/session-search/session-search-sqlite/resources/sql/search/*.sql`
//!     (`postings`, `recent`, `titles`, `verify`, `excerpt`, `header`, `within`,
//!     `within-postings`)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/effects.txt:5-23` (pure verification, scoring, and
//!     excerpt highlighting delegated directly to `harness-session-search`
//!     without duplicating text-fold/match/score logic or requiring SQLite UDF
//!     FFI callbacks)
//!   - `upstream/blood-guide/traps.txt:19-28` (checked integer conversions,
//!     deterministic tie-breaking, zero panics, redacted errors)

use std::cmp::Ordering;
use std::collections::{HashMap, HashSet};

use harness_session_search::{
    build_excerpt, match_score, match_text, CompiledQuery, ResolvedSessionSearchQuery,
    ResolvedWithinSearchQuery, SearchWeights, SessionSearchError, SessionSearchField,
    SessionSearchMatch, SessionSearchNumberRange, SessionSearchSessionHit,
    SessionSearchStreamFrame, SessionSearchWithinResult, TextFolder,
};
use harness_types::SessionId;
use rusqlite::types::Value as SqlValue;
use rusqlite::{params, params_from_iter, Connection, OptionalExtension};

use crate::database::ResolvedConfig;
use crate::error::{index_failed, invalid_filter, session_not_found, sqlite_index_error};
use crate::hash::{encode_json_i64_array, encode_json_str_array};

/// Parameterized SQL predicate fragment over `sessions AS s` (`query-plan.ts:53-57`).
pub(crate) struct CompiledSessionPredicate {
    pub(crate) sql: String,
    pub(crate) params: Vec<SqlValue>,
    pub(crate) impossible: bool,
}

#[derive(Clone)]
struct SessionRow {
    session_key: i64,
    session_id: SessionId,
    cwd: Option<String>,
    created_at: u64,
    parent_session: Option<SessionId>,
}

#[derive(Clone, Copy)]
struct DocScore {
    doc_id: i64,
    seq: u64,
    time: u64,
    field: SessionSearchField,
    score: f64,
}

struct MatchRow {
    session: SessionRow,
    doc: DocScore,
}

struct SessionMatches {
    session: SessionRow,
    best: DocScore,
    content: Option<DocScore>,
}

struct Postings<'a> {
    table: &'static str,
    match_expr: &'a str,
}

fn postings_query(compiled: &CompiledQuery) -> Option<Postings<'_>> {
    if let Some(ref trigrams) = compiled.trigrams {
        return Some(Postings {
            table: "docs_fts",
            match_expr: trigrams.as_str(),
        });
    }
    compiled.cjk.as_deref().map(|cjk| Postings {
        table: "cjk_fts",
        match_expr: cjk,
    })
}

/// Compile session-level SQL predicates over `sessions AS s` using
/// `json_each(?)` for list filters (`query-plan.ts:181-250`).
pub(crate) fn compile_session_predicate(
    spec: &ResolvedSessionSearchQuery,
) -> Result<CompiledSessionPredicate, SessionSearchError> {
    const LOC: &str =
        "harness-session-search-sqlite::searcher::compile_session_predicate (query-plan.ts:181-250)";
    if spec.is_impossible() {
        return Ok(CompiledSessionPredicate {
            sql: "0".to_owned(),
            params: Vec::new(),
            impossible: true,
        });
    }

    let mut clauses: Vec<String> = Vec::new();
    let mut params: Vec<SqlValue> = Vec::new();

    if let Some(ref paths) = spec.workspace_paths {
        let refs: Vec<&str> = paths.iter().map(String::as_str).collect();
        clauses.push("s.cwd IN (SELECT value FROM json_each(?))".to_owned());
        params.push(SqlValue::Text(encode_json_str_array(&refs, LOC)?));
    }
    if spec.require_cwd {
        clauses.push("s.cwd IS NOT NULL".to_owned());
    }
    if let Some(ref include_ids) = spec.include_session_ids {
        let refs: Vec<&str> = include_ids.iter().map(SessionId::as_str).collect();
        clauses.push("s.session_id IN (SELECT value FROM json_each(?))".to_owned());
        params.push(SqlValue::Text(encode_json_str_array(&refs, LOC)?));
    }
    if let Some(ref exclude_ids) = spec.exclude_session_ids {
        if !exclude_ids.is_empty() {
            let refs: Vec<&str> = exclude_ids.iter().map(SessionId::as_str).collect();
            clauses.push("s.session_id NOT IN (SELECT value FROM json_each(?))".to_owned());
            params.push(SqlValue::Text(encode_json_str_array(&refs, LOC)?));
        }
    }
    if let Some(ref origins) = spec.origins {
        add_nullable_json_list(&mut clauses, &mut params, "s.origin", origins, LOC)?;
    }
    if let Some(ref parents) = spec.parent_sessions {
        let as_strings: Vec<Option<&str>> = parents
            .iter()
            .map(|p| p.as_ref().map(SessionId::as_str))
            .collect();
        add_nullable_json_str_list(&mut clauses, &mut params, "s.parent_session", &as_strings, LOC)?;
    }
    if let Some(range) = spec.created_at {
        push_range_clauses("s.created_at", Some(range), &mut clauses, &mut params, LOC)?;
    }

    let sql = if clauses.is_empty() {
        "1".to_owned()
    } else {
        clauses.join(" AND ")
    };

    Ok(CompiledSessionPredicate {
        sql,
        params,
        impossible: false,
    })
}

fn add_nullable_json_list(
    clauses: &mut Vec<String>,
    params: &mut Vec<SqlValue>,
    column: &'static str,
    values: &[Option<String>],
    location: &'static str,
) -> Result<(), SessionSearchError> {
    let refs: Vec<Option<&str>> = values.iter().map(|v| v.as_deref()).collect();
    add_nullable_json_str_list(clauses, params, column, &refs, location)
}

fn add_nullable_json_str_list(
    clauses: &mut Vec<String>,
    params: &mut Vec<SqlValue>,
    column: &'static str,
    values: &[Option<&str>],
    location: &'static str,
) -> Result<(), SessionSearchError> {
    let non_null: Vec<&str> = values.iter().filter_map(|v| *v).collect();
    let has_null = values.iter().any(Option::is_none);
    let mut parts: Vec<String> = Vec::with_capacity(2);
    if !non_null.is_empty() {
        parts.push(format!("{column} IN (SELECT value FROM json_each(?))"));
        params.push(SqlValue::Text(encode_json_str_array(&non_null, location)?));
    }
    if has_null {
        parts.push(format!("{column} IS NULL"));
    }
    if !parts.is_empty() {
        clauses.push(format!("({})", parts.join(" OR ")));
    }
    Ok(())
}

fn push_range_clauses(
    column: &'static str,
    range: Option<SessionSearchNumberRange>,
    clauses: &mut Vec<String>,
    params: &mut Vec<SqlValue>,
    location: &'static str,
) -> Result<(), SessionSearchError> {
    let Some(range) = range else {
        return Ok(());
    };
    if let Some(from) = range.from {
        let val = i64::try_from(from).map_err(|_| {
            invalid_filter(
                "range lower bound exceeds SQLite i64 range",
                "from <= i64::MAX",
                format!("from={from}"),
                location,
                "supply a range lower bound within i64 range",
            )
        })?;
        clauses.push(format!("{column} >= ?"));
        params.push(SqlValue::Integer(val));
    }
    if let Some(to) = range.to {
        let val = i64::try_from(to).map_err(|_| {
            invalid_filter(
                "range upper bound exceeds SQLite i64 range",
                "to <= i64::MAX",
                format!("to={to}"),
                location,
                "supply a range upper bound within i64 range",
            )
        })?;
        clauses.push(format!("{column} <= ?"));
        params.push(SqlValue::Integer(val));
    }
    Ok(())
}

fn and_clauses(clauses: &[String]) -> String {
    let mut out = String::new();
    for clause in clauses {
        out.push_str(" AND ");
        out.push_str(clause);
    }
    out
}

/// Upstream `better(left, right)` comparator (`searcher.ts:96-98`) with
/// deterministic `doc_id` tie-break.
fn better(left: DocScore, right: DocScore) -> bool {
    match left.score.total_cmp(&right.score) {
        Ordering::Greater => true,
        Ordering::Less => false,
        Ordering::Equal => {
            if left.time != right.time {
                left.time > right.time
            } else {
                left.doc_id > right.doc_id
            }
        }
    }
}

/// Upstream `rank(left, right)` comparator (`searcher.ts:100-102`):
/// `best.score DESC, best.time DESC, session_key ASC`.
fn rank_sessions(left: &SessionMatches, right: &SessionMatches) -> Ordering {
    right
        .best
        .score
        .total_cmp(&left.best.score)
        .then_with(|| right.best.time.cmp(&left.best.time))
        .then_with(|| left.session.session_key.cmp(&right.session.session_key))
}

/// Collect one verified match into the per-session accumulator (`searcher.ts:283-292`).
fn collect_match(found: &mut HashMap<i64, SessionMatches>, row: MatchRow, prefer_content: bool) {
    match found.get_mut(&row.session.session_key) {
        None => {
            found.insert(
                row.session.session_key,
                SessionMatches {
                    session: row.session,
                    best: row.doc,
                    content: None,
                },
            );
        }
        Some(entry) => {
            if better(row.doc, entry.best) {
                entry.best = row.doc;
            }
            if prefer_content
                && entry.best.field == SessionSearchField::Title
                && row.doc.field != SessionSearchField::Title
                && entry
                    .content
                    .is_none_or(|current| better(row.doc, current))
            {
                entry.content = Some(row.doc);
            }
        }
    }
}

/// Execute cross-session search and return stream frames (`Matches` batches
/// followed by one terminal `Done` frame) (`searcher.ts:127-186`).
pub(crate) fn search_sessions_stream(
    conn: &Connection,
    config: &ResolvedConfig,
    folder: &TextFolder,
    spec: &ResolvedSessionSearchQuery,
    compiled: &CompiledQuery,
    predicate: &CompiledSessionPredicate,
    prefer_content: bool,
) -> Result<Vec<SessionSearchStreamFrame>, SessionSearchError> {
    let mut found: HashMap<i64, SessionMatches> = HashMap::new();

    if spec.search_title {
        let title_rows = title_matches(conn, folder, config.weights, spec, compiled, predicate)?;
        for row in title_rows {
            collect_match(&mut found, row, false);
        }
    }

    if spec.event_fields.is_empty() {
        return emit_ranked_frames(conn, config, folder, found, compiled, spec.limit);
    }

    if let Some(postings) = postings_query(compiled) {
        const LOC: &str =
            "harness-session-search-sqlite::searcher::search_sessions_stream (searcher.ts:141-161)";
        let depth_i64 = i64::try_from(config.candidate_depth).unwrap_or(i64::MAX);
        let sql = format!(
            "SELECT posting.rowid AS doc_id
             FROM {table} AS posting
             CROSS JOIN docs AS ranked ON ranked.doc_id = posting.rowid
             WHERE {table} MATCH ?1
             ORDER BY ranked.time DESC, ranked.doc_id DESC
             LIMIT ?2",
            table = postings.table
        );
        let mut stmt = conn.prepare(&sql).map_err(|err| {
            sqlite_index_error(
                "prepare FTS5 postings query",
                &err,
                LOC,
                "verify docs_fts/cjk_fts and docs tables exist",
            )
        })?;
        let candidate_iter = stmt
            .query_map(params![postings.match_expr, depth_i64], |r| r.get::<_, i64>(0))
            .map_err(|err| {
                sqlite_index_error(
                    "execute FTS5 postings query",
                    &err,
                    LOC,
                    "verify FTS5 MATCH expression and derived postings tables",
                )
            })?;

        let mut batch: Vec<i64> = Vec::with_capacity(config.candidate_limit.min(4096));
        for item in candidate_iter {
            let doc_id = item.map_err(|err| {
                sqlite_index_error(
                    "read postings candidate doc_id",
                    &err,
                    LOC,
                    "verify postings rowids are integers",
                )
            })?;
            batch.push(doc_id);
            if batch.len() < config.candidate_limit {
                continue;
            }
            let rows = verify_candidates(
                conn,
                folder,
                config.weights,
                spec,
                compiled,
                predicate,
                &batch,
            )?;
            for row in rows {
                collect_match(&mut found, row, prefer_content);
            }
            batch.clear();
            if found.len() > spec.limit {
                break;
            }
        }
        if !batch.is_empty() && found.len() <= spec.limit {
            let rows = verify_candidates(
                conn,
                folder,
                config.weights,
                spec,
                compiled,
                predicate,
                &batch,
            )?;
            for row in rows {
                collect_match(&mut found, row, prefer_content);
            }
        }
        return emit_ranked_frames(conn, config, folder, found, compiled, spec.limit);
    }

    // Short non-CJK terms have no postings: scan docs newest first in windows
    // of `candidate_window` up to `candidate_depth` (`searcher.ts:165-182`).
    let mut below_time = i64::MAX;
    let mut below_doc_id = i64::MAX;
    let mut emitted: HashSet<i64> = HashSet::new();
    let mut frames: Vec<SessionSearchStreamFrame> = Vec::new();
    let mut scanned: usize = 0;

    while scanned < config.candidate_depth {
        let size = config
            .candidate_window
            .min(config.candidate_depth.saturating_sub(scanned));
        scanned = scanned.saturating_add(size);

        let window = fetch_recent_doc_window(conn, below_time, below_doc_id, size)?;
        let exhausted = window.len() < size;
        if let Some(&(last_doc_id, last_time)) = window.last() {
            below_time = last_time;
            below_doc_id = last_doc_id;
            let doc_ids: Vec<i64> = window.iter().map(|&(id, _)| id).collect();
            let rows = verify_candidates(
                conn,
                folder,
                config.weights,
                spec,
                compiled,
                predicate,
                &doc_ids,
            )?;
            for row in rows {
                if !emitted.contains(&row.session.session_key) {
                    collect_match(&mut found, row, prefer_content);
                }
            }
        }

        let mut fresh: Vec<SessionMatches> = found.drain().map(|(_, v)| v).collect();
        fresh.sort_by(rank_sessions);

        let remaining = spec.limit.saturating_sub(emitted.len());
        let overflow = fresh.len() > remaining;
        let take_count = fresh.len().min(remaining);

        if take_count > 0 {
            let mut batch_hits = Vec::with_capacity(take_count);
            for entry in fresh.into_iter().take(take_count) {
                emitted.insert(entry.session.session_key);
                batch_hits.push(build_session_hit(conn, config, folder, &entry, compiled)?);
            }
            frames.push(SessionSearchStreamFrame::Matches { items: batch_hits });
        }

        if overflow {
            frames.push(SessionSearchStreamFrame::Done {
                has_more: true,
                complete: true,
                progress: None,
            });
            return Ok(frames);
        }
        if exhausted {
            frames.push(SessionSearchStreamFrame::Done {
                has_more: false,
                complete: true,
                progress: None,
            });
            return Ok(frames);
        }
    }

    frames.push(SessionSearchStreamFrame::Done {
        has_more: false,
        complete: true,
        progress: None,
    });
    Ok(frames)
}

/// Rank matches inside a single target session (`searcher.ts:192-215`,
/// `resources/sql/search/within.sql`).
pub(crate) fn search_within_session(
    conn: &Connection,
    config: &ResolvedConfig,
    folder: &TextFolder,
    spec: &ResolvedWithinSearchQuery,
    compiled: Option<&CompiledQuery>,
) -> Result<SessionSearchWithinResult, SessionSearchError> {
    const LOC: &str =
        "harness-session-search-sqlite::searcher::search_within_session (searcher.ts:192-215)";

    let Some(session) = load_session_header(conn, spec.session_id.as_str())? else {
        return Err(session_not_found(LOC));
    };

    let Some(compiled) = compiled else {
        return Ok(SessionSearchWithinResult {
            session_id: spec.session_id.clone(),
            cwd: session.cwd,
            items: Vec::new(),
            has_more: false,
            complete: true,
        });
    };

    if !spec.search_title && spec.event_fields.is_empty() {
        return Ok(SessionSearchWithinResult {
            session_id: spec.session_id.clone(),
            cwd: session.cwd,
            items: Vec::new(),
            has_more: false,
            complete: true,
        });
    }

    let mut field_codes: Vec<i64> = Vec::with_capacity(spec.event_fields.len().saturating_add(1));
    if spec.search_title {
        field_codes.push(i64::from(SessionSearchField::Title.code()));
    }
    for &field in &spec.event_fields {
        field_codes.push(i64::from(field.code()));
    }

    let mut bind_params: Vec<SqlValue> = vec![
        SqlValue::Integer(session.session_key),
        SqlValue::Text(encode_json_i64_array(&field_codes, LOC)?),
    ];
    let mut clauses: Vec<String> = Vec::new();
    push_range_clauses("d.seq", spec.seq, &mut clauses, &mut bind_params, LOC)?;
    push_range_clauses("d.time", spec.time, &mut clauses, &mut bind_params, LOC)?;

    if let Some(postings) = postings_query(compiled) {
        clauses.push(format!(
            "(d.field = 0 OR d.doc_id IN (SELECT rowid FROM {table} WHERE {table} MATCH ?))",
            table = postings.table
        ));
        bind_params.push(SqlValue::Text(postings.match_expr.to_owned()));
    }

    let sql = format!(
        "SELECT d.doc_id, d.seq, d.time, d.field, d.text
         FROM paths AS p
         CROSS JOIN docs AS d ON d.owner = p.owner AND d.seq < p.end_seq
         WHERE p.session_key = ? AND d.field IN (SELECT value FROM json_each(?)){ranges}
           AND (d.field != 0 OR d.doc_id = (SELECT doc_id FROM titles WHERE session_key = p.session_key))",
        ranges = and_clauses(&clauses)
    );

    let mut stmt = conn.prepare(&sql).map_err(|err| {
        sqlite_index_error(
            "prepare within-session search query",
            &err,
            LOC,
            "verify paths, docs, titles, and postings tables exist",
        )
    })?;
    let rows = stmt
        .query_map(params_from_iter(bind_params.iter()), |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, i64>(1)?,
                r.get::<_, i64>(2)?,
                r.get::<_, i64>(3)?,
                r.get::<_, String>(4)?,
            ))
        })
        .map_err(|err| {
            sqlite_index_error(
                "execute within-session search query",
                &err,
                LOC,
                "verify derived search index is readable",
            )
        })?;

    struct ScoredWithin {
        doc_id: i64,
        seq: u64,
        time: u64,
        field: SessionSearchField,
        score: f64,
        text: String,
    }

    let mut hits: Vec<ScoredWithin> = Vec::new();
    for item in rows {
        let (doc_id, seq_i64, time_i64, field_i64, text) = item.map_err(|err| {
            sqlite_index_error(
                "read within-session doc row",
                &err,
                LOC,
                "verify docs row types are valid plain text",
            )
        })?;
        let field = decode_field_code(field_i64, LOC)?;
        let Some(tm) = match_text(&text, &compiled.terms, folder) else {
            continue;
        };
        let score = match_score(&tm) * config.weights.weight_for(field);
        let seq = decode_u64(seq_i64, "docs.seq", LOC)?;
        let time = decode_u64(time_i64, "docs.time", LOC)?;
        hits.push(ScoredWithin {
            doc_id,
            seq,
            time,
            field,
            score,
            text,
        });
    }

    // Upstream `resources/sql/search/within.sql:7`: ORDER BY score DESC, seq ASC (+ deterministic doc_id).
    hits.sort_by(|a, b| {
        b.score
            .total_cmp(&a.score)
            .then_with(|| a.seq.cmp(&b.seq))
            .then_with(|| a.doc_id.cmp(&b.doc_id))
    });

    let has_more = hits.len() > spec.limit;
    let items: Vec<SessionSearchMatch> = hits
        .into_iter()
        .take(spec.limit)
        .map(|h| {
            let excerpt = build_excerpt(&h.text, &compiled.terms, config.snippet_chars, folder);
            SessionSearchMatch {
                field: h.field,
                seq: Some(h.seq),
                time: h.time,
                snippet: excerpt.snippet,
                highlights: excerpt.highlights,
            }
        })
        .collect();

    Ok(SessionSearchWithinResult {
        session_id: spec.session_id.clone(),
        cwd: session.cwd,
        items,
        has_more,
        complete: true,
    })
}

fn title_matches(
    conn: &Connection,
    folder: &TextFolder,
    weights: SearchWeights,
    spec: &ResolvedSessionSearchQuery,
    compiled: &CompiledQuery,
    predicate: &CompiledSessionPredicate,
) -> Result<Vec<MatchRow>, SessionSearchError> {
    const LOC: &str =
        "harness-session-search-sqlite::searcher::title_matches (searcher.ts:233-240)";
    let mut bind_params = predicate.params.clone();
    let mut clauses: Vec<String> = Vec::new();
    push_range_clauses("d.time", spec.event_time, &mut clauses, &mut bind_params, LOC)?;
    push_range_clauses("d.seq", spec.event_seq, &mut clauses, &mut bind_params, LOC)?;

    let sql = format!(
        "SELECT s.session_key, s.session_id, s.cwd, s.created_at, s.parent_session,
                d.doc_id, d.seq, d.time, d.field, d.text
         FROM titles AS t
         CROSS JOIN docs AS d ON d.doc_id = t.doc_id
         CROSS JOIN sessions AS s ON s.session_key = t.session_key
         WHERE {sessions}{ranges}",
        sessions = predicate.sql,
        ranges = and_clauses(&clauses)
    );

    let mut stmt = conn.prepare(&sql).map_err(|err| {
        sqlite_index_error(
            "prepare title search query",
            &err,
            LOC,
            "verify titles, docs, and sessions tables exist",
        )
    })?;
    let rows = stmt
        .query_map(params_from_iter(bind_params.iter()), |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, Option<String>>(2)?,
                r.get::<_, i64>(3)?,
                r.get::<_, Option<String>>(4)?,
                r.get::<_, i64>(5)?,
                r.get::<_, i64>(6)?,
                r.get::<_, i64>(7)?,
                r.get::<_, i64>(8)?,
                r.get::<_, String>(9)?,
            ))
        })
        .map_err(|err| {
            sqlite_index_error(
                "execute title search query",
                &err,
                LOC,
                "verify derived search index is readable",
            )
        })?;

    let mut matched = Vec::new();
    for item in rows {
        let (
            session_key,
            session_id_raw,
            cwd,
            created_at_i64,
            parent_raw,
            doc_id,
            seq_i64,
            time_i64,
            field_i64,
            text,
        ) = item.map_err(|err| {
            sqlite_index_error(
                "read title match row",
                &err,
                LOC,
                "verify title row column types",
            )
        })?;
        let Some(tm) = match_text(&text, &compiled.terms, folder) else {
            continue;
        };
        let field = decode_field_code(field_i64, LOC)?;
        let score = match_score(&tm) * weights.weight_for(field);
        let session = decode_session_row(
            session_key,
            session_id_raw,
            cwd,
            created_at_i64,
            parent_raw,
            LOC,
        )?;
        matched.push(MatchRow {
            session,
            doc: DocScore {
                doc_id,
                seq: decode_u64(seq_i64, "docs.seq", LOC)?,
                time: decode_u64(time_i64, "docs.time", LOC)?,
                field,
                score,
            },
        });
    }
    Ok(matched)
}

/// Verify each candidate `doc_id` once against the compiled query, then join
/// surviving docs through `paths` to matching `sessions` (`searcher.ts:243-251`,
/// `resources/sql/search/verify.sql`).
fn verify_candidates(
    conn: &Connection,
    folder: &TextFolder,
    weights: SearchWeights,
    spec: &ResolvedSessionSearchQuery,
    compiled: &CompiledQuery,
    predicate: &CompiledSessionPredicate,
    doc_ids: &[i64],
) -> Result<Vec<MatchRow>, SessionSearchError> {
    const LOC: &str =
        "harness-session-search-sqlite::searcher::verify_candidates (searcher.ts:243-251)";
    if doc_ids.is_empty() || spec.event_fields.is_empty() {
        return Ok(Vec::new());
    }

    let field_codes: Vec<i64> = spec
        .event_fields
        .iter()
        .map(|f| i64::from(f.code()))
        .collect();
    let mut doc_params: Vec<SqlValue> = vec![
        SqlValue::Text(encode_json_i64_array(doc_ids, LOC)?),
        SqlValue::Text(encode_json_i64_array(&field_codes, LOC)?),
    ];
    let mut range_clauses: Vec<String> = Vec::new();
    push_range_clauses("d.time", spec.event_time, &mut range_clauses, &mut doc_params, LOC)?;
    push_range_clauses("d.seq", spec.event_seq, &mut range_clauses, &mut doc_params, LOC)?;

    let docs_sql = format!(
        "SELECT d.doc_id, d.owner, d.seq, d.time, d.field, d.text
         FROM (SELECT value AS doc_id FROM json_each(?)) AS w
         CROSS JOIN docs AS d ON d.doc_id = w.doc_id
         WHERE d.field IN (SELECT value FROM json_each(?)){ranges}",
        ranges = and_clauses(&range_clauses)
    );

    struct VerifiedDoc {
        owner: i64,
        seq_i64: i64,
        doc: DocScore,
    }

    let mut verified: Vec<VerifiedDoc> = Vec::new();
    let mut unique_owners: Vec<i64> = Vec::new();
    let mut seen_owners: HashSet<i64> = HashSet::new();

    {
        let mut stmt = conn.prepare(&docs_sql).map_err(|err| {
            sqlite_index_error(
                "prepare candidate verification query",
                &err,
                LOC,
                "verify docs table exists",
            )
        })?;
        let rows = stmt
            .query_map(params_from_iter(doc_params.iter()), |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, i64>(1)?,
                    r.get::<_, i64>(2)?,
                    r.get::<_, i64>(3)?,
                    r.get::<_, i64>(4)?,
                    r.get::<_, String>(5)?,
                ))
            })
            .map_err(|err| {
                sqlite_index_error(
                    "execute candidate verification query",
                    &err,
                    LOC,
                    "verify docs table is readable",
                )
            })?;

        for item in rows {
            let (doc_id, owner, seq_i64, time_i64, field_i64, text) = item.map_err(|err| {
                sqlite_index_error(
                    "read candidate doc row",
                    &err,
                    LOC,
                    "verify docs row types are valid plain text",
                )
            })?;
            let Some(tm) = match_text(&text, &compiled.terms, folder) else {
                continue;
            };
            let field = decode_field_code(field_i64, LOC)?;
            let score = match_score(&tm) * weights.weight_for(field);
            if seen_owners.insert(owner) {
                unique_owners.push(owner);
            }
            verified.push(VerifiedDoc {
                owner,
                seq_i64,
                doc: DocScore {
                    doc_id,
                    seq: decode_u64(seq_i64, "docs.seq", LOC)?,
                    time: decode_u64(time_i64, "docs.time", LOC)?,
                    field,
                    score,
                },
            });
        }
    }

    if verified.is_empty() {
        return Ok(Vec::new());
    }

    // Join verified owners through `paths` to `sessions` applying session predicates.
    let mut join_params: Vec<SqlValue> = Vec::with_capacity(predicate.params.len().saturating_add(1));
    join_params.push(SqlValue::Text(encode_json_i64_array(&unique_owners, LOC)?));
    join_params.extend(predicate.params.iter().cloned());

    let join_sql = format!(
        "SELECT p.owner, p.end_seq, s.session_key, s.session_id, s.cwd, s.created_at, s.parent_session
         FROM paths AS p
         CROSS JOIN sessions AS s ON s.session_key = p.session_key
         WHERE p.owner IN (SELECT value FROM json_each(?)) AND {sessions}",
        sessions = predicate.sql
    );

    let mut owner_sessions: HashMap<i64, Vec<(i64, SessionRow)>> = HashMap::new();
    {
        let mut stmt = conn.prepare(&join_sql).map_err(|err| {
            sqlite_index_error(
                "prepare verified-owner session join",
                &err,
                LOC,
                "verify paths and sessions tables exist",
            )
        })?;
        let rows = stmt
            .query_map(params_from_iter(join_params.iter()), |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, i64>(1)?,
                    r.get::<_, i64>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, Option<String>>(4)?,
                    r.get::<_, i64>(5)?,
                    r.get::<_, Option<String>>(6)?,
                ))
            })
            .map_err(|err| {
                sqlite_index_error(
                    "execute verified-owner session join",
                    &err,
                    LOC,
                    "verify paths and sessions tables are readable",
                )
            })?;
        for item in rows {
            let (owner, end_seq, session_key, session_id_raw, cwd, created_at_i64, parent_raw) =
                item.map_err(|err| {
                    sqlite_index_error(
                        "read joined session row",
                        &err,
                        LOC,
                        "verify sessions row column types",
                    )
                })?;
            let session = decode_session_row(
                session_key,
                session_id_raw,
                cwd,
                created_at_i64,
                parent_raw,
                LOC,
            )?;
            owner_sessions
                .entry(owner)
                .or_default()
                .push((end_seq, session));
        }
    }

    let mut out = Vec::new();
    for v in verified {
        if let Some(entries) = owner_sessions.get(&v.owner) {
            for (end_seq, session) in entries {
                if v.seq_i64 < *end_seq {
                    out.push(MatchRow {
                        session: session.clone(),
                        doc: v.doc,
                    });
                }
            }
        }
    }
    Ok(out)
}

fn fetch_recent_doc_window(
    conn: &Connection,
    below_time: i64,
    below_doc_id: i64,
    size: usize,
) -> Result<Vec<(i64, i64)>, SessionSearchError> {
    const LOC: &str =
        "harness-session-search-sqlite::searcher::fetch_recent_doc_window (resources/sql/search/recent.sql)";
    let size_i64 = i64::try_from(size).unwrap_or(i64::MAX);
    let mut stmt = conn
        .prepare(
            "SELECT doc_id, time FROM docs
             WHERE (time, doc_id) < (?1, ?2)
             ORDER BY time DESC, doc_id DESC
             LIMIT ?3",
        )
        .map_err(|err| {
            sqlite_index_error(
                "prepare recent docs scan",
                &err,
                LOC,
                "verify docs table exists",
            )
        })?;
    let rows = stmt
        .query_map(params![below_time, below_doc_id, size_i64], |r| {
            Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?))
        })
        .map_err(|err| {
            sqlite_index_error(
                "execute recent docs scan",
                &err,
                LOC,
                "verify docs table is readable",
            )
        })?;
    let mut out = Vec::with_capacity(size.min(4096));
    for item in rows {
        out.push(item.map_err(|err| {
            sqlite_index_error(
                "read recent doc cursor row",
                &err,
                LOC,
                "verify docs.doc_id and docs.time are integers",
            )
        })?);
    }
    Ok(out)
}

fn emit_ranked_frames(
    conn: &Connection,
    config: &ResolvedConfig,
    folder: &TextFolder,
    found: HashMap<i64, SessionMatches>,
    compiled: &CompiledQuery,
    limit: usize,
) -> Result<Vec<SessionSearchStreamFrame>, SessionSearchError> {
    let mut ranked: Vec<SessionMatches> = found.into_values().collect();
    ranked.sort_by(rank_sessions);

    let has_more = ranked.len() > limit;
    let mut frames = Vec::with_capacity(2);
    if !ranked.is_empty() {
        let mut items = Vec::with_capacity(ranked.len().min(limit));
        for entry in ranked.into_iter().take(limit) {
            items.push(build_session_hit(conn, config, folder, &entry, compiled)?);
        }
        frames.push(SessionSearchStreamFrame::Matches { items });
    }
    frames.push(SessionSearchStreamFrame::Done {
        has_more,
        complete: true,
        progress: None,
    });
    Ok(frames)
}

/// Build one [`SessionSearchSessionHit`] by reading the chosen match text and
/// session's latest title via `resources/sql/search/excerpt.sql` (`searcher.ts:303-312`).
fn build_session_hit(
    conn: &Connection,
    config: &ResolvedConfig,
    folder: &TextFolder,
    entry: &SessionMatches,
    compiled: &CompiledQuery,
) -> Result<SessionSearchSessionHit, SessionSearchError> {
    const LOC: &str =
        "harness-session-search-sqlite::searcher::build_session_hit (searcher.ts:303-312)";
    let chosen = if entry.best.field == SessionSearchField::Title {
        entry.content.unwrap_or(entry.best)
    } else {
        entry.best
    };

    let mut stmt = conn
        .prepare(
            "SELECT d.doc_id, d.text FROM docs AS d WHERE d.doc_id = ?1
             UNION ALL
             SELECT d.doc_id, d.text FROM titles AS t
               JOIN docs AS d ON d.doc_id = t.doc_id
             WHERE t.session_key = ?2",
        )
        .map_err(|err| {
            sqlite_index_error(
                "prepare excerpt lookup",
                &err,
                LOC,
                "verify docs and titles tables exist",
            )
        })?;
    let rows = stmt
        .query_map(params![chosen.doc_id, entry.session.session_key], |r| {
            r.get::<_, String>(1)
        })
        .map_err(|err| {
            sqlite_index_error(
                "execute excerpt lookup",
                &err,
                LOC,
                "verify docs and titles tables are readable",
            )
        })?;

    let mut texts: Vec<String> = Vec::with_capacity(2);
    for item in rows {
        texts.push(item.map_err(|err| {
            sqlite_index_error(
                "read excerpt text row",
                &err,
                LOC,
                "verify stored doc text is valid plain UTF-8",
            )
        })?);
    }
    let Some(best_text) = texts.first() else {
        return Err(index_failed(
            "matched document disappeared while building excerpt",
            "existing doc row for matched doc_id",
            "missing doc row",
            LOC,
            "retry search after concurrent index updates finish",
        ));
    };
    let title = texts.get(1).cloned();
    let excerpt = build_excerpt(best_text, &compiled.terms, config.snippet_chars, folder);

    Ok(SessionSearchSessionHit {
        session_id: entry.session.session_id.clone(),
        title,
        cwd: entry.session.cwd.clone(),
        created_at: entry.session.created_at,
        parent_session: entry.session.parent_session.clone(),
        matched: SessionSearchMatch {
            field: chosen.field,
            seq: Some(chosen.seq),
            time: chosen.time,
            snippet: excerpt.snippet,
            highlights: excerpt.highlights,
        },
    })
}

fn load_session_header(
    conn: &Connection,
    session_id: &str,
) -> Result<Option<SessionRow>, SessionSearchError> {
    const LOC: &str =
        "harness-session-search-sqlite::searcher::load_session_header (resources/sql/search/header.sql)";
    let row = conn
        .query_row(
            "SELECT s.session_key, s.session_id, s.cwd, s.created_at, s.parent_session
             FROM sessions AS s WHERE s.session_id = ?1",
            [session_id],
            |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, Option<String>>(2)?,
                    r.get::<_, i64>(3)?,
                    r.get::<_, Option<String>>(4)?,
                ))
            },
        )
        .optional()
        .map_err(|err| {
            sqlite_index_error(
                "query session header",
                &err,
                LOC,
                "verify sessions table exists",
            )
        })?;
    let Some((session_key, sid_raw, cwd, created_at_i64, parent_raw)) = row else {
        return Ok(None);
    };
    Ok(Some(decode_session_row(
        session_key,
        sid_raw,
        cwd,
        created_at_i64,
        parent_raw,
        LOC,
    )?))
}

fn decode_session_row(
    session_key: i64,
    session_id_raw: String,
    cwd: Option<String>,
    created_at_i64: i64,
    parent_raw: Option<String>,
    location: &'static str,
) -> Result<SessionRow, SessionSearchError> {
    let session_id = SessionId::new(session_id_raw).map_err(|_| {
        index_failed(
            "corrupted empty session_id in sessions table",
            "non-empty session_id",
            "empty session_id",
            location,
            "rebuild the derived search index",
        )
    })?;
    let created_at = decode_u64(created_at_i64, "sessions.created_at", location)?;
    let parent_session = match parent_raw {
        Some(raw) => Some(SessionId::new(raw).map_err(|_| {
            index_failed(
                "corrupted empty parent_session in sessions table",
                "non-empty parent_session or NULL",
                "empty parent_session",
                location,
                "rebuild the derived search index",
            )
        })?),
        None => None,
    };
    Ok(SessionRow {
        session_key,
        session_id,
        cwd,
        created_at,
        parent_session,
    })
}

fn decode_field_code(code: i64, location: &'static str) -> Result<SessionSearchField, SessionSearchError> {
    let code_u8 = u8::try_from(code).map_err(|_| {
        index_failed(
            "corrupted field code in docs table",
            "field code in 0..=5",
            format!("field_code={code}"),
            location,
            "rebuild the derived search index",
        )
    })?;
    SessionSearchField::from_code(code_u8)
}

fn decode_u64(value: i64, column: &'static str, location: &'static str) -> Result<u64, SessionSearchError> {
    u64::try_from(value).map_err(|_| {
        index_failed(
            format!("corrupted negative integer in {column}"),
            "non-negative integer",
            format!("value={value}"),
            location,
            "rebuild the derived search index",
        )
    })
}
